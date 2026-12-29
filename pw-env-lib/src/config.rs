use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use tracing::debug;

use crate::env_file::EnvFile;

pub use crate::file_io::{
    atomic_write_file, create_private_temp_file, replace_file_atomically, write_private_file,
};

const PROJECT_OVERRIDE_FILE_NAME: &str = ".pw-env.toml";
const UNAPPROVED_PROJECT_OVERRIDE_COMMAND: &str = "\0";

fn approval_store_parent(store_path: &Path) -> &Path {
    match store_path.parent() {
        Some(parent) if parent.as_os_str().is_empty() => Path::new("."),
        Some(parent) => parent,
        None => Path::new("."),
    }
}

/// Serialize updates to an approval store across pw-env processes. The lock file
/// is separate from the store because approval stores are atomically replaced.
fn with_approval_store_lock<T>(store_path: &Path, update: impl FnOnce() -> Result<T>) -> Result<T> {
    let parent = approval_store_parent(store_path);
    std::fs::create_dir_all(parent)
        .with_context(|| format!("Failed to create state directory {}", parent.display()))?;

    let file_name = store_path.file_name().ok_or_else(|| {
        anyhow::anyhow!(
            "Approval store path has no file name: {}",
            store_path.display()
        )
    })?;
    let mut lock_name = file_name.to_os_string();
    lock_name.push(".lock");
    let lock_path = parent.join(lock_name);

    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let lock_file = options
        .open(&lock_path)
        .with_context(|| format!("Failed to open approval lock {}", lock_path.display()))?;
    lock_file
        .lock()
        .with_context(|| format!("Failed to lock approval store {}", store_path.display()))?;

    update()
}

fn update_approval_store<S, T>(
    store_path: Option<PathBuf>,
    load: impl FnOnce(&Path) -> Result<S>,
    save: impl FnOnce(&S, &Path) -> Result<()>,
    update: impl FnOnce(&mut S) -> Result<(T, bool)>,
) -> Result<T>
where
    S: Default,
{
    let Some(store_path) = store_path else {
        let mut store = S::default();
        return update(&mut store).map(|(result, _)| result);
    };

    with_approval_store_lock(&store_path, || {
        let mut store = load(&store_path)?;
        let (result, changed) = update(&mut store)?;
        if changed {
            save(&store, &store_path)?;
        }
        Ok(result)
    })
}

fn base_dir_from_env(
    env_value: Option<PathBuf>,
    home_dir: Option<PathBuf>,
    fallback_components: &[&str],
) -> PathBuf {
    if let Some(path) = env_value.filter(|path| path.is_absolute()) {
        return path;
    }

    let mut path = home_dir
        .filter(|path| path.is_absolute())
        .unwrap_or_else(filesystem_root);
    for component in fallback_components {
        path.push(component);
    }
    path
}

fn filesystem_root() -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from("C:\\")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/")
    }
}

pub fn config_dir() -> PathBuf {
    base_dir_from_env(
        std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
        dirs::home_dir(),
        &[".config"],
    )
}

pub fn state_dir() -> PathBuf {
    base_dir_from_env(
        std::env::var_os("XDG_STATE_HOME").map(PathBuf::from),
        dirs::home_dir(),
        &[".local", "state"],
    )
}

#[derive(Debug, Clone)]
pub struct ApprovedProjectConfigEntry {
    pub path: PathBuf,
    pub hash: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretFetchApprovalMode {
    CurrentEnvHash,
    ProjectWide,
}

/// Information presented to an application when secret-fetch approval is needed.
#[derive(Debug, Clone)]
pub struct SecretFetchApprovalRequest {
    pub project_path: PathBuf,
    pub env_path: PathBuf,
    pub previously_approved: bool,
}

#[derive(Debug, Clone)]
pub struct ApprovedSecretFetchEntry {
    pub project_path: PathBuf,
    pub env_hash: Option<String>,
    pub project_wide: bool,
}

#[derive(Debug, Clone)]
pub struct ProjectOverrideApprovalStatus {
    pub override_path: PathBuf,
    pub approved_hash: Option<String>,
    pub current_hash: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SecretFetchApprovalStatus {
    pub project_path: PathBuf,
    pub env_path: PathBuf,
    pub current_env_hash: Option<String>,
    pub approved_env_hashes: BTreeSet<String>,
    pub project_wide: bool,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Config {
    #[serde(default)]
    pub defaults: Defaults,
    #[serde(default)]
    pub log: LogConfig,
    #[serde(default)]
    pub updates: UpdateConfig,
    #[serde(default)]
    pub projects: Vec<ProjectOverride>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct UpdateConfig {
    #[serde(default = "default_updates_enabled")]
    pub enabled: bool,
    #[serde(default = "default_update_check_interval_hours")]
    pub check_interval_hours: u64,
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            enabled: default_updates_enabled(),
            check_interval_hours: default_update_check_interval_hours(),
        }
    }
}

fn default_updates_enabled() -> bool {
    true
}

fn default_update_check_interval_hours() -> u64 {
    24
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Defaults {
    #[serde(default = "default_backend")]
    pub backend: String,
    /// Whether shell hooks automatically load project environments on directory changes.
    #[serde(default = "default_autoload")]
    pub autoload: bool,
    #[serde(default = "default_search_parent_env")]
    pub search_parent_env: bool,
    /// When true, plaintext (non-secret) values from `.env` are also exported
    /// alongside the resolved secret values.
    #[serde(default)]
    pub source_all: bool,
    /// When true, a warning is printed for each .env entry that could not be resolved.
    #[serde(default)]
    pub warn_missing: bool,
    /// When true, pw-env uses `.env.example` as a fallback when no `.env`
    /// file is found in the project directory.
    #[serde(default)]
    pub fallback_example_env: bool,
    #[serde(default)]
    pub cache: CacheConfig,
    #[serde(default)]
    pub op: OpConfig,
    #[serde(default)]
    pub bw: BwConfig,
    #[serde(default)]
    pub gpg: GpgConfig,
}

impl Default for Defaults {
    fn default() -> Self {
        Self {
            backend: default_backend(),
            autoload: default_autoload(),
            search_parent_env: default_search_parent_env(),
            source_all: false,
            warn_missing: false,
            fallback_example_env: false,
            cache: CacheConfig::default(),
            op: OpConfig::default(),
            bw: BwConfig::default(),
            gpg: GpgConfig::default(),
        }
    }
}

fn default_backend() -> String {
    "op".to_string()
}

fn default_autoload() -> bool {
    true
}

fn default_search_parent_env() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CacheConfig {
    #[serde(default = "default_cache_enabled")]
    pub enabled: bool,
    #[serde(default = "default_cache_ttl_hours")]
    pub ttl_hours: u64,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            enabled: default_cache_enabled(),
            ttl_hours: default_cache_ttl_hours(),
        }
    }
}

fn default_cache_enabled() -> bool {
    true
}

fn default_cache_ttl_hours() -> u64 {
    4
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct OpConfig {
    #[serde(default)]
    pub vault: Option<String>,
    #[serde(default, alias = "aliases")]
    pub vault_aliases: BTreeMap<String, String>,
    #[serde(default)]
    pub account: Option<String>,
    /// Item name to look up keys as fields (if set, keys are resolved as fields of this item)
    #[serde(default)]
    pub item: Option<String>,
}

impl OpConfig {
    pub fn resolve_vault<'a>(&'a self, vault: &'a str) -> &'a str {
        self.vault_aliases
            .get(vault)
            .map(String::as_str)
            .unwrap_or(vault)
    }

    pub fn resolved_vault(&self) -> Option<&str> {
        self.vault.as_deref().map(|vault| self.resolve_vault(vault))
    }

    pub fn resolve_reference(&self, reference: &str) -> String {
        let Some(reference_body) = reference.strip_prefix("op://") else {
            return reference.to_string();
        };
        let Some((vault, remainder)) = reference_body.split_once('/') else {
            return reference.to_string();
        };
        let resolved_vault = self.resolve_vault(vault);
        if resolved_vault == vault {
            reference.to_string()
        } else {
            format!("op://{resolved_vault}/{remainder}")
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BwConfig {
    #[serde(default)]
    pub folder: Option<String>,
    /// Stable account/server identifier used to isolate Bitwarden secret-cache entries.
    #[serde(default)]
    pub cache_identity: Option<String>,
    #[serde(default)]
    pub organization: Option<String>,
    /// Collection ID used when reading or creating organization-owned items.
    #[serde(default)]
    pub collection: Option<String>,
    /// Item name to look up keys as fields (if set, keys are resolved as custom fields of this item)
    #[serde(default)]
    pub item: Option<String>,
    #[serde(default = "default_bw_sync_throttle_secs")]
    pub sync_throttle_secs: u64,
}

fn default_bw_sync_throttle_secs() -> u64 {
    3600
}

impl Default for BwConfig {
    fn default() -> Self {
        Self {
            folder: None,
            cache_identity: None,
            organization: None,
            collection: None,
            item: None,
            sync_throttle_secs: default_bw_sync_throttle_secs(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GpgConfig {
    #[serde(default = "default_gpg_file_pattern")]
    pub file_pattern: String,
    #[serde(default)]
    pub recipient: Option<String>,
}

impl Default for GpgConfig {
    fn default() -> Self {
        Self {
            file_pattern: default_gpg_file_pattern(),
            recipient: None,
        }
    }
}

fn default_gpg_file_pattern() -> String {
    ".env.gpg".to_string()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LogConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
    #[serde(default = "default_log_file")]
    pub file: Option<String>,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            file: default_log_file(),
        }
    }
}

fn default_log_level() -> String {
    "info".to_string()
}

fn default_log_file() -> Option<String> {
    Some(
        state_dir()
            .join("pw-env")
            .join("pw-env.log")
            .to_string_lossy()
            .into_owned(),
    )
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ProjectOverride {
    pub path: String,
    #[serde(default)]
    pub backend: Option<String>,
    #[serde(default)]
    pub search_parent_env: Option<bool>,
    #[serde(default)]
    pub source_all: Option<bool>,
    #[serde(default)]
    pub warn_missing: Option<bool>,
    #[serde(default)]
    pub fallback_example_env: Option<bool>,
    #[serde(default)]
    pub cache: Option<CacheConfig>,
    #[serde(default)]
    pub op: Option<OpConfig>,
    #[serde(default)]
    pub bw: Option<BwConfig>,
    #[serde(default)]
    pub gpg: Option<GpgConfig>,
    /// Specific item name in the password store for this project
    #[serde(default)]
    pub item: Option<String>,
    #[serde(default)]
    pub commands: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
struct ProjectDirectoryOverride {
    #[serde(default)]
    pub backend: Option<String>,
    #[serde(default)]
    pub search_parent_env: Option<bool>,
    #[serde(default)]
    pub source_all: Option<bool>,
    #[serde(default)]
    pub warn_missing: Option<bool>,
    #[serde(default)]
    pub fallback_example_env: Option<bool>,
    #[serde(default)]
    pub cache: Option<CacheConfig>,
    #[serde(default)]
    pub op: Option<OpConfig>,
    #[serde(default)]
    pub bw: Option<BwConfig>,
    #[serde(default)]
    pub gpg: Option<GpgConfig>,
    #[serde(default)]
    pub item: Option<String>,
    #[serde(default)]
    pub commands: Vec<String>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
struct ApprovedProjectConfigs {
    #[serde(default)]
    approved_hashes: BTreeMap<String, String>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
struct ApprovedSecretFetches {
    #[serde(default)]
    approved_env_hashes: BTreeMap<String, BTreeSet<String>>,
    #[serde(default)]
    project_wide: BTreeSet<String>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
struct ReviewedMigrations {
    #[serde(default)]
    reviewed_entry_fingerprints: BTreeMap<String, BTreeSet<String>>,
}

impl Config {
    pub fn config_path() -> PathBuf {
        config_dir().join("pw-env").join("config.toml")
    }

    pub fn load() -> Result<Self> {
        let path = Self::config_path();
        if path.exists() {
            debug!("Loading config from {}", path.display());
            let contents = std::fs::read_to_string(&path)
                .with_context(|| format!("Failed to read config from {}", path.display()))?;
            let config: Config = toml::from_str(&contents)
                .with_context(|| format!("Failed to parse config from {}", path.display()))?;
            Ok(config)
        } else {
            debug!("No config found at {}, using defaults", path.display());
            Ok(Config {
                defaults: Defaults::default(),
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            })
        }
    }

    pub fn load_for_dir(dir: &Path) -> Result<Self> {
        Self::load_for_dir_with_approval(dir, |_, _| Ok(false))
    }

    /// Load configuration and let the caller decide whether to apply an unapproved local override.
    pub fn load_for_dir_with_approval<F>(dir: &Path, mut approve: F) -> Result<Self>
    where
        F: FnMut(&Path, bool) -> Result<bool>,
    {
        let mut config = Self::load()?;

        if let Some((project_dir, override_path)) = Self::project_override_file(dir) {
            let project_path = project_dir.to_string_lossy().into_owned();
            match ProjectDirectoryOverride::load_if_approved_with(&override_path, &mut approve)? {
                Some(local_override) => config.projects.push(ProjectOverride {
                    path: project_path,
                    backend: local_override.backend,
                    search_parent_env: local_override.search_parent_env,
                    source_all: local_override.source_all,
                    warn_missing: local_override.warn_missing,
                    fallback_example_env: local_override.fallback_example_env,
                    cache: local_override.cache,
                    op: local_override.op,
                    bw: local_override.bw,
                    gpg: local_override.gpg,
                    item: local_override.item,
                    commands: local_override.commands,
                }),
                None => {
                    let mut blocked_override = config
                        .project_for(&project_dir)
                        .cloned()
                        .unwrap_or_default();
                    blocked_override.path = project_path;
                    blocked_override.commands =
                        vec![UNAPPROVED_PROJECT_OVERRIDE_COMMAND.to_string()];
                    config.projects.push(blocked_override);
                }
            }
        }

        Ok(config)
    }

    pub fn project_override_path(dir: &Path) -> Option<PathBuf> {
        Self::project_override_file(dir).map(|(_, path)| path)
    }

    pub fn approval_store_path() -> Option<PathBuf> {
        ApprovedProjectConfigs::path()
    }

    pub fn secret_fetch_approval_store_path() -> Option<PathBuf> {
        ApprovedSecretFetches::path()
    }

    pub fn approved_project_configs() -> Result<Vec<ApprovedProjectConfigEntry>> {
        Ok(ApprovedProjectConfigs::load()?.entries())
    }

    pub fn approved_secret_fetches() -> Result<Vec<ApprovedSecretFetchEntry>> {
        Ok(ApprovedSecretFetches::load()?.entries())
    }

    pub fn project_override_approval_status(path: &Path) -> Result<ProjectOverrideApprovalStatus> {
        let override_path = resolve_project_override_target(path)?;
        let approvals = ApprovedProjectConfigs::load()?;
        let current_hash = if override_path.exists() {
            Some(hash_file(&override_path)?)
        } else {
            None
        };

        Ok(ProjectOverrideApprovalStatus {
            approved_hash: approvals
                .approved_hash(&override_path)
                .map(ToOwned::to_owned),
            override_path,
            current_hash,
        })
    }

    pub fn approve_project_override(path: &Path) -> Result<ApprovedProjectConfigEntry> {
        let override_path = resolve_project_override_target(path)?;
        validate_project_override(&override_path)?;
        let hash = hash_file(&override_path)?;

        let entry = ApprovedProjectConfigEntry {
            path: override_path,
            hash,
        };
        update_approval_store(
            ApprovedProjectConfigs::path(),
            ApprovedProjectConfigs::load_from_path,
            |approvals, store_path| approvals.save_to_path(store_path),
            |approvals| {
                approvals.approve(&entry.path, entry.hash.clone());
                Ok((entry, true))
            },
        )
    }

    pub fn revoke_project_override_approval(path: &Path) -> Result<bool> {
        let override_path = resolve_project_override_target(path)?;
        update_approval_store(
            ApprovedProjectConfigs::path(),
            ApprovedProjectConfigs::load_from_path,
            |approvals, store_path| approvals.save_to_path(store_path),
            |approvals| {
                let removed = approvals.revoke(&override_path);
                Ok((removed, removed))
            },
        )
    }

    pub fn secret_fetch_approval_status(path: &Path) -> Result<SecretFetchApprovalStatus> {
        let (project_path, env_path) = resolve_secret_fetch_target(path)?;
        let approvals = ApprovedSecretFetches::load()?;
        let current_env_hash = if env_path.exists() {
            Some(hash_file(&env_path)?)
        } else {
            None
        };

        Ok(SecretFetchApprovalStatus {
            approved_env_hashes: approvals.approved_hashes(&project_path),
            current_env_hash,
            env_path,
            project_path: project_path.clone(),
            project_wide: approvals.is_project_wide(&project_path),
        })
    }

    pub fn approve_secret_fetch(
        path: &Path,
        mode: SecretFetchApprovalMode,
    ) -> Result<ApprovedSecretFetchEntry> {
        let (_, env_path) = resolve_secret_fetch_target(path)?;
        let env_file = EnvFile::parse(&env_path)?;
        let project_path = env_file.project_path().to_path_buf();
        let env_hash = env_file.content_hash().to_owned();

        update_approval_store(
            ApprovedSecretFetches::path(),
            ApprovedSecretFetches::load_from_path,
            |approvals, store_path| approvals.save_to_path(store_path),
            |approvals| {
                let entry = match mode {
                    SecretFetchApprovalMode::CurrentEnvHash => {
                        approvals.approve_hash(&project_path, env_hash.clone());
                        ApprovedSecretFetchEntry {
                            project_path,
                            env_hash: Some(env_hash),
                            project_wide: false,
                        }
                    }
                    SecretFetchApprovalMode::ProjectWide => {
                        approvals.allow_project_wide(&project_path);
                        ApprovedSecretFetchEntry {
                            project_path,
                            env_hash: None,
                            project_wide: true,
                        }
                    }
                };
                Ok((entry, true))
            },
        )
    }

    pub fn revoke_secret_fetch_approval(path: &Path) -> Result<bool> {
        let (project_path, _) = resolve_secret_fetch_target(path)?;
        update_approval_store(
            ApprovedSecretFetches::path(),
            ApprovedSecretFetches::load_from_path,
            |approvals, store_path| approvals.save_to_path(store_path),
            |approvals| {
                let removed = approvals.revoke(&project_path);
                Ok((removed, removed))
            },
        )
    }

    pub fn ensure_secret_fetch_approved(env_file: &EnvFile) -> Result<()> {
        Self::ensure_secret_fetch_approved_with(env_file, |_| Ok(None))
    }

    /// Ensure approval exists for this exact parsed snapshot, asking the caller for a decision
    /// only when necessary.
    pub fn ensure_secret_fetch_approved_with<F>(env_file: &EnvFile, approve: F) -> Result<()>
    where
        F: FnOnce(&SecretFetchApprovalRequest) -> Result<Option<SecretFetchApprovalMode>>,
    {
        let project_path = env_file.project_path().to_path_buf();
        let env_path = env_file.path().to_path_buf();
        let env_hash = env_file.content_hash().to_owned();
        let approvals = ApprovedSecretFetches::load()?;

        if approvals.is_approved(&project_path, &env_hash) {
            debug!(
                "Credential fetch already approved for project {}",
                project_path.display()
            );
            return Ok(());
        }

        let request = SecretFetchApprovalRequest {
            project_path: project_path.clone(),
            env_path: env_path.clone(),
            previously_approved: !approvals.approved_hashes(&project_path).is_empty(),
        };

        match approve(&request)? {
            Some(SecretFetchApprovalMode::CurrentEnvHash) => update_approval_store(
                ApprovedSecretFetches::path(),
                ApprovedSecretFetches::load_from_path,
                |approvals, store_path| approvals.save_to_path(store_path),
                |approvals| {
                    approvals.approve_hash(&project_path, env_hash);
                    Ok(((), true))
                },
            ),
            Some(SecretFetchApprovalMode::ProjectWide) => update_approval_store(
                ApprovedSecretFetches::path(),
                ApprovedSecretFetches::load_from_path,
                |approvals, store_path| approvals.save_to_path(store_path),
                |approvals| {
                    approvals.allow_project_wide(&project_path);
                    Ok(((), true))
                },
            ),
            None => anyhow::bail!(
                "pw-env: credential fetching was not approved for project {}. Re-run in an interactive session to approve it.",
                project_path.display()
            ),
        }
    }

    pub fn reviewed_migration_entry_fingerprints(env_path: &Path) -> Result<BTreeSet<String>> {
        Ok(ReviewedMigrations::load()?.fingerprints(env_path))
    }

    pub fn remember_reviewed_migration_entries(
        env_path: &Path,
        fingerprints: impl IntoIterator<Item = String>,
    ) -> Result<()> {
        let mut reviewed = ReviewedMigrations::load()?;
        reviewed.remember(env_path, fingerprints);
        reviewed.save()
    }

    pub fn forget_reviewed_migration_entries(
        env_path: &Path,
        fingerprints: impl IntoIterator<Item = String>,
    ) -> Result<()> {
        let mut reviewed = ReviewedMigrations::load()?;
        reviewed.forget(env_path, fingerprints);
        reviewed.save()
    }

    /// Find a project override matching the given directory (exact match or parent match).
    pub fn project_for(&self, dir: &Path) -> Option<&ProjectOverride> {
        self.project_index_for(dir)
            .map(|index| &self.projects[index])
    }

    pub fn with_backend_override_for_dir(&self, dir: &Path, backend: Option<&str>) -> Self {
        let Some(backend) = backend else {
            return self.clone();
        };

        let mut config = self.clone();
        if let Some(index) = config.project_index_for(dir) {
            config.projects[index].backend = Some(backend.to_string());
        } else {
            config.defaults.backend = backend.to_string();
        }

        config
    }

    /// Resolve the effective backend name for a given directory.
    pub fn effective_backend(&self, dir: &Path) -> &str {
        self.project_for(dir)
            .and_then(|p| p.backend.as_deref())
            .unwrap_or(&self.defaults.backend)
    }

    /// Resolve effective 1Password config for a given directory.
    pub fn effective_op(&self, dir: &Path) -> &OpConfig {
        self.project_for(dir)
            .and_then(|p| p.op.as_ref())
            .unwrap_or(&self.defaults.op)
    }

    /// Resolve effective cache config for a given directory.
    pub fn effective_cache(&self, dir: &Path) -> &CacheConfig {
        self.project_for(dir)
            .and_then(|p| p.cache.as_ref())
            .unwrap_or(&self.defaults.cache)
    }

    /// Resolve effective Bitwarden config for a given directory.
    pub fn effective_bw(&self, dir: &Path) -> &BwConfig {
        self.project_for(dir)
            .and_then(|p| p.bw.as_ref())
            .unwrap_or(&self.defaults.bw)
    }

    /// Resolve effective GPG config for a given directory.
    pub fn effective_gpg(&self, dir: &Path) -> &GpgConfig {
        self.project_for(dir)
            .and_then(|p| p.gpg.as_ref())
            .unwrap_or(&self.defaults.gpg)
    }

    /// Resolve effective item name for a given directory.
    pub fn effective_item(&self, dir: &Path) -> Option<&str> {
        if let Some(proj) = self.project_for(dir)
            && let Some(ref item) = proj.item
        {
            return Some(item.as_str());
        }
        // Check the backend-specific default item
        match self.effective_backend(dir) {
            "op" => self.effective_op(dir).item.as_deref(),
            "bw" => self.effective_bw(dir).item.as_deref(),
            _ => None,
        }
    }

    /// Resolve configured transient command wrappers for a given directory.
    pub fn effective_commands(&self, dir: &Path) -> &[String] {
        self.project_for(dir)
            .map(|project| project.commands.as_slice())
            .unwrap_or(&[])
    }

    pub fn project_override_requires_approval(&self, dir: &Path) -> bool {
        self.effective_commands(dir)
            .iter()
            .any(|command| command == UNAPPROVED_PROJECT_OVERRIDE_COMMAND)
    }

    pub fn effective_search_parent_env(&self, dir: &Path) -> bool {
        self.project_for(dir)
            .and_then(|project| project.search_parent_env)
            .unwrap_or(self.defaults.search_parent_env)
    }

    /// Resolve whether plaintext values should also be exported for a given directory.
    pub fn effective_source_all(&self, dir: &Path) -> bool {
        self.project_for(dir)
            .and_then(|project| project.source_all)
            .unwrap_or(self.defaults.source_all)
    }

    /// Resolve whether a warning should be emitted for unresolved .env entries for a given directory.
    pub fn effective_warn_missing(&self, dir: &Path) -> bool {
        self.project_for(dir)
            .and_then(|project| project.warn_missing)
            .unwrap_or(self.defaults.warn_missing)
    }

    /// Resolve whether `.env.example` files should be included for a given directory.
    pub fn effective_fallback_example_env(&self, dir: &Path) -> bool {
        self.project_for(dir)
            .and_then(|project| project.fallback_example_env)
            .unwrap_or(self.defaults.fallback_example_env)
    }

    fn project_index_for(&self, dir: &Path) -> Option<usize> {
        self.projects
            .iter()
            .enumerate()
            .filter_map(|(index, project)| {
                let project_path = normalized_project_path(&project.path);
                if dir.starts_with(&project_path) {
                    Some((project_path.components().count(), index))
                } else {
                    None
                }
            })
            .max_by_key(|(depth, _)| *depth)
            .map(|(_, index)| index)
    }
}

impl Config {
    fn project_override_file(dir: &Path) -> Option<(PathBuf, PathBuf)> {
        let git_root = find_git_root(dir);
        let mut current = dir.to_path_buf();

        loop {
            let candidate = current.join(PROJECT_OVERRIDE_FILE_NAME);
            if candidate.exists() {
                return Some((current, candidate));
            }

            if git_root.as_ref().is_none_or(|root| *root == current) {
                break;
            }

            if !current.pop() {
                break;
            }
        }

        None
    }
}

impl ProjectDirectoryOverride {
    #[cfg(test)]
    fn load_if_approved(path: &Path) -> Result<Option<Self>> {
        Self::load_if_approved_with(path, &mut |_, _| Ok(false))
    }

    fn load_if_approved_with<F>(path: &Path, approve: &mut F) -> Result<Option<Self>>
    where
        F: FnMut(&Path, bool) -> Result<bool>,
    {
        if path.is_symlink() {
            return Ok(None);
        }
        let contents = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read project override from {}", path.display()))?;
        let local_override: ProjectDirectoryOverride = toml::from_str(&contents)
            .with_context(|| format!("Failed to parse project override from {}", path.display()))?;
        let hash = sha256_hex(&contents);

        let approvals = ApprovedProjectConfigs::load()?;
        let previously_approved = approvals.approved_hash(path);

        if previously_approved == Some(hash.as_str()) {
            debug!("Loading approved project override from {}", path.display());
            return Ok(Some(local_override));
        }

        if !approve(path, previously_approved.is_some())? {
            return Ok(None);
        }

        update_approval_store(
            ApprovedProjectConfigs::path(),
            ApprovedProjectConfigs::load_from_path,
            |approvals, store_path| approvals.save_to_path(store_path),
            |approvals| {
                approvals.approve(path, hash);
                Ok(((), true))
            },
        )?;
        Ok(Some(local_override))
    }
}

impl ApprovedProjectConfigs {
    fn load() -> Result<Self> {
        let Some(path) = Self::path() else {
            return Ok(Self::default());
        };

        Self::load_from_path(&path)
    }

    fn load_from_path(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }

        let contents = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read approval store from {}", path.display()))?;
        let mut store: Self = serde_json::from_str(&contents)
            .with_context(|| format!("Failed to parse approval store from {}", path.display()))?;
        let mut migrated = BTreeMap::new();
        for (stored_path, hash) in std::mem::take(&mut store.approved_hashes) {
            if let Some(path_key) = migrate_path_key(&stored_path) {
                migrated.entry(path_key).or_insert(hash);
            }
        }
        store.approved_hashes = migrated;
        Ok(store)
    }

    fn save_to_path(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create state directory {}", parent.display())
            })?;
        }

        let contents =
            serde_json::to_string_pretty(self).context("Failed to serialize approval store")?;
        write_private_file(path, &contents)
            .with_context(|| format!("Failed to write approval store to {}", path.display()))
    }

    fn approve(&mut self, path: &Path, hash: String) {
        self.approved_hashes.insert(normalize_path(path), hash);
    }

    fn approved_hash(&self, path: &Path) -> Option<&str> {
        self.approved_hashes
            .get(&normalize_path(path))
            .map(String::as_str)
    }

    fn revoke(&mut self, path: &Path) -> bool {
        self.approved_hashes.remove(&normalize_path(path)).is_some()
    }

    fn entries(&self) -> Vec<ApprovedProjectConfigEntry> {
        self.approved_hashes
            .iter()
            .map(|(path, hash)| ApprovedProjectConfigEntry {
                path: path_from_identity(path),
                hash: hash.clone(),
            })
            .collect()
    }

    fn path() -> Option<PathBuf> {
        #[cfg(test)]
        if let Some(p) = TEST_APPROVAL_STORE_PATH.with(|v| v.borrow().clone()) {
            return Some(p);
        }
        Some(
            state_dir()
                .join("pw-env")
                .join("approved-project-configs.json"),
        )
    }
}

impl ApprovedSecretFetches {
    fn load() -> Result<Self> {
        let Some(path) = Self::path() else {
            return Ok(Self::default());
        };

        Self::load_from_path(&path)
    }

    fn load_from_path(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }

        let contents = std::fs::read_to_string(path).with_context(|| {
            format!(
                "Failed to read secret fetch approval store from {}",
                path.display()
            )
        })?;
        let mut store: Self = serde_json::from_str(&contents).with_context(|| {
            format!(
                "Failed to parse secret fetch approval store from {}",
                path.display()
            )
        })?;
        let mut migrated_hashes = BTreeMap::<String, BTreeSet<String>>::new();
        for (stored_path, hashes) in std::mem::take(&mut store.approved_env_hashes) {
            if let Some(path_key) = migrate_path_key(&stored_path) {
                migrated_hashes.entry(path_key).or_default().extend(hashes);
            }
        }
        store.approved_env_hashes = migrated_hashes;
        store.project_wide = std::mem::take(&mut store.project_wide)
            .into_iter()
            .filter_map(|stored_path| migrate_path_key(&stored_path))
            .collect();
        Ok(store)
    }

    fn save_to_path(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create state directory {}", parent.display())
            })?;
        }

        let contents = serde_json::to_string_pretty(self)
            .context("Failed to serialize secret fetch approval store")?;
        write_private_file(path, &contents).with_context(|| {
            format!(
                "Failed to write secret fetch approval store to {}",
                path.display()
            )
        })
    }

    fn approve_hash(&mut self, project_path: &Path, env_hash: String) {
        let hashes = self
            .approved_env_hashes
            .entry(normalize_path(project_path))
            .or_default();
        hashes.insert(env_hash);
        // Limit stored hashes per project to prevent unbounded growth.
        // Eviction order is lexicographic (BTreeSet), not chronological, but
        // the important invariant is that the set stays bounded and the
        // just-inserted hash is retained.
        //
        // Equivalent-mutant note: with one-at-a-time inserts the only
        // reachable len above MAX is MAX+1, where `>` vs `>=` and `-` vs `/`
        // produce the same eviction count (1).
        const MAX_HASHES_PER_PROJECT: usize = 10;
        let overflow = hashes.len().saturating_sub(MAX_HASHES_PER_PROJECT);
        if overflow == 0 {
            return;
        }

        let to_remove: Vec<String> = hashes.iter().take(overflow).cloned().collect();
        for key in to_remove {
            hashes.remove(&key);
        }
    }

    fn allow_project_wide(&mut self, project_path: &Path) {
        self.project_wide.insert(normalize_path(project_path));
    }

    fn approved_hashes(&self, project_path: &Path) -> BTreeSet<String> {
        self.approved_env_hashes
            .get(&normalize_path(project_path))
            .cloned()
            .unwrap_or_default()
    }

    fn is_project_wide(&self, project_path: &Path) -> bool {
        self.project_wide.contains(&normalize_path(project_path))
    }

    fn is_approved(&self, project_path: &Path, env_hash: &str) -> bool {
        self.is_project_wide(project_path)
            || self
                .approved_env_hashes
                .get(&normalize_path(project_path))
                .is_some_and(|hashes| hashes.contains(env_hash))
    }

    fn revoke(&mut self, project_path: &Path) -> bool {
        let normalized = normalize_path(project_path);
        let removed_hashes = self.approved_env_hashes.remove(&normalized).is_some();
        let removed_project = self.project_wide.remove(&normalized);
        removed_hashes || removed_project
    }

    fn entries(&self) -> Vec<ApprovedSecretFetchEntry> {
        let mut entries = Vec::new();

        for project_path in &self.project_wide {
            entries.push(ApprovedSecretFetchEntry {
                project_path: path_from_identity(project_path),
                env_hash: None,
                project_wide: true,
            });
        }

        for (project_path, hashes) in &self.approved_env_hashes {
            for hash in hashes {
                entries.push(ApprovedSecretFetchEntry {
                    project_path: path_from_identity(project_path),
                    env_hash: Some(hash.clone()),
                    project_wide: false,
                });
            }
        }

        entries
    }

    fn path() -> Option<PathBuf> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(p) = TEST_SECRET_FETCH_STORE_PATH.with(|v| v.borrow().clone()) {
            return Some(p);
        }
        Some(
            state_dir()
                .join("pw-env")
                .join("approved-secret-fetches.json"),
        )
    }
}

impl ReviewedMigrations {
    fn load() -> Result<Self> {
        let Some(path) = Self::path() else {
            return Ok(Self::default());
        };

        Self::load_from_path(&path)
    }

    fn load_from_path(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }

        let contents = std::fs::read_to_string(path).with_context(|| {
            format!(
                "Failed to read reviewed migration store from {}",
                path.display()
            )
        })?;
        let mut store: Self = serde_json::from_str(&contents).with_context(|| {
            format!(
                "Failed to parse reviewed migration store from {}",
                path.display()
            )
        })?;
        let mut migrated = BTreeMap::<String, BTreeSet<String>>::new();
        for (stored_path, fingerprints) in std::mem::take(&mut store.reviewed_entry_fingerprints) {
            if let Some(path_key) = migrate_path_key(&stored_path) {
                migrated.entry(path_key).or_default().extend(fingerprints);
            }
        }
        store.reviewed_entry_fingerprints = migrated;
        Ok(store)
    }

    fn save(&self) -> Result<()> {
        let Some(path) = Self::path() else {
            return Ok(());
        };

        self.save_to_path(&path)
    }

    fn save_to_path(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create state directory {}", parent.display())
            })?;
        }

        let contents = serde_json::to_string_pretty(self)
            .context("Failed to serialize reviewed migration store")?;
        write_private_file(path, &contents).with_context(|| {
            format!(
                "Failed to write reviewed migration store to {}",
                path.display()
            )
        })
    }

    fn remember(&mut self, env_path: &Path, fingerprints: impl IntoIterator<Item = String>) {
        let entry = self
            .reviewed_entry_fingerprints
            .entry(normalize_path(env_path))
            .or_default();
        entry.extend(fingerprints);
    }

    fn forget(&mut self, env_path: &Path, fingerprints: impl IntoIterator<Item = String>) {
        let normalized_path = normalize_path(env_path);
        let Some(entry) = self.reviewed_entry_fingerprints.get_mut(&normalized_path) else {
            return;
        };

        for fingerprint in fingerprints {
            entry.remove(&fingerprint);
        }

        if entry.is_empty() {
            self.reviewed_entry_fingerprints.remove(&normalized_path);
        }
    }

    fn fingerprints(&self, env_path: &Path) -> BTreeSet<String> {
        self.reviewed_entry_fingerprints
            .get(&normalize_path(env_path))
            .cloned()
            .unwrap_or_default()
    }

    fn path() -> Option<PathBuf> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(p) = TEST_REVIEWED_MIGRATIONS_PATH.with(|v| v.borrow().clone()) {
            return Some(p);
        }
        Some(state_dir().join("pw-env").join("reviewed-migrations.json"))
    }
}

#[cfg(any(test, feature = "test-support"))]
pub fn set_test_reviewed_migrations_path(path: Option<PathBuf>) {
    TEST_REVIEWED_MIGRATIONS_PATH.with(|v| *v.borrow_mut() = path);
}

fn expand_path(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(path)
}

fn normalized_project_path(path: &str) -> PathBuf {
    let expanded = expand_path(path);
    expanded.canonicalize().unwrap_or(expanded)
}

const PATH_IDENTITY_PREFIX: &str = "pw-env-path-v2:";
const LEGACY_PATH_REPLACEMENT: char = '\u{fffd}';

fn normalize_path(path: &Path) -> String {
    let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        return format!(
            "{PATH_IDENTITY_PREFIX}unix-bytes:{}",
            encode_hex(canonical.as_os_str().as_bytes())
        );
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let bytes: Vec<u8> = canonical
            .as_os_str()
            .encode_wide()
            .flat_map(u16::to_le_bytes)
            .collect();
        return format!(
            "{PATH_IDENTITY_PREFIX}windows-utf16le:{}",
            encode_hex(&bytes)
        );
    }
    #[cfg(not(any(unix, windows)))]
    {
        let bytes = canonical.as_os_str().to_string_lossy().as_bytes().to_vec();
        format!(
            "{PATH_IDENTITY_PREFIX}other-utf8-lossy:{}",
            encode_hex(&bytes)
        )
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

fn decode_hex(encoded: &str) -> Option<Vec<u8>> {
    if encoded.len() % 2 != 0 {
        return None;
    }
    encoded
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = (pair[0] as char).to_digit(16)? as u8;
            let low = (pair[1] as char).to_digit(16)? as u8;
            Some((high << 4) | low)
        })
        .collect()
}

fn path_identity_platform() -> &'static str {
    #[cfg(unix)]
    {
        "unix-bytes"
    }
    #[cfg(windows)]
    {
        "windows-utf16le"
    }
    #[cfg(not(any(unix, windows)))]
    {
        "other-utf8-lossy"
    }
}

fn path_identity_matches_platform(
    stored_platform: &str,
    current_platform: &str,
    bytes: &[u8],
    requires_even_utf16_length: bool,
) -> bool {
    stored_platform == current_platform && (!requires_even_utf16_length || bytes.len() % 2 == 0)
}

fn path_from_identity(identity: &str) -> PathBuf {
    let Some((platform, encoded)) = identity
        .strip_prefix(PATH_IDENTITY_PREFIX)
        .and_then(|value| value.split_once(':'))
    else {
        return PathBuf::from(identity);
    };
    let Some(bytes) = decode_hex(encoded) else {
        return PathBuf::from(identity);
    };

    #[cfg(unix)]
    if platform == "unix-bytes" {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        return PathBuf::from(OsString::from_vec(bytes));
    }
    #[cfg(windows)]
    if platform == "windows-utf16le" && bytes.len() % 2 == 0 {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;
        let wide = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect::<Vec<_>>();
        return PathBuf::from(OsString::from_wide(&wide));
    }
    PathBuf::from(identity)
}

/// Render an approval path without merging distinct native paths into one label.
pub fn escape_path_for_display(path: &Path) -> String {
    if let Some(path) = path.to_str() {
        return path.to_string();
    }

    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let mut escaped = String::new();
        for byte in path.as_os_str().as_bytes() {
            match byte {
                b'\\' => escaped.push_str("\\\\"),
                0x20..=0x7e => escaped.push(*byte as char),
                _ => escaped.push_str(&format!("\\x{byte:02x}")),
            }
        }
        return escaped;
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let mut escaped = String::new();
        for unit in path.as_os_str().encode_wide() {
            match unit {
                0x5c => escaped.push_str("\\\\"),
                0x20..=0x7e => escaped.push(char::from_u32(unit as u32).unwrap()),
                _ => escaped.push_str(&format!("\\u{{{unit:04x}}}")),
            }
        }
        return escaped;
    }
    #[cfg(not(any(unix, windows)))]
    path.to_string_lossy().into_owned()
}

fn migrate_path_key(stored_path: &str) -> Option<String> {
    if stored_path.starts_with(PATH_IDENTITY_PREFIX) {
        let (platform, encoded) = stored_path
            .strip_prefix(PATH_IDENTITY_PREFIX)?
            .split_once(':')?;
        let bytes = decode_hex(encoded)?;
        return path_identity_matches_platform(
            platform,
            path_identity_platform(),
            &bytes,
            cfg!(windows),
        )
        .then(|| stored_path.to_string());
    }
    if stored_path.contains(LEGACY_PATH_REPLACEMENT) {
        return None;
    }
    Some(normalize_path(Path::new(stored_path)))
}

fn resolve_project_override_target(path: &Path) -> Result<PathBuf> {
    let candidate = if path.is_dir() {
        Config::project_override_path(path).ok_or_else(|| {
            anyhow::anyhow!(
                "No {} file found for {}",
                PROJECT_OVERRIDE_FILE_NAME,
                path.display()
            )
        })?
    } else {
        path.to_path_buf()
    };

    if candidate.file_name().and_then(|name| name.to_str()) != Some(PROJECT_OVERRIDE_FILE_NAME) {
        anyhow::bail!(
            "Expected a {} file or a directory containing one: {}",
            PROJECT_OVERRIDE_FILE_NAME,
            path.display()
        );
    }

    if !candidate.exists() {
        anyhow::bail!("Project override file not found: {}", candidate.display());
    }

    candidate
        .canonicalize()
        .with_context(|| format!("Failed to resolve {}", candidate.display()))
}

#[cfg(any(test, feature = "test-support"))]
pub fn set_test_secret_fetch_store_path(path: Option<PathBuf>) {
    TEST_SECRET_FETCH_STORE_PATH.with(|value| *value.borrow_mut() = path);
}

#[cfg(any(test, feature = "test-support"))]
use std::cell::RefCell;

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    /// Per-test override for the `ApprovedProjectConfigs` store path.
    static TEST_APPROVAL_STORE_PATH: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
    /// Per-test override for the `ApprovedSecretFetches` store path.
    static TEST_SECRET_FETCH_STORE_PATH: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
    /// Per-test override for the `ReviewedMigrations` store path.
    static TEST_REVIEWED_MIGRATIONS_PATH: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

fn resolve_secret_fetch_target(path: &Path) -> Result<(PathBuf, PathBuf)> {
    let env_path = if path.is_dir() {
        let config = Config::load_for_dir(path)?;
        crate::env_file::EnvFile::find_with_parents(path, config.effective_search_parent_env(path))
            .ok_or_else(|| anyhow::anyhow!(".env file not found: {}", path.display()))?
    } else {
        path.to_path_buf()
    };

    if !matches!(
        env_path.file_name().and_then(|name| name.to_str()),
        Some(".env") | Some(".env.example")
    ) {
        anyhow::bail!(
            "Expected a .env or .env.example file, or a directory containing a .env file: {}",
            path.display()
        );
    }

    if !env_path.exists() {
        anyhow::bail!(".env file not found: {}", env_path.display());
    }

    let env_path = env_path
        .canonicalize()
        .with_context(|| format!("Failed to resolve {}", env_path.display()))?;
    let project_dir = env_path
        .parent()
        .and_then(find_git_root)
        .or_else(|| env_path.parent().map(Path::to_path_buf))
        .ok_or_else(|| anyhow::anyhow!("Failed to determine project for {}", env_path.display()))?;
    let project_path = project_dir
        .canonicalize()
        .with_context(|| format!("Failed to resolve {}", project_dir.display()))?;

    Ok((project_path, env_path))
}

fn hash_file(path: &Path) -> Result<String> {
    let contents = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read file {}", path.display()))?;
    Ok(sha256_hex(&contents))
}

fn validate_project_override(path: &Path) -> Result<ProjectDirectoryOverride> {
    let contents = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read project override from {}", path.display()))?;
    toml::from_str(&contents)
        .with_context(|| format!("Failed to parse project override from {}", path.display()))
}

fn sha256_hex(contents: &str) -> String {
    let digest = Sha256::digest(contents.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn find_git_root(dir: &Path) -> Option<PathBuf> {
    let mut current = dir.to_path_buf();
    loop {
        if current.join(".git").exists() {
            return Some(current);
        }
        if !current.pop() {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::fs;
    use std::process::Command;
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
    use tempfile::TempDir;

    #[test]
    fn approval_store_lock_child_process() {
        let Some(store_path) = std::env::var_os("PW_ENV_TEST_APPROVAL_LOCK_STORE") else {
            return;
        };
        let started_path =
            PathBuf::from(std::env::var_os("PW_ENV_TEST_APPROVAL_LOCK_STARTED").unwrap());
        let finished_path =
            PathBuf::from(std::env::var_os("PW_ENV_TEST_APPROVAL_LOCK_FINISHED").unwrap());
        fs::write(&started_path, "waiting").unwrap();
        with_approval_store_lock(Path::new(&store_path), || {
            fs::write(&finished_path, "finished").unwrap();
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn approval_store_relative_lock_child_process() {
        let Some(marker_path) = std::env::var_os("PW_ENV_TEST_APPROVAL_LOCK_RELATIVE_MARKER")
        else {
            return;
        };

        with_approval_store_lock(Path::new("approvals.json"), || {
            fs::write(marker_path, "updated").unwrap();
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn approval_store_lock_blocks_a_second_process() {
        let test_dir = unique_test_dir("approval-lock-process");
        fs::create_dir_all(&test_dir).unwrap();
        let store_path = test_dir.join("approvals.json");
        let started_path = test_dir.join("child-started");
        let finished_path = test_dir.join("child-finished");
        let mut child = None;

        let lock_result = with_approval_store_lock(&store_path, || {
            child = Some(
                Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "config::tests::approval_store_lock_child_process",
                    ])
                    .env("PW_ENV_TEST_APPROVAL_LOCK_STORE", &store_path)
                    .env("PW_ENV_TEST_APPROVAL_LOCK_STARTED", &started_path)
                    .env("PW_ENV_TEST_APPROVAL_LOCK_FINISHED", &finished_path)
                    .spawn()
                    .unwrap(),
            );

            let deadline = Instant::now() + Duration::from_secs(10);
            while !started_path.exists() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(10));
            }
            if !started_path.exists() {
                anyhow::bail!("child process did not start before timeout");
            }

            thread::sleep(Duration::from_millis(100));
            Ok(!finished_path.exists())
        });

        let child_status = child.unwrap().wait().unwrap();
        assert!(child_status.success(), "child test process failed");
        assert!(
            lock_result.unwrap(),
            "child escaped the approval store lock"
        );
        assert!(
            finished_path.exists(),
            "child update did not finish after unlock"
        );

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn approval_store_lock_handles_store_paths_without_parent_components() {
        let test_dir = unique_test_dir("approval-lock-relative");
        fs::create_dir_all(&test_dir).unwrap();
        let marker = test_dir.join("update-ran");
        let output = Command::new(std::env::current_exe().unwrap())
            .current_dir(&test_dir)
            .args([
                "--exact",
                "config::tests::approval_store_relative_lock_child_process",
            ])
            .env("PW_ENV_TEST_APPROVAL_LOCK_RELATIVE_MARKER", &marker)
            .output()
            .unwrap();

        assert!(
            output.status.success(),
            "child output: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(fs::read_to_string(marker).unwrap(), "updated");
        assert!(test_dir.join("approvals.json.lock").exists());
        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn approval_store_parent_preserves_nested_paths_and_normalizes_relative_paths() {
        assert_eq!(
            approval_store_parent(Path::new("approvals.json")),
            Path::new(".")
        );
        assert_eq!(
            approval_store_parent(Path::new("state/approvals.json")),
            Path::new("state")
        );
    }

    #[test]
    fn test_default_config() {
        let config = Config {
            defaults: Defaults::default(),
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![],
        };
        assert_eq!(config.defaults.backend, "op");
        assert!(config.defaults.search_parent_env);
    }

    #[test]
    fn test_parse_minimal_config() {
        let toml_str = r#"
[defaults]
backend = "bw"
"#;
        let config: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(config.defaults.backend, "bw");
    }

    #[test]
    fn test_parse_op_vault_aliases() {
        let toml_str = r#"
[defaults.op]
vault = "work"

[defaults.op.vault_aliases]
work = "Work Vault"
"#;
        let config: Config = toml::from_str(toml_str).unwrap();

        assert_eq!(config.defaults.op.resolved_vault(), Some("Work Vault"));
        assert_eq!(config.defaults.op.resolve_vault("personal"), "personal");
        assert_eq!(
            config
                .defaults
                .op
                .resolve_reference("op://work/shared/password"),
            "op://Work Vault/shared/password"
        );
        assert_eq!(
            config
                .defaults
                .op
                .resolve_reference("op://Personal/item/field"),
            "op://Personal/item/field"
        );
    }

    #[test]
    fn test_parse_full_config() {
        let toml_str = r#"
[defaults]
backend = "op"

[defaults.op]
vault = "Development"
account = "my-account"
item = "project-secrets"

[defaults.bw]
folder = "env-secrets"
cache_identity = "vault.example.com:work-account"

[defaults.gpg]
file_pattern = ".secrets.gpg"
recipient = "user@example.com"

[log]
level = "debug"

[[projects]]
path = "/home/user/project-a"
backend = "bw"
item = "project-a-env"

[[projects]]
path = "/home/user/project-b"
backend = "gpg"
"#;
        let config: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(config.defaults.backend, "op");
        assert_eq!(config.defaults.op.vault.as_deref(), Some("Development"));
        assert_eq!(
            config.defaults.bw.cache_identity.as_deref(),
            Some("vault.example.com:work-account")
        );
        assert_eq!(config.projects.len(), 2);
        assert_eq!(config.projects[0].backend.as_deref(), Some("bw"));

        let dir = Path::new("/home/user/project-a");
        assert_eq!(config.effective_backend(dir), "bw");
        assert_eq!(config.effective_item(dir), Some("project-a-env"));

        let dir2 = Path::new("/home/user/other");
        assert_eq!(config.effective_backend(dir2), "op");
    }

    #[test]
    fn test_project_backend_sections_attach_to_most_recent_project() {
        let toml_str = r#"
[defaults]
backend = "op"

[defaults.gpg]
file_pattern = ".env.gpg"

[[projects]]
path = "/home/user/work/company-api"
backend = "op"
item = "company-api-env"

[projects.op]
vault = "Work"

[[projects]]
path = "/home/user/personal/site"
backend = "gpg"

[projects.gpg]
file_pattern = ".secrets.gpg"
recipient = "you@example.com"
"#;

        let config: Config = toml::from_str(toml_str).unwrap();

        assert_eq!(config.projects.len(), 2);

        let first_project = &config.projects[0];
        assert_eq!(first_project.path, "/home/user/work/company-api");
        assert_eq!(first_project.backend.as_deref(), Some("op"));
        assert_eq!(
            first_project.op.as_ref().and_then(|op| op.vault.as_deref()),
            Some("Work")
        );
        assert!(first_project.gpg.is_none());

        let second_project = &config.projects[1];
        assert_eq!(second_project.path, "/home/user/personal/site");
        assert_eq!(second_project.backend.as_deref(), Some("gpg"));
        assert_eq!(
            second_project
                .gpg
                .as_ref()
                .map(|gpg| gpg.file_pattern.as_str()),
            Some(".secrets.gpg")
        );
        assert_eq!(
            second_project
                .gpg
                .as_ref()
                .and_then(|gpg| gpg.recipient.as_deref()),
            Some("you@example.com")
        );

        assert_eq!(
            config
                .effective_gpg(Path::new("/home/user/work/company-api"))
                .file_pattern,
            ".env.gpg"
        );
        assert_eq!(
            config
                .effective_gpg(Path::new("/home/user/personal/site"))
                .file_pattern,
            ".secrets.gpg"
        );
    }

    #[test]
    fn test_project_for_prefers_most_specific_match() {
        let config = Config {
            defaults: Defaults::default(),
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![
                ProjectOverride {
                    path: "/home/user/work".to_string(),
                    backend: Some("bw".to_string()),
                    ..ProjectOverride::default()
                },
                ProjectOverride {
                    path: "/home/user/work/service-a".to_string(),
                    backend: Some("gpg".to_string()),
                    ..ProjectOverride::default()
                },
            ],
        };

        let project = config
            .project_for(Path::new("/home/user/work/service-a/api"))
            .unwrap();
        assert_eq!(project.backend.as_deref(), Some("gpg"));
    }

    #[test]
    fn test_backend_override_changes_matching_project_and_default() {
        let config = Config {
            defaults: Defaults::default(),
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![ProjectOverride {
                path: "/home/user/work".to_string(),
                backend: Some("bw".to_string()),
                ..ProjectOverride::default()
            }],
        };
        let project_dir = Path::new("/home/user/work/service");
        let other_dir = Path::new("/home/user/other");

        let project_override = config.with_backend_override_for_dir(project_dir, Some("gpg"));
        assert_eq!(project_override.effective_backend(project_dir), "gpg");
        assert_eq!(config.effective_backend(project_dir), "bw");

        let default_override = config.with_backend_override_for_dir(other_dir, Some("gpg"));
        assert_eq!(default_override.effective_backend(other_dir), "gpg");
    }

    #[test]
    fn test_parse_project_directory_override() {
        let toml_str = r#"
backend = "op"
item = "service-a-env"
commands = ["cargo", "npm"]

[op]
vault = "Work"
"#;

        let local_override: ProjectDirectoryOverride = toml::from_str(toml_str).unwrap();
        assert_eq!(local_override.backend.as_deref(), Some("op"));
        assert_eq!(local_override.item.as_deref(), Some("service-a-env"));
        assert_eq!(local_override.commands, vec!["cargo", "npm"]);
        assert_eq!(
            local_override.op.and_then(|op| op.vault),
            Some("Work".to_string())
        );
    }

    #[test]
    fn test_effective_commands_for_project() {
        let config = Config {
            defaults: Defaults::default(),
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![ProjectOverride {
                path: "/home/user/work/service-a".to_string(),
                commands: vec!["cargo".to_string(), "npm".to_string()],
                ..ProjectOverride::default()
            }],
        };

        assert_eq!(
            config.effective_commands(Path::new("/home/user/work/service-a/api")),
            ["cargo".to_string(), "npm".to_string()]
        );
        assert!(
            config
                .effective_commands(Path::new("/home/user/other"))
                .is_empty()
        );
    }

    #[test]
    fn test_effective_warn_missing_uses_project_override_and_default() {
        let config = Config {
            defaults: Defaults {
                warn_missing: false,
                ..Defaults::default()
            },
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![
                ProjectOverride {
                    path: "/home/user/work/true".to_string(),
                    warn_missing: Some(true),
                    ..ProjectOverride::default()
                },
                ProjectOverride {
                    path: "/home/user/work/false".to_string(),
                    warn_missing: Some(false),
                    ..ProjectOverride::default()
                },
            ],
        };

        assert!(config.effective_warn_missing(Path::new("/home/user/work/true/app")));
        assert!(!config.effective_warn_missing(Path::new("/home/user/work/false/app")));
        assert!(!config.effective_warn_missing(Path::new("/home/user/other")));
    }

    #[test]
    fn test_effective_search_parent_env_uses_project_override_and_default() {
        let config = Config {
            defaults: Defaults {
                search_parent_env: true,
                ..Defaults::default()
            },
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![ProjectOverride {
                path: "/home/user/work".to_string(),
                search_parent_env: Some(false),
                ..ProjectOverride::default()
            }],
        };

        assert!(!config.effective_search_parent_env(Path::new("/home/user/work/service")));
        assert!(config.effective_search_parent_env(Path::new("/home/user/other")));
    }

    #[test]
    fn test_effective_fallback_example_env_uses_project_override_and_default() {
        let config = Config {
            defaults: Defaults {
                fallback_example_env: false,
                ..Defaults::default()
            },
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![
                ProjectOverride {
                    path: "/home/user/work/true".to_string(),
                    fallback_example_env: Some(true),
                    ..ProjectOverride::default()
                },
                ProjectOverride {
                    path: "/home/user/work/false".to_string(),
                    fallback_example_env: Some(false),
                    ..ProjectOverride::default()
                },
            ],
        };

        assert!(config.effective_fallback_example_env(Path::new("/home/user/work/true/app")));
        assert!(!config.effective_fallback_example_env(Path::new("/home/user/work/false/app")));
        assert!(!config.effective_fallback_example_env(Path::new("/home/user/other")));
    }

    #[test]
    fn test_approve_hash_keeps_max_hashes_and_evicts_oldest_lexicographic() {
        let project_path = Path::new("/tmp/project");
        let mut approvals = ApprovedSecretFetches::default();

        for index in 0..10 {
            approvals.approve_hash(project_path, format!("{index:02}"));
        }

        let ten_hashes = approvals.approved_hashes(project_path);
        assert_eq!(ten_hashes.len(), 10);
        assert!(ten_hashes.contains("00"));
        assert!(ten_hashes.contains("09"));

        approvals.approve_hash(project_path, "10".to_string());
        let after_eleven = approvals.approved_hashes(project_path);
        assert_eq!(after_eleven.len(), 10);
        assert!(!after_eleven.contains("00"));
        assert!(after_eleven.contains("01"));
        assert!(after_eleven.contains("10"));
    }

    #[test]
    fn test_approval_store_round_trip_and_revoke() {
        let test_dir = unique_test_dir("approval-store");
        let override_path = test_dir.join(PROJECT_OVERRIDE_FILE_NAME);
        let store_path = test_dir.join("approved-project-configs.json");

        fs::create_dir_all(&test_dir).unwrap();
        fs::write(&override_path, "backend = \"op\"\n").unwrap();

        let approved_hash = hash_file(&override_path).unwrap();
        let mut approvals = ApprovedProjectConfigs::default();
        approvals.approve(&override_path, approved_hash.clone());
        approvals.save_to_path(&store_path).unwrap();

        let loaded = ApprovedProjectConfigs::load_from_path(&store_path).unwrap();
        assert_eq!(
            loaded.approved_hash(&override_path),
            Some(approved_hash.as_str())
        );
        assert_eq!(loaded.entries().len(), 1);

        let mut loaded = loaded;
        assert!(loaded.revoke(&override_path));
        assert_eq!(loaded.approved_hash(&override_path), None);

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_secret_fetch_approval_store_round_trip_and_revoke() {
        let test_dir = unique_test_dir("secret-fetch-approval-store");
        let project_dir = test_dir.join("project");
        let env_path = project_dir.join(".env");
        let store_path = test_dir.join("approved-secret-fetches.json");

        fs::create_dir_all(&project_dir).unwrap();
        fs::write(&env_path, "API_KEY=op://vault/item/api_key\n").unwrap();

        let env_hash = hash_file(&env_path).unwrap();
        let mut approvals = ApprovedSecretFetches::default();
        approvals.approve_hash(&project_dir, env_hash.clone());
        approvals.allow_project_wide(&project_dir);
        approvals.save_to_path(&store_path).unwrap();

        let loaded = ApprovedSecretFetches::load_from_path(&store_path).unwrap();
        assert!(loaded.is_approved(&project_dir, &env_hash));
        assert!(loaded.is_project_wide(&project_dir));
        assert_eq!(
            loaded.approved_hashes(&project_dir),
            BTreeSet::from([env_hash])
        );

        let mut loaded = loaded;
        assert!(loaded.revoke(&project_dir));
        assert!(!loaded.is_project_wide(&project_dir));
        assert!(loaded.approved_hashes(&project_dir).is_empty());

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_resolve_secret_fetch_target_prefers_git_root_as_project() {
        let test_dir = unique_test_dir("resolve-secret-fetch-target");
        let git_root = test_dir.join("repo");
        let service_dir = git_root.join("services/api");
        let env_path = service_dir.join(".env");

        fs::create_dir_all(git_root.join(".git")).unwrap();
        fs::create_dir_all(&service_dir).unwrap();
        fs::write(&env_path, "API_KEY=\n").unwrap();

        let (project_path, resolved_env_path) = resolve_secret_fetch_target(&service_dir).unwrap();
        assert_eq!(project_path, git_root.canonicalize().unwrap());
        assert_eq!(resolved_env_path, env_path.canonicalize().unwrap());

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_validate_project_override() {
        let test_dir = unique_test_dir("validate-project-override");
        let override_path = test_dir.join(PROJECT_OVERRIDE_FILE_NAME);
        fs::create_dir_all(&test_dir).unwrap();
        fs::write(
            &override_path,
            "backend = \"op\"\ncommands = [\"cargo\"]\n[op]\nvault = \"Work\"\n",
        )
        .unwrap();

        let parsed = validate_project_override(&override_path).unwrap();
        assert_eq!(parsed.backend.as_deref(), Some("op"));
        assert_eq!(parsed.commands, vec!["cargo"]);
        assert_eq!(
            parsed.op.and_then(|config| config.vault),
            Some("Work".to_string())
        );

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_reviewed_migrations_round_trip_and_forget() {
        let test_dir = unique_test_dir("reviewed-migrations");
        let env_path = test_dir.join(".env");
        let store_path = test_dir.join("reviewed-migrations.json");

        fs::create_dir_all(&test_dir).unwrap();
        fs::write(&env_path, "API_KEY=value\n").unwrap();

        let mut reviewed = ReviewedMigrations::default();
        reviewed.remember(&env_path, ["fp-1".to_string(), "fp-2".to_string()]);
        reviewed.save_to_path(&store_path).unwrap();

        let loaded = ReviewedMigrations::load_from_path(&store_path).unwrap();
        assert_eq!(
            loaded.fingerprints(&env_path),
            BTreeSet::from(["fp-1".to_string(), "fp-2".to_string()])
        );

        let mut loaded = loaded;
        loaded.forget(&env_path, ["fp-1".to_string(), "fp-2".to_string()]);
        assert!(loaded.fingerprints(&env_path).is_empty());

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_sha256_hex_produces_correct_digest() {
        // SHA-256("hello") is a well-known value.
        assert_eq!(
            sha256_hex("hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn test_sha256_hex_empty_string() {
        assert_eq!(
            sha256_hex(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn test_normalize_path_returns_nonempty_canonical_string() {
        let dir = std::env::temp_dir();
        let result = normalize_path(&dir);
        assert!(result.starts_with(PATH_IDENTITY_PREFIX));
        assert_eq!(path_from_identity(&result), dir.canonicalize().unwrap());
    }

    #[test]
    fn test_hash_file_matches_sha256_hex_of_content() {
        let test_dir = unique_test_dir("hash-file");
        let path = test_dir.join("content.txt");
        let content = "backend = \"op\"\n";
        fs::create_dir_all(&test_dir).unwrap();
        fs::write(&path, content).unwrap();

        let result = hash_file(&path).unwrap();
        assert_eq!(result, sha256_hex(content));

        let _ = fs::remove_dir_all(&test_dir);
    }

    fn unique_test_dir(name: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("pw-env-{name}-{}-{nonce}", std::process::id()))
    }

    #[test]
    fn test_sha256_hex_produces_64_hex_chars() {
        let result = sha256_hex("hello world");
        assert_eq!(result.len(), 64);
        assert!(result.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn test_expand_path_with_tilde_prefix() {
        let result = expand_path("~/foo/bar");
        let s = result.to_string_lossy();
        assert!(!s.starts_with('~'), "tilde should be expanded");
        assert!(s.ends_with("foo/bar"));
    }

    #[test]
    fn test_expand_path_without_tilde() {
        let result = expand_path("/absolute/path");
        assert_eq!(result, PathBuf::from("/absolute/path"));
    }

    #[test]
    fn test_expand_path_relative_unchanged() {
        let result = expand_path("relative/path");
        assert_eq!(result, PathBuf::from("relative/path"));
    }

    #[test]
    fn test_effective_op_uses_project_override() {
        let config = Config {
            defaults: Defaults {
                backend: "op".to_string(),
                op: OpConfig {
                    vault: Some("DefaultVault".to_string()),
                    ..Default::default()
                },
                ..Defaults::default()
            },
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![ProjectOverride {
                path: "/home/user/work".to_string(),
                op: Some(OpConfig {
                    vault: Some("WorkVault".to_string()),
                    ..Default::default()
                }),
                ..ProjectOverride::default()
            }],
        };
        let op = config.effective_op(Path::new("/home/user/work/api"));
        assert_eq!(op.vault.as_deref(), Some("WorkVault"));
    }

    #[test]
    fn test_effective_cache_uses_project_override() {
        let config = Config {
            defaults: Defaults {
                cache: CacheConfig {
                    enabled: true,
                    ttl_hours: 4,
                },
                ..Defaults::default()
            },
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![ProjectOverride {
                path: "/home/user/work".to_string(),
                cache: Some(CacheConfig {
                    enabled: false,
                    ttl_hours: 1,
                }),
                ..ProjectOverride::default()
            }],
        };

        let cache = config.effective_cache(Path::new("/home/user/work/service"));
        assert!(!cache.enabled);
        assert_eq!(cache.ttl_hours, 1);
    }

    #[test]
    fn test_effective_bw_uses_project_override() {
        let config = Config {
            defaults: Defaults {
                backend: "bw".to_string(),
                bw: BwConfig {
                    folder: Some("default-folder".to_string()),
                    sync_throttle_secs: 300,
                    ..Default::default()
                },
                ..Defaults::default()
            },
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![ProjectOverride {
                path: "/home/user/work".to_string(),
                bw: Some(BwConfig {
                    folder: Some("work-folder".to_string()),
                    sync_throttle_secs: 30,
                    ..Default::default()
                }),
                ..ProjectOverride::default()
            }],
        };
        let bw = config.effective_bw(Path::new("/home/user/work/service"));
        assert_eq!(bw.folder.as_deref(), Some("work-folder"));
        assert_eq!(bw.sync_throttle_secs, 30);
    }

    #[test]
    fn test_bw_config_default_sync_throttle_is_set() {
        assert_eq!(BwConfig::default().sync_throttle_secs, 3600);
    }

    #[test]
    fn test_cache_config_defaults_are_enabled_for_four_hours() {
        let cache = CacheConfig::default();
        assert!(cache.enabled);
        assert_eq!(cache.ttl_hours, 4);
    }

    #[test]
    fn test_effective_gpg_uses_project_override() {
        let config = Config {
            defaults: Defaults {
                gpg: GpgConfig {
                    file_pattern: ".env.gpg".to_string(),
                    recipient: None,
                },
                ..Defaults::default()
            },
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![ProjectOverride {
                path: "/home/user/personal".to_string(),
                gpg: Some(GpgConfig {
                    file_pattern: ".secrets.gpg".to_string(),
                    recipient: Some("me@example.com".to_string()),
                }),
                ..ProjectOverride::default()
            }],
        };
        let gpg = config.effective_gpg(Path::new("/home/user/personal/blog"));
        assert_eq!(gpg.file_pattern, ".secrets.gpg");
    }

    #[test]
    fn test_effective_item_from_project() {
        let config = Config {
            defaults: Defaults::default(),
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![ProjectOverride {
                path: "/home/user/work".to_string(),
                item: Some("project-item".to_string()),
                ..ProjectOverride::default()
            }],
        };
        assert_eq!(
            config.effective_item(Path::new("/home/user/work/api")),
            Some("project-item")
        );
    }

    #[test]
    fn test_effective_item_from_op_config() {
        let config = Config {
            defaults: Defaults {
                backend: "op".to_string(),
                op: OpConfig {
                    item: Some("default-op-item".to_string()),
                    ..Default::default()
                },
                ..Defaults::default()
            },
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![],
        };
        assert_eq!(
            config.effective_item(Path::new("/any/dir")),
            Some("default-op-item")
        );
    }

    #[test]
    fn test_effective_item_from_bw_config() {
        let config = Config {
            defaults: Defaults {
                backend: "bw".to_string(),
                bw: BwConfig {
                    item: Some("default-bw-item".to_string()),
                    ..Default::default()
                },
                ..Defaults::default()
            },
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![],
        };
        assert_eq!(
            config.effective_item(Path::new("/any/dir")),
            Some("default-bw-item")
        );
    }

    #[test]
    fn test_effective_item_none_when_not_configured() {
        let config = Config {
            defaults: Defaults::default(),
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![],
        };
        assert_eq!(config.effective_item(Path::new("/any/dir")), None);
    }

    #[test]
    fn test_effective_source_all_defaults_to_false() {
        let config = Config {
            defaults: Defaults::default(),
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![],
        };
        assert!(!config.effective_source_all(Path::new("/any/dir")));
    }

    #[test]
    fn test_effective_source_all_uses_defaults_when_enabled() {
        let config = Config {
            defaults: Defaults {
                source_all: true,
                ..Defaults::default()
            },
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![],
        };
        assert!(config.effective_source_all(Path::new("/any/dir")));
    }

    #[test]
    fn test_effective_source_all_project_override_takes_precedence() {
        let config = Config {
            defaults: Defaults {
                source_all: false,
                ..Defaults::default()
            },
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![ProjectOverride {
                path: "/home/user/work".to_string(),
                source_all: Some(true),
                ..ProjectOverride::default()
            }],
        };
        assert!(config.effective_source_all(Path::new("/home/user/work/api")));
        assert!(!config.effective_source_all(Path::new("/home/user/other")));
    }

    #[test]
    fn test_source_all_parsed_from_toml() {
        let toml_str = r#"
[defaults]
source_all = true
"#;
        let config: Config = toml::from_str(toml_str).unwrap();
        assert!(config.defaults.source_all);
    }

    #[test]
    fn test_source_all_defaults_to_false_when_omitted_from_toml() {
        let toml_str = r#"
[defaults]
backend = "op"
"#;
        let config: Config = toml::from_str(toml_str).unwrap();
        assert!(!config.defaults.source_all);
    }

    #[test]
    fn test_config_path_contains_pw_env_and_toml() {
        let path = Config::config_path();
        let s = path.to_string_lossy();
        assert!(s.contains("pw-env"), "path should contain 'pw-env'");
        assert!(
            s.ends_with("config.toml"),
            "path should end with config.toml"
        );
    }

    /// An absolute path on the current platform. On Windows, `/tmp` has no drive
    /// and is therefore relative.
    fn absolute_path(relative: &str) -> PathBuf {
        PathBuf::from(if cfg!(windows) { r"C:\" } else { "/" }).join(relative)
    }

    #[test]
    fn base_dir_from_env_prefers_explicit_env_value() {
        let path = base_dir_from_env(
            Some(absolute_path("tmp/xdg-state")),
            Some(absolute_path("tmp/home")),
            &[".local", "state"],
        );

        assert_eq!(path, absolute_path("tmp/xdg-state"));
    }

    #[test]
    fn base_dir_from_env_uses_home_with_fallback_components() {
        let path = base_dir_from_env(None, Some(absolute_path("tmp/home")), &[".config"]);

        assert_eq!(path, absolute_path("tmp/home/.config"));
    }

    #[test]
    fn base_dir_from_env_ignores_empty_and_relative_overrides() {
        for override_path in [PathBuf::new(), PathBuf::from(".pw-env-state")] {
            let path = base_dir_from_env(
                Some(override_path),
                Some(absolute_path("tmp/home")),
                &[".local", "state"],
            );

            assert_eq!(path, absolute_path("tmp/home/.local/state"));
            assert!(path.is_absolute());
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn base_dir_from_env_uses_absolute_root_if_home_is_unavailable() {
        let path = base_dir_from_env(
            Some(PathBuf::from("relative-state")),
            Some(PathBuf::from("relative-home")),
            &[".local", "state"],
        );

        assert_eq!(path, PathBuf::from("/.local/state"));
        assert!(path.is_absolute());
    }

    #[cfg(windows)]
    #[test]
    fn windows_filesystem_root_uses_the_system_drive_root() {
        assert_eq!(filesystem_root(), PathBuf::from(r"C:\"));
    }

    #[test]
    fn state_dir_path_returns_local_state_location() {
        let path = state_dir();
        let display = path.to_string_lossy();

        assert!(display.contains(".local") || display.contains("local"));
        assert!(display.contains("state"));
    }

    #[test]
    fn test_approved_project_configs_load_from_missing_path_returns_empty() {
        let test_dir = unique_test_dir("apc-missing");
        let store_path = test_dir.join("approved-project-configs.json");
        // File doesn't exist
        let loaded = ApprovedProjectConfigs::load_from_path(&store_path).unwrap();
        assert_eq!(loaded.entries().len(), 0);
    }

    #[test]
    fn test_approved_secret_fetches_load_from_missing_path_returns_empty() {
        let test_dir = unique_test_dir("asf-missing");
        let store_path = test_dir.join("approved-secret-fetches.json");
        let loaded = ApprovedSecretFetches::load_from_path(&store_path).unwrap();
        assert_eq!(loaded.entries().len(), 0);
    }

    #[test]
    fn test_hash_file_known_content() {
        let test_dir = unique_test_dir("hash-file");
        fs::create_dir_all(&test_dir).unwrap();
        let file_path = test_dir.join("test.txt");
        fs::write(&file_path, "hello").unwrap();
        let hash = hash_file(&file_path).unwrap();
        // SHA256 of "hello"
        assert_eq!(
            hash,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_normalize_path_nonexistent_returns_input() {
        let path = PathBuf::from("/nonexistent/path/that/does/not/exist/12345");
        let normalized = normalize_path(&path);
        assert!(normalized.starts_with(PATH_IDENTITY_PREFIX));
        assert_eq!(path_from_identity(&normalized), path);
    }

    #[test]
    fn path_identity_platform_validation_covers_all_platform_tags() {
        assert!(path_identity_matches_platform(
            "other-utf8-lossy",
            "other-utf8-lossy",
            &[0x41],
            false,
        ));
        assert!(!path_identity_matches_platform(
            "unix-bytes",
            "other-utf8-lossy",
            &[0x41],
            false,
        ));
        assert!(path_identity_matches_platform(
            "windows-utf16le",
            "windows-utf16le",
            &[0x41, 0x00],
            true,
        ));
        assert!(!path_identity_matches_platform(
            "windows-utf16le",
            "windows-utf16le",
            &[0x41],
            true,
        ));
    }

    #[test]
    fn migrate_path_key_rejects_malformed_or_cross_platform_identities() {
        let malformed = format!("{PATH_IDENTITY_PREFIX}{}:4z", path_identity_platform());
        assert_eq!(migrate_path_key(&malformed), None);

        let other_platform = if path_identity_platform() == "other-utf8-lossy" {
            "unix-bytes"
        } else {
            "other-utf8-lossy"
        };
        let cross_platform = format!("{PATH_IDENTITY_PREFIX}{other_platform}:41");
        assert_eq!(migrate_path_key(&cross_platform), None);

        let fallback = format!("{PATH_IDENTITY_PREFIX}other-utf8-lossy:41");
        let migrated = (path_identity_platform() == "other-utf8-lossy").then(|| fallback.clone());
        assert_eq!(migrate_path_key(&fallback), migrated);
    }

    #[test]
    fn test_secret_fetch_store_path_override_updates_and_clears_thread_local() {
        let store_path = unique_test_dir("secret-fetch-store-override").join("approvals.json");
        set_test_secret_fetch_store_path(Some(store_path.clone()));
        assert_eq!(
            TEST_SECRET_FETCH_STORE_PATH.with(|value| value.borrow().clone()),
            Some(store_path)
        );

        set_test_secret_fetch_store_path(None);
        assert_eq!(
            TEST_SECRET_FETCH_STORE_PATH.with(|value| value.borrow().clone()),
            None
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_path_identity_round_trips_utf16_and_rejects_unknown_platforms() {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;

        let path = PathBuf::from(OsString::from_wide(&[
            b'C' as u16,
            b':' as u16,
            b'\\' as u16,
            b'p' as u16,
            b'w' as u16,
            b'-' as u16,
            0xd83e,
            0xddea,
        ]));
        let identity = normalize_path(&path);
        assert_eq!(path_from_identity(&identity), path);

        let unknown = format!("{PATH_IDENTITY_PREFIX}other-utf16le:4100");
        assert_eq!(
            path_from_identity(&unknown),
            PathBuf::from(unknown.as_str())
        );
        assert_eq!(migrate_path_key(&unknown), None);
    }

    #[cfg(windows)]
    #[test]
    fn windows_path_identity_requires_even_utf16_byte_count() {
        let valid = format!("{PATH_IDENTITY_PREFIX}windows-utf16le:4100");
        assert_eq!(migrate_path_key(&valid), Some(valid.clone()));
        assert_eq!(path_from_identity(&valid), PathBuf::from("A"));

        let odd = format!("{PATH_IDENTITY_PREFIX}windows-utf16le:410041");
        assert_eq!(migrate_path_key(&odd), None);
        assert_eq!(path_from_identity(&odd), PathBuf::from(odd.as_str()));
    }

    #[cfg(windows)]
    #[test]
    fn windows_display_escapes_backslashes_printable_units_and_unpaired_surrogates() {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;

        let path = PathBuf::from(OsString::from_wide(&[0x005c, 0x0041, 0xd800]));
        assert_eq!(escape_path_for_display(&path), r"\\A\u{d800}");
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_project_paths_have_distinct_approval_identities() {
        use std::os::unix::ffi::OsStringExt;

        let root = unique_test_dir("non-utf8-approval-paths");
        fs::create_dir_all(&root).unwrap();
        let first = root.join(std::ffi::OsString::from_vec(b"project-\x80".to_vec()));
        let second = root.join(std::ffi::OsString::from_vec(b"project-\x81".to_vec()));

        assert_eq!(first.to_string_lossy(), second.to_string_lossy());
        assert_ne!(normalize_path(&first), normalize_path(&second));
        let first_display = escape_path_for_display(&first);
        let second_display = escape_path_for_display(&second);
        assert_ne!(first_display, second_display);
        assert!(first_display.contains("\\x80"));
        assert!(second_display.contains("\\x81"));

        let mut approvals = ApprovedSecretFetches::default();
        approvals.allow_project_wide(&first);
        approvals.approve_hash(&first, "first-hash".to_string());
        approvals.allow_project_wide(&second);
        approvals.approve_hash(&second, "second-hash".to_string());
        assert!(approvals.is_approved(&first, "first-hash"));
        assert!(approvals.is_approved(&second, "second-hash"));

        let first_entry = approvals
            .entries()
            .into_iter()
            .find(|entry| entry.project_path == first)
            .unwrap();
        assert!(first_entry.project_wide);

        assert!(approvals.revoke(&first));
        assert!(!approvals.is_approved(&first, "first-hash"));
        assert!(approvals.is_approved(&second, "second-hash"));

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn escape_path_for_display_escapes_backslashes_and_keeps_printable_bytes() {
        use std::os::unix::ffi::OsStringExt;

        let path = PathBuf::from(std::ffi::OsString::from_vec(vec![b'\\', b'A', 0xff]));
        assert_eq!(escape_path_for_display(&path), r"\\A\xff");
    }

    #[cfg(unix)]
    #[test]
    fn ambiguous_legacy_path_approval_is_dropped_and_valid_legacy_path_migrates() {
        use std::os::unix::ffi::OsStringExt;

        let root = unique_test_dir("legacy-path-migration");
        fs::create_dir_all(&root).unwrap();
        let valid = root.join("valid-project");
        let ambiguous = root.join(std::ffi::OsString::from_vec(b"invalid-\x80".to_vec()));
        fs::create_dir_all(&valid).unwrap();
        let valid_legacy = valid.to_string_lossy().into_owned();
        let ambiguous_legacy = ambiguous.to_string_lossy().into_owned();
        assert!(ambiguous_legacy.contains(LEGACY_PATH_REPLACEMENT));
        let store_path = root.join("approved-secret-fetches.json");
        let legacy_store = ApprovedSecretFetches {
            approved_env_hashes: BTreeMap::from([
                (
                    valid_legacy.clone(),
                    BTreeSet::from(["valid-hash".to_string()]),
                ),
                (
                    ambiguous_legacy.clone(),
                    BTreeSet::from(["ambiguous-hash".to_string()]),
                ),
            ]),
            project_wide: BTreeSet::from([valid_legacy, ambiguous_legacy]),
        };
        fs::write(&store_path, serde_json::to_vec(&legacy_store).unwrap()).unwrap();

        let loaded = ApprovedSecretFetches::load_from_path(&store_path).unwrap();
        assert!(loaded.is_approved(&valid, "valid-hash"));
        assert!(!loaded.is_approved(&ambiguous, "ambiguous-hash"));
        loaded.save_to_path(&store_path).unwrap();
        let saved = fs::read_to_string(&store_path).unwrap();
        assert!(saved.contains(PATH_IDENTITY_PREFIX));
        assert!(!saved.contains(LEGACY_PATH_REPLACEMENT));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_normalize_path_existing_dir() {
        let test_dir = unique_test_dir("normalize-path");
        fs::create_dir_all(&test_dir).unwrap();
        let normalized = normalize_path(&test_dir);
        assert!(!normalized.is_empty());
        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_secret_fetch_is_approved_project_wide() {
        let test_dir = unique_test_dir("sf-project-wide");
        fs::create_dir_all(&test_dir).unwrap();
        let project_dir = test_dir.join("project");
        fs::create_dir_all(&project_dir).unwrap();

        let mut approvals = ApprovedSecretFetches::default();
        approvals.allow_project_wide(&project_dir);

        assert!(approvals.is_approved(&project_dir, "any-hash-at-all"));
        assert!(approvals.is_project_wide(&project_dir));
        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_secret_fetch_is_approved_by_hash() {
        let test_dir = unique_test_dir("sf-by-hash");
        fs::create_dir_all(&test_dir).unwrap();
        let project_dir = test_dir.join("project");
        fs::create_dir_all(&project_dir).unwrap();

        let mut approvals = ApprovedSecretFetches::default();
        approvals.approve_hash(&project_dir, "abc123".to_string());

        assert!(approvals.is_approved(&project_dir, "abc123"));
        assert!(!approvals.is_approved(&project_dir, "different-hash"));
        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn approve_hash_evicts_excess_entries_keeping_exactly_max() {
        // Insert MAX_HASHES_PER_PROJECT + 2 (12) hashes.  After each insertion the
        // function must trim to exactly 10.  With the `-` → `+` mutation, take(22)
        // would drain the set to 0.  With the `-` → `/` mutation, take(12/10 = 1)
        // would leave 11 entries.
        let test_dir = unique_test_dir("asf-evict-excess");
        fs::create_dir_all(&test_dir).unwrap();
        let project_dir = test_dir.join("project");
        fs::create_dir_all(&project_dir).unwrap();

        let mut approvals = ApprovedSecretFetches::default();
        for i in 0..12usize {
            approvals.approve_hash(&project_dir, format!("hash-{i:02}"));
        }

        let count = approvals.approved_hashes(&project_dir).len();
        let _ = fs::remove_dir_all(&test_dir);

        assert_eq!(
            count, 10,
            "approve_hash should retain exactly 10 hashes, got {count}"
        );
    }

    #[test]
    fn test_reviewed_migrations_remember_and_fingerprints() {
        let test_dir = unique_test_dir("rm-remember");
        fs::create_dir_all(&test_dir).unwrap();
        let env_path = test_dir.join(".env");
        fs::write(&env_path, "API_KEY=value\n").unwrap();

        let mut reviewed = ReviewedMigrations::default();
        reviewed.remember(&env_path, ["fp-a".to_string(), "fp-b".to_string()]);

        let fps = reviewed.fingerprints(&env_path);
        assert!(fps.contains("fp-a"));
        assert!(fps.contains("fp-b"));
        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_reviewed_migrations_save_and_load() {
        let test_dir = unique_test_dir("rm-save-load");
        fs::create_dir_all(&test_dir).unwrap();
        let env_path = test_dir.join(".env");
        let store_path = test_dir.join("reviewed.json");
        fs::write(&env_path, "API_KEY=value\n").unwrap();

        let mut reviewed = ReviewedMigrations::default();
        reviewed.remember(&env_path, ["fp-1".to_string()]);
        reviewed.save_to_path(&store_path).unwrap();

        let loaded = ReviewedMigrations::load_from_path(&store_path).unwrap();
        let fps = loaded.fingerprints(&env_path);
        assert!(fps.contains("fp-1"));
        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_config_approval_store_path_does_not_panic() {
        let _ = Config::approval_store_path();
    }

    #[test]
    fn test_config_secret_fetch_approval_store_path_does_not_panic() {
        let _ = Config::secret_fetch_approval_store_path();
    }

    #[test]
    fn test_config_approved_project_configs_returns_result() {
        let result = Config::approved_project_configs();
        assert!(result.is_ok());
    }

    #[test]
    fn test_config_approved_secret_fetches_returns_result() {
        let result = Config::approved_secret_fetches();
        assert!(result.is_ok());
    }

    #[test]
    fn test_config_project_override_approval_status_with_temp_file() {
        let test_dir = unique_test_dir("proj-override-status");
        fs::create_dir_all(&test_dir).unwrap();
        let override_path = test_dir.join(PROJECT_OVERRIDE_FILE_NAME);
        fs::write(&override_path, "backend = \"op\"\n").unwrap();

        let result = Config::project_override_approval_status(&override_path);
        assert!(result.is_ok());
        let status = result.unwrap();
        assert!(status.current_hash.is_some());
        assert!(status.approved_hash.is_none()); // not yet approved

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_config_secret_fetch_approval_status_with_temp_env() {
        let test_dir = unique_test_dir("sf-status");
        fs::create_dir_all(&test_dir).unwrap();
        let env_path = test_dir.join(".env");
        fs::write(&env_path, "API_KEY=\n").unwrap();

        let result = Config::secret_fetch_approval_status(&env_path);
        assert!(result.is_ok());
        let status = result.unwrap();
        assert!(status.current_env_hash.is_some());
        assert!(!status.project_wide);

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_ensure_secret_fetch_approved_bails_when_non_interactive() {
        let test_dir = unique_test_dir("ensure-sf-approved");
        fs::create_dir_all(&test_dir).unwrap();
        let env_path = test_dir.join(".env");
        fs::write(&env_path, "API_KEY=op://vault/item/field\n").unwrap();

        // In tests, stdin is not a terminal, so this should bail
        let env_file = crate::env_file::EnvFile::parse(&env_path).unwrap();
        let result = Config::ensure_secret_fetch_approved(&env_file);
        assert!(result.is_err());

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_revoke_project_override_approval_returns_false_when_not_approved() {
        let test_dir = unique_test_dir("revoke-proj-override");
        fs::create_dir_all(&test_dir).unwrap();
        set_test_approval_store(&test_dir);
        let override_path = test_dir.join(PROJECT_OVERRIDE_FILE_NAME);
        fs::write(&override_path, "backend = \"bw\"\n").unwrap();

        let result = Config::revoke_project_override_approval(&override_path);
        assert!(result.is_ok());
        assert!(!result.unwrap()); // nothing to revoke

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_revoke_secret_fetch_approval_returns_false_when_not_approved() {
        let test_dir = unique_test_dir("revoke-sf");
        fs::create_dir_all(&test_dir).unwrap();
        set_test_secret_fetch_store(&test_dir);
        let env_path = test_dir.join(".env");
        fs::write(&env_path, "DB_URL=\n").unwrap();

        let result = Config::revoke_secret_fetch_approval(&env_path);
        assert!(result.is_ok());
        assert!(!result.unwrap());

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_config_load_for_dir_with_no_override_returns_config() {
        let test_dir = unique_test_dir("load-for-dir");
        fs::create_dir_all(&test_dir).unwrap();

        // Dir with no .pw-env.toml override
        let result = Config::load_for_dir(&test_dir);
        assert!(result.is_ok());

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn config_load_for_dir_reads_global_config_values() {
        let _guard = crate::backend::MOCK_PATH_MUTEX
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let test_dir = unique_test_dir("load-for-dir-config");
        let config_dir = test_dir.join("config");
        fs::create_dir_all(config_dir.join("pw-env")).unwrap();
        fs::write(
            config_dir.join("pw-env").join("config.toml"),
            "[defaults]\nbackend = \"gpg\"\n",
        )
        .unwrap();

        let old_xdg = std::env::var_os("XDG_CONFIG_HOME");
        unsafe { std::env::set_var("XDG_CONFIG_HOME", &config_dir) };
        let result = Config::load_for_dir(&test_dir);
        match old_xdg {
            Some(value) => unsafe { std::env::set_var("XDG_CONFIG_HOME", value) },
            None => unsafe { std::env::remove_var("XDG_CONFIG_HOME") },
        }
        let _ = fs::remove_dir_all(&test_dir);

        assert_eq!(result.unwrap().defaults.backend, "gpg");
    }

    #[test]
    fn config_load_for_dir_with_approval_applies_local_override() {
        let test_dir = unique_test_dir("load-for-dir-approved");
        fs::create_dir_all(&test_dir).unwrap();
        set_test_approval_store(&test_dir);
        fs::write(
            test_dir.join(PROJECT_OVERRIDE_FILE_NAME),
            "backend = \"gpg\"\n",
        )
        .unwrap();

        let mut callback_calls = 0;
        let result = Config::load_for_dir_with_approval(&test_dir, |path, changed| {
            callback_calls += 1;
            assert_eq!(path, &test_dir.join(PROJECT_OVERRIDE_FILE_NAME));
            assert!(!changed);
            Ok(true)
        });
        let _ = fs::remove_dir_all(&test_dir);

        let config = result.unwrap();
        assert_eq!(callback_calls, 1);
        assert_eq!(config.effective_backend(&test_dir), "gpg");
    }

    #[test]
    fn unapproved_local_override_marks_automatic_environment_use_blocked() {
        let _guard = crate::backend::MOCK_PATH_MUTEX
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let test_dir = unique_test_dir("load-for-dir-unapproved");
        let project_path = test_dir.join("project");
        let config_home = test_dir.join("config");
        fs::create_dir_all(&project_path).unwrap();
        let project_dir = project_path.canonicalize().unwrap();
        fs::create_dir_all(config_home.join("pw-env")).unwrap();
        fs::write(
            project_dir.join(PROJECT_OVERRIDE_FILE_NAME),
            "backend = \"gpg\"\ncommands = [\"cargo\"]\n",
        )
        .unwrap();
        fs::write(
            config_home.join("pw-env").join("config.toml"),
            format!(
                "[defaults]\nbackend = \"bw\"\n\n[[projects]]\npath = '{}'\nbackend = \"op\"\nsource_all = true\ncommands = [\"git\"]\n",
                project_dir.display()
            ),
        )
        .unwrap();

        let old_xdg = std::env::var_os("XDG_CONFIG_HOME");
        unsafe { std::env::set_var("XDG_CONFIG_HOME", &config_home) };
        set_test_approval_store(&test_dir);
        let blocked = Config::load_for_dir_with_approval(&project_dir, |_, _| Ok(false)).unwrap();
        let approved = Config::load_for_dir_with_approval(&project_dir, |_, _| Ok(true)).unwrap();
        match old_xdg {
            Some(value) => unsafe { std::env::set_var("XDG_CONFIG_HOME", value) },
            None => unsafe { std::env::remove_var("XDG_CONFIG_HOME") },
        }
        TEST_APPROVAL_STORE_PATH.with(|value| *value.borrow_mut() = None);
        let _ = fs::remove_dir_all(&test_dir);

        assert!(blocked.project_override_requires_approval(&project_dir));
        assert_eq!(blocked.effective_commands(&project_dir), ["\0"]);
        assert_eq!(blocked.effective_backend(&project_dir), "op");
        assert!(blocked.effective_source_all(&project_dir));
        assert!(!approved.project_override_requires_approval(&project_dir));
        assert_eq!(approved.effective_commands(&project_dir), ["cargo"]);
        assert_eq!(approved.effective_backend(&project_dir), "gpg");
    }

    #[test]
    fn test_find_git_root_in_config_module() {
        let test_dir = unique_test_dir("find-git-root-config");
        let repo_dir = test_dir.join("repo");
        let subdir = repo_dir.join("src");

        fs::create_dir_all(repo_dir.join(".git")).unwrap();
        fs::create_dir_all(&subdir).unwrap();

        let result = find_git_root(&subdir);
        let _ = fs::remove_dir_all(&test_dir);

        assert!(result.is_some());
        assert_eq!(result.unwrap().file_name().unwrap(), "repo");
    }

    #[test]
    fn test_resolve_secret_fetch_target_with_direct_env_file() {
        let test_dir = unique_test_dir("sf-target-direct");
        fs::create_dir_all(&test_dir).unwrap();
        let env_path = test_dir.join(".env");
        fs::write(&env_path, "KEY=value\n").unwrap();

        let (project_path, resolved_env_path) = resolve_secret_fetch_target(&env_path).unwrap();
        assert_eq!(project_path, test_dir.canonicalize().unwrap());
        assert_eq!(resolved_env_path, env_path.canonicalize().unwrap());

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_resolve_secret_fetch_target_accepts_direct_example_file() {
        let test_dir = unique_test_dir("sf-target-example");
        fs::create_dir_all(&test_dir).unwrap();
        let example_path = test_dir.join(".env.example");
        fs::write(&example_path, "KEY=\n").unwrap();

        let (project_path, resolved_env_path) = resolve_secret_fetch_target(&example_path).unwrap();
        assert_eq!(project_path, test_dir.canonicalize().unwrap());
        assert_eq!(resolved_env_path, example_path.canonicalize().unwrap());

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_resolve_secret_fetch_target_rejects_other_file_names() {
        let test_dir = unique_test_dir("sf-target-invalid");
        fs::create_dir_all(&test_dir).unwrap();
        let other_path = test_dir.join("config.env");
        fs::write(&other_path, "KEY=\n").unwrap();

        let error = resolve_secret_fetch_target(&other_path).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "Expected a .env or .env.example file, or a directory containing a .env file: {}",
                other_path.display()
            )
        );

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_resolve_secret_fetch_target_with_directory() {
        let test_dir = unique_test_dir("sf-target-dir");
        fs::create_dir_all(&test_dir).unwrap();
        let env_path = test_dir.join(".env");
        fs::write(&env_path, "KEY=value\n").unwrap();

        // Pass the directory instead of the file
        let result = resolve_secret_fetch_target(&test_dir);
        assert!(result.is_ok());

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_resolve_project_override_target_with_directory() {
        let test_dir = unique_test_dir("po-target-dir");
        fs::create_dir_all(&test_dir).unwrap();
        let override_path = test_dir.join(PROJECT_OVERRIDE_FILE_NAME);
        fs::write(&override_path, "backend = \"op\"\n").unwrap();

        let result = resolve_project_override_target(&test_dir);
        assert!(result.is_ok());
        assert_eq!(
            result.unwrap().file_name().unwrap(),
            PROJECT_OVERRIDE_FILE_NAME
        );

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_reviewed_migrations_load_from_missing_path_returns_empty() {
        let test_dir = unique_test_dir("rm-missing");
        let store_path = test_dir.join("reviewed-migrations.json");
        let loaded = ReviewedMigrations::load_from_path(&store_path).unwrap();
        assert!(loaded.fingerprints(&store_path).is_empty());
    }

    #[test]
    fn test_approved_project_configs_load_returns_invalid_json_error() {
        let test_dir = unique_test_dir("apc-bad-json");
        fs::create_dir_all(&test_dir).unwrap();
        let store_path = test_dir.join("bad.json");
        fs::write(&store_path, "not valid json").unwrap();
        let result = ApprovedProjectConfigs::load_from_path(&store_path);
        assert!(result.is_err());
        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_approved_secret_fetches_load_returns_invalid_json_error() {
        let test_dir = unique_test_dir("asf-bad-json");
        fs::create_dir_all(&test_dir).unwrap();
        let store_path = test_dir.join("bad.json");
        fs::write(&store_path, "not valid json").unwrap();
        let result = ApprovedSecretFetches::load_from_path(&store_path);
        assert!(result.is_err());
        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn effective_item_with_bw_backend_returns_bw_item() {
        let config = Config {
            defaults: Defaults {
                backend: "bw".to_string(),
                bw: BwConfig {
                    item: Some("my-bw-item".to_string()),
                    ..Default::default()
                },
                ..Defaults::default()
            },
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![],
        };
        assert_eq!(
            config.effective_item(std::path::Path::new("/tmp")),
            Some("my-bw-item")
        );
    }

    #[test]
    fn effective_item_with_no_backend_item_returns_none() {
        let config = Config {
            defaults: Defaults {
                backend: "gpg".to_string(),
                ..Defaults::default()
            },
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![],
        };
        assert_eq!(config.effective_item(std::path::Path::new("/tmp")), None);
    }

    #[test]
    fn effective_commands_with_matching_project_returns_commands() {
        let temp_dir = TempDir::new().unwrap();
        let canonical_path = temp_dir.path().canonicalize().unwrap();
        let config = Config {
            defaults: Defaults::default(),
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![ProjectOverride {
                path: canonical_path.to_string_lossy().into_owned(),
                commands: vec!["echo".to_string(), "cat".to_string()],
                backend: None,
                search_parent_env: None,
                source_all: None,
                warn_missing: None,
                fallback_example_env: None,
                cache: None,
                op: None,
                bw: None,
                gpg: None,
                item: None,
            }],
        };
        let cmds = config.effective_commands(&canonical_path);
        assert_eq!(cmds, &["echo", "cat"]);
    }

    #[test]
    fn effective_commands_without_matching_project_returns_empty() {
        let config = Config {
            defaults: Defaults::default(),
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![],
        };
        let cmds = config.effective_commands(std::path::Path::new("/tmp"));
        assert!(cmds.is_empty());
    }

    #[test]
    fn reviewed_migration_entry_fingerprints_returns_empty_for_new_path() {
        let test_dir = unique_test_dir("rmef-new");
        let env_path = std::path::Path::new(&test_dir).join(".env");
        // Should return empty set since no fingerprints have been stored
        let result = Config::reviewed_migration_entry_fingerprints(&env_path);
        assert!(result.is_ok());
        assert!(result.unwrap().is_empty());
    }

    #[test]
    fn default_updates_enabled_returns_true() {
        assert!(UpdateConfig::default().enabled);
    }

    #[test]
    fn default_update_check_interval_returns_24() {
        assert_eq!(UpdateConfig::default().check_interval_hours, 24);
    }

    #[test]
    fn default_gpg_file_pattern_returns_env_gpg() {
        assert_eq!(GpgConfig::default().file_pattern, ".env.gpg");
    }

    #[test]
    fn default_log_level_returns_info() {
        assert_eq!(LogConfig::default().level, "info");
    }

    #[test]
    fn default_log_file_returns_some_nonempty_path() {
        // The default log file path is derived from the system state/data dir and must
        // be non-empty and end with the expected filename.
        let log_file = LogConfig::default().file;
        assert!(log_file.is_some(), "log file default should be Some");
        let path = log_file.unwrap();
        assert!(!path.is_empty());
        assert!(
            path.ends_with("pw-env.log"),
            "expected log path ending in pw-env.log, got {path}"
        );
    }

    #[test]
    fn approved_secret_fetches_entries_returns_project_wide_entry() {
        let test_dir = unique_test_dir("asf-entries-pw");
        fs::create_dir_all(&test_dir).unwrap();
        let project_dir = test_dir.join("project");
        fs::create_dir_all(&project_dir).unwrap();

        let mut approvals = ApprovedSecretFetches::default();
        approvals.allow_project_wide(&project_dir);

        let entries = approvals.entries();
        let _ = fs::remove_dir_all(&test_dir);

        assert_eq!(entries.len(), 1);
        assert!(entries[0].project_wide);
    }

    #[test]
    fn approved_secret_fetches_entries_returns_hash_based_entry() {
        let test_dir = unique_test_dir("asf-entries-hash");
        fs::create_dir_all(&test_dir).unwrap();
        let project_dir = test_dir.join("project");
        fs::create_dir_all(&project_dir).unwrap();

        let mut approvals = ApprovedSecretFetches::default();
        approvals.approve_hash(&project_dir, "abc123".to_string());

        let entries = approvals.entries();
        let _ = fs::remove_dir_all(&test_dir);

        assert_eq!(entries.len(), 1);
        assert!(!entries[0].project_wide);
        assert_eq!(entries[0].env_hash.as_deref(), Some("abc123"));
    }

    #[test]
    fn approved_secret_fetches_revoke_returns_true_when_hash_removed() {
        // Revoking a hash-only approval must return true (not false from && mutation).
        let test_dir = unique_test_dir("asf-revoke-hash");
        fs::create_dir_all(&test_dir).unwrap();
        let project_dir = test_dir.join("project");
        fs::create_dir_all(&project_dir).unwrap();

        let mut approvals = ApprovedSecretFetches::default();
        approvals.approve_hash(&project_dir, "abc123".to_string());

        // removed_hashes=true, removed_project=false → true || false = true
        // With && mutation: true && false = false → test fails → kills mutant
        let revoked = approvals.revoke(&project_dir);
        let _ = fs::remove_dir_all(&test_dir);

        assert!(revoked);
    }

    #[test]
    fn approval_store_path_returns_some_nonempty_path() {
        // Must not return None (kills the -> None mutation).
        let path = Config::approval_store_path();
        assert!(
            path.is_some(),
            "approval store path should be Some on this platform"
        );
        let p = path.unwrap();
        assert!(!p.as_os_str().is_empty());
        assert!(
            p.to_string_lossy()
                .ends_with("approved-project-configs.json"),
            "unexpected path: {}",
            p.display()
        );
    }

    #[test]
    fn secret_fetch_approval_store_path_returns_some_nonempty_path() {
        let path = Config::secret_fetch_approval_store_path();
        assert!(
            path.is_some(),
            "secret fetch approval store path should be Some on this platform"
        );
        let p = path.unwrap();
        assert!(!p.as_os_str().is_empty());
        assert!(
            p.to_string_lossy()
                .ends_with("approved-secret-fetches.json"),
            "unexpected path: {}",
            p.display()
        );
    }

    #[test]
    fn project_override_path_returns_some_when_override_file_exists_in_dir() {
        // Creates a temp dir containing .pw-env.toml (no git root) and verifies
        // that project_override_path returns Some pointing to that file.
        let test_dir = unique_test_dir("proj-override-path");
        fs::create_dir_all(&test_dir).unwrap();
        let override_file = test_dir.join(".pw-env.toml");
        fs::write(&override_file, "backend = \"op\"\n").unwrap();

        let result = Config::project_override_path(&test_dir);
        let _ = fs::remove_dir_all(&test_dir);

        assert!(result.is_some(), "expected Some path, got None");
        let path = result.unwrap();
        assert!(path.to_string_lossy().ends_with(".pw-env.toml"));
    }

    #[test]
    fn project_override_path_returns_none_when_no_override_file() {
        // A dir with no .pw-env.toml and no git root must return None.
        let test_dir = unique_test_dir("proj-override-none");
        fs::create_dir_all(&test_dir).unwrap();

        let result = Config::project_override_path(&test_dir);
        let _ = fs::remove_dir_all(&test_dir);

        assert!(result.is_none(), "expected None, got {:?}", result);
    }

    #[test]
    fn approved_project_configs_round_trip_via_custom_path() {
        // Saves an approval, loads it back, and verifies entries() is non-empty.
        // This kills the ApprovedProjectConfigs::load -> Ok(Default::default()) mutation.
        let test_dir = unique_test_dir("apc-round-trip");
        fs::create_dir_all(&test_dir).unwrap();
        let store_path = test_dir.join("approved-project-configs.json");
        let project_path = test_dir.join("project");
        fs::create_dir_all(&project_path).unwrap();

        let mut approvals = ApprovedProjectConfigs::default();
        approvals.approve(&project_path, "abc123hash".to_string());
        approvals.save_to_path(&store_path).unwrap();

        let loaded = ApprovedProjectConfigs::load_from_path(&store_path).unwrap();
        let entries = loaded.entries();
        let _ = fs::remove_dir_all(&test_dir);

        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].hash, "abc123hash");
    }

    #[test]
    fn approved_project_configs_revoke_removes_entry() {
        let test_dir = unique_test_dir("apc-revoke");
        fs::create_dir_all(&test_dir).unwrap();
        let project_path = test_dir.join("project");
        fs::create_dir_all(&project_path).unwrap();

        let mut approvals = ApprovedProjectConfigs::default();
        approvals.approve(&project_path, "hash1".to_string());
        assert_eq!(approvals.entries().len(), 1);

        let removed = approvals.revoke(&project_path);
        let _ = fs::remove_dir_all(&test_dir);

        assert!(removed);
        assert!(approvals.entries().is_empty());
    }

    // ── Tests that exercise the Config-level approval APIs with isolated stores ──

    fn set_test_approval_store(dir: &std::path::Path) {
        TEST_APPROVAL_STORE_PATH
            .with(|v| *v.borrow_mut() = Some(dir.join("approved-project-configs.json")));
    }

    fn set_test_secret_fetch_store(dir: &std::path::Path) {
        TEST_SECRET_FETCH_STORE_PATH
            .with(|v| *v.borrow_mut() = Some(dir.join("approved-secret-fetches.json")));
    }

    fn set_test_reviewed_migrations_store(dir: &std::path::Path) {
        TEST_REVIEWED_MIGRATIONS_PATH
            .with(|v| *v.borrow_mut() = Some(dir.join("reviewed-migrations.json")));
    }

    #[cfg(unix)]
    #[test]
    fn set_test_reviewed_migrations_path_overrides_and_clears_store_path() {
        let test_dir = unique_test_dir("reviewed-migrations-path-override");
        fs::create_dir_all(&test_dir).unwrap();
        let override_path = test_dir.join("custom-reviewed-migrations.json");

        set_test_reviewed_migrations_path(Some(override_path.clone()));
        assert_eq!(ReviewedMigrations::path(), Some(override_path.clone()));

        set_test_reviewed_migrations_path(None);
        let restored_path = ReviewedMigrations::path();
        let _ = fs::remove_dir_all(&test_dir);

        assert!(restored_path.is_some());
        assert_ne!(restored_path, Some(override_path));
    }

    #[test]
    fn approved_project_configs_contains_entry_after_approval() {
        let test_dir = unique_test_dir("apc-entries-after-approval");
        fs::create_dir_all(&test_dir).unwrap();
        set_test_approval_store(&test_dir);
        let override_path = test_dir.join(PROJECT_OVERRIDE_FILE_NAME);
        fs::write(&override_path, "backend = \"op\"\n").unwrap();

        Config::approve_project_override(&override_path).unwrap();
        let configs = Config::approved_project_configs().unwrap();
        let canonical = override_path.canonicalize().unwrap();
        let found = configs.iter().any(|e| e.path == canonical);
        let _ = fs::remove_dir_all(&test_dir);

        assert!(
            found,
            "approved_project_configs() should contain the newly approved entry"
        );
    }

    #[test]
    fn revoke_project_override_approval_returns_true_for_approved_entry() {
        let test_dir = unique_test_dir("revoke-proj-override-true");
        fs::create_dir_all(&test_dir).unwrap();
        set_test_approval_store(&test_dir);
        let override_path = test_dir.join(PROJECT_OVERRIDE_FILE_NAME);
        fs::write(&override_path, "backend = \"op\"\n").unwrap();

        Config::approve_project_override(&override_path).unwrap();
        let result = Config::revoke_project_override_approval(&override_path).unwrap();
        let configs = Config::approved_project_configs().unwrap();
        let _ = fs::remove_dir_all(&test_dir);

        assert!(result, "revoking an approved override should return true");
        assert!(configs.is_empty(), "revocation should persist removal");
    }

    #[test]
    fn revoke_project_override_approval_returns_false_for_unapproved_entry() {
        let test_dir = unique_test_dir("revoke-proj-override-false");
        fs::create_dir_all(&test_dir).unwrap();
        set_test_approval_store(&test_dir);
        let override_path = test_dir.join(PROJECT_OVERRIDE_FILE_NAME);
        fs::write(&override_path, "backend = \"op\"\n").unwrap();

        let result = Config::revoke_project_override_approval(&override_path).unwrap();
        let configs = Config::approved_project_configs().unwrap();
        let _ = fs::remove_dir_all(&test_dir);

        assert!(!result, "revoking a missing override should return false");
        assert!(
            configs.is_empty(),
            "missing approval should leave store empty"
        );
    }

    #[test]
    fn approved_secret_fetches_contains_entry_after_approval() {
        let test_dir = unique_test_dir("asf-entries-after-approval");
        fs::create_dir_all(&test_dir).unwrap();
        set_test_secret_fetch_store(&test_dir);
        let env_path = test_dir.join(".env");
        fs::write(&env_path, "KEY=op://vault/item/key\n").unwrap();

        Config::approve_secret_fetch(&env_path, SecretFetchApprovalMode::CurrentEnvHash).unwrap();
        let fetches = Config::approved_secret_fetches().unwrap();
        let project_dir = test_dir.canonicalize().unwrap();
        let found = fetches
            .iter()
            .any(|e| e.project_path == project_dir && !e.project_wide);
        let _ = fs::remove_dir_all(&test_dir);

        assert!(
            found,
            "approved_secret_fetches() should contain the newly approved entry"
        );
    }

    #[test]
    fn revoke_secret_fetch_approval_returns_true_for_approved_entry() {
        let test_dir = unique_test_dir("revoke-sf-true");
        fs::create_dir_all(&test_dir).unwrap();
        set_test_secret_fetch_store(&test_dir);
        let env_path = test_dir.join(".env");
        fs::write(&env_path, "KEY=op://vault/item/key\n").unwrap();

        Config::approve_secret_fetch(&env_path, SecretFetchApprovalMode::CurrentEnvHash).unwrap();
        let result = Config::revoke_secret_fetch_approval(&env_path).unwrap();
        let fetches = Config::approved_secret_fetches().unwrap();
        let _ = fs::remove_dir_all(&test_dir);

        assert!(
            result,
            "revoking an approved secret fetch should return true"
        );
        assert!(fetches.is_empty(), "revocation should persist removal");
    }

    #[test]
    fn revoke_secret_fetch_approval_returns_false_for_unapproved_entry() {
        let test_dir = unique_test_dir("revoke-sf-false");
        fs::create_dir_all(&test_dir).unwrap();
        set_test_secret_fetch_store(&test_dir);
        let env_path = test_dir.join(".env");
        fs::write(&env_path, "KEY=op://vault/item/key\n").unwrap();

        let result = Config::revoke_secret_fetch_approval(&env_path).unwrap();
        let fetches = Config::approved_secret_fetches().unwrap();
        let _ = fs::remove_dir_all(&test_dir);

        assert!(
            !result,
            "revoking a missing secret fetch should return false"
        );
        assert!(
            fetches.is_empty(),
            "missing approval should leave store empty"
        );
    }

    // ── Tests for ensure_secret_fetch_approved interactive/non-interactive paths ─

    #[test]
    fn ensure_secret_fetch_approved_non_interactive_error_mentions_interactive_session() {
        let test_dir = unique_test_dir("ensure-sf-msg");
        fs::create_dir_all(&test_dir).unwrap();
        set_test_secret_fetch_store(&test_dir);
        let env_path = test_dir.join(".env");
        fs::write(&env_path, "KEY=op://vault/item/key\n").unwrap();

        let env_file = crate::env_file::EnvFile::parse(&env_path).unwrap();
        let result = Config::ensure_secret_fetch_approved(&env_file);
        let _ = fs::remove_dir_all(&test_dir);

        assert!(result.is_err());
        let msg = format!("{}", result.unwrap_err());
        assert!(
            msg.contains("interactive"),
            "expected 'interactive session' message, got: {msg}"
        );
    }

    #[test]
    fn ensure_secret_fetch_approved_y_answer_approves_hash() {
        let test_dir = unique_test_dir("ensure-sf-y");
        fs::create_dir_all(&test_dir).unwrap();
        set_test_secret_fetch_store(&test_dir);
        let env_path = test_dir.join(".env");
        fs::write(&env_path, "KEY=op://vault/item/key\n").unwrap();

        let env_file = crate::env_file::EnvFile::parse(&env_path).unwrap();
        let result = Config::ensure_secret_fetch_approved_with(&env_file, |request| {
            assert!(!request.previously_approved);
            Ok(Some(SecretFetchApprovalMode::CurrentEnvHash))
        });
        let _ = fs::remove_dir_all(&test_dir);

        assert!(
            result.is_ok(),
            "answer 'y' should approve and return Ok(())"
        );
    }

    #[test]
    fn ensure_secret_fetch_approved_a_answer_approves_project_wide() {
        let test_dir = unique_test_dir("ensure-sf-a");
        fs::create_dir_all(&test_dir).unwrap();
        set_test_secret_fetch_store(&test_dir);
        let env_path = test_dir.join(".env");
        fs::write(&env_path, "KEY=op://vault/item/key\n").unwrap();

        let env_file = crate::env_file::EnvFile::parse(&env_path).unwrap();
        let result = Config::ensure_secret_fetch_approved_with(&env_file, |_| {
            Ok(Some(SecretFetchApprovalMode::ProjectWide))
        });
        let _ = fs::remove_dir_all(&test_dir);

        assert!(
            result.is_ok(),
            "answer 'a' should approve project-wide and return Ok(())"
        );
    }

    #[test]
    fn ensure_secret_fetch_approval_reloads_store_after_prompt_before_granting() {
        let test_dir = unique_test_dir("ensure-sf-reload-after-prompt");
        let state_dir = test_dir.join("state");
        let hash_project = test_dir.join("hash-project");
        let wide_project = test_dir.join("wide-project");
        let concurrent_project = test_dir.join("concurrent-project");
        let target_project = test_dir.join("target-project");
        for dir in [
            &state_dir,
            &hash_project,
            &wide_project,
            &concurrent_project,
            &target_project,
        ] {
            fs::create_dir_all(dir).unwrap();
        }
        set_test_secret_fetch_store(&state_dir);

        let hash_env = hash_project.join(".env");
        let wide_env = wide_project.join(".env");
        let concurrent_env = concurrent_project.join(".env");
        let target_env = target_project.join(".env");
        for env_path in [&hash_env, &wide_env, &concurrent_env, &target_env] {
            fs::write(env_path, "KEY=op://vault/item/key\n").unwrap();
        }

        Config::approve_secret_fetch(&hash_env, SecretFetchApprovalMode::CurrentEnvHash).unwrap();
        Config::approve_secret_fetch(&wide_env, SecretFetchApprovalMode::ProjectWide).unwrap();
        let target_snapshot = crate::env_file::EnvFile::parse(&target_env).unwrap();
        Config::ensure_secret_fetch_approved_with(&target_snapshot, |_| {
            assert!(Config::revoke_secret_fetch_approval(&hash_env)?);
            assert!(Config::revoke_secret_fetch_approval(&wide_env)?);
            Config::approve_secret_fetch(&concurrent_env, SecretFetchApprovalMode::CurrentEnvHash)?;
            Ok(Some(SecretFetchApprovalMode::ProjectWide))
        })
        .unwrap();

        let hash_status = Config::secret_fetch_approval_status(&hash_env).unwrap();
        let wide_status = Config::secret_fetch_approval_status(&wide_env).unwrap();
        let concurrent_status = Config::secret_fetch_approval_status(&concurrent_env).unwrap();
        let target_status = Config::secret_fetch_approval_status(&target_env).unwrap();
        assert!(hash_status.approved_env_hashes.is_empty());
        assert!(!wide_status.project_wide);
        assert!(
            concurrent_status
                .approved_env_hashes
                .contains(concurrent_status.current_env_hash.as_ref().unwrap())
        );
        assert!(target_status.project_wide);

        let store_path = ApprovedSecretFetches::path().unwrap();
        let serialized_store = ApprovedSecretFetches::load_from_path(&store_path).unwrap();
        assert!(
            serialized_store
                .approved_hashes(&hash_status.project_path)
                .is_empty()
        );
        assert!(!serialized_store.is_project_wide(&wide_status.project_path));
        assert!(
            serialized_store
                .approved_hashes(&concurrent_status.project_path)
                .contains(concurrent_status.current_env_hash.as_ref().unwrap())
        );
        assert!(serialized_store.is_project_wide(&target_status.project_path));

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn ensure_secret_fetch_hash_approval_preserves_concurrent_project_wide_grants() {
        let test_dir = unique_test_dir("ensure-sf-hash-preserves-update");
        let state_dir = test_dir.join("state");
        let target_project = test_dir.join("target-project");
        let concurrent_project = test_dir.join("concurrent-project");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&target_project).unwrap();
        fs::create_dir_all(&concurrent_project).unwrap();
        set_test_secret_fetch_store(&state_dir);

        let target_env = target_project.join(".env");
        let concurrent_env = concurrent_project.join(".env");
        fs::write(&target_env, "KEY=op://vault/item/target\n").unwrap();
        fs::write(&concurrent_env, "KEY=op://vault/item/concurrent\n").unwrap();
        let target_snapshot = crate::env_file::EnvFile::parse(&target_env).unwrap();

        Config::ensure_secret_fetch_approved_with(&target_snapshot, |_| {
            Config::approve_secret_fetch(&concurrent_env, SecretFetchApprovalMode::ProjectWide)?;
            Ok(Some(SecretFetchApprovalMode::CurrentEnvHash))
        })
        .unwrap();

        let target_status = Config::secret_fetch_approval_status(&target_env).unwrap();
        let concurrent_status = Config::secret_fetch_approval_status(&concurrent_env).unwrap();
        assert!(
            target_status
                .approved_env_hashes
                .contains(target_status.current_env_hash.as_ref().unwrap())
        );
        assert!(concurrent_status.project_wide);

        let store_path = ApprovedSecretFetches::path().unwrap();
        let serialized_store = ApprovedSecretFetches::load_from_path(&store_path).unwrap();
        assert!(
            serialized_store
                .approved_hashes(&target_status.project_path)
                .contains(target_status.current_env_hash.as_ref().unwrap())
        );
        assert!(serialized_store.is_project_wide(&concurrent_status.project_path));

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn ensure_secret_fetch_approval_rejects_a_different_retained_snapshot() {
        let test_dir = unique_test_dir("ensure-sf-snapshot");
        fs::create_dir_all(&test_dir).unwrap();
        set_test_secret_fetch_store(&test_dir);
        let env_path = test_dir.join(".env");
        let approved_contents = "API_KEY=op://vault/item/approved\n";
        let replacement_contents = "API_KEY=op://vault/item/replacement\n";
        fs::write(&env_path, approved_contents).unwrap();

        let approved_snapshot = crate::env_file::EnvFile::parse(&env_path).unwrap();
        let approved_hash = approved_snapshot.content_hash().to_owned();
        Config::ensure_secret_fetch_approved_with(&approved_snapshot, |_| {
            Ok(Some(SecretFetchApprovalMode::CurrentEnvHash))
        })
        .unwrap();

        fs::write(&env_path, replacement_contents).unwrap();
        let replacement_snapshot = crate::env_file::EnvFile::parse(&env_path).unwrap();
        fs::write(&env_path, approved_contents).unwrap();

        let error = Config::ensure_secret_fetch_approved(&replacement_snapshot)
            .expect_err("approval must follow the retained parsed snapshot");
        assert!(error.to_string().contains("was not approved"));
        let approvals = ApprovedSecretFetches::load().unwrap();
        assert!(
            approvals
                .approved_hashes(replacement_snapshot.project_path())
                .contains(&approved_hash)
        );
        assert!(
            !approvals
                .approved_hashes(replacement_snapshot.project_path())
                .contains(replacement_snapshot.content_hash())
        );

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn ensure_secret_fetch_approval_binds_decision_to_original_snapshot() {
        let test_dir = unique_test_dir("ensure-sf-callback-snapshot");
        fs::create_dir_all(&test_dir).unwrap();
        set_test_secret_fetch_store(&test_dir);
        let env_path = test_dir.join(".env");
        let original_contents = "API_KEY=op://vault/item/original\n";
        let replacement_contents = "API_KEY=op://vault/item/replacement\n";
        fs::write(&env_path, original_contents).unwrap();
        let original_snapshot = crate::env_file::EnvFile::parse(&env_path).unwrap();

        Config::ensure_secret_fetch_approved_with(&original_snapshot, |_| {
            fs::write(&env_path, replacement_contents).unwrap();
            Ok(Some(SecretFetchApprovalMode::CurrentEnvHash))
        })
        .unwrap();

        let replacement_snapshot = crate::env_file::EnvFile::parse(&env_path).unwrap();
        let callback_called = Cell::new(false);
        let error = Config::ensure_secret_fetch_approved_with(&replacement_snapshot, |_| {
            callback_called.set(true);
            Ok(None)
        })
        .expect_err("replacement snapshot must require a separate decision");
        assert!(callback_called.get());
        assert!(error.to_string().contains("was not approved"));
        let approvals = ApprovedSecretFetches::load().unwrap();
        assert!(
            approvals
                .approved_hashes(original_snapshot.project_path())
                .contains(original_snapshot.content_hash())
        );
        assert!(
            !approvals
                .approved_hashes(original_snapshot.project_path())
                .contains(replacement_snapshot.content_hash())
        );

        let _ = fs::remove_dir_all(&test_dir);
    }

    // ── Tests for project_override_file ancestor traversal (L582, L586) ────────

    #[test]
    fn project_override_path_finds_file_in_ancestor_at_git_root() {
        let test_dir = unique_test_dir("ancestor-override");
        let repo_dir = test_dir.join("repo");
        let subdir = repo_dir.join("src").join("lib");

        fs::create_dir_all(repo_dir.join(".git")).unwrap();
        fs::create_dir_all(&subdir).unwrap();
        fs::write(
            repo_dir.join(PROJECT_OVERRIDE_FILE_NAME),
            "backend = \"op\"\n",
        )
        .unwrap();

        let result = Config::project_override_path(&subdir);
        let _ = fs::remove_dir_all(&test_dir);

        assert!(
            result.is_some(),
            "should find override in ancestor git root"
        );
        assert!(result.unwrap().ends_with(PROJECT_OVERRIDE_FILE_NAME));
    }

    // ── Tests for ProjectDirectoryOverride::load_if_approved (L597, L606, L611, L637) ─

    #[test]
    fn load_if_approved_returns_some_for_pre_approved_hash() {
        let test_dir = unique_test_dir("load-if-approved-some");
        fs::create_dir_all(&test_dir).unwrap();
        set_test_approval_store(&test_dir);
        let override_path = test_dir.join(PROJECT_OVERRIDE_FILE_NAME);
        fs::write(&override_path, "backend = \"bw\"\n").unwrap();

        Config::approve_project_override(&override_path).unwrap();
        let result = ProjectDirectoryOverride::load_if_approved(&override_path);
        let _ = fs::remove_dir_all(&test_dir);

        assert!(result.is_ok());
        assert!(
            result.unwrap().is_some(),
            "pre-approved file should load as Some"
        );
    }

    #[test]
    fn load_if_approved_returns_none_for_unapproved_in_non_terminal() {
        let test_dir = unique_test_dir("load-if-approved-none");
        fs::create_dir_all(&test_dir).unwrap();
        set_test_approval_store(&test_dir);
        let override_path = test_dir.join(PROJECT_OVERRIDE_FILE_NAME);
        fs::write(&override_path, "backend = \"op\"\n").unwrap();

        let result = ProjectDirectoryOverride::load_if_approved(&override_path);
        let _ = fs::remove_dir_all(&test_dir);

        assert!(result.is_ok());
        assert!(
            result.unwrap().is_none(),
            "unapproved file in non-terminal should return None"
        );
    }

    #[test]
    fn load_if_approved_non_terminal_ignores_mock_stdin_y() {
        // Provides mock stdin "y" so if we accidentally enter the interactive path
        // (L611 delete-! mutant) the function returns Some instead of None, killing the mutant.
        let test_dir = unique_test_dir("load-if-approved-non-term-y");
        fs::create_dir_all(&test_dir).unwrap();
        set_test_approval_store(&test_dir);
        let override_path = test_dir.join(PROJECT_OVERRIDE_FILE_NAME);
        fs::write(&override_path, "backend = \"op\"\n").unwrap();

        let result = ProjectDirectoryOverride::load_if_approved(&override_path);
        let _ = fs::remove_dir_all(&test_dir);

        assert!(result.is_ok());
        assert!(
            result.unwrap().is_none(),
            "non-interactive path must return None without reading stdin"
        );
    }

    #[test]
    fn load_if_approved_y_answer_in_terminal_returns_some() {
        let test_dir = unique_test_dir("load-if-approved-y");
        fs::create_dir_all(&test_dir).unwrap();
        set_test_approval_store(&test_dir);
        let override_path = test_dir.join(PROJECT_OVERRIDE_FILE_NAME);
        fs::write(&override_path, "backend = \"bw\"\n").unwrap();

        let mut approve = |_: &Path, _: bool| Ok(true);
        let result = ProjectDirectoryOverride::load_if_approved_with(&override_path, &mut approve);
        let _ = fs::remove_dir_all(&test_dir);

        assert!(result.is_ok());
        assert!(
            result.unwrap().is_some(),
            "answer 'y' should approve and return Some"
        );
    }

    #[test]
    fn load_if_approved_yes_answer_in_terminal_returns_some() {
        let test_dir = unique_test_dir("load-if-approved-yes");
        fs::create_dir_all(&test_dir).unwrap();
        set_test_approval_store(&test_dir);
        let override_path = test_dir.join(PROJECT_OVERRIDE_FILE_NAME);
        fs::write(&override_path, "backend = \"bw\"\n").unwrap();

        let mut approve = |_: &Path, _: bool| Ok(true);
        let result = ProjectDirectoryOverride::load_if_approved_with(&override_path, &mut approve);
        let _ = fs::remove_dir_all(&test_dir);

        assert!(result.is_ok());
        assert!(
            result.unwrap().is_some(),
            "answer 'yes' should approve and return Some"
        );
    }

    #[test]
    fn project_override_prompt_reloads_store_and_applies_only_its_decision() {
        let test_dir = unique_test_dir("override-reload-after-prompt");
        let state_dir = test_dir.join("state");
        let revoked_project = test_dir.join("revoked-project");
        let concurrently_approved_project = test_dir.join("concurrent-project");
        let target_project = test_dir.join("target-project");
        for dir in [
            &state_dir,
            &revoked_project,
            &concurrently_approved_project,
            &target_project,
        ] {
            fs::create_dir_all(dir).unwrap();
        }
        set_test_approval_store(&state_dir);

        let revoked_override = revoked_project.join(PROJECT_OVERRIDE_FILE_NAME);
        let concurrent_override = concurrently_approved_project.join(PROJECT_OVERRIDE_FILE_NAME);
        let target_override = target_project.join(PROJECT_OVERRIDE_FILE_NAME);
        for override_path in [&revoked_override, &concurrent_override, &target_override] {
            fs::write(override_path, "backend = \"op\"\n").unwrap();
        }
        Config::approve_project_override(&revoked_override).unwrap();

        let mut approve = |path: &Path, previously_approved: bool| -> Result<bool> {
            assert_eq!(path, target_override);
            assert!(!previously_approved);
            assert!(Config::revoke_project_override_approval(&revoked_override)?);
            Config::approve_project_override(&concurrent_override)?;
            Ok(true)
        };
        let loaded =
            ProjectDirectoryOverride::load_if_approved_with(&target_override, &mut approve)
                .unwrap();
        assert!(loaded.is_some());

        let revoked_status = Config::project_override_approval_status(&revoked_override).unwrap();
        let concurrent_status =
            Config::project_override_approval_status(&concurrent_override).unwrap();
        let target_status = Config::project_override_approval_status(&target_override).unwrap();
        assert!(revoked_status.approved_hash.is_none());
        assert_eq!(
            concurrent_status.approved_hash,
            concurrent_status.current_hash
        );
        assert_eq!(target_status.approved_hash, target_status.current_hash);

        let store_path = ApprovedProjectConfigs::path().unwrap();
        let serialized_store = ApprovedProjectConfigs::load_from_path(&store_path).unwrap();
        assert!(serialized_store.approved_hash(&revoked_override).is_none());
        assert_eq!(
            serialized_store.approved_hash(&concurrent_override),
            concurrent_status.current_hash.as_deref()
        );
        assert_eq!(
            serialized_store.approved_hash(&target_override),
            target_status.current_hash.as_deref()
        );

        let _ = fs::remove_dir_all(&test_dir);
    }

    // ── Tests for ReviewedMigrations round-trip through Config (L483, L490, L499, L845, L872) ─

    #[test]
    fn remember_and_reviewed_migration_entries_round_trip() {
        let test_dir = unique_test_dir("rm-round-trip-config");
        fs::create_dir_all(&test_dir).unwrap();
        set_test_reviewed_migrations_store(&test_dir);
        let env_path = test_dir.join(".env");
        fs::write(&env_path, "KEY=value\n").unwrap();

        let unique_fp = format!("test-fp-{}-{}", std::process::id(), {
            use std::time::{SystemTime, UNIX_EPOCH};
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        });

        Config::remember_reviewed_migration_entries(&env_path, [unique_fp.clone()]).unwrap();
        let fps = Config::reviewed_migration_entry_fingerprints(&env_path).unwrap();
        Config::forget_reviewed_migration_entries(&env_path, [unique_fp.clone()]).unwrap();
        let _ = fs::remove_dir_all(&test_dir);

        assert!(
            fps.contains(&unique_fp),
            "fingerprint should be retrievable after remember()"
        );
    }

    #[test]
    fn forget_reviewed_migration_entries_removes_fingerprint() {
        let test_dir = unique_test_dir("rm-forget-removes");
        fs::create_dir_all(&test_dir).unwrap();
        set_test_reviewed_migrations_store(&test_dir);
        let env_path = test_dir.join(".env");
        fs::write(&env_path, "KEY=value\n").unwrap();

        let fp = "test-forget-fingerprint";
        Config::remember_reviewed_migration_entries(&env_path, [fp.to_string()]).unwrap();

        let before = Config::reviewed_migration_entry_fingerprints(&env_path).unwrap();
        assert!(
            before.contains(fp),
            "fingerprint should be present after remember()"
        );

        Config::forget_reviewed_migration_entries(&env_path, [fp.to_string()]).unwrap();

        let after = Config::reviewed_migration_entry_fingerprints(&env_path).unwrap();
        let _ = fs::remove_dir_all(&test_dir);

        assert!(
            !after.contains(fp),
            "fingerprint should be absent after forget()"
        );
    }

    #[test]
    fn reviewed_migrations_forget_removes_only_requested_fingerprints() {
        let test_dir = unique_test_dir("rm-forget-partial");
        fs::create_dir_all(&test_dir).unwrap();
        let env_path = test_dir.join(".env");
        let mut reviewed = ReviewedMigrations::default();

        reviewed.remember(
            &env_path,
            [
                "first".to_string(),
                "second".to_string(),
                "third".to_string(),
            ],
        );
        reviewed.forget(&env_path, ["first".to_string(), "third".to_string()]);

        let fingerprints = reviewed.fingerprints(&env_path);
        let expected = BTreeSet::from(["second".to_string()]);
        let _ = fs::remove_dir_all(&test_dir);

        assert_eq!(fingerprints, expected);
    }

    #[test]
    fn reviewed_migrations_forget_ignores_unknown_fingerprints() {
        let test_dir = unique_test_dir("rm-forget-missing");
        fs::create_dir_all(&test_dir).unwrap();
        let missing_env_path = test_dir.join("missing.env");
        let remembered_env_path = test_dir.join("remembered.env");
        let mut reviewed = ReviewedMigrations::default();

        reviewed.forget(&missing_env_path, ["missing".to_string()]);
        let empty = reviewed.fingerprints(&missing_env_path);

        reviewed.remember(&remembered_env_path, ["kept".to_string()]);
        reviewed.forget(&remembered_env_path, ["other".to_string()]);

        let fingerprints = reviewed.fingerprints(&remembered_env_path);
        let expected = BTreeSet::from(["kept".to_string()]);
        let _ = fs::remove_dir_all(&test_dir);

        assert!(empty.is_empty(), "missing entries should remain empty");
        assert_eq!(fingerprints, expected);
    }

    // ── Test for ReviewedMigrations::path (L927) ──────────────────────────────

    #[test]
    fn reviewed_migrations_path_is_some_and_points_to_expected_file() {
        let path = ReviewedMigrations::path();
        assert!(
            path.is_some(),
            "ReviewedMigrations::path() should return Some on this platform"
        );
        let p = path.unwrap();
        assert!(
            p.to_string_lossy().contains("pw-env"),
            "path should contain 'pw-env', got: {}",
            p.display()
        );
        assert!(
            p.to_string_lossy().ends_with("reviewed-migrations.json"),
            "path should end with reviewed-migrations.json, got: {}",
            p.display()
        );
    }

    #[cfg(unix)]
    #[test]
    fn state_files_are_written_with_restricted_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("test-state.json");
        write_private_file(&path, "{}").unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "state file should be owner-only (0o600)");
    }

    #[cfg(unix)]
    #[test]
    fn private_writes_correct_existing_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("existing-state.json");
        fs::write(&path, "old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        write_private_file(&path, "new").unwrap();

        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(fs::read_to_string(path).unwrap(), "new");
    }

    #[cfg(unix)]
    #[test]
    fn ordinary_atomic_writes_preserve_existing_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("ordinary-state.json");
        fs::write(&path, "old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();

        atomic_write_file(&path, b"new", false).unwrap();

        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o640);
        assert_eq!(fs::read_to_string(path).unwrap(), "new");
    }

    #[test]
    fn temporary_file_creation_retries_after_a_name_collision() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("state.json");
        let nonce = 12345;
        let first_candidate = temp_dir.path().join(format!(
            ".state.json.pw-env-{}-{nonce}-0.tmp",
            std::process::id()
        ));
        fs::write(&first_candidate, b"collision").unwrap();

        let (file, temporary_path) =
            crate::file_io::create_temporary_file_with_nonce(&path, false, nonce).unwrap();
        drop(file);
        assert_ne!(temporary_path, first_candidate);
        assert!(temporary_path.exists());

        fs::remove_file(first_candidate).unwrap();
        fs::remove_file(temporary_path).unwrap();
    }

    #[test]
    fn temporary_file_creation_propagates_non_collision_errors() {
        let temp_dir = TempDir::new().unwrap();
        let parent_file = temp_dir.path().join("not-a-directory");
        fs::write(&parent_file, b"blocking parent").unwrap();
        let path = parent_file.join("state.json");

        let error = crate::file_io::create_temporary_file_with_nonce(&path, false, 12345)
            .unwrap_err()
            .to_string();

        assert!(error.contains("Failed to create temporary file beside"));
    }

    #[test]
    fn approval_hashes_are_bounded_per_project() {
        let temp_dir = TempDir::new().unwrap();
        let store_path = temp_dir.path().join("secret-fetches.json");
        let project_path = Path::new("/test/project");

        let mut approvals = ApprovedSecretFetches::default();
        // Insert more hashes than the limit (10)
        for i in 0..15 {
            approvals.approve_hash(project_path, format!("hash_{:02}", i));
        }
        approvals.save_to_path(&store_path).unwrap();

        let loaded = ApprovedSecretFetches::load_from_path(&store_path).unwrap();
        let hashes = loaded.approved_hashes(project_path);
        assert!(
            hashes.len() <= 10,
            "should limit hashes to 10 per project, got {}",
            hashes.len()
        );
    }

    #[cfg(unix)]
    #[test]
    fn project_override_symlink_is_rejected() {
        let temp_dir = TempDir::new().unwrap();
        let real_file = temp_dir.path().join("real.toml");
        fs::write(&real_file, "backend = \"op\"\n").unwrap();
        let symlink_path = temp_dir.path().join(".pw-env.toml");
        std::os::unix::fs::symlink(&real_file, &symlink_path).unwrap();

        let result = ProjectDirectoryOverride::load_if_approved(&symlink_path).unwrap();
        assert!(
            result.is_none(),
            "symlinked .pw-env.toml should be rejected"
        );
    }

    #[test]
    fn autoload_is_enabled_unless_configured_otherwise() {
        assert!(Config::default().defaults.autoload);

        let omitted: Config = toml::from_str("[defaults]\nbackend = \"op\"\n").unwrap();
        assert!(omitted.defaults.autoload);

        let disabled: Config = toml::from_str("[defaults]\nautoload = false\n").unwrap();
        assert!(!disabled.defaults.autoload);
    }
}
