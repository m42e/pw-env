use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tracing::{debug, info, trace, warn};

use super::{
    Backend, CREATED_WITH_FIELD_NAME, MIGRATED_FROM_FIELD_NAME, PROJECT_FIELD_NAME,
    REPOSITORY_FIELD_NAME, ResolutionInteraction, ResolveContext, SecretNotFound, StoreContext,
    error_like,
};

/// Cached BW_SESSION key. `None` means not yet determined.
static SESSION: Mutex<Option<String>> = Mutex::new(None);

/// Cached folder name → UUID mappings (non-secret metadata).
static FOLDER_ID_CACHE: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);
static SYNC_THROTTLE_OVERRIDE_SECS: Mutex<Option<u64>> = Mutex::new(None);

const FOLDER_ID_CACHE_FILE_NAME: &str = "bitwarden-folder-ids.json";
const SYNC_STATE_FILE_NAME: &str = "bitwarden-sync-state.json";
const MIN_SYNC_THROTTLE_SECS: u64 = 3600;
const DEFAULT_SYNC_THROTTLE_SECS: u64 = MIN_SYNC_THROTTLE_SECS;

#[derive(Debug, Clone, Default, Eq, Hash, PartialEq)]
struct BwScope {
    organization_id: Option<String>,
    collection_id: Option<String>,
    folder_id: Option<String>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
struct FolderIdCacheStore {
    #[serde(default)]
    folder_ids: HashMap<String, String>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
struct SyncStateStore {
    last_sync_unix_secs: Option<u64>,
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static TEST_FOLDER_CACHE_PATH: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
    static TEST_SYNC_STATE_PATH: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
    static TEST_PROMPT_UNLOCK_PASSWORD: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Write a file with owner-only permissions (0o600) on Unix.
fn write_private_file(path: &Path, contents: &str) -> Result<()> {
    crate::config::write_private_file(path, contents)
}

impl FolderIdCacheStore {
    fn load() -> Result<Self> {
        let Some(path) = Self::path() else {
            return Ok(Self::default());
        };

        if !path.exists() {
            return Ok(Self::default());
        }

        let contents = std::fs::read_to_string(&path).with_context(|| {
            format!(
                "Failed to read Bitwarden folder cache from {}",
                path.display()
            )
        })?;
        serde_json::from_str(&contents).with_context(|| {
            format!(
                "Failed to parse Bitwarden folder cache from {}",
                path.display()
            )
        })
    }

    fn save(&self) -> Result<()> {
        let Some(path) = Self::path() else {
            return Ok(());
        };

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create state directory {}", parent.display())
            })?;
        }

        let contents = serde_json::to_string_pretty(self)
            .context("Failed to serialize Bitwarden folder cache")?;
        write_private_file(&path, &contents).with_context(|| {
            format!(
                "Failed to write Bitwarden folder cache to {}",
                path.display()
            )
        })
    }

    fn path() -> Option<PathBuf> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(path) = TEST_FOLDER_CACHE_PATH.with(|value| value.borrow().clone()) {
            return Some(path);
        }

        Some(
            crate::config::state_dir()
                .join("pw-env")
                .join(FOLDER_ID_CACHE_FILE_NAME),
        )
    }
}

impl SyncStateStore {
    fn load() -> Result<Self> {
        let Some(path) = Self::path() else {
            return Ok(Self::default());
        };

        if !path.exists() {
            return Ok(Self::default());
        }

        let contents = std::fs::read_to_string(&path).with_context(|| {
            format!(
                "Failed to read Bitwarden sync state from {}",
                path.display()
            )
        })?;
        serde_json::from_str(&contents).with_context(|| {
            format!(
                "Failed to parse Bitwarden sync state from {}",
                path.display()
            )
        })
    }

    fn save(&self) -> Result<()> {
        let Some(path) = Self::path() else {
            return Ok(());
        };

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create state directory {}", parent.display())
            })?;
        }

        let contents = serde_json::to_string_pretty(self)
            .context("Failed to serialize Bitwarden sync state")?;
        write_private_file(&path, &contents)
            .with_context(|| format!("Failed to write Bitwarden sync state to {}", path.display()))
    }

    fn path() -> Option<PathBuf> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(path) = TEST_SYNC_STATE_PATH.with(|value| value.borrow().clone()) {
            return Some(path);
        }

        Some(
            crate::config::state_dir()
                .join("pw-env")
                .join(SYNC_STATE_FILE_NAME),
        )
    }
}

pub struct BwBackend;

impl BwBackend {
    fn validate_scope_settings(
        bw_config: &crate::config::BwConfig,
        folder_override: Option<&str>,
    ) -> Result<()> {
        let folder = folder_override.or(bw_config.folder.as_deref());
        if let Some(organization_id) = bw_config.organization.as_deref()
            && organization_id.trim().is_empty()
        {
            bail!("Bitwarden organization ID cannot be empty");
        }
        if let Some(collection_id) = bw_config.collection.as_deref()
            && collection_id.trim().is_empty()
        {
            bail!("Bitwarden collection ID cannot be empty");
        }
        if bw_config.collection.is_some() && bw_config.organization.is_none() {
            bail!("Bitwarden collection ID requires an organization ID");
        }
        if bw_config.organization.is_some() && folder.is_some() {
            bail!(
                "Bitwarden organization scope cannot be combined with the personal vault folder setting"
            );
        }
        Ok(())
    }

    fn resolve_scope_with(
        bw_config: &crate::config::BwConfig,
        folder_override: Option<&str>,
        interaction: Option<&dyn ResolutionInteraction>,
    ) -> Result<BwScope> {
        Self::validate_scope_settings(bw_config, folder_override)?;
        let organization_id = bw_config.organization.clone();
        let collection_id = bw_config.collection.clone();
        let folder_id = folder_override
            .or(bw_config.folder.as_deref())
            .map(|folder| Self::resolve_required_folder_id_with(folder, interaction))
            .transpose()?;

        if let (Some(organization_id), Some(collection_id)) =
            (organization_id.as_deref(), collection_id.as_deref())
        {
            Self::ensure_collection_in_organization_with(
                organization_id,
                collection_id,
                interaction,
            )?;
        }

        Ok(BwScope {
            organization_id,
            collection_id,
            folder_id,
        })
    }

    fn ensure_collection_in_organization_with(
        organization_id: &str,
        collection_id: &str,
        interaction: Option<&dyn ResolutionInteraction>,
    ) -> Result<()> {
        let collection_json = Self::run_bw_with(
            &[
                "list",
                "org-collections",
                "--organizationid",
                organization_id,
            ],
            interaction,
        )?;
        let collections: Vec<serde_json::Value> = serde_json::from_str(&collection_json)
            .context("Failed to parse Bitwarden organization collections JSON")?;
        let collection_matches = collections.iter().any(|collection| {
            collection.get("id").and_then(|id| id.as_str()) == Some(collection_id)
                && collection.get("organizationId").and_then(|id| id.as_str())
                    == Some(organization_id)
        });
        if !collection_matches {
            bail!(
                "Bitwarden collection '{collection_id}' is not available in organization '{organization_id}'"
            );
        }
        Ok(())
    }

    fn item_matches_scope(item: &serde_json::Value, scope: &BwScope) -> bool {
        if let Some(organization_id) = scope.organization_id.as_deref()
            && item.get("organizationId").and_then(|id| id.as_str()) != Some(organization_id)
        {
            return false;
        }
        if let Some(collection_id) = scope.collection_id.as_deref()
            && !item
                .get("collectionIds")
                .and_then(|ids| ids.as_array())
                .is_some_and(|ids| ids.iter().any(|id| id.as_str() == Some(collection_id)))
        {
            return false;
        }
        if let Some(folder_id) = scope.folder_id.as_deref()
            && item.get("folderId").and_then(|id| id.as_str()) != Some(folder_id)
        {
            return false;
        }
        true
    }

    fn ensure_item_in_scope(
        item: &serde_json::Value,
        item_name: &str,
        scope: &BwScope,
    ) -> Result<()> {
        if let Some(organization_id) = scope.organization_id.as_deref()
            && item.get("organizationId").and_then(|id| id.as_str()) != Some(organization_id)
        {
            bail!("Bitwarden item '{item_name}' is not owned by the requested organization");
        }
        if let Some(collection_id) = scope.collection_id.as_deref()
            && !item
                .get("collectionIds")
                .and_then(|ids| ids.as_array())
                .is_some_and(|ids| ids.iter().any(|id| id.as_str() == Some(collection_id)))
        {
            bail!("Bitwarden item '{item_name}' is not in the requested collection");
        }
        Self::ensure_item_in_folder(item, item_name, scope.folder_id.as_deref())
    }

    fn list_items_with_scope(
        scope: &BwScope,
        search: Option<&str>,
        interaction: Option<&dyn ResolutionInteraction>,
    ) -> Result<Vec<serde_json::Value>> {
        let mut args = vec!["list".to_string(), "items".to_string()];
        if let Some(collection_id) = scope.collection_id.as_deref() {
            args.extend(["--collectionid".to_string(), collection_id.to_string()]);
        } else if let Some(organization_id) = scope.organization_id.as_deref() {
            args.extend(["--organizationid".to_string(), organization_id.to_string()]);
        } else if let Some(folder_id) = scope.folder_id.as_deref() {
            args.extend(["--folderid".to_string(), folder_id.to_string()]);
        }
        if let Some(search) = search {
            args.extend(["--search".to_string(), search.to_string()]);
        }
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let items_json = Self::run_bw_with(&args, interaction)?;
        let items: Vec<serde_json::Value> =
            serde_json::from_str(&items_json).context("Failed to parse bw list items JSON")?;
        Ok(items
            .into_iter()
            .filter(|item| Self::item_matches_scope(item, scope))
            .collect())
    }

    fn effective_sync_throttle_secs() -> u64 {
        SYNC_THROTTLE_OVERRIDE_SECS
            .lock()
            .unwrap()
            .unwrap_or(DEFAULT_SYNC_THROTTLE_SECS)
            .max(MIN_SYNC_THROTTLE_SECS)
    }

    fn configure_sync_throttle(sync_throttle_secs: u64) {
        *SYNC_THROTTLE_OVERRIDE_SECS.lock().unwrap() = Some(sync_throttle_secs);
    }

    fn should_retry_after_sync(error: &anyhow::Error) -> bool {
        let message = error.to_string().to_ascii_lowercase();
        message.contains("no bitwarden items found")
            || message.contains("field '") && message.contains("not found in bitwarden item")
            || message.contains("failed to fetch bitwarden item")
            || message.contains("failed to list bitwarden items")
            || message.contains("object not found")
    }

    fn current_unix_secs() -> Option<u64> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|duration| duration.as_secs())
    }

    fn log_action_timing(action: &str, started_at: Instant, success: bool) {
        debug!(
            action,
            duration_ms = started_at.elapsed().as_millis(),
            success,
            "Bitwarden action finished"
        );
    }

    fn run_timed_command(cmd: Command, action: &str, exec_context: &str) -> Result<Output> {
        let started_at = Instant::now();
        match super::run_command_with_timeout(cmd, exec_context) {
            Ok(output) => {
                Self::log_action_timing(action, started_at, output.status.success());
                Ok(output)
            }
            Err(error) => {
                Self::log_action_timing(action, started_at, false);
                Err(error).context(exec_context.to_string())
            }
        }
    }

    pub fn folder_cache_path() -> Option<PathBuf> {
        FolderIdCacheStore::path()
    }

    pub fn sync_state_path() -> Option<PathBuf> {
        SyncStateStore::path()
    }

    pub fn clear_folder_cache() -> Result<bool> {
        *FOLDER_ID_CACHE.lock().unwrap() = None;

        let Some(path) = FolderIdCacheStore::path() else {
            return Ok(false);
        };

        if !path.exists() {
            return Ok(false);
        }

        std::fs::remove_file(&path).with_context(|| {
            format!(
                "Failed to remove Bitwarden folder cache at {}",
                path.display()
            )
        })?;
        Ok(true)
    }

    pub fn clear_sync_state() -> Result<bool> {
        let Some(path) = SyncStateStore::path() else {
            return Ok(false);
        };

        if !path.exists() {
            return Ok(false);
        }

        std::fs::remove_file(&path).with_context(|| {
            format!(
                "Failed to remove Bitwarden sync state at {}",
                path.display()
            )
        })?;
        Ok(true)
    }

    fn migration_metadata_fields(ctx: &StoreContext) -> Vec<serde_json::Value> {
        let mut fields = vec![
            serde_json::json!({
                "name": MIGRATED_FROM_FIELD_NAME,
                "value": ctx.migrated_from(),
                "type": 0
            }),
            serde_json::json!({
                "name": CREATED_WITH_FIELD_NAME,
                "value": ctx.created_with(),
                "type": 0
            }),
        ];
        if let Some(project) = ctx.project.as_deref() {
            fields.push(serde_json::json!({
                "name": PROJECT_FIELD_NAME,
                "value": project,
                "type": 0
            }));
        }
        if let Some(repository) = ctx
            .repository
            .as_deref()
            .and_then(crate::resolve::safe_repository_identifier)
        {
            fields.push(serde_json::json!({
                "name": REPOSITORY_FIELD_NAME,
                "value": repository,
                "type": 0
            }));
        }
        fields
    }

    fn upsert_custom_field(item: &mut serde_json::Value, name: &str, value: &str, field_type: u8) {
        let fields = item
            .as_object_mut()
            .and_then(|object| {
                object
                    .entry("fields")
                    .or_insert_with(|| serde_json::json!([]))
                    .as_array_mut()
            })
            .expect("Bitwarden item fields must be an array");

        if let Some(existing) = fields.iter_mut().find(|field| {
            field.get("name").and_then(|field_name| field_name.as_str()) == Some(name)
        }) {
            *existing = serde_json::json!({
                "name": name,
                "value": value,
                "type": field_type
            });
        } else {
            fields.push(serde_json::json!({
                "name": name,
                "value": value,
                "type": field_type
            }));
        }
    }

    /// Ensure the Bitwarden vault is unlocked and return the session key.
    ///
    /// Resolution order:
    /// 1. Return the cached session from a previous call.
    /// 2. Use the `BW_SESSION` environment variable if set.
    /// 3. Run `bw status` to inspect vault state:
    ///    - *unauthenticated* → fail fast, ask user to `bw login`.
    ///    - *locked*          → interactively prompt `bw unlock` and cache the key.
    ///    - *unlocked*        → proceed without a session key.
    #[cfg(test)]
    fn ensure_session() -> Result<String> {
        Self::ensure_session_with(None)
    }

    fn ensure_session_with(interaction: Option<&dyn ResolutionInteraction>) -> Result<String> {
        let mut guard = SESSION.lock().unwrap();
        if let Some(ref session) = *guard {
            trace!("Reusing cached Bitwarden session");
            return Ok(session.clone());
        }

        debug!("No cached Bitwarden session, resolving…");

        // 1. BW_SESSION already exported by the caller / shell
        if let Ok(session) = std::env::var("BW_SESSION") {
            if !session.is_empty() {
                info!("Using BW_SESSION from environment");
                *guard = Some(session.clone());
                drop(guard);
                Self::sync_vault_with(interaction);
                return Ok(session);
            }
            debug!("BW_SESSION is set but empty, falling back to bw status");
        }

        // 2. Ask bw for its current status
        debug!("Running: bw status");
        let status_json = {
            let mut cmd = Command::new("bw");
            cmd.arg("status");
            cmd.stdin(std::process::Stdio::null());
            let output = Self::run_timed_command(
                cmd,
                "bw status",
                "Failed to execute `bw` CLI. Is Bitwarden CLI installed?",
            )?;
            String::from_utf8(output.stdout).context("bw output was not valid UTF-8")?
        };

        let status: serde_json::Value = serde_json::from_str(status_json.trim())
            .context("Failed to parse `bw status` output")?;
        let vault_status = status
            .get("status")
            .and_then(|s| s.as_str())
            .unwrap_or("unknown");
        debug!(vault_status, "Bitwarden vault status");

        match vault_status {
            "unauthenticated" => {
                bail!("Not logged in to Bitwarden. Please log in first:\n\n  bw login\n");
            }
            "locked" => {
                let session = Self::prompt_unlock_with(interaction)?;
                *guard = Some(session.clone());
                drop(guard);
                Self::sync_vault_with(interaction);
                Ok(session)
            }
            "unlocked" => {
                debug!("Bitwarden vault is already unlocked");
                let session = String::new();
                *guard = Some(session.clone());
                drop(guard);
                Self::sync_vault_with(interaction);
                Ok(session)
            }
            other => {
                bail!("Unknown Bitwarden vault status: {other}");
            }
        }
    }

    /// Ensure Bitwarden is ready for an interactive CLI operation.
    pub fn ensure_unlocked_with(interaction: &dyn ResolutionInteraction) -> Result<()> {
        Self::ensure_session_with(Some(interaction)).map(|_| ())
    }

    /// Sync the Bitwarden vault to ensure the local cache is up to date.
    /// Logs a warning on failure but does not abort — a stale cache is
    /// better than blocking the entire workflow.
    #[cfg(test)]
    fn sync_vault() {
        Self::sync_vault_with(None);
    }

    fn sync_vault_with(interaction: Option<&dyn ResolutionInteraction>) {
        Self::sync_vault_with_mode(false, interaction);
    }

    fn force_sync_vault_with(interaction: Option<&dyn ResolutionInteraction>) {
        Self::sync_vault_with_mode(true, interaction);
    }

    fn sync_vault_with_mode(force: bool, interaction: Option<&dyn ResolutionInteraction>) {
        let sync_throttle_secs = Self::effective_sync_throttle_secs();
        if !force {
            match SyncStateStore::load() {
                Ok(state) => {
                    if let (Some(last_sync), Some(now)) =
                        (state.last_sync_unix_secs, Self::current_unix_secs())
                    {
                        let age_secs = now.saturating_sub(last_sync);
                        if age_secs < sync_throttle_secs {
                            debug!(
                                age_secs,
                                throttle_secs = sync_throttle_secs,
                                "Skipping Bitwarden sync because the last successful sync was recent"
                            );
                            return;
                        }
                    }
                }
                Err(error) => {
                    warn!("Failed to load Bitwarden sync state (continuing with sync): {error}");
                }
            }
        } else {
            debug!("Forcing Bitwarden sync after lookup failure");
        }

        debug!("Syncing Bitwarden vault");
        match Self::run_bw_with(&["sync"], interaction) {
            Ok(_) => {
                info!("Bitwarden vault synced");
                if let Some(now) = Self::current_unix_secs()
                    && let Err(error) = (SyncStateStore {
                        last_sync_unix_secs: Some(now),
                    })
                    .save()
                {
                    warn!("Failed to persist Bitwarden sync state (continuing): {error}");
                }
            }
            Err(e) => warn!("Bitwarden sync failed (continuing with local cache): {e}"),
        }
    }

    /// Create a pre-configured `bw` [`Command`] with the session key set.
    fn bw_command() -> Result<Command> {
        Self::bw_command_with(None)
    }

    fn bw_command_with(interaction: Option<&dyn ResolutionInteraction>) -> Result<Command> {
        let session = Self::ensure_session_with(interaction)?;
        let mut cmd = Command::new("bw");
        if !session.is_empty() {
            trace!("Injecting BW_SESSION into command environment");
            cmd.env("BW_SESSION", &session);
        }
        Ok(cmd)
    }

    /// Prompt the user for their master password and unlock the vault.
    ///
    /// Uses an application-provided password and passes it to `bw unlock` via
    /// `--passwordenv` so the child process never writes interactive escape codes.
    #[cfg(test)]
    fn prompt_unlock() -> Result<String> {
        Self::prompt_unlock_with(None)
    }

    fn prompt_unlock_with(interaction: Option<&dyn ResolutionInteraction>) -> Result<String> {
        info!("Bitwarden vault is locked, prompting for unlock");
        let password = {
            #[cfg(test)]
            if let Some(password) = TEST_PROMPT_UNLOCK_PASSWORD.with(|value| value.borrow().clone())
            {
                password
            } else {
                let interaction = interaction.ok_or_else(|| {
                    anyhow::anyhow!(
                        "Bitwarden vault is locked; set BW_SESSION or provide a CLI interaction"
                    )
                })?;
                interaction.prompt_bitwarden_password()?
            }
            #[cfg(not(test))]
            {
                let interaction = interaction.ok_or_else(|| {
                    anyhow::anyhow!(
                        "Bitwarden vault is locked; set BW_SESSION or provide a CLI interaction"
                    )
                })?;
                interaction.prompt_bitwarden_password()?
            }
        };

        debug!("Running: bw unlock --raw --passwordenv ...");
        let mut cmd = Command::new("bw");
        cmd.args(["unlock", "--raw", "--passwordenv", "BW_MASTER_PW"])
            .env("BW_MASTER_PW", &password)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let output = Self::run_timed_command(
            cmd,
            "bw unlock --raw --passwordenv",
            "Failed to run `bw unlock`",
        )?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            debug!(%stderr, "bw unlock failed");
            bail!("Failed to unlock Bitwarden vault: {stderr}");
        }

        let session = String::from_utf8(output.stdout)
            .context("BW_SESSION was not valid UTF-8")?
            .trim()
            .to_string();
        if session.is_empty() {
            bail!("Failed to obtain session key from `bw unlock`");
        }
        info!("Bitwarden vault unlocked successfully");
        Ok(session)
    }

    /// Invalidate the cached session so the next call to [`ensure_session`]
    /// re-checks the vault status and potentially re-prompts.
    fn invalidate_session() {
        let mut guard = SESSION.lock().unwrap();
        if guard.is_some() {
            debug!("Invalidating cached Bitwarden session");
            *guard = None;
        }
    }

    /// Returns `true` if the stderr output indicates a stale / invalid session.
    fn is_stale_session_error(stderr: &str) -> bool {
        let lower = stderr.to_lowercase();
        lower.contains("invalid master password")
            || lower.contains("session key is invalid")
            || lower.contains("not logged in")
    }

    /// Resolve a Bitwarden folder name to its UUID, using an in-process cache.
    #[cfg(test)]
    fn resolve_folder_id(folder_name: &str) -> Result<Option<String>> {
        Self::resolve_folder_id_with(folder_name, None)
    }

    fn resolve_folder_id_with(
        folder_name: &str,
        interaction: Option<&dyn ResolutionInteraction>,
    ) -> Result<Option<String>> {
        {
            let mut guard = FOLDER_ID_CACHE.lock().unwrap();
            if guard.is_none() {
                match FolderIdCacheStore::load() {
                    Ok(store) => {
                        let len = store.folder_ids.len();
                        if len > 0 {
                            debug!(entry_count = len, "Loaded persisted Bitwarden folder cache");
                        }
                        *guard = Some(store.folder_ids);
                    }
                    Err(error) => {
                        warn!(
                            "Failed to load Bitwarden folder cache (continuing without cache): {error}"
                        );
                        *guard = Some(HashMap::new());
                    }
                }
            }

            if let Some(cache) = guard.as_ref()
                && let Some(id) = cache.get(folder_name)
            {
                trace!(folder_name, folder_id = %id, "Folder ID cache hit");
                return Ok(Some(id.clone()));
            }
        }

        debug!(folder_name, "Looking up Bitwarden folder ID");
        let folders_json =
            Self::run_bw_with(&["list", "folders", "--search", folder_name], interaction)?;
        let folders: serde_json::Value = serde_json::from_str(&folders_json)?;
        if let Some(folder_arr) = folders.as_array() {
            // --search is a fuzzy/substring match; find the exact name match
            let exact = folder_arr
                .iter()
                .find(|f| f.get("name").and_then(|n| n.as_str()) == Some(folder_name));
            if let Some(folder) = exact
                && let Some(id) = folder.get("id").and_then(|i| i.as_str())
            {
                debug!(folder_name, folder_id = %id, "Resolved Bitwarden folder");

                let mut guard = FOLDER_ID_CACHE.lock().unwrap();
                let cache = guard.get_or_insert_with(HashMap::new);
                cache.insert(folder_name.to_string(), id.to_string());

                if let Err(error) = (FolderIdCacheStore {
                    folder_ids: cache.clone(),
                })
                .save()
                {
                    warn!("Failed to persist Bitwarden folder cache (continuing): {error}");
                }

                return Ok(Some(id.to_string()));
            }
        }
        warn!(folder_name, "Bitwarden folder not found");
        Ok(None)
    }

    /// Invalidate the folder ID cache (used in tests).
    #[cfg(all(test, unix))]
    fn invalidate_folder_cache() {
        *FOLDER_ID_CACHE.lock().unwrap() = None;
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_test_folder_cache_path(path: Option<PathBuf>) {
        TEST_FOLDER_CACHE_PATH.with(|value| {
            *value.borrow_mut() = path;
        });
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_test_sync_state_path(path: Option<PathBuf>) {
        TEST_SYNC_STATE_PATH.with(|value| {
            *value.borrow_mut() = path;
        });
    }

    #[cfg(all(test, unix))]
    pub(crate) fn set_test_sync_throttle_override(sync_throttle_secs: Option<u64>) {
        *SYNC_THROTTLE_OVERRIDE_SECS.lock().unwrap() = sync_throttle_secs;
    }

    #[cfg(all(test, unix))]
    pub(crate) fn set_test_prompt_unlock_password(password: Option<&str>) {
        TEST_PROMPT_UNLOCK_PASSWORD.with(|value| {
            *value.borrow_mut() = password.map(str::to_string);
        });
    }

    #[cfg(test)]
    fn run_bw(args: &[&str]) -> Result<String> {
        Self::run_bw_with(args, None)
    }

    fn run_bw_with(
        args: &[&str],
        interaction: Option<&dyn ResolutionInteraction>,
    ) -> Result<String> {
        let mut cmd = Self::bw_command_with(interaction)?;
        cmd.args(args);
        cmd.stdin(std::process::Stdio::null());
        let action = format!("bw {}", args.join(" "));
        debug!("Running: {}", action);
        let output = Self::run_timed_command(
            cmd,
            &action,
            "Failed to execute `bw` CLI. Is Bitwarden CLI installed?",
        )?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            debug!(args = args.join(" "), %stderr, "bw command failed");

            // Detect stale session → invalidate, re-auth, and retry once
            if Self::is_stale_session_error(&stderr) {
                warn!("Bitwarden session is stale, re-authenticating");
                Self::invalidate_session();
                let mut retry_cmd = Self::bw_command_with(interaction)?;
                retry_cmd.args(args);
                retry_cmd.stdin(std::process::Stdio::null());
                debug!("Retrying: {}", action);
                let retry_action = format!("{} (retry)", action);
                let retry_output = Self::run_timed_command(
                    retry_cmd,
                    &retry_action,
                    "Failed to execute `bw` CLI on retry",
                )?;
                if !retry_output.status.success() {
                    let retry_stderr = String::from_utf8_lossy(&retry_output.stderr);
                    bail!("bw command failed after re-auth: {retry_stderr}");
                }
                trace!(
                    args = args.join(" "),
                    "bw command succeeded (after re-auth)"
                );
                let stdout = String::from_utf8(retry_output.stdout)
                    .context("bw output was not valid UTF-8")?;
                return Ok(stdout.trim().to_string());
            }

            bail!("bw command failed: {stderr}");
        }
        trace!(args = args.join(" "), "bw command succeeded");
        let stdout = String::from_utf8(output.stdout).context("bw output was not valid UTF-8")?;
        Ok(stdout.trim().to_string())
    }

    /// Parse a bw:// reference: bw://[folder/]item/field
    fn parse_bw_reference(reference: &str) -> Option<(Option<&str>, &str, &str)> {
        let path = reference.strip_prefix("bw://")?;
        let parts: Vec<&str> = path.splitn(3, '/').collect();
        match parts.len() {
            2 => Some((None, parts[0], parts[1])),
            3 => Some((Some(parts[0]), parts[1], parts[2])),
            _ => None,
        }
    }

    /// Get a specific field from a Bitwarden item JSON.
    #[cfg(test)]
    fn extract_field_from_item(item_json: &str, field_name: &str) -> Result<String> {
        let item: serde_json::Value =
            serde_json::from_str(item_json).context("Failed to parse Bitwarden item JSON")?;
        Self::extract_field_from_value(&item, field_name)
    }

    /// Get a specific field from a parsed Bitwarden item.
    fn extract_field_from_value(item: &serde_json::Value, field_name: &str) -> Result<String> {
        // Check login fields first
        if field_name == "password"
            && let Some(password) = item
                .get("login")
                .and_then(|l| l.get("password"))
                .and_then(|p| p.as_str())
        {
            return Ok(password.to_string());
        }
        if field_name == "username"
            && let Some(username) = item
                .get("login")
                .and_then(|l| l.get("username"))
                .and_then(|u| u.as_str())
        {
            return Ok(username.to_string());
        }

        // Check custom fields
        if let Some(fields) = item.get("fields").and_then(|f| f.as_array()) {
            for f in fields {
                if f.get("name").and_then(|n| n.as_str()) == Some(field_name)
                    && let Some(val) = f.get("value").and_then(|v| v.as_str())
                {
                    return Ok(val.to_string());
                }
            }
        }

        // Check notes
        if field_name == "notes"
            && let Some(notes) = item.get("notes").and_then(|n| n.as_str())
        {
            return Ok(notes.to_string());
        }

        Err(SecretNotFound(format!("Field '{field_name}' not found in Bitwarden item")).into())
    }

    fn item_matches_custom_field(
        item: &serde_json::Value,
        field_name: &str,
        expected: &str,
    ) -> bool {
        item.get("fields")
            .and_then(|fields| fields.as_array())
            .is_some_and(|fields| {
                fields.iter().any(|field| {
                    let name = field.get("name").and_then(|value| value.as_str());
                    name.is_some_and(|name| name.eq_ignore_ascii_case(field_name))
                        && field
                            .get("value")
                            .and_then(|value| value.as_str())
                            .is_some_and(|value| {
                                if field_name.eq_ignore_ascii_case(REPOSITORY_FIELD_NAME) {
                                    crate::resolve::repository_identifiers_match(value, expected)
                                } else {
                                    value == expected
                                }
                            })
                })
            })
    }

    /// Resolve a key when multiple items share the same name, by narrowing
    /// candidates first by repository, then folder, then the "project" custom field.
    ///
    /// If more than one candidate remains after all filters, a warning is
    /// printed and an empty string is returned so the caller can proceed
    /// without blocking the entire env resolution.
    #[cfg(test)]
    fn disambiguate_items(
        key: &str,
        repository: Option<&str>,
        folder_id: Option<&str>,
        project: Option<&str>,
    ) -> Result<String> {
        let scope = BwScope {
            folder_id: folder_id.map(ToOwned::to_owned),
            ..BwScope::default()
        };
        Self::disambiguate_items_with(key, repository, &scope, project, None)
    }

    fn disambiguate_items_with(
        key: &str,
        repository: Option<&str>,
        scope: &BwScope,
        project: Option<&str>,
        interaction: Option<&dyn ResolutionInteraction>,
    ) -> Result<String> {
        let items = Self::list_items_with_scope(scope, Some(key), interaction)?;

        Self::disambiguate_items_from_list(
            key,
            &items,
            repository,
            scope.folder_id.as_deref(),
            project,
        )
    }

    #[cfg(test)]
    fn resolve_reference_folder_id(
        reference_folder: Option<&str>,
        configured_folder: Option<&str>,
    ) -> Result<Option<String>> {
        Self::resolve_reference_folder_id_with(reference_folder, configured_folder, None)
    }

    #[cfg(test)]
    fn resolve_reference_folder_id_with(
        reference_folder: Option<&str>,
        configured_folder: Option<&str>,
        interaction: Option<&dyn ResolutionInteraction>,
    ) -> Result<Option<String>> {
        let Some(folder) = reference_folder.or(configured_folder) else {
            return Ok(None);
        };
        Ok(Some(Self::resolve_required_folder_id_with(
            folder,
            interaction,
        )?))
    }

    fn resolve_required_folder_id_with(
        folder_name: &str,
        interaction: Option<&dyn ResolutionInteraction>,
    ) -> Result<String> {
        Self::resolve_folder_id_with(folder_name, interaction)?
            .ok_or_else(|| anyhow::anyhow!("Requested Bitwarden folder not found: {folder_name}"))
    }

    fn ensure_item_in_folder(
        item: &serde_json::Value,
        item_name: &str,
        folder_id: Option<&str>,
    ) -> Result<()> {
        if let Some(folder_id) = folder_id
            && item.get("folderId").and_then(|value| value.as_str()) != Some(folder_id)
        {
            bail!("Bitwarden item '{item_name}' is not in the requested folder");
        }
        Ok(())
    }

    fn get_item_with_scope(
        selector: &str,
        scope: &BwScope,
        interaction: Option<&dyn ResolutionInteraction>,
    ) -> Result<serde_json::Value> {
        let item_json = Self::run_bw_with(&["get", "item", selector], interaction)?;
        let item: serde_json::Value =
            serde_json::from_str(&item_json).context("Failed to parse Bitwarden item JSON")?;
        Self::ensure_item_in_scope(&item, selector, scope)?;
        Ok(item)
    }

    fn get_shared_item_with(
        selector: &str,
        repository: Option<&str>,
        scope: &BwScope,
        project: Option<&str>,
        interaction: Option<&dyn ResolutionInteraction>,
    ) -> Result<serde_json::Value> {
        let items = Self::list_items_with_scope(scope, None, interaction)?;
        let id_matches: Vec<&serde_json::Value> = items
            .iter()
            .filter(|item| item.get("id").and_then(|id| id.as_str()) == Some(selector))
            .collect();

        let (selected, expected_name) = if id_matches.len() == 1 {
            (id_matches[0].clone(), None)
        } else if !id_matches.is_empty() {
            bail!("Bitwarden item ID '{selector}' is ambiguous in the requested scope");
        } else {
            let exact_titles: Vec<serde_json::Value> = items
                .iter()
                .filter(|item| item.get("name").and_then(|name| name.as_str()) == Some(selector))
                .cloned()
                .collect();
            if exact_titles.is_empty() {
                bail!("No Bitwarden item found with exact title '{selector}'");
            }
            let selected = Self::select_item_from_list(
                selector,
                &exact_titles,
                repository,
                scope.folder_id.as_deref(),
                project,
            )?;
            (selected.clone(), Some(selector.to_string()))
        };

        let item_id = selected
            .get("id")
            .and_then(|id| id.as_str())
            .filter(|id| !id.is_empty())
            .ok_or_else(|| anyhow::anyhow!("Selected Bitwarden item has no ID"))?;
        let selected_name = selected
            .get("name")
            .and_then(|name| name.as_str())
            .ok_or_else(|| anyhow::anyhow!("Selected Bitwarden item has no title"))?
            .to_string();
        let item = Self::get_item_with_scope(item_id, scope, interaction)?;
        if item.get("id").and_then(|id| id.as_str()) != Some(item_id) {
            bail!("Bitwarden returned a different item ID than the verified selection");
        }
        if item.get("name").and_then(|name| name.as_str()) != Some(selected_name.as_str())
            || expected_name
                .as_deref()
                .is_some_and(|expected| expected != selected_name)
        {
            bail!("Bitwarden item title changed during lookup");
        }
        Ok(item)
    }

    fn select_item_from_list<'a>(
        key: &str,
        items: &'a [serde_json::Value],
        repository: Option<&str>,
        folder_id: Option<&str>,
        project: Option<&str>,
    ) -> Result<&'a serde_json::Value> {
        let repository = repository.and_then(crate::resolve::safe_repository_identifier);
        debug!(
            key,
            item_count = items.len(),
            "Search returned {} item(s)",
            items.len()
        );

        // Filter by exact name match (also accept legacy "export KEY" names)
        let mut matching: Vec<&serde_json::Value> = items
            .iter()
            .filter(|item| {
                let name = item.get("name").and_then(|n| n.as_str()).unwrap_or("");
                let name_matches = name == key || name == format!("export {key}");
                let folder_matches = folder_id.is_none_or(|folder| {
                    item.get("folderId").and_then(|value| value.as_str()) == Some(folder)
                });
                name_matches && folder_matches
            })
            .collect();

        if matching.is_empty() {
            if !items.is_empty() {
                let names: Vec<&str> = items
                    .iter()
                    .filter_map(|i| i.get("name").and_then(|n| n.as_str()))
                    .collect();
                debug!(key, ?names, "No exact match among search results");
            }
            return Err(
                SecretNotFound(format!("No Bitwarden items found with name '{key}'")).into(),
            );
        }

        if matching.len() == 1 {
            return Ok(matching[0]);
        }

        // Multiple matches — try narrowing by repository
        if let Some(repository) = repository.as_deref() {
            info!(
                "Found {} items named '{key}', narrowing by repository '{repository}'",
                matching.len()
            );
            let repository_filtered: Vec<&serde_json::Value> = matching
                .iter()
                .filter(|item| {
                    Self::item_matches_custom_field(item, REPOSITORY_FIELD_NAME, repository)
                })
                .copied()
                .collect();
            if !repository_filtered.is_empty() {
                matching = repository_filtered;
            }
            if matching.len() == 1 {
                debug!("Disambiguated Bitwarden item by repository field '{repository}'");
                return Ok(matching[0]);
            }
        }

        // Still ambiguous — try narrowing by project
        if let Some(proj) = project {
            info!(
                "Found {} items named '{key}', narrowing by project '{proj}'",
                matching.len()
            );
            let project_filtered: Vec<&serde_json::Value> = matching
                .iter()
                .filter(|item| Self::item_matches_custom_field(item, PROJECT_FIELD_NAME, proj))
                .copied()
                .collect();
            if !project_filtered.is_empty() {
                matching = project_filtered;
            }
            if matching.len() == 1 {
                debug!("Disambiguated Bitwarden item by project field '{proj}'");
                return Ok(matching[0]);
            }
        }

        warn!("Multiple Bitwarden items found for '{key}' — selection is ambiguous");
        bail!(
            "Multiple Bitwarden items found for '{key}'. Add a 'repository' or 'project' field, or configure defaults.bw.folder to disambiguate."
        )
    }

    fn resolve_reference_field_with(
        item_name: &str,
        field_name: &str,
        repository: Option<&str>,
        scope: &BwScope,
        project: Option<&str>,
        interaction: Option<&dyn ResolutionInteraction>,
    ) -> Result<String> {
        let item =
            Self::resolve_reference_item_with(item_name, repository, scope, project, interaction)?;

        Self::extract_field_from_value(&item, field_name)
    }

    fn resolve_reference_item_with(
        item_name: &str,
        repository: Option<&str>,
        scope: &BwScope,
        project: Option<&str>,
        interaction: Option<&dyn ResolutionInteraction>,
    ) -> Result<serde_json::Value> {
        let items = Self::list_items_with_scope(scope, Some(item_name), interaction)?;

        let item = Self::select_item_from_list(
            item_name,
            &items,
            repository,
            scope.folder_id.as_deref(),
            project,
        )?;

        let item_identifier = item
            .get("id")
            .and_then(|id| id.as_str())
            .filter(|id| !id.is_empty())
            .ok_or_else(|| anyhow::anyhow!("Selected Bitwarden item has no ID"))?
            .to_string();
        let selected_name = item
            .get("name")
            .and_then(|name| name.as_str())
            .ok_or_else(|| anyhow::anyhow!("Selected Bitwarden item has no title"))?
            .to_string();
        let item = Self::get_item_with_scope(&item_identifier, scope, interaction)?;
        if item.get("id").and_then(|id| id.as_str()) != Some(item_identifier.as_str())
            || item.get("name").and_then(|name| name.as_str()) != Some(selected_name.as_str())
        {
            bail!("Bitwarden item identity changed during lookup");
        }
        Ok(item)
    }

    /// Core disambiguation logic that works on a pre-fetched list of items.
    /// Used by both the single-key `disambiguate_items` and the batch resolver.
    fn disambiguate_items_from_list(
        key: &str,
        items: &[serde_json::Value],
        repository: Option<&str>,
        folder_id: Option<&str>,
        project: Option<&str>,
    ) -> Result<String> {
        let item = Self::select_item_from_list(key, items, repository, folder_id, project)?;

        Self::extract_field_from_value(item, "password")
    }

    /// Batch-resolve multiple Bitwarden entries with minimal CLI calls.
    ///
    /// - **Item mode** (when `effective_item()` returns `Some`): a single `bw get item`
    ///   call fetches the configured item, then all requested keys are extracted as
    ///   custom fields from the cached JSON.
    /// - **Item-per-key mode**: a single `bw list items` call fetches all items, then
    ///   each key is disambiguated in-process using repository, folder, and project metadata.
    /// - **bw:// references**: grouped by item name so each unique item is fetched once.
    ///
    /// Returns a map of key → resolved value. Keys that fail to resolve are omitted
    /// (the caller logs warnings per key).
    pub fn resolve_batch(
        keys: &[(&str, Option<&str>)],
        ctx: &ResolveContext,
    ) -> BTreeMap<String, Result<String>> {
        Self::configure_sync_throttle(ctx.config.effective_bw(ctx.dir).sync_throttle_secs);
        let started_at = Instant::now();
        let mut retried_after_sync = false;

        let mut results = Self::resolve_batch_once(keys, ctx);
        if results
            .values()
            .filter_map(|result| result.as_ref().err())
            .any(Self::should_retry_after_sync)
        {
            warn!(
                "Bitwarden batch resolve failed for at least one lookup, forcing sync and retrying once"
            );
            Self::force_sync_vault_with(ctx.interaction);
            results = Self::resolve_batch_once(keys, ctx);
            retried_after_sync = true;
        }

        let success_count = results.values().filter(|result| result.is_ok()).count();
        let failure_count = results.len().saturating_sub(success_count);
        debug!(
            duration_ms = started_at.elapsed().as_millis(),
            total_entries = keys.len(),
            success_count,
            failure_count,
            item_mode = ctx.config.effective_item(ctx.dir).is_some(),
            retried_after_sync,
            "Bitwarden batch resolve finished"
        );

        results
    }

    fn resolve_batch_once(
        keys: &[(&str, Option<&str>)],
        ctx: &ResolveContext,
    ) -> BTreeMap<String, Result<String>> {
        let bw_config = ctx.config.effective_bw(ctx.dir);
        let mut results: BTreeMap<String, Result<String>> = BTreeMap::new();

        // Separate bw:// references from key-based lookups
        let mut ref_entries: Vec<(&str, &str)> = Vec::new(); // (key, reference)
        let mut key_entries: Vec<&str> = Vec::new();

        for &(key, reference) in keys {
            if let Some(ref_str) = reference
                && ref_str.starts_with("bw://")
            {
                ref_entries.push((key, ref_str));
                continue;
            }
            key_entries.push(key);
        }

        // --- Handle bw:// references: group by item name, one fetch per unique item ---
        if !ref_entries.is_empty() {
            let mut reference_item_cache: HashMap<(BwScope, String), Result<serde_json::Value>> =
                HashMap::new();

            for (env_key, ref_str) in &ref_entries {
                if let Some((reference_folder, item_name, field_name)) =
                    Self::parse_bw_reference(ref_str)
                {
                    let scope =
                        Self::resolve_scope_with(bw_config, reference_folder, ctx.interaction);
                    results.insert(
                        env_key.to_string(),
                        match scope {
                            Ok(scope) => {
                                let cache_key = (scope.clone(), item_name.to_string());
                                let scope_for_lookup = scope.clone();
                                let cached_item =
                                    reference_item_cache.entry(cache_key).or_insert_with(|| {
                                        Self::resolve_reference_item_with(
                                            item_name,
                                            ctx.repository.as_deref(),
                                            &scope_for_lookup,
                                            ctx.project.as_deref(),
                                            ctx.interaction,
                                        )
                                    });

                                match cached_item.as_ref() {
                                    Ok(item) => Self::extract_field_from_value(item, field_name),
                                    Err(error) => Err(error_like(error, error.to_string())),
                                }
                            }
                            Err(error) => Err(error),
                        },
                    );
                } else {
                    results.insert(
                        env_key.to_string(),
                        Err(anyhow::anyhow!(
                            "Invalid bw:// reference format: {ref_str}. Expected bw://[folder/]item/field"
                        )),
                    );
                }
            }
        }

        // --- Handle key-based lookups ---
        if !key_entries.is_empty() {
            if let Some(item_name) = ctx.config.effective_item(ctx.dir) {
                // Item mode: single fetch, extract all keys as fields
                debug!(
                    "Batch resolving {} keys as fields on Bitwarden item '{item_name}'",
                    key_entries.len()
                );
                let scope = match Self::resolve_scope_with(bw_config, None, ctx.interaction) {
                    Ok(scope) => scope,
                    Err(error) => {
                        let message = error.to_string();
                        for key in &key_entries {
                            results.insert(key.to_string(), Err(anyhow::anyhow!(message.clone())));
                        }
                        return results;
                    }
                };
                match Self::get_shared_item_with(
                    item_name,
                    ctx.repository.as_deref(),
                    &scope,
                    ctx.project.as_deref(),
                    ctx.interaction,
                ) {
                    Ok(item) => {
                        for key in &key_entries {
                            results.insert(
                                key.to_string(),
                                Self::extract_field_from_value(&item, key),
                            );
                        }
                    }
                    Err(error) => {
                        for key in &key_entries {
                            results.insert(
                                key.to_string(),
                                Err(error_like(&error, error.to_string())),
                            );
                        }
                    }
                }
            } else {
                // Item-per-key mode: single list call, disambiguate in-process
                debug!(
                    "Batch resolving {} keys via Bitwarden item list",
                    key_entries.len()
                );
                let scope = match Self::resolve_scope_with(bw_config, None, ctx.interaction) {
                    Ok(scope) => scope,
                    Err(error) => {
                        let message = error.to_string();
                        for key in &key_entries {
                            results.insert(key.to_string(), Err(anyhow::anyhow!(message.clone())));
                        }
                        return results;
                    }
                };

                match Self::list_items_with_scope(&scope, None, ctx.interaction) {
                    Ok(all_items) => {
                        for key in &key_entries {
                            results.insert(
                                key.to_string(),
                                Self::disambiguate_items_from_list(
                                    key,
                                    &all_items,
                                    ctx.repository.as_deref(),
                                    scope.folder_id.as_deref(),
                                    ctx.project.as_deref(),
                                ),
                            );
                        }
                    }
                    Err(e) => {
                        for key in &key_entries {
                            results.insert(
                                key.to_string(),
                                Err(anyhow::anyhow!("Failed to list Bitwarden items: {e}")),
                            );
                        }
                    }
                }
            }
        }

        results
    }

    fn resolve_once(key: &str, reference: Option<&str>, ctx: &ResolveContext) -> Result<String> {
        debug!(key, reference, "Resolving Bitwarden secret");
        let bw_config = ctx.config.effective_bw(ctx.dir);

        // Handle bw:// references
        if let Some(ref_str) = reference
            && ref_str.starts_with("bw://")
        {
            if let Some((reference_folder, item, field)) = Self::parse_bw_reference(ref_str) {
                debug!("Resolving Bitwarden reference: {ref_str}");
                let scope = Self::resolve_scope_with(bw_config, reference_folder, ctx.interaction)?;
                return Self::resolve_reference_field_with(
                    item,
                    field,
                    ctx.repository.as_deref(),
                    &scope,
                    ctx.project.as_deref(),
                    ctx.interaction,
                );
            } else {
                bail!(
                    "Invalid bw:// reference format: {ref_str}. Expected bw://[folder/]item/field"
                );
            }
        }

        // Key-based lookup
        if let Some(item) = ctx.config.effective_item(ctx.dir) {
            // Look up key as a custom field on the configured item
            debug!("Resolving key '{key}' as field on Bitwarden item '{item}'");
            let scope = Self::resolve_scope_with(bw_config, None, ctx.interaction)?;
            let item_value = Self::get_shared_item_with(
                item,
                ctx.repository.as_deref(),
                &scope,
                ctx.project.as_deref(),
                ctx.interaction,
            )?;
            Self::extract_field_from_value(&item_value, key)
        } else {
            // Look up the key as a password item using list + exact-name filter
            // (`bw get password` and `bw get item` do substring matching, which
            // can return the wrong entry when item names are similar.)
            debug!("Resolving key '{key}' as Bitwarden item password");
            let scope = Self::resolve_scope_with(bw_config, None, ctx.interaction)?;
            Self::disambiguate_items_with(
                key,
                ctx.repository.as_deref(),
                &scope,
                ctx.project.as_deref(),
                ctx.interaction,
            )
        }
    }
}

impl Backend for BwBackend {
    fn resolve(&self, key: &str, reference: Option<&str>, ctx: &ResolveContext) -> Result<String> {
        Self::configure_sync_throttle(ctx.config.effective_bw(ctx.dir).sync_throttle_secs);

        match Self::resolve_once(key, reference, ctx) {
            Ok(value) => Ok(value),
            Err(error) if Self::should_retry_after_sync(&error) => {
                warn!(
                    key,
                    "Bitwarden lookup failed, forcing sync and retrying once"
                );
                Self::force_sync_vault_with(ctx.interaction);
                Self::resolve_once(key, reference, ctx)
            }
            Err(error) => Err(error),
        }
    }

    fn store(&self, key: &str, value: &str, ctx: &StoreContext) -> Result<()> {
        Self::configure_sync_throttle(ctx.config.effective_bw(ctx.dir).sync_throttle_secs);
        debug!(key, "Storing secret in Bitwarden");
        let bw_config = ctx.config.effective_bw(ctx.dir);
        let metadata_fields = Self::migration_metadata_fields(ctx);
        if ctx.config.effective_item(ctx.dir).is_some()
            && (key.eq_ignore_ascii_case("password") || key.eq_ignore_ascii_case("username"))
        {
            bail!(
                "Bitwarden custom field '{key}' conflicts with a built-in login field; use a different environment key"
            );
        }
        let scope = Self::resolve_scope_with(bw_config, None, None)?;

        if let Some(item_name) = ctx.config.effective_item(ctx.dir) {
            debug!("Storing key '{key}' as custom field on Bitwarden item '{item_name}'");
            let mut item = Self::get_shared_item_with(
                item_name,
                ctx.repository.as_deref(),
                &scope,
                ctx.project.as_deref(),
                None,
            )?;
            let item_id = item
                .get("id")
                .and_then(|id| id.as_str())
                .filter(|id| !id.is_empty())
                .ok_or_else(|| anyhow::anyhow!("Selected Bitwarden item has no ID"))?
                .to_string();
            Self::upsert_custom_field(&mut item, key, value, 1);
            for field in &metadata_fields {
                if let (Some(name), Some(field_value), Some(field_type)) = (
                    field.get("name").and_then(|field_name| field_name.as_str()),
                    field
                        .get("value")
                        .and_then(|field_value| field_value.as_str()),
                    field.get("type").and_then(|field_type| field_type.as_u64()),
                ) {
                    Self::upsert_custom_field(&mut item, name, field_value, field_type as u8);
                }
            }
            let encoded = serde_json::to_string(&item)?;
            let mut cmd = Self::bw_command()?;
            cmd.args(["edit", "item", &item_id]);
            cmd.stdin(std::process::Stdio::piped());
            cmd.stdout(std::process::Stdio::piped());
            cmd.stderr(std::process::Stdio::piped());
            let started_at = Instant::now();
            let mut child = cmd.spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                use std::io::Write;
                let encoded_b64 = base64_encode(encoded.as_bytes());
                stdin.write_all(encoded_b64.as_bytes())?;
            }
            let output = child.wait_with_output()?;
            Self::log_action_timing(
                &format!("bw edit item {item_id}"),
                started_at,
                output.status.success(),
            );
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                bail!("bw edit failed: {stderr}");
            }
            info!(
                key,
                item_name, "Updated custom field on existing Bitwarden item"
            );
            return Ok(());
        }

        // Create a new login item
        debug!("Creating new Bitwarden item for key '{key}'");
        if scope.organization_id.is_some() && scope.collection_id.is_none() {
            bail!(
                "Creating a Bitwarden item in an organization requires a configured collection ID"
            );
        }
        let mut item_template = serde_json::json!({
            "type": 1,
            "name": key,
            "login": {
                "password": value
            },
            "folderId": scope.folder_id,
            "fields": metadata_fields
        });
        if let (Some(organization_id), Some(collection_id)) = (
            scope.organization_id.as_deref(),
            scope.collection_id.as_deref(),
        ) {
            item_template["organizationId"] = serde_json::json!(organization_id);
            item_template["collectionIds"] = serde_json::json!([collection_id]);
        }
        let encoded = serde_json::to_string(&item_template)?;
        let encoded_b64 = base64_encode(encoded.as_bytes());

        let mut cmd = Self::bw_command()?;
        cmd.args(["create", "item"]);
        cmd.stdin(std::process::Stdio::piped());
        cmd.stdout(std::process::Stdio::piped());
        cmd.stderr(std::process::Stdio::piped());
        let started_at = Instant::now();
        let mut child = cmd.spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            stdin.write_all(encoded_b64.as_bytes())?;
        }
        let output = child.wait_with_output()?;
        Self::log_action_timing("bw create item", started_at, output.status.success());
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("bw create failed: {stderr}");
        }
        info!(key, "Created new Bitwarden item");
        Ok(())
    }

    fn has(&self, key: &str, ctx: &ResolveContext) -> Result<bool> {
        Self::configure_sync_throttle(ctx.config.effective_bw(ctx.dir).sync_throttle_secs);
        match self.resolve(key, None, ctx) {
            Ok(_) => Ok(true),
            Err(_) => Ok(false),
        }
    }

    fn reference_url(&self, key: &str, ctx: &StoreContext) -> Option<String> {
        let bw_config = ctx.config.effective_bw(ctx.dir);
        let (item_name, field_name) = if let Some(item) = ctx.config.effective_item(ctx.dir) {
            (item.to_string(), key.to_string())
        } else {
            (key.to_string(), "password".to_string())
        };
        if let Some(folder) = &bw_config.folder {
            Some(format!("bw://{folder}/{item_name}/{field_name}"))
        } else {
            Some(format!("bw://{item_name}/{field_name}"))
        }
    }

    fn name(&self) -> &str {
        "Bitwarden"
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::config::{BwConfig, Config, Defaults, LogConfig, UpdateConfig};
    use std::cell::Cell;
    use std::io::Write;
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    struct TestProgressReporter;

    impl super::super::ProgressReporter for TestProgressReporter {
        fn set_message(&mut self, _message: &str) {}

        fn finish(&mut self, _message: &str) {}
    }

    struct RecordingInteraction {
        prompt_count: Cell<usize>,
    }

    impl super::super::ResolutionInteraction for RecordingInteraction {
        fn prompt_bitwarden_password(&self) -> Result<String> {
            self.prompt_count.set(self.prompt_count.get() + 1);
            Ok("expected-password".to_string())
        }

        fn start_progress(
            &self,
            _initial_message: &str,
        ) -> Box<dyn super::super::ProgressReporter> {
            Box::new(TestProgressReporter)
        }
    }

    fn capture_debug_output(f: impl FnOnce()) -> String {
        struct BufWriter(Arc<Mutex<Vec<u8>>>);

        impl Write for BufWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        struct BufMakeWriter(Arc<Mutex<Vec<u8>>>);

        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for BufMakeWriter {
            type Writer = BufWriter;

            fn make_writer(&'a self) -> Self::Writer {
                BufWriter(self.0.clone())
            }
        }

        let buf = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(BufMakeWriter(buf.clone()))
            .with_max_level(tracing::Level::DEBUG)
            .without_time()
            .with_ansi(false)
            .finish();

        tracing::subscriber::with_default(subscriber, f);

        String::from_utf8(buf.lock().unwrap().clone()).unwrap()
    }

    #[test]
    fn test_parse_bw_reference_two_parts() {
        let result = BwBackend::parse_bw_reference("bw://item/field");
        assert_eq!(result, Some((None, "item", "field")));
    }

    #[test]
    fn test_parse_bw_reference_three_parts() {
        let result = BwBackend::parse_bw_reference("bw://folder/item/field");
        assert_eq!(result, Some((Some("folder"), "item", "field")));
    }

    #[test]
    fn test_parse_bw_reference_invalid_only_one_part() {
        let result = BwBackend::parse_bw_reference("bw://item");
        assert_eq!(result, None);
    }

    #[test]
    fn test_parse_bw_reference_no_prefix() {
        let result = BwBackend::parse_bw_reference("item/field");
        assert_eq!(result, None);
    }

    #[test]
    fn test_extract_field_from_value_password() {
        let item = serde_json::json!({
            "login": { "password": "secret123" }
        });
        let result = BwBackend::extract_field_from_value(&item, "password");
        assert_eq!(result.unwrap(), "secret123");
    }

    #[test]
    fn test_extract_field_from_value_username() {
        let item = serde_json::json!({
            "login": { "username": "user@example.com" }
        });
        let result = BwBackend::extract_field_from_value(&item, "username");
        assert_eq!(result.unwrap(), "user@example.com");
    }

    #[test]
    fn test_extract_field_from_value_custom_field() {
        let item = serde_json::json!({
            "fields": [
                { "name": "API_KEY", "value": "abc123", "type": 1 }
            ]
        });
        let result = BwBackend::extract_field_from_value(&item, "API_KEY");
        assert_eq!(result.unwrap(), "abc123");
    }

    #[test]
    fn test_extract_field_from_value_notes() {
        let item = serde_json::json!({
            "notes": "some secure notes"
        });
        let result = BwBackend::extract_field_from_value(&item, "notes");
        assert_eq!(result.unwrap(), "some secure notes");
    }

    #[test]
    fn test_extract_field_from_value_missing() {
        let item = serde_json::json!({});
        let result = BwBackend::extract_field_from_value(&item, "password");
        assert!(result.is_err());
    }

    #[test]
    fn test_extract_field_from_item_valid_json() {
        let item_json = r#"{"login": {"password": "mypass"}}"#;
        let result = BwBackend::extract_field_from_item(item_json, "password");
        assert_eq!(result.unwrap(), "mypass");
    }

    #[test]
    fn test_extract_field_from_item_invalid_json() {
        let result = BwBackend::extract_field_from_item("not valid json", "password");
        assert!(result.is_err());
    }

    #[test]
    fn test_base64_encode_known_value() {
        // "Man" encodes to "TWFu" in standard base64
        assert_eq!(base64_encode(b"Man"), "TWFu");
    }

    #[test]
    fn test_base64_encode_empty() {
        assert_eq!(base64_encode(b""), "");
    }

    #[test]
    fn test_base64_encode_single_byte() {
        // "M" encodes to "TQ==" in standard base64
        assert_eq!(base64_encode(b"M"), "TQ==");
    }

    #[test]
    fn test_upsert_custom_field_adds_new_field() {
        let mut item = serde_json::json!({ "fields": [] });
        BwBackend::upsert_custom_field(&mut item, "api_key", "value123", 0);
        let fields = item.get("fields").and_then(|v| v.as_array()).unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(
            fields[0].get("name").and_then(|v| v.as_str()),
            Some("api_key")
        );
        assert_eq!(
            fields[0].get("value").and_then(|v| v.as_str()),
            Some("value123")
        );
    }

    #[test]
    fn test_upsert_custom_field_creates_fields_array_when_absent() {
        let mut item = serde_json::json!({});
        BwBackend::upsert_custom_field(&mut item, "key", "val", 0);
        let fields = item.get("fields").and_then(|v| v.as_array()).unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].get("name").and_then(|v| v.as_str()), Some("key"));
    }

    fn test_store_context() -> StoreContext<'static> {
        let config = Box::leak(Box::new(Config {
            defaults: Defaults::default(),
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![],
        }));

        StoreContext {
            dir: Path::new("/tmp/example/service"),
            config,
            project: Some("example".to_string()),
            repository: Some("git@github.com:example/example.git".to_string()),
        }
    }

    // ------- Mock-bw infrastructure -------

    fn with_mock_bw<F: FnOnce()>(script: &str, f: F) {
        let _guard = super::super::MOCK_PATH_MUTEX
            .lock()
            .unwrap_or_else(|p| p.into_inner());

        // Reset the cached session and folder IDs so each test starts fresh
        *super::SESSION.lock().unwrap() = None;
        BwBackend::invalidate_folder_cache();
        BwBackend::set_test_folder_cache_path(None);
        BwBackend::set_test_sync_state_path(None);
        BwBackend::set_test_sync_throttle_override(None);
        BwBackend::set_test_prompt_unlock_password(None);

        let dir = tempfile::TempDir::new().unwrap();
        let script_path = dir.path().join("bw");
        std::fs::write(&script_path, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&script_path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&script_path, perms).unwrap();
        }
        let old_path = std::env::var_os("PATH").unwrap_or_default();
        let new_path = std::env::join_paths(
            std::iter::once(dir.path().to_path_buf()).chain(std::env::split_paths(&old_path)),
        )
        .unwrap();
        let old_session = std::env::var_os("BW_SESSION");
        // SAFETY: guarded by MOCK_PATH_MUTEX, single-threaded access to env here
        unsafe {
            std::env::set_var("PATH", &new_path);
            std::env::set_var("BW_SESSION", "mock-session");
        }
        f();
        unsafe {
            std::env::set_var("PATH", &old_path);
            match old_session {
                Some(val) => std::env::set_var("BW_SESSION", val),
                None => std::env::remove_var("BW_SESSION"),
            }
        }
        // Reset session and folder cache after test too
        *super::SESSION.lock().unwrap() = None;
        BwBackend::invalidate_folder_cache();
        BwBackend::set_test_folder_cache_path(None);
        BwBackend::set_test_sync_state_path(None);
        BwBackend::set_test_sync_throttle_override(None);
        BwBackend::set_test_prompt_unlock_password(None);
    }

    #[test]
    fn with_mock_bw_executes_callback() {
        let called = Cell::new(false);
        with_mock_bw("#!/bin/sh\nexit 0\n", || {
            called.set(true);
        });
        assert!(called.get(), "expected callback to be executed");
    }

    #[test]
    fn configure_sync_throttle_updates_effective_value() {
        BwBackend::set_test_sync_throttle_override(None);
        assert_eq!(
            BwBackend::effective_sync_throttle_secs(),
            DEFAULT_SYNC_THROTTLE_SECS
        );

        BwBackend::configure_sync_throttle(7200);
        assert_eq!(BwBackend::effective_sync_throttle_secs(), 7200);

        BwBackend::configure_sync_throttle(30);
        assert_eq!(
            BwBackend::effective_sync_throttle_secs(),
            MIN_SYNC_THROTTLE_SECS
        );

        BwBackend::set_test_sync_throttle_override(None);
    }

    #[test]
    fn set_test_sync_throttle_override_updates_effective_value() {
        BwBackend::set_test_sync_throttle_override(None);
        assert_eq!(
            BwBackend::effective_sync_throttle_secs(),
            DEFAULT_SYNC_THROTTLE_SECS
        );

        BwBackend::set_test_sync_throttle_override(Some(7200));
        assert_eq!(BwBackend::effective_sync_throttle_secs(), 7200);

        BwBackend::set_test_sync_throttle_override(Some(30));
        assert_eq!(
            BwBackend::effective_sync_throttle_secs(),
            MIN_SYNC_THROTTLE_SECS
        );

        BwBackend::set_test_sync_throttle_override(None);
        assert_eq!(
            BwBackend::effective_sync_throttle_secs(),
            DEFAULT_SYNC_THROTTLE_SECS
        );
    }

    #[test]
    fn should_retry_after_sync_matches_expected_patterns() {
        for message in [
            "No Bitwarden items found with name 'KEY'",
            "Field 'token' not found in Bitwarden item",
            "Failed to fetch Bitwarden item 'my-item'",
            "Failed to list Bitwarden items: boom",
            "Object not found",
        ] {
            let error = anyhow::anyhow!(message);
            assert!(
                BwBackend::should_retry_after_sync(&error),
                "expected retryable error: {message}"
            );
        }

        let error = anyhow::anyhow!("permission denied");
        assert!(!BwBackend::should_retry_after_sync(&error));
    }

    #[test]
    fn should_retry_after_sync_requires_both_field_markers() {
        for message in [
            "Field 'token' exists but retrieval timed out",
            "Credential not found in Bitwarden item metadata",
        ] {
            let error = anyhow::anyhow!(message);
            assert!(
                !BwBackend::should_retry_after_sync(&error),
                "expected non-retryable error: {message}"
            );
        }
    }

    #[test]
    fn log_action_timing_emits_debug_log() {
        let output = capture_debug_output(|| {
            BwBackend::log_action_timing("bw status", Instant::now(), true);
        });

        assert!(output.contains("Bitwarden action finished"));
        assert!(output.contains("bw status"));
        assert!(output.contains("success=true"));
        assert!(output.contains("duration_ms="));
    }

    #[test]
    fn current_unix_secs_is_close_to_system_time() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let observed = BwBackend::current_unix_secs().expect("expected unix timestamp");
        assert!(observed <= now.saturating_add(2));
        assert!(observed.saturating_add(2) >= now);
    }

    #[test]
    fn test_paths_use_test_overrides() {
        let state_dir = tempfile::TempDir::new().unwrap();
        let folder_path = state_dir.path().join("folder-cache.json");
        let sync_path = state_dir.path().join("sync-state.json");

        BwBackend::set_test_folder_cache_path(Some(folder_path.clone()));
        BwBackend::set_test_sync_state_path(Some(sync_path.clone()));

        assert_eq!(
            BwBackend::folder_cache_path().as_deref(),
            Some(folder_path.as_path())
        );
        assert_eq!(
            BwBackend::sync_state_path().as_deref(),
            Some(sync_path.as_path())
        );

        BwBackend::set_test_folder_cache_path(None);
        BwBackend::set_test_sync_state_path(None);
    }

    #[test]
    fn sync_state_store_save_persists_contents() {
        let state_dir = tempfile::TempDir::new().unwrap();
        let sync_path = state_dir.path().join("pw-env").join(SYNC_STATE_FILE_NAME);
        BwBackend::set_test_sync_state_path(Some(sync_path.clone()));

        SyncStateStore {
            last_sync_unix_secs: Some(12345),
        }
        .save()
        .unwrap();

        let persisted: SyncStateStore =
            serde_json::from_str(&std::fs::read_to_string(&sync_path).unwrap()).unwrap();
        assert_eq!(persisted.last_sync_unix_secs, Some(12345));

        BwBackend::set_test_sync_state_path(None);
    }

    #[test]
    fn is_stale_session_error_detects_expected_messages() {
        assert!(BwBackend::is_stale_session_error("Invalid master password"));
        assert!(BwBackend::is_stale_session_error("Session key is invalid"));
        assert!(BwBackend::is_stale_session_error("Not logged in"));
        assert!(!BwBackend::is_stale_session_error("network timeout"));
    }

    #[test]
    fn invalidate_session_clears_cached_value() {
        // Other tests set the shared session while they hold the mock's lock.
        with_mock_bw("#!/bin/sh\nexit 1\n", || {
            *super::SESSION.lock().unwrap() = Some("session-token".to_string());
            BwBackend::invalidate_session();
            assert!(super::SESSION.lock().unwrap().is_none());
        });
    }

    #[test]
    fn ensure_session_uses_bw_session_from_environment() {
        let state_dir = tempfile::TempDir::new().unwrap();
        let call_log = state_dir.path().join("bw-calls.log");
        let sync_state_path = state_dir.path().join("pw-env").join(SYNC_STATE_FILE_NAME);
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nexit 0\n",
            call_log.display()
        );

        with_mock_bw(&script, || {
            *super::SESSION.lock().unwrap() = None;
            BwBackend::set_test_sync_state_path(Some(sync_state_path.clone()));
            // SAFETY: guarded by MOCK_PATH_MUTEX in with_mock_bw
            unsafe {
                std::env::set_var("BW_SESSION", "session-from-env");
            }

            let session = BwBackend::ensure_session().unwrap();
            assert_eq!(session, "session-from-env");

            // A sync should still be triggered when using an env-provided session.
            let log = std::fs::read_to_string(&call_log).unwrap();
            assert!(log.lines().any(|line| line == "sync"));
        });
    }

    #[test]
    fn ensure_unlocked_with_uses_application_interaction() {
        let interaction = RecordingInteraction {
            prompt_count: Cell::new(0),
        };
        let script = r#"#!/bin/sh
if [ "$1" = "status" ]; then
    echo '{"status":"locked"}'
    exit 0
fi
if [ "$1" = "unlock" ]; then
    if [ "$BW_MASTER_PW" != "expected-password" ]; then
        exit 1
    fi
    echo 'new-session'
    exit 0
fi
if [ "$1" = "sync" ]; then
    exit 0
fi
exit 1
"#;

        with_mock_bw(script, || {
            // SAFETY: with_mock_bw serializes environment changes.
            unsafe { std::env::remove_var("BW_SESSION") };
            BwBackend::ensure_unlocked_with(&interaction)
                .expect("application interaction should unlock Bitwarden");
        });

        assert_eq!(interaction.prompt_count.get(), 1);
    }

    #[test]
    fn run_bw_does_not_inject_empty_bw_session_env() {
        let script = "#!/bin/sh\nif [ \"$1\" = \"status\" ]; then\n  echo '{\"status\":\"unlocked\"}'\n  exit 0\nfi\nif printenv BW_SESSION >/dev/null 2>&1; then\n  echo 'BW_SESSION should not be present for unlocked status' >&2\n  exit 1\nfi\necho 'ok'\n";

        with_mock_bw(script, || {
            *super::SESSION.lock().unwrap() = None;
            // SAFETY: guarded by MOCK_PATH_MUTEX in with_mock_bw
            unsafe {
                std::env::remove_var("BW_SESSION");
            }

            let output = BwBackend::run_bw(&["list", "items"]).unwrap();
            assert_eq!(output, "ok");
        });
    }

    fn make_resolve_context<'a>(
        config: &'a Config,
        dir: &'a Path,
    ) -> super::super::ResolveContext<'a> {
        super::super::ResolveContext {
            dir,
            config,
            project: Some("test-project".to_string()),
            repository: Some("git@github.com:example/test-repo.git".to_string()),
            interaction: None,
        }
    }

    #[test]
    fn run_bw_returns_stdout_on_success() {
        with_mock_bw("#!/bin/sh\necho 'hello-value'\n", || {
            let result = BwBackend::run_bw(&["any", "arg"]);
            assert_eq!(result.unwrap(), "hello-value");
        });
    }

    #[test]
    fn run_bw_returns_err_on_non_zero_exit() {
        with_mock_bw("#!/bin/sh\necho 'error output' >&2\nexit 1\n", || {
            let result = BwBackend::run_bw(&["any", "arg"]);
            assert!(result.is_err());
        });
    }

    #[test]
    fn run_bw_retries_once_on_stale_session_and_returns_retry_output() {
        let state_dir = tempfile::TempDir::new().unwrap();
        let marker = state_dir.path().join("retry-marker");
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"status\" ]; then\n  echo '{{\"status\":\"unlocked\"}}'\n  exit 0\nfi\nif [ ! -f '{}' ]; then\n  touch '{}'\n  echo 'Session key is invalid' >&2\n  exit 1\nfi\necho 'retry-ok'\n",
            marker.display(),
            marker.display()
        );

        with_mock_bw(&script, || {
            let result = BwBackend::run_bw(&["list", "items"]);
            assert_eq!(result.unwrap(), "retry-ok");
        });
    }

    #[test]
    fn prompt_unlock_runs_bw_unlock_and_returns_session() {
        let state_dir = tempfile::TempDir::new().unwrap();
        let args_log = state_dir.path().join("bw-args.log");
        let password_log = state_dir.path().join("bw-password.log");
        let script = format!(
            "#!/bin/sh\necho \"$@\" > '{}'\nprintf '%s' \"$BW_MASTER_PW\" > '{}'\necho 'session-from-bw'\n",
            args_log.display(),
            password_log.display()
        );

        with_mock_bw(&script, || {
            BwBackend::set_test_prompt_unlock_password(Some("correct horse battery staple"));

            let session = BwBackend::prompt_unlock().unwrap();

            assert_eq!(session, "session-from-bw");
            assert_eq!(
                std::fs::read_to_string(&args_log).unwrap().trim(),
                "unlock --raw --passwordenv BW_MASTER_PW"
            );
            assert_eq!(
                std::fs::read_to_string(&password_log).unwrap(),
                "correct horse battery staple"
            );
        });
    }

    #[test]
    fn sync_vault_runs_sync_when_state_is_stale() {
        let state_dir = tempfile::TempDir::new().unwrap();
        let sync_state_path = state_dir.path().join("pw-env").join(SYNC_STATE_FILE_NAME);
        std::fs::create_dir_all(sync_state_path.parent().unwrap()).unwrap();
        let now = BwBackend::current_unix_secs().unwrap();
        std::fs::write(
            &sync_state_path,
            format!("{{\"last_sync_unix_secs\":{}}}", now.saturating_sub(7200)),
        )
        .unwrap();

        let call_log = state_dir.path().join("bw-sync-calls.log");
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nexit 0\n",
            call_log.display()
        );

        with_mock_bw(&script, || {
            BwBackend::set_test_sync_state_path(Some(sync_state_path.clone()));
            BwBackend::set_test_sync_throttle_override(Some(MIN_SYNC_THROTTLE_SECS));
            BwBackend::sync_vault();

            let log = std::fs::read_to_string(&call_log).unwrap();
            assert!(
                log.lines().any(|line| line == "sync"),
                "expected a sync call when state is stale"
            );
        });
    }

    #[test]
    fn sync_vault_runs_sync_when_age_equals_throttle() {
        let state_dir = tempfile::TempDir::new().unwrap();
        let sync_state_path = state_dir.path().join("pw-env").join(SYNC_STATE_FILE_NAME);
        std::fs::create_dir_all(sync_state_path.parent().unwrap()).unwrap();
        let now = BwBackend::current_unix_secs().unwrap();
        std::fs::write(
            &sync_state_path,
            format!(
                "{{\"last_sync_unix_secs\":{}}}",
                now.saturating_sub(MIN_SYNC_THROTTLE_SECS)
            ),
        )
        .unwrap();

        let call_log = state_dir.path().join("bw-sync-calls.log");
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nexit 0\n",
            call_log.display()
        );

        with_mock_bw(&script, || {
            BwBackend::set_test_sync_state_path(Some(sync_state_path.clone()));
            BwBackend::set_test_sync_throttle_override(Some(MIN_SYNC_THROTTLE_SECS));
            BwBackend::sync_vault();

            let log = std::fs::read_to_string(&call_log).unwrap();
            assert!(
                log.lines().any(|line| line == "sync"),
                "expected a sync call when age equals throttle"
            );
        });
    }

    #[test]
    fn resolve_reference_folder_id_prefers_reference_folder() {
        let script = "#!/bin/sh\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"folders\" ] && [ \"$4\" = \"ref-folder\" ]; then\n  echo '[{\"name\":\"ref-folder\",\"id\":\"folder-ref\"}]'\n  exit 0\nfi\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"folders\" ] && [ \"$4\" = \"cfg-folder\" ]; then\n  echo '[{\"name\":\"cfg-folder\",\"id\":\"folder-cfg\"}]'\n  exit 0\nfi\nexit 1\n";

        with_mock_bw(script, || {
            let result =
                BwBackend::resolve_reference_folder_id(Some("ref-folder"), Some("cfg-folder"))
                    .unwrap();
            assert_eq!(result.as_deref(), Some("folder-ref"));

            let configured_only =
                BwBackend::resolve_reference_folder_id(None, Some("cfg-folder")).unwrap();
            assert_eq!(configured_only.as_deref(), Some("folder-cfg"));

            let none = BwBackend::resolve_reference_folder_id(None, None).unwrap();
            assert!(none.is_none());
        });
    }

    #[test]
    fn resolve_reference_folder_id_rejects_missing_requested_folder() {
        with_mock_bw("#!/bin/sh\necho '[]'\n", || {
            let error = BwBackend::resolve_reference_folder_id(Some("Missing"), None)
                .expect_err("a missing requested folder must fail");
            assert_eq!(
                error.to_string(),
                "Requested Bitwarden folder not found: Missing"
            );
        });
    }

    #[test]
    fn validate_scope_settings_requires_organization_for_collection_and_separates_folders() {
        let collection_without_org = BwConfig {
            collection: Some("collection-1".to_string()),
            ..BwConfig::default()
        };
        assert!(
            BwBackend::validate_scope_settings(&collection_without_org, None)
                .unwrap_err()
                .to_string()
                .contains("requires an organization ID")
        );

        let mixed_personal_and_org = BwConfig {
            folder: Some("Personal".to_string()),
            organization: Some("organization-1".to_string()),
            ..BwConfig::default()
        };
        assert!(
            BwBackend::validate_scope_settings(&mixed_personal_and_org, None)
                .unwrap_err()
                .to_string()
                .contains("cannot be combined")
        );
    }

    #[test]
    fn ensure_collection_in_organization_requires_exact_owner_id() {
        for collections in [
            r#"[{"id":"collection-1"}]"#,
            r#"[{"id":"collection-1","organizationId":"organization-2"}]"#,
        ] {
            let script = format!("#!/bin/sh\necho '{}'\n", collections);
            with_mock_bw(&script, || {
                let error = BwBackend::ensure_collection_in_organization_with(
                    "organization-1",
                    "collection-1",
                    None,
                )
                .expect_err("collection must report the requested organization ID");
                assert!(error.to_string().contains("not available"));
            });
        }
    }

    #[test]
    fn list_items_with_scope_filters_by_organization_and_collection() {
        let state_dir = tempfile::tempdir().unwrap();
        let call_log = state_dir.path().join("bw-calls.log");
        let items = r#"[
            {"id":"right","organizationId":"org-1","collectionIds":["coll-1"]},
            {"id":"wrong-org","organizationId":"org-2","collectionIds":["coll-1"]},
            {"id":"wrong-coll","organizationId":"org-1","collectionIds":["coll-2"]},
            {"id":"personal","organizationId":null,"collectionIds":[]}
        ]"#;
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\necho '{}'\n",
            call_log.display(),
            items.replace('\n', "")
        );

        with_mock_bw(&script, || {
            let scope = BwScope {
                organization_id: Some("org-1".to_string()),
                collection_id: Some("coll-1".to_string()),
                ..BwScope::default()
            };
            let result = BwBackend::list_items_with_scope(&scope, None, None).unwrap();
            assert_eq!(result.len(), 1);
            assert_eq!(
                result[0].get("id").and_then(|id| id.as_str()),
                Some("right")
            );
            let calls = std::fs::read_to_string(call_log).unwrap();
            assert!(
                calls
                    .lines()
                    .any(|line| line == "list items --collectionid coll-1")
            );
        });
    }

    #[test]
    fn ensure_item_in_scope_requires_matching_folder() {
        let scope = BwScope {
            folder_id: Some("folder-1".to_string()),
            ..BwScope::default()
        };

        for item in [
            serde_json::json!({"folderId": "folder-2"}),
            serde_json::json!({"folderId": null}),
        ] {
            let error = BwBackend::ensure_item_in_scope(&item, "shared", &scope)
                .expect_err("an item outside the requested folder must be rejected");
            assert_eq!(
                error.to_string(),
                "Bitwarden item 'shared' is not in the requested folder"
            );
        }

        BwBackend::ensure_item_in_scope(
            &serde_json::json!({"folderId": "folder-1"}),
            "shared",
            &scope,
        )
        .expect("an item in the requested folder must be accepted");
    }

    #[test]
    fn ensure_item_in_scope_requires_matching_organization_and_collection() {
        let scope = BwScope {
            organization_id: Some("org-1".to_string()),
            collection_id: Some("coll-1".to_string()),
            ..BwScope::default()
        };

        for item in [
            serde_json::json!({"organizationId":"org-2","collectionIds":["coll-1"]}),
            serde_json::json!({"collectionIds":["coll-1"]}),
        ] {
            let error = BwBackend::ensure_item_in_scope(&item, "shared", &scope)
                .expect_err("item with a missing or different organization must be rejected");
            assert!(error.to_string().contains("requested organization"));
        }

        for item in [
            serde_json::json!({"organizationId":"org-1","collectionIds":["coll-2"]}),
            serde_json::json!({"organizationId":"org-1"}),
        ] {
            let error = BwBackend::ensure_item_in_scope(&item, "shared", &scope)
                .expect_err("item outside or missing the requested collection must be rejected");
            assert!(error.to_string().contains("requested collection"));
        }

        let scoped_item = serde_json::json!({
            "organizationId":"org-1",
            "collectionIds":["coll-1"]
        });
        BwBackend::ensure_item_in_scope(&scoped_item, "shared", &scope)
            .expect("matching owner and collection should be accepted");
    }

    #[test]
    fn get_shared_item_rejects_ambiguous_ids_and_changed_identities() {
        let duplicate_ids = serde_json::json!([
            {"id":"duplicate-id","name":"first"},
            {"id":"duplicate-id","name":"second"}
        ]);
        let duplicate_script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"items\" ]; then echo '{}'; exit 0; fi\necho unexpected >&2\nexit 1\n",
            duplicate_ids
        );
        with_mock_bw(&duplicate_script, || {
            let error = BwBackend::get_shared_item_with(
                "duplicate-id",
                None,
                &BwScope::default(),
                None,
                None,
            )
            .expect_err("duplicate IDs must be reported as ambiguous");
            assert!(
                error
                    .to_string()
                    .contains("ambiguous in the requested scope")
            );
        });

        let selected_items = serde_json::json!([
            {"id":"verified-id","name":"shared-item"}
        ]);
        let changed_item = serde_json::json!({"id":"changed-id","name":"shared-item"});
        let changed_script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"items\" ]; then echo '{}'; exit 0; fi\nif [ \"$1\" = \"get\" ] && [ \"$2\" = \"item\" ]; then echo '{}'; exit 0; fi\necho unexpected >&2\nexit 1\n",
            selected_items, changed_item
        );
        with_mock_bw(&changed_script, || {
            let error = BwBackend::get_shared_item_with(
                "verified-id",
                None,
                &BwScope::default(),
                None,
                None,
            )
            .expect_err("a changed item ID must be rejected even when its title matches");
            assert!(error.to_string().contains("different item ID"));
        });

        let renamed_item = serde_json::json!({"id":"verified-id","name":"renamed-item"});
        let renamed_script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"items\" ]; then echo '{}'; exit 0; fi\nif [ \"$1\" = \"get\" ] && [ \"$2\" = \"item\" ]; then echo '{}'; exit 0; fi\necho unexpected >&2\nexit 1\n",
            selected_items, renamed_item
        );
        with_mock_bw(&renamed_script, || {
            let error = BwBackend::get_shared_item_with(
                "shared-item",
                None,
                &BwScope::default(),
                None,
                None,
            )
            .expect_err("an item renamed during a title-based lookup must be rejected");
            assert!(error.to_string().contains("title changed during lookup"));
        });

        let single_item_script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"items\" ]; then echo '{}'; exit 0; fi\nif [ \"$1\" = \"get\" ] && [ \"$2\" = \"item\" ]; then echo '{}'; exit 0; fi\necho unexpected >&2\nexit 1\n",
            selected_items,
            serde_json::json!({"id":"verified-id","name":"shared-item"})
        );
        with_mock_bw(&single_item_script, || {
            let item = BwBackend::get_shared_item_with(
                "verified-id",
                None,
                &BwScope::default(),
                None,
                None,
            )
            .expect("a single verified ID match should be selected");
            assert_eq!(
                item.get("id").and_then(|id| id.as_str()),
                Some("verified-id")
            );
        });
    }

    #[test]
    fn resolve_reference_item_rejects_an_id_change_even_when_title_matches() {
        let listed_item = serde_json::json!([
            {"id":"listed-id","name":"shared-item","fields":[]}
        ]);
        let returned_item = serde_json::json!({
            "id":"returned-id",
            "name":"shared-item",
            "fields":[]
        });
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"items\" ]; then echo '{}'; exit 0; fi\nif [ \"$1\" = \"get\" ] && [ \"$2\" = \"item\" ]; then echo '{}'; exit 0; fi\necho unexpected >&2\nexit 1\n",
            listed_item, returned_item
        );
        with_mock_bw(&script, || {
            let error = BwBackend::resolve_reference_item_with(
                "shared-item",
                None,
                &BwScope::default(),
                None,
                None,
            )
            .expect_err("the fetched item ID must match the verified list result");
            assert!(error.to_string().contains("identity changed during lookup"));
        });
    }

    #[test]
    fn organization_item_creation_requires_and_uses_valid_collection() {
        let state_dir = tempfile::tempdir().unwrap();
        let call_log = state_dir.path().join("bw-calls.log");
        let payload_path = state_dir.path().join("create-payload.b64");
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"org-collections\" ]; then echo '[{{\"id\":\"coll-1\",\"organizationId\":\"org-1\"}}]'; exit 0; fi\nif [ \"$1\" = \"create\" ] && [ \"$2\" = \"item\" ]; then cat > '{}'; echo created; exit 0; fi\nexit 1\n",
            call_log.display(),
            payload_path.display()
        );
        with_mock_bw(&script, || {
            BwBackend::set_test_sync_state_path(Some(state_dir.path().join("sync.json")));
            SyncStateStore {
                last_sync_unix_secs: BwBackend::current_unix_secs(),
            }
            .save()
            .unwrap();
            let config = Config {
                defaults: Defaults {
                    backend: "bw".to_string(),
                    bw: BwConfig {
                        organization: Some("org-1".to_string()),
                        collection: Some("coll-1".to_string()),
                        ..BwConfig::default()
                    },
                    ..Defaults::default()
                },
                ..Config::default()
            };
            let ctx = StoreContext {
                dir: Path::new("/tmp/project"),
                config: &config,
                project: None,
                repository: None,
            };

            BwBackend.store("NEW_KEY", "new-secret", &ctx).unwrap();

            let expected = serde_json::json!({
                "type": 1,
                "name": "NEW_KEY",
                "login": {"password": "new-secret"},
                "folderId": null,
                "organizationId": "org-1",
                "collectionIds": ["coll-1"],
                "fields": BwBackend::migration_metadata_fields(&ctx)
            });
            let expected = base64_encode(serde_json::to_string(&expected).unwrap().as_bytes());
            assert_eq!(std::fs::read_to_string(payload_path).unwrap(), expected);
            assert_eq!(
                std::fs::read_to_string(call_log)
                    .unwrap()
                    .lines()
                    .collect::<Vec<_>>(),
                vec!["list org-collections --organizationid org-1", "create item"]
            );
        });
    }

    #[test]
    fn organization_creation_without_collection_fails_before_create() {
        let state_dir = tempfile::tempdir().unwrap();
        let call_log = state_dir.path().join("bw-calls.log");
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nexit 0\n",
            call_log.display()
        );
        let config = Config {
            defaults: Defaults {
                backend: "bw".to_string(),
                bw: BwConfig {
                    organization: Some("org-1".to_string()),
                    ..BwConfig::default()
                },
                ..Defaults::default()
            },
            ..Config::default()
        };
        let ctx = StoreContext {
            dir: Path::new("/tmp/project"),
            config: &config,
            project: None,
            repository: None,
        };

        with_mock_bw(&script, || {
            let error = BwBackend
                .store("NEW_KEY", "new-secret", &ctx)
                .expect_err("organization creation requires a collection");
            assert!(
                error
                    .to_string()
                    .contains("requires a configured collection ID")
            );
            assert!(!call_log.exists(), "must fail before any CLI call");
        });
    }

    #[test]
    fn organization_scoped_store_rejects_foreign_item_before_edit() {
        let state_dir = tempfile::tempdir().unwrap();
        let call_log = state_dir.path().join("bw-calls.log");
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nif [ \"$1\" = \"sync\" ]; then exit 0; fi\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"org-collections\" ]; then echo '[{{\"id\":\"coll-1\",\"organizationId\":\"org-1\"}}]'; exit 0; fi\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"items\" ]; then echo '[{{\"id\":\"foreign-id\",\"name\":\"shared-env\",\"organizationId\":\"org-2\",\"collectionIds\":[\"coll-1\"],\"fields\":[]}}]'; exit 0; fi\nif [ \"$1\" = \"get\" ] && [ \"$2\" = \"item\" ]; then echo '{{\"id\":\"foreign-id\",\"name\":\"shared-env\",\"organizationId\":\"org-2\",\"collectionIds\":[\"coll-1\"],\"fields\":[]}}'; exit 0; fi\necho unexpected >&2\nexit 1\n",
            call_log.display()
        );
        let config = Config {
            defaults: Defaults {
                backend: "bw".to_string(),
                bw: BwConfig {
                    organization: Some("org-1".to_string()),
                    collection: Some("coll-1".to_string()),
                    item: Some("shared-env".to_string()),
                    ..BwConfig::default()
                },
                ..Defaults::default()
            },
            ..Config::default()
        };
        let ctx = StoreContext {
            dir: Path::new("/tmp/project"),
            config: &config,
            project: None,
            repository: None,
        };

        with_mock_bw(&script, || {
            BwBackend::set_test_sync_state_path(Some(state_dir.path().join("sync.json")));
            let error = BwBackend
                .store("API_KEY", "new-secret", &ctx)
                .expect_err("foreign organization item must not be edited");
            assert!(
                error
                    .to_string()
                    .contains("No Bitwarden item found with exact title"),
                "{error}"
            );
            let calls = std::fs::read_to_string(call_log).unwrap();
            assert!(!calls.lines().any(|line| line.starts_with("edit item")));
            assert!(!calls.lines().any(|line| line == "create item"));
        });
    }

    #[test]
    fn select_item_from_list_errors_when_no_exact_name() {
        let items = vec![serde_json::json!({"name":"OTHER_KEY"})];
        let result = BwBackend::select_item_from_list("MY_KEY", &items, None, None, None);
        assert!(result.is_err());
    }

    #[test]
    fn select_item_from_list_rejects_sole_match_outside_requested_folder() {
        let items = vec![serde_json::json!({
            "name": "MY_KEY",
            "folderId": "production"
        })];
        let error =
            BwBackend::select_item_from_list("MY_KEY", &items, None, Some("development"), None)
                .expect_err("an outside-folder sole match must not be selected");
        assert_eq!(
            error.to_string(),
            "No Bitwarden items found with name 'MY_KEY'"
        );
    }

    #[test]
    fn select_item_from_list_does_not_log_available_names_for_empty_results() {
        let output = capture_debug_output(|| {
            let result = BwBackend::select_item_from_list("MY_KEY", &[], None, None, None);
            assert!(result.is_err());
        });

        assert!(!output.contains("No exact match among search results"));
    }

    #[test]
    fn select_item_from_list_returns_single_repository_match() {
        let items = vec![
            serde_json::json!({
                "name": "API_KEY",
                "fields": [
                    {"name":"repository","value":"git@github.com:example/test-repo.git","type":0}
                ]
            }),
            serde_json::json!({
                "name": "API_KEY",
                "fields": [
                    {"name":"repository","value":"git@github.com:example/other.git","type":0}
                ]
            }),
        ];

        let selected = BwBackend::select_item_from_list(
            "API_KEY",
            &items,
            Some("git@github.com:example/test-repo.git"),
            None,
            None,
        )
        .unwrap();

        assert_eq!(
            selected.get("fields").unwrap()[0].get("value").unwrap(),
            "git@github.com:example/test-repo.git"
        );
    }

    #[test]
    fn resolve_does_not_force_sync_for_non_retryable_errors() {
        let state_dir = tempfile::TempDir::new().unwrap();
        let call_log = state_dir.path().join("bw-calls.log");
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"items\" ]; then\n  echo 'permission denied' >&2\n  exit 1\nfi\nif [ \"$1\" = \"sync\" ]; then\n  echo 'unexpected sync' >&2\n  exit 1\nfi\nexit 1\n",
            call_log.display()
        );

        with_mock_bw(&script, || {
            let config = Config {
                defaults: Defaults::default(),
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = make_resolve_context(&config, std::path::Path::new("/tmp"));
            let backend = BwBackend;
            let result = backend.resolve("MY_KEY", None, &ctx);
            assert!(result.is_err());

            let log = std::fs::read_to_string(&call_log).unwrap_or_default();
            assert!(
                !log.lines().any(|line| line == "sync"),
                "did not expect a forced sync for non-retryable errors"
            );
        });
    }

    #[test]
    fn backend_store_returns_err_when_bw_create_fails() {
        with_mock_bw("#!/bin/sh\nexit 1\n", || {
            let config = Config {
                defaults: Defaults::default(),
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = StoreContext {
                dir: Path::new("/tmp"),
                config: &config,
                project: None,
                repository: None,
            };
            let result = BwBackend.store("NEW_KEY", "new-value", &ctx);
            assert!(result.is_err(), "expected store failure to be propagated");
        });
    }

    #[test]
    fn backend_resolve_with_bw_reference() {
        let item_json = serde_json::json!({
            "id": "item-1",
            "name": "my-item",
            "type": 1,
            "login": {"password": "secret-pw"},
            "fields": []
        })
        .to_string();
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"items\" ]; then\n  echo '[{{\"id\":\"item-1\",\"name\":\"my-item\",\"login\":{{\"password\":\"secret-pw\"}},\"fields\":[]}}]'\n  exit 0\nfi\nif [ \"$1\" = \"get\" ] && [ \"$2\" = \"item\" ] && [ \"$3\" = \"item-1\" ]; then\n  echo '{}'\n  exit 0\nfi\necho 'unexpected command' >&2\nexit 1\n",
            item_json
        );
        with_mock_bw(&script, || {
            let config = Config {
                defaults: Defaults::default(),
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let dir = std::path::Path::new("/tmp");
            let ctx = make_resolve_context(&config, dir);
            let backend = BwBackend;
            let result = backend.resolve("API_KEY", Some("bw://my-item/password"), &ctx);
            assert_eq!(result.unwrap(), "secret-pw");
        });
    }

    #[test]
    fn configured_shared_item_rejects_partial_title_before_fetching_fields() {
        let state_dir = tempfile::tempdir().unwrap();
        let call_log = state_dir.path().join("bw-calls.log");
        let items_json = serde_json::json!([{
            "id": "partial-id",
            "name": "my-bw-item-staging",
            "fields": [{"name":"MY_KEY","value":"wrong-secret"}]
        }]);
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"items\" ]; then echo '{}'; exit 0; fi\necho 'unexpected command' >&2\nexit 1\n",
            call_log.display(),
            items_json
        );
        let config = Config {
            defaults: Defaults {
                backend: "bw".to_string(),
                bw: BwConfig {
                    item: Some("my-bw-item".to_string()),
                    ..BwConfig::default()
                },
                ..Defaults::default()
            },
            ..Config::default()
        };
        let ctx = make_resolve_context(&config, Path::new("/tmp"));

        with_mock_bw(&script, || {
            let error = BwBackend
                .resolve("MY_KEY", None, &ctx)
                .expect_err("a partial title match must not be used");
            assert!(
                error
                    .to_string()
                    .contains("No Bitwarden item found with exact title")
            );
            let results = BwBackend::resolve_batch(&[("MY_KEY", None)], &ctx);
            assert!(results.get("MY_KEY").unwrap().is_err());
            let calls = std::fs::read_to_string(call_log).unwrap();
            assert!(!calls.lines().any(|line| line.starts_with("get item")));
        });
    }

    #[test]
    fn configured_shared_item_fetches_exact_title_by_verified_id() {
        let state_dir = tempfile::tempdir().unwrap();
        let call_log = state_dir.path().join("bw-calls.log");
        let items_json = serde_json::json!([
            {"id":"partial-id","name":"my-bw-item-staging","fields":[{"name":"MY_KEY","value":"wrong-secret"}]},
            {"id":"exact-id","name":"my-bw-item","fields":[{"name":"MY_KEY","value":"right-secret"}]}
        ]);
        let item_json = serde_json::json!({
            "id":"exact-id",
            "name":"my-bw-item",
            "fields":[{"name":"MY_KEY","value":"right-secret"}]
        });
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"items\" ]; then echo '{}'; exit 0; fi\nif [ \"$1\" = \"get\" ] && [ \"$2\" = \"item\" ] && [ \"$3\" = \"exact-id\" ]; then echo '{}'; exit 0; fi\necho 'unexpected command' >&2\nexit 1\n",
            call_log.display(),
            items_json,
            item_json
        );
        let config = Config {
            defaults: Defaults {
                backend: "bw".to_string(),
                bw: BwConfig {
                    item: Some("my-bw-item".to_string()),
                    ..BwConfig::default()
                },
                ..Defaults::default()
            },
            ..Config::default()
        };
        let ctx = make_resolve_context(&config, Path::new("/tmp"));

        with_mock_bw(&script, || {
            let value = BwBackend.resolve("MY_KEY", None, &ctx).unwrap();
            assert_eq!(value, "right-secret");
            let calls = std::fs::read_to_string(call_log).unwrap();
            assert!(calls.lines().any(|line| line == "get item exact-id"));
            assert!(!calls.lines().any(|line| line == "get item my-bw-item"));
        });
    }

    #[test]
    fn backend_resolve_with_bw_reference_filters_by_folder_before_metadata() {
        let selected_item = serde_json::json!({
            "id": "item-other",
            "name": "my-item",
            "folderId": "folder-other",
            "login": { "password": "repo-pw" },
            "fields": [{"name":"repository","value":"git@github.com:example/test-repo.git","type":0}]
        });
        let items_json = serde_json::json!([
            selected_item,
            {
                "id": "item-1",
                "name": "my-item",
                "folderId": "folder-abc",
                "login": { "password": "folder-project-pw" },
                "fields": [{"name":"project","value":"test-project","type":0}]
            },
            {
                "id": "item-3",
                "name": "my-item",
                "folderId": "folder-other",
                "login": { "password": "wrong-pw" },
                "fields": []
            }
        ])
        .to_string();
        let selected_item_json = serde_json::json!({
            "id": "item-1",
            "name": "my-item",
            "folderId": "folder-abc",
            "login": { "password": "folder-project-pw" },
            "fields": [{"name":"project","value":"test-project","type":0}]
        })
        .to_string();
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"folders\" ]; then\n  echo '[{{\"name\":\"Secrets\",\"id\":\"folder-abc\"}}]'\n  exit 0\nfi\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"items\" ]; then\n  echo '{}'\n  exit 0\nfi\nif [ \"$1\" = \"get\" ] && [ \"$2\" = \"item\" ] && [ \"$3\" = \"item-1\" ]; then\n  echo '{}'\n  exit 0\nfi\necho 'unexpected command' >&2\nexit 1\n",
            items_json, selected_item_json
        );

        with_mock_bw(&script, || {
            let config = Config {
                defaults: Defaults {
                    bw: BwConfig {
                        folder: Some("Secrets".to_string()),
                        ..Default::default()
                    },
                    ..Defaults::default()
                },
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = make_resolve_context(&config, std::path::Path::new("/tmp"));
            let backend = BwBackend;
            let result = backend.resolve("API_KEY", Some("bw://my-item/password"), &ctx);
            assert_eq!(result.unwrap(), "folder-project-pw");
        });
    }

    #[test]
    fn resolve_batch_reference_disambiguates_by_folder_then_project() {
        let items_json = serde_json::json!([
            {
                "id": "item-1",
                "name": "my-item",
                "folderId": "folder-abc",
                "login": { "password": "proj-pw" },
                "fields": [{"name":"project","value":"test-project","type":0}]
            },
            {
                "id": "item-2",
                "name": "my-item",
                "folderId": "folder-abc",
                "login": { "password": "other-pw" },
                "fields": [{"name":"project","value":"other-project","type":0}]
            }
        ])
        .to_string();
        let selected_item_json = serde_json::json!({
            "id": "item-1",
            "name": "my-item",
            "folderId": "folder-abc",
            "login": { "password": "proj-pw" },
            "fields": [{"name":"project","value":"test-project","type":0}]
        })
        .to_string();
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"folders\" ]; then\n  echo '[{{\"name\":\"Secrets\",\"id\":\"folder-abc\"}}]'\n  exit 0\nfi\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"items\" ]; then\n  echo '{}'\n  exit 0\nfi\nif [ \"$1\" = \"get\" ] && [ \"$2\" = \"item\" ] && [ \"$3\" = \"item-1\" ]; then\n  echo '{}'\n  exit 0\nfi\necho 'unexpected command' >&2\nexit 1\n",
            items_json, selected_item_json
        );

        with_mock_bw(&script, || {
            let config = Config {
                defaults: Defaults {
                    bw: BwConfig {
                        folder: Some("Secrets".to_string()),
                        ..Default::default()
                    },
                    ..Defaults::default()
                },
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = make_resolve_context(&config, std::path::Path::new("/tmp"));
            let results =
                BwBackend::resolve_batch(&[("API_KEY", Some("bw://my-item/password"))], &ctx);
            assert_eq!(results.get("API_KEY").unwrap().as_ref().unwrap(), "proj-pw");
        });
    }

    #[test]
    fn resolve_batch_reference_reuses_selected_item_for_multiple_fields() {
        let state_dir = tempfile::TempDir::new().unwrap();
        let call_log = state_dir.path().join("bw-calls.log");
        let items_json = serde_json::json!([
            {
                "id": "item-1",
                "name": "my-item",
                "folderId": "folder-abc",
                "fields": []
            }
        ])
        .to_string();
        let item_json = serde_json::json!({
            "id": "item-1",
            "name": "my-item",
            "folderId": "folder-abc",
            "login": {
                "username": "service-user",
                "password": "service-pass"
            },
            "fields": []
        })
        .to_string();
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nif [ \"$1\" = \"sync\" ]; then\n  exit 0\nfi\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"folders\" ]; then\n  echo '[{{\"name\":\"Secrets\",\"id\":\"folder-abc\"}}]'\n  exit 0\nfi\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"items\" ]; then\n  echo '{}'\n  exit 0\nfi\nif [ \"$1\" = \"get\" ] && [ \"$2\" = \"item\" ] && [ \"$3\" = \"item-1\" ]; then\n  echo '{}'\n  exit 0\nfi\necho 'unexpected command' >&2\nexit 1\n",
            call_log.display(),
            items_json,
            item_json
        );

        with_mock_bw(&script, || {
            let config = Config {
                defaults: Defaults {
                    bw: BwConfig {
                        folder: Some("Secrets".to_string()),
                        ..Default::default()
                    },
                    ..Defaults::default()
                },
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = make_resolve_context(&config, std::path::Path::new("/tmp"));
            let results = BwBackend::resolve_batch(
                &[
                    ("BW_USERNAME", Some("bw://my-item/username")),
                    ("BW_PASSWORD", Some("bw://my-item/password")),
                ],
                &ctx,
            );

            assert_eq!(
                results.get("BW_USERNAME").unwrap().as_ref().unwrap(),
                "service-user"
            );
            assert_eq!(
                results.get("BW_PASSWORD").unwrap().as_ref().unwrap(),
                "service-pass"
            );

            let log = std::fs::read_to_string(&call_log).unwrap();
            assert_eq!(
                log.lines()
                    .filter(|line| *line == "list items --folderid folder-abc --search my-item")
                    .count(),
                1,
                "expected one scoped list-items search for repeated bw:// item references"
            );
            assert_eq!(
                log.lines()
                    .filter(|line| *line == "get item item-1")
                    .count(),
                1,
                "expected one get-item fetch for repeated bw:// item references"
            );
        });
    }

    #[test]
    fn resolve_batch_keeps_ambiguous_items_as_errors() {
        let state_dir = tempfile::tempdir().unwrap();
        let call_log = state_dir.path().join("bw-calls.log");
        let items_json = serde_json::json!([
            {"id":"db-1","name":"DB_KEY","login":{"password":"db-one"},"fields":[]},
            {"id":"db-2","name":"DB_KEY","login":{"password":"db-two"},"fields":[]},
            {"id":"ref-1","name":"shared","fields":[{"name":"API_KEY","value":"ref-one"}]},
            {"id":"ref-2","name":"shared","fields":[{"name":"API_KEY","value":"ref-two"}]}
        ]);
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"items\" ]; then echo '{}'; exit 0; fi\necho 'unexpected command' >&2\nexit 1\n",
            call_log.display(),
            items_json
        );
        let config = Config::default();
        let ctx = make_resolve_context(&config, Path::new("/tmp"));

        with_mock_bw(&script, || {
            let results = BwBackend::resolve_batch(
                &[("DB_KEY", None), ("API_KEY", Some("bw://shared/API_KEY"))],
                &ctx,
            );
            for key in ["DB_KEY", "API_KEY"] {
                let error = results
                    .get(key)
                    .expect("every requested key should have a batch result")
                    .as_ref()
                    .expect_err("ambiguous item selection must remain unresolved");
                assert!(error.to_string().contains("Multiple Bitwarden items found"));
            }
            let calls = std::fs::read_to_string(call_log).unwrap();
            assert!(!calls.lines().any(|line| line.starts_with("get item")));
        });
    }

    #[test]
    fn unique_item_with_empty_password_is_still_a_successful_empty_value() {
        let items_json = r#"[{"id":"db-1","name":"DB_KEY","login":{"password":""},"fields":[]}]"#;
        let script = format!("#!/bin/sh\necho '{}'\n", items_json);
        with_mock_bw(&script, || {
            let result = BwBackend::disambiguate_items("DB_KEY", None, None, None).unwrap();
            assert_eq!(result, "");
        });
    }

    #[test]
    fn resolve_batch_key_lookup_filters_by_folder_before_metadata() {
        let items_json = serde_json::json!([
            {
                "name": "API_KEY",
                "folderId": "folder-other",
                "login": { "password": "repo-pw" },
                "fields": [{"name":"repository","value":"git@github.com:example/test-repo.git","type":0}]
            },
            {
                "name": "API_KEY",
                "folderId": "folder-abc",
                "login": { "password": "folder-project-pw" },
                "fields": [{"name":"project","value":"test-project","type":0}]
            }
        ])
        .to_string();
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"folders\" ]; then\n  echo '[{{\"name\":\"Secrets\",\"id\":\"folder-abc\"}}]'\n  exit 0\nfi\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"items\" ]; then\n  echo '{}'\n  exit 0\nfi\necho 'unexpected command' >&2\nexit 1\n",
            items_json
        );

        with_mock_bw(&script, || {
            let config = Config {
                defaults: Defaults {
                    bw: BwConfig {
                        folder: Some("Secrets".to_string()),
                        ..Default::default()
                    },
                    ..Defaults::default()
                },
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = make_resolve_context(&config, std::path::Path::new("/tmp"));
            let results = BwBackend::resolve_batch(&[("API_KEY", None)], &ctx);
            assert_eq!(
                results.get("API_KEY").unwrap().as_ref().unwrap(),
                "folder-project-pw"
            );
        });
    }

    #[test]
    fn resolve_batch_propagates_missing_configured_folder_without_unrestricted_lookup() {
        let state_dir = tempfile::TempDir::new().unwrap();
        let call_log = state_dir.path().join("bw-calls.log");
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"folders\" ]; then\n  echo '[]'\n  exit 0\nfi\necho 'unexpected unrestricted lookup' >&2\nexit 1\n",
            call_log.display()
        );

        with_mock_bw(&script, || {
            let config = Config {
                defaults: Defaults {
                    bw: BwConfig {
                        folder: Some("Missing".to_string()),
                        ..Default::default()
                    },
                    ..Defaults::default()
                },
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = make_resolve_context(&config, std::path::Path::new("/tmp"));
            let results =
                BwBackend::resolve_batch(&[("API_KEY", None), ("DB_PASSWORD", None)], &ctx);

            for key in ["API_KEY", "DB_PASSWORD"] {
                let error = results
                    .get(key)
                    .expect("batch result should exist")
                    .as_ref()
                    .expect_err("missing configured folder must fail the key");
                assert_eq!(
                    error.to_string(),
                    "Requested Bitwarden folder not found: Missing"
                );
            }

            let log = std::fs::read_to_string(&call_log).unwrap();
            assert!(!log.lines().any(|line| line == "list items"));
        });
    }

    #[test]
    fn backend_resolve_direct_password_lookup() {
        let items_json =
            r#"[{"name":"MY_KEY","login":{"password":"direct-password"},"fields":[]}]"#;
        let script = format!("#!/bin/sh\necho '{}'\n", items_json);
        with_mock_bw(&script, || {
            let config = Config {
                defaults: Defaults::default(),
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let dir = std::path::Path::new("/tmp");
            let ctx = make_resolve_context(&config, dir);
            let backend = BwBackend;
            let result = backend.resolve("MY_KEY", None, &ctx);
            assert_eq!(result.unwrap(), "direct-password");
        });
    }

    #[test]
    fn backend_resolve_retries_after_forced_sync_on_missing_item() {
        let state_dir = tempfile::TempDir::new().unwrap();
        let synced_marker = state_dir.path().join("synced-marker");
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"sync\" ]; then\n  touch '{}'\n  echo 'synced'\n  exit 0\nfi\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"items\" ]; then\n  if [ -f '{}' ]; then\n    echo '[{{\"name\":\"MY_KEY\",\"login\":{{\"password\":\"after-sync\"}},\"fields\":[]}}]'\n  else\n    echo '[]'\n  fi\n  exit 0\nfi\nexit 1\n",
            synced_marker.display(),
            synced_marker.display()
        );

        with_mock_bw(&script, || {
            let config = Config {
                defaults: Defaults::default(),
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let dir = std::path::Path::new("/tmp");
            let ctx = make_resolve_context(&config, dir);
            let backend = BwBackend;
            let result = backend.resolve("MY_KEY", None, &ctx);
            assert_eq!(result.unwrap(), "after-sync");
        });
    }

    #[test]
    fn resolve_batch_retries_after_forced_sync_on_missing_item() {
        let state_dir = tempfile::TempDir::new().unwrap();
        let synced_marker = state_dir.path().join("synced-marker");
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"sync\" ]; then\n  touch '{}'\n  echo 'synced'\n  exit 0\nfi\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"items\" ]; then\n  if [ -f '{}' ]; then\n    echo '[{{\"name\":\"MY_KEY\",\"login\":{{\"password\":\"after-sync\"}},\"fields\":[]}}]'\n  else\n    echo '[]'\n  fi\n  exit 0\nfi\nexit 1\n",
            synced_marker.display(),
            synced_marker.display()
        );

        with_mock_bw(&script, || {
            let config = Config {
                defaults: Defaults::default(),
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let dir = std::path::Path::new("/tmp");
            let ctx = make_resolve_context(&config, dir);
            let results = BwBackend::resolve_batch(&[("MY_KEY", None)], &ctx);
            assert_eq!(
                results.get("MY_KEY").unwrap().as_ref().unwrap(),
                "after-sync"
            );
        });
    }

    #[test]
    fn backend_has_returns_true_when_resolve_succeeds() {
        let items_json = r#"[{"name":"MY_KEY","login":{"password":"some-value"},"fields":[]}]"#;
        let script = format!("#!/bin/sh\necho '{}'\n", items_json);
        with_mock_bw(&script, || {
            let config = Config {
                defaults: Defaults::default(),
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let dir = std::path::Path::new("/tmp");
            let ctx = make_resolve_context(&config, dir);
            let backend = BwBackend;
            assert!(backend.has("MY_KEY", &ctx).unwrap());
        });
    }

    #[test]
    fn backend_has_returns_false_when_resolve_fails() {
        with_mock_bw("#!/bin/sh\necho 'error' >&2\nexit 1\n", || {
            let config = Config {
                defaults: Defaults::default(),
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let dir = std::path::Path::new("/tmp");
            let ctx = make_resolve_context(&config, dir);
            let backend = BwBackend;
            assert!(!backend.has("MY_KEY", &ctx).unwrap());
        });
    }

    #[test]
    fn backend_name_is_bitwarden() {
        assert_eq!(BwBackend.name(), "Bitwarden");
    }

    #[test]
    fn backend_resolve_returns_err_for_invalid_bw_reference() {
        with_mock_bw("#!/bin/sh\necho 'ignored'\n", || {
            let config = Config {
                defaults: Defaults::default(),
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = make_resolve_context(&config, std::path::Path::new("/tmp"));
            // "bw://invalid" has only one path segment, parse_bw_reference returns None
            let result = BwBackend.resolve("KEY", Some("bw://invalid"), &ctx);
            assert!(result.is_err());
            let msg = format!("{}", result.unwrap_err());
            assert!(
                msg.contains("Invalid bw:// reference format"),
                "unexpected: {msg}"
            );
        });
    }

    #[test]
    fn backend_resolve_with_item_configured() {
        let item_json = r#"{"id":"my-bw-item-id","type":1,"name":"my-bw-item","fields":[{"name":"MY_KEY","value":"item-field-value"}],"login":{"password":""}}"#;
        let items_json = r#"[{"id":"my-bw-item-id","name":"my-bw-item"}]"#;
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"items\" ]; then echo '{}'; exit 0; fi\nif [ \"$1\" = \"get\" ] && [ \"$2\" = \"item\" ] && [ \"$3\" = \"my-bw-item-id\" ]; then echo '{}'; exit 0; fi\nexit 1\n",
            items_json, item_json
        );
        with_mock_bw(&script, || {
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
            let ctx = make_resolve_context(&config, std::path::Path::new("/tmp"));
            let result = BwBackend.resolve("MY_KEY", None, &ctx);
            assert_eq!(result.unwrap(), "item-field-value");
        });
    }

    #[test]
    fn backend_resolve_with_configured_item_rejects_outside_folder() {
        let items_json = r#"[{"id":"my-bw-item-id","name":"my-bw-item","folderId":"production"}]"#;
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"folders\" ]; then\n  echo '[{{\"name\":\"Development\",\"id\":\"development\"}}]'\n  exit 0\nfi\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"items\" ]; then echo '{}'; exit 0; fi\necho 'unexpected command' >&2\nexit 1\n",
            items_json
        );
        with_mock_bw(&script, || {
            let config = Config {
                defaults: Defaults {
                    backend: "bw".to_string(),
                    bw: BwConfig {
                        item: Some("my-bw-item".to_string()),
                        folder: Some("Development".to_string()),
                        ..Default::default()
                    },
                    ..Defaults::default()
                },
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = make_resolve_context(&config, std::path::Path::new("/tmp"));
            let error = BwBackend
                .resolve("MY_KEY", None, &ctx)
                .expect_err("configured item outside the folder must fail");
            assert!(
                error
                    .to_string()
                    .contains("No Bitwarden item found with exact title")
            );
        });
    }

    #[test]
    fn backend_resolve_exact_name_match_from_list() {
        // bw list items --search returns items; only the exact name match is used
        let items_json = r#"[{"name":"MY_KEY","login":{"password":"exact-password"},"fields":[]},{"name":"MY_KEY_EXTRA","login":{"password":"wrong"},"fields":[]}]"#;
        let script = format!("#!/bin/sh\necho '{}'\n", items_json);
        with_mock_bw(&script, || {
            let config = Config {
                defaults: Defaults::default(),
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = make_resolve_context(&config, std::path::Path::new("/tmp"));
            let result = BwBackend.resolve("MY_KEY", None, &ctx);
            assert_eq!(result.unwrap(), "exact-password");
        });
    }

    #[test]
    fn backend_resolve_disambiguates_by_project_single_match() {
        let items_json =
            r#"[{"name":"MY_KEY","id":"abc123","login":{"password":"project-pw"},"fields":[]}]"#;
        let script = format!("#!/bin/sh\necho '{}'\n", items_json);
        with_mock_bw(&script, || {
            let config = Config {
                defaults: Defaults::default(),
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = make_resolve_context(&config, std::path::Path::new("/tmp"));
            let result = BwBackend.resolve("MY_KEY", None, &ctx);
            assert_eq!(result.unwrap(), "project-pw");
        });
    }

    #[test]
    fn disambiguate_items_narrows_by_folder() {
        // Two items with same name but different folders; one matches the folder ID
        let items_json = r#"[
            {"name":"DB_PASS","folderId":"folder-abc","login":{"password":"folder-pw"},"fields":[]},
            {"name":"DB_PASS","folderId":"folder-other","login":{"password":"wrong-pw"},"fields":[]}
        ]"#;
        let script = format!("#!/bin/sh\necho '{}'\n", items_json.replace('\n', ""));
        with_mock_bw(&script, || {
            let result = BwBackend::disambiguate_items("DB_PASS", None, Some("folder-abc"), None);
            assert_eq!(result.unwrap(), "folder-pw");
        });
    }

    #[test]
    fn disambiguate_items_narrows_by_folder_before_repository() {
        let items_json = r#"[
            {"name":"DB_PASS","folderId":"folder-other","login":{"password":"repo-pw"},"fields":[{"name":"repository","value":"git@github.com:example/test-repo.git","type":0}]},
            {"name":"DB_PASS","folderId":"folder-abc","login":{"password":"folder-pw"},"fields":[]}
        ]"#;
        let script = format!("#!/bin/sh\necho '{}'\n", items_json.replace('\n', ""));
        with_mock_bw(&script, || {
            let result = BwBackend::disambiguate_items(
                "DB_PASS",
                Some("git@github.com:example/test-repo.git"),
                Some("folder-abc"),
                None,
            );
            assert_eq!(result.unwrap(), "folder-pw");
        });
    }

    #[test]
    fn disambiguate_items_narrows_by_project_after_folder() {
        // Three items: two share the same folder, only one has the right project
        let items_json = r#"[
            {"name":"DB_PASS","folderId":"folder-abc","login":{"password":"proj-pw"},"fields":[{"name":"project","value":"myapp","type":0}]},
            {"name":"DB_PASS","folderId":"folder-abc","login":{"password":"other-pw"},"fields":[{"name":"project","value":"otherapp","type":0}]},
            {"name":"DB_PASS","folderId":"folder-other","login":{"password":"wrong-pw"},"fields":[]}
        ]"#;
        let script = format!("#!/bin/sh\necho '{}'\n", items_json.replace('\n', ""));
        with_mock_bw(&script, || {
            let result =
                BwBackend::disambiguate_items("DB_PASS", None, Some("folder-abc"), Some("myapp"));
            assert_eq!(result.unwrap(), "proj-pw");
        });
    }

    #[test]
    fn disambiguate_items_errors_when_ambiguous() {
        // Two items, same folder, same project (or no project) must remain unresolved.
        let items_json = r#"[
            {"name":"DB_PASS","folderId":"folder-abc","login":{"password":"pw1"},"fields":[]},
            {"name":"DB_PASS","folderId":"folder-abc","login":{"password":"pw2"},"fields":[]}
        ]"#;
        let script = format!("#!/bin/sh\necho '{}'\n", items_json.replace('\n', ""));
        with_mock_bw(&script, || {
            let result =
                BwBackend::disambiguate_items("DB_PASS", None, Some("folder-abc"), Some("myapp"));
            assert!(
                result
                    .expect_err("ambiguous Bitwarden items must be an error")
                    .to_string()
                    .contains("Multiple Bitwarden items found"),
                "ambiguity must not become an empty value"
            );
        });
    }

    #[test]
    fn resolve_folder_id_persists_cache_to_disk() {
        let state_dir = tempfile::TempDir::new().unwrap();
        let call_log = state_dir.path().join("bw-calls.log");
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\necho '[{{\"name\":\"Engineering\",\"id\":\"folder-123\"}}]'\n",
            call_log.display()
        );

        with_mock_bw(&script, || {
            let cache_path = state_dir
                .path()
                .join("pw-env")
                .join(FOLDER_ID_CACHE_FILE_NAME);
            BwBackend::set_test_folder_cache_path(Some(cache_path.clone()));

            let first = BwBackend::resolve_folder_id("Engineering").unwrap();
            assert_eq!(first.as_deref(), Some("folder-123"));
            assert!(cache_path.exists(), "expected persisted folder cache file");

            BwBackend::invalidate_folder_cache();

            let second = BwBackend::resolve_folder_id("Engineering").unwrap();
            assert_eq!(second.as_deref(), Some("folder-123"));

            let log = std::fs::read_to_string(&call_log).unwrap();
            let lookup_calls = log
                .lines()
                .filter(|line| *line == "list folders --search Engineering")
                .count();
            assert_eq!(lookup_calls, 1, "expected only one bw folder lookup");

            let persisted: FolderIdCacheStore =
                serde_json::from_str(&std::fs::read_to_string(&cache_path).unwrap()).unwrap();
            assert_eq!(
                persisted.folder_ids.get("Engineering").map(String::as_str),
                Some("folder-123")
            );
        });
    }

    #[test]
    fn resolve_folder_id_logs_when_loading_nonempty_persisted_cache() {
        let state_dir = tempfile::TempDir::new().unwrap();
        let cache_path = state_dir
            .path()
            .join("pw-env")
            .join(FOLDER_ID_CACHE_FILE_NAME);
        std::fs::create_dir_all(cache_path.parent().unwrap()).unwrap();
        std::fs::write(
            &cache_path,
            r#"{"folder_ids":{"Engineering":"folder-123"}}"#,
        )
        .unwrap();

        with_mock_bw("#!/bin/sh\necho unexpected >&2\nexit 1\n", || {
            BwBackend::set_test_folder_cache_path(Some(cache_path.clone()));

            let output = capture_debug_output(|| {
                let result = BwBackend::resolve_folder_id("Engineering").unwrap();
                assert_eq!(result.as_deref(), Some("folder-123"));
            });

            assert!(output.contains("Loaded persisted Bitwarden folder cache"));
            assert!(output.contains("entry_count=1"));
        });
    }

    #[test]
    fn resolve_folder_id_skips_loaded_cache_log_for_empty_persisted_cache() {
        let state_dir = tempfile::TempDir::new().unwrap();
        let cache_path = state_dir
            .path()
            .join("pw-env")
            .join(FOLDER_ID_CACHE_FILE_NAME);
        std::fs::create_dir_all(cache_path.parent().unwrap()).unwrap();
        std::fs::write(&cache_path, r#"{"folder_ids":{}}"#).unwrap();

        with_mock_bw("#!/bin/sh\necho '[]'\n", || {
            BwBackend::set_test_folder_cache_path(Some(cache_path.clone()));

            let output = capture_debug_output(|| {
                let result = BwBackend::resolve_folder_id("Missing").unwrap();
                assert_eq!(result, None);
            });

            assert!(!output.contains("Loaded persisted Bitwarden folder cache"));
        });
    }

    #[test]
    fn clear_folder_cache_removes_persisted_file() {
        let state_dir = tempfile::TempDir::new().unwrap();
        let cache_path = state_dir
            .path()
            .join("pw-env")
            .join(FOLDER_ID_CACHE_FILE_NAME);

        std::fs::create_dir_all(cache_path.parent().unwrap()).unwrap();
        std::fs::write(
            &cache_path,
            "{\"folder_ids\":{\"Engineering\":\"folder-123\"}}",
        )
        .unwrap();

        with_mock_bw("#!/bin/sh\nexit 1\n", || {
            BwBackend::set_test_folder_cache_path(Some(cache_path.clone()));
            assert!(BwBackend::clear_folder_cache().unwrap());
            assert!(!cache_path.exists());
        });
    }

    #[test]
    fn clear_sync_state_removes_persisted_file() {
        let state_dir = tempfile::TempDir::new().unwrap();
        let sync_state_path = state_dir.path().join("pw-env").join(SYNC_STATE_FILE_NAME);

        std::fs::create_dir_all(sync_state_path.parent().unwrap()).unwrap();
        std::fs::write(&sync_state_path, "{\"last_sync_unix_secs\":123}").unwrap();

        with_mock_bw("#!/bin/sh\nexit 1\n", || {
            BwBackend::set_test_sync_state_path(Some(sync_state_path.clone()));
            assert!(BwBackend::clear_sync_state().unwrap());
            assert!(!sync_state_path.exists());
        });
    }

    #[test]
    fn sync_vault_skips_recent_syncs_from_persisted_state() {
        let state_dir = tempfile::TempDir::new().unwrap();
        let sync_state_path = state_dir.path().join("pw-env").join(SYNC_STATE_FILE_NAME);
        std::fs::create_dir_all(sync_state_path.parent().unwrap()).unwrap();
        let now = BwBackend::current_unix_secs().unwrap();
        std::fs::write(
            &sync_state_path,
            format!("{{\"last_sync_unix_secs\":{now}}}"),
        )
        .unwrap();

        let call_log = state_dir.path().join("bw-sync-calls.log");
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nexit 0\n",
            call_log.display()
        );

        with_mock_bw(&script, || {
            BwBackend::set_test_sync_state_path(Some(sync_state_path.clone()));
            BwBackend::sync_vault();
            assert!(
                !call_log.exists()
                    || std::fs::read_to_string(&call_log)
                        .unwrap()
                        .trim()
                        .is_empty(),
                "expected no bw sync call when sync state is fresh"
            );
        });
    }

    #[test]
    fn sync_vault_clamps_configured_throttle_to_one_hour_minimum() {
        let state_dir = tempfile::TempDir::new().unwrap();
        let sync_state_path = state_dir.path().join("pw-env").join(SYNC_STATE_FILE_NAME);
        std::fs::create_dir_all(sync_state_path.parent().unwrap()).unwrap();
        let now = BwBackend::current_unix_secs().unwrap();
        std::fs::write(
            &sync_state_path,
            format!("{{\"last_sync_unix_secs\":{}}}", now.saturating_sub(600)),
        )
        .unwrap();

        let call_log = state_dir.path().join("bw-sync-calls.log");
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nexit 0\n",
            call_log.display()
        );

        with_mock_bw(&script, || {
            BwBackend::set_test_sync_state_path(Some(sync_state_path.clone()));
            BwBackend::set_test_sync_throttle_override(Some(30));
            BwBackend::sync_vault();
            assert!(
                !call_log.exists()
                    || std::fs::read_to_string(&call_log)
                        .unwrap()
                        .trim()
                        .is_empty(),
                "expected no bw sync call when configured throttle is below the one-hour minimum"
            );
        });
    }

    #[test]
    fn backend_store_creates_new_item_when_no_item_config() {
        // Mock bw that accepts stdin, exits 0 for create
        with_mock_bw("#!/bin/sh\ncat >/dev/null\necho 'created'\n", || {
            let config = Config {
                defaults: Defaults::default(),
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = StoreContext {
                dir: Path::new("/tmp"),
                config: &config,
                project: None,
                repository: None,
            };
            let result = BwBackend.store("NEW_KEY", "new-value", &ctx);
            assert!(result.is_ok());
        });
    }

    #[test]
    fn test_migration_metadata_fields_include_project_and_source_dir() {
        let fields = BwBackend::migration_metadata_fields(&test_store_context());

        assert!(fields.iter().any(|field| {
            field.get("name").and_then(|value| value.as_str()) == Some("migrated_from")
                && field.get("value").and_then(|value| value.as_str())
                    == Some("/tmp/example/service")
        }));
        assert!(fields.iter().any(|field| {
            field.get("name").and_then(|value| value.as_str()) == Some("created-with")
                && field.get("value").and_then(|value| value.as_str())
                    == Some(&format!("pw-env ({})", env!("CARGO_PKG_VERSION")))
        }));
        assert!(fields.iter().any(|field| {
            field.get("name").and_then(|value| value.as_str()) == Some("project")
                && field.get("value").and_then(|value| value.as_str()) == Some("example")
        }));
        assert!(fields.iter().any(|field| {
            field.get("name").and_then(|value| value.as_str()) == Some("repository")
                && field.get("value").and_then(|value| value.as_str())
                    == Some("github.com/example/example.git")
        }));
    }

    #[test]
    fn repository_metadata_is_canonical_and_legacy_credentials_only_match_in_memory() {
        let config = Config::default();
        let ctx = StoreContext {
            dir: Path::new("/tmp/project"),
            config: &config,
            project: None,
            repository: Some(
                "https://deploy-user:ghp_dummy-secret@github.com/example/repo.git?token=query-secret"
                    .to_string(),
            ),
        };
        let fields = BwBackend::migration_metadata_fields(&ctx);
        let repository = fields
            .iter()
            .find(|field| field["name"] == REPOSITORY_FIELD_NAME)
            .unwrap();
        assert_eq!(repository["value"], "github.com/example/repo.git");
        assert!(!repository.to_string().contains("ghp_dummy-secret"));
        assert!(!repository.to_string().contains("query-secret"));

        let legacy_item = serde_json::json!({
            "fields": [{
                "name": REPOSITORY_FIELD_NAME,
                "value": "https://old-user:old-token@github.com/example/repo.git?token=old-query"
            }]
        });
        assert!(BwBackend::item_matches_custom_field(
            &legacy_item,
            REPOSITORY_FIELD_NAME,
            "github.com/example/repo.git"
        ));
        assert!(!BwBackend::item_matches_custom_field(
            &legacy_item,
            REPOSITORY_FIELD_NAME,
            "github.com/example/other.git"
        ));
    }

    #[test]
    fn test_upsert_custom_field_replaces_existing_field() {
        let mut item = serde_json::json!({
            "fields": [
                {
                    "name": "project",
                    "value": "old",
                    "type": 0
                }
            ]
        });

        BwBackend::upsert_custom_field(&mut item, "project", "new", 0);

        let fields = item
            .get("fields")
            .and_then(|value| value.as_array())
            .unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(
            fields[0].get("value").and_then(|value| value.as_str()),
            Some("new")
        );
    }

    #[test]
    fn backend_store_edits_existing_item_when_item_configured() {
        let state_dir = tempfile::tempdir().unwrap();
        let call_log = state_dir.path().join("bw-calls.log");
        let items_json = r#"[{"id":"item123","name":"my-bw-item"}]"#;
        let item_json = r#"{"id":"item123","name":"my-bw-item","type":1,"login":{"password":"old"},"fields":[]}"#;
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"items\" ]; then echo '{}'; exit 0; fi\nif [ \"$1\" = \"get\" ] && [ \"$2\" = \"item\" ] && [ \"$3\" = \"item123\" ]; then echo '{}'; exit 0; fi\nif [ \"$1\" = \"edit\" ] && [ \"$2\" = \"item\" ] && [ \"$3\" = \"item123\" ]; then cat >/dev/null; exit 0; fi\nexit 1\n",
            call_log.display(),
            items_json,
            item_json
        );
        with_mock_bw(&script, || {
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
            let ctx = StoreContext {
                dir: Path::new("/tmp"),
                config: &config,
                project: None,
                repository: None,
            };
            let result = BwBackend.store("MY_KEY", "my-value", &ctx);
            assert!(result.is_ok());
            let calls = std::fs::read_to_string(call_log).unwrap();
            assert!(calls.lines().any(|line| line == "edit item item123"));
        });
    }

    #[test]
    fn backend_store_rejects_shared_item_outside_configured_folder_before_edit() {
        let state_dir = tempfile::tempdir().unwrap();
        let call_log = state_dir.path().join("bw-calls.log");
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"folders\" ]; then echo '[{{\"name\":\"team\",\"id\":\"folder-1\"}}]'; exit 0; fi\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"items\" ]; then echo '[{{\"id\":\"item-1\",\"name\":\"shared\",\"folderId\":\"folder-2\",\"fields\":[]}}]'; exit 0; fi\nif [ \"$1\" = \"get\" ] && [ \"$2\" = \"item\" ]; then echo '{{\"id\":\"item-1\",\"name\":\"shared\",\"folderId\":\"folder-2\",\"fields\":[]}}'; exit 0; fi\nexit 1\n",
            call_log.display()
        );
        let config = Config {
            defaults: Defaults {
                backend: "bw".to_string(),
                bw: BwConfig {
                    folder: Some("team".to_string()),
                    item: Some("shared".to_string()),
                    ..BwConfig::default()
                },
                ..Defaults::default()
            },
            ..Config::default()
        };
        let ctx = StoreContext {
            dir: Path::new("/tmp/project"),
            config: &config,
            project: None,
            repository: None,
        };

        with_mock_bw(&script, || {
            let error = BwBackend
                .store("API_KEY", "secret", &ctx)
                .expect_err("an item outside the configured folder must not be edited");
            assert!(
                error
                    .to_string()
                    .contains("No Bitwarden item found with exact title")
            );
            let calls = std::fs::read_to_string(call_log).unwrap();
            assert!(!calls.lines().any(|line| line.starts_with("edit item")));
        });
    }

    #[test]
    fn backend_store_edits_verified_shared_item_by_immutable_id() {
        let state_dir = tempfile::tempdir().unwrap();
        let call_log = state_dir.path().join("bw-calls.log");
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"folders\" ]; then echo '[{{\"name\":\"team\",\"id\":\"folder-1\"}}]'; exit 0; fi\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"items\" ]; then echo '[{{\"id\":\"item-1\",\"name\":\"shared\",\"folderId\":\"folder-1\",\"fields\":[]}}]'; exit 0; fi\nif [ \"$1\" = \"get\" ] && [ \"$2\" = \"item\" ]; then echo '{{\"id\":\"item-1\",\"name\":\"shared\",\"folderId\":\"folder-1\",\"fields\":[]}}'; exit 0; fi\nif [ \"$1\" = \"edit\" ] && [ \"$2\" = \"item\" ]; then cat >/dev/null; exit 0; fi\nexit 1\n",
            call_log.display()
        );
        let config = Config {
            defaults: Defaults {
                backend: "bw".to_string(),
                bw: BwConfig {
                    folder: Some("team".to_string()),
                    item: Some("shared".to_string()),
                    ..BwConfig::default()
                },
                ..Defaults::default()
            },
            ..Config::default()
        };
        let ctx = StoreContext {
            dir: Path::new("/tmp/project"),
            config: &config,
            project: None,
            repository: None,
        };

        with_mock_bw(&script, || {
            BwBackend.store("API_KEY", "secret", &ctx).unwrap();
            let calls = std::fs::read_to_string(call_log).unwrap();
            assert!(calls.lines().any(|line| line == "edit item item-1"));
            assert!(!calls.lines().any(|line| line == "edit item shared"));
        });
    }

    #[test]
    fn backend_store_rejects_builtin_login_field_names_for_shared_items_before_cli() {
        let state_dir = tempfile::tempdir().unwrap();
        let call_log = state_dir.path().join("bw-calls.log");
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nexit 1\n",
            call_log.display()
        );
        let config = Config {
            defaults: Defaults {
                backend: "bw".to_string(),
                bw: BwConfig {
                    item: Some("shared".to_string()),
                    ..BwConfig::default()
                },
                ..Defaults::default()
            },
            ..Config::default()
        };
        let ctx = StoreContext {
            dir: Path::new("/tmp/project"),
            config: &config,
            project: None,
            repository: None,
        };

        with_mock_bw(&script, || {
            for key in ["password", "username", "PASSWORD", "USERNAME"] {
                let error = BwBackend
                    .store(key, "narrow-secret", &ctx)
                    .expect_err("shared-item login field collisions must be rejected");
                assert!(
                    error
                        .to_string()
                        .contains("conflicts with a built-in login field")
                );
            }
            assert!(
                !call_log.exists(),
                "rejected keys must not invoke Bitwarden CLI"
            );
        });
    }

    #[test]
    fn backend_store_keeps_password_item_mode_available_without_shared_item() {
        let state_dir = tempfile::tempdir().unwrap();
        let call_log = state_dir.path().join("bw-calls.log");
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nif [ \"$1\" = \"create\" ] && [ \"$2\" = \"item\" ]; then cat >/dev/null; exit 0; fi\nexit 1\n",
            call_log.display()
        );
        let config = Config {
            defaults: Defaults {
                backend: "bw".to_string(),
                ..Defaults::default()
            },
            ..Config::default()
        };
        let ctx = StoreContext {
            dir: Path::new("/tmp/project"),
            config: &config,
            project: None,
            repository: None,
        };

        with_mock_bw(&script, || {
            BwBackend
                .store("password", "primary-login-secret", &ctx)
                .unwrap();
            let calls = std::fs::read_to_string(call_log).unwrap();
            assert!(calls.lines().any(|line| line == "create item"));
        });
    }

    #[test]
    fn test_extract_field_from_value_password_prefers_login_over_username() {
        // When both login.password and login.username are present, asking for
        // "password" must return the password field, not the username.
        let item = serde_json::json!({
            "login": { "password": "mypass", "username": "myuser" }
        });
        assert_eq!(
            BwBackend::extract_field_from_value(&item, "password").unwrap(),
            "mypass"
        );
    }

    #[test]
    fn test_extract_field_from_value_username_ignores_password() {
        // When both fields are present, asking for "username" must return the
        // username field, not the password field.
        let item = serde_json::json!({
            "login": { "password": "mypass", "username": "myuser" }
        });
        assert_eq!(
            BwBackend::extract_field_from_value(&item, "username").unwrap(),
            "myuser"
        );
    }

    #[test]
    fn test_extract_field_from_value_custom_field_second_item_selected() {
        // When multiple custom fields exist, the correct one (by name) is returned.
        let item = serde_json::json!({
            "fields": [
                { "name": "other_field", "value": "other_value" },
                { "name": "api_key", "value": "secret123" }
            ]
        });
        assert_eq!(
            BwBackend::extract_field_from_value(&item, "api_key").unwrap(),
            "secret123"
        );
    }

    #[test]
    fn test_base64_encode_one_byte() {
        assert_eq!(base64_encode(b"f"), "Zg==");
    }

    #[test]
    fn test_base64_encode_two_bytes() {
        assert_eq!(base64_encode(b"fo"), "Zm8=");
    }

    #[test]
    fn test_base64_encode_three_bytes() {
        assert_eq!(base64_encode(b"foo"), "Zm9v");
    }

    #[test]
    fn test_base64_encode_six_bytes() {
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn test_base64_encode_binary_bytes() {
        assert_eq!(base64_encode(&[0xff, 0x80, 0x01]), "/4AB");
        assert_eq!(base64_encode(&[0x00, 0xff, 0x10]), "AP8Q");
    }

    #[test]
    fn reference_url_with_folder_returns_bw_url() {
        let config = Box::leak(Box::new(Config {
            defaults: Defaults {
                bw: BwConfig {
                    folder: Some("my-folder".to_string()),
                    ..BwConfig::default()
                },
                ..Defaults::default()
            },
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![],
        }));

        let ctx = StoreContext {
            dir: Path::new("/tmp/project"),
            config,
            project: Some("proj".to_string()),
            repository: None,
        };

        let url = BwBackend.reference_url("API_KEY", &ctx);
        assert_eq!(url.as_deref(), Some("bw://my-folder/API_KEY/password"));
    }

    #[test]
    fn reference_url_without_folder_returns_bw_url() {
        let config = Box::leak(Box::new(Config {
            defaults: Defaults::default(),
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![],
        }));

        let ctx = StoreContext {
            dir: Path::new("/tmp/project"),
            config,
            project: None,
            repository: None,
        };

        let url = BwBackend.reference_url("DB_URL", &ctx);
        assert_eq!(url.as_deref(), Some("bw://DB_URL/password"));
    }

    #[test]
    fn reference_url_with_item_uses_item_name() {
        let config = Box::leak(Box::new(Config {
            defaults: Defaults {
                backend: "bw".to_string(),
                bw: BwConfig {
                    folder: Some("env".to_string()),
                    item: Some("shared-secrets".to_string()),
                    ..BwConfig::default()
                },
                ..Defaults::default()
            },
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![],
        }));

        let ctx = StoreContext {
            dir: Path::new("/tmp/project"),
            config,
            project: None,
            repository: None,
        };

        let url = BwBackend.reference_url("SECRET", &ctx);
        assert_eq!(url.as_deref(), Some("bw://env/shared-secrets/SECRET"));
    }
}
fn base64_encode(data: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let triple = u32::from_be_bytes([0, b0, b1, b2]);
        result.push(CHARS[((triple >> 18) & 0x3F) as usize] as char);
        result.push(CHARS[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            result.push(CHARS[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
        if chunk.len() > 2 {
            result.push(CHARS[(triple & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
    }
    result
}
