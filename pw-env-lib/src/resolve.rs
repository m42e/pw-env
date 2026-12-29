use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Instant;
use tracing::{debug, info, warn};

use crate::backend::bw::BwBackend;
use crate::backend::{self, ResolutionInteraction, ResolveContext, SecretNotFound};
use crate::cache::{CacheLookup, SecretCacheKey, SecretValueCache};
use crate::config::Config;
use crate::env_file::{EntryKind, EnvEntry, EnvFile};

const BITWARDEN_CACHE_KEY_VERSION: &str = "bw-cache-v3-account-identity";

/// Walk up from `dir` to find a `.git` directory, returning the containing folder.
pub(crate) fn find_git_root(dir: &Path) -> Option<PathBuf> {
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

fn find_git_dir(dir: &Path) -> Option<PathBuf> {
    let git_marker = find_git_root(dir)?.join(".git");

    if git_marker.is_dir() {
        return Some(git_marker);
    }

    let gitdir_contents = std::fs::read_to_string(&git_marker).ok()?;
    let gitdir = gitdir_contents.strip_prefix("gitdir:")?.trim();
    let gitdir_path = Path::new(gitdir);

    Some(if gitdir_path.is_absolute() {
        gitdir_path.to_path_buf()
    } else {
        git_marker.parent()?.join(gitdir_path)
    })
}

fn current_git_branch(git_dir: &Path) -> Option<String> {
    let head = std::fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let reference = head.strip_prefix("ref:")?.trim();
    reference.strip_prefix("refs/heads/").map(ToOwned::to_owned)
}

fn parse_git_config(contents: &str) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let mut remotes = BTreeMap::new();
    let mut branch_remotes = BTreeMap::new();
    let mut current_remote: Option<String> = None;
    let mut current_branch: Option<String> = None;

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        if matches!(line.as_bytes().first(), Some(b'#' | b';')) {
            continue;
        }

        if let Some(section) = line
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
        {
            current_remote = None;
            current_branch = None;

            if let Some(name) = section
                .strip_prefix("remote \"")
                .and_then(|value| value.strip_suffix('"'))
            {
                current_remote = Some(name.to_string());
            } else if let Some(name) = section
                .strip_prefix("branch \"")
                .and_then(|value| value.strip_suffix('"'))
            {
                current_branch = Some(name.to_string());
            }
            continue;
        }

        let Some((key, value)) = line.split_once('=') else {
            continue;
        };

        let key = key.trim();
        let value = value.trim();
        if key == "url"
            && let Some(remote) = current_remote.as_ref()
        {
            remotes.entry(remote.clone()).or_insert(value.to_string());
        } else if key == "remote"
            && let Some(branch) = current_branch.as_ref()
        {
            branch_remotes.insert(branch.clone(), value.to_string());
        }
    }

    (remotes, branch_remotes)
}

fn select_git_remote_name(
    remotes: &BTreeMap<String, String>,
    configured_remote: Option<&str>,
) -> Option<String> {
    if remotes.len() == 1 {
        remotes.keys().next().cloned()
    } else if remotes.contains_key("origin") {
        Some("origin".to_string())
    } else {
        configured_remote
            .filter(|remote| remotes.contains_key(*remote))
            .map(ToOwned::to_owned)
    }
}

fn canonical_repository_identifier(value: &str) -> Option<String> {
    let value = value.trim();
    let (authority, path) = value.split_once('/')?;
    if authority.is_empty()
        || path.contains('\\')
        || path.contains('?')
        || path.contains('#')
        || path.contains('@')
        || path.chars().any(char::is_whitespace)
        || path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return None;
    }

    let (host, port) = if authority.starts_with('[') {
        let close = authority.find(']')?;
        let host = &authority[..=close];
        let suffix = &authority[close + 1..];
        if !host[1..host.len() - 1]
            .chars()
            .all(|ch| ch.is_ascii_hexdigit() || ch == ':' || ch == '.')
        {
            return None;
        }
        let port = if suffix.is_empty() {
            ""
        } else {
            suffix.strip_prefix(':')?
        };
        if !port.is_empty() && !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        (host, port)
    } else {
        let (host, port) = authority
            .split_once(':')
            .map(|(host, port)| (host, port))
            .unwrap_or((authority, ""));
        if host.is_empty()
            || !host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
            || (!port.is_empty() && !port.bytes().all(|byte| byte.is_ascii_digit()))
        {
            return None;
        }
        (host, port)
    };
    if host.is_empty() {
        return None;
    }
    let port = if port.is_empty() {
        String::new()
    } else {
        format!(":{port}")
    };
    Some(format!("{}{port}/{path}", host.to_ascii_lowercase()))
}

fn normalize_git_remote_url(url: &str) -> Option<String> {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with('~')
    {
        return None;
    }

    let drive_like_path =
        trimmed.len() >= 3 && trimmed.as_bytes()[1] == b':' && trimmed.as_bytes()[2] == b'/';
    if drive_like_path {
        return None;
    }

    if let Some(identifier) = canonical_repository_identifier(trimmed) {
        return Some(identifier);
    }

    if trimmed.contains("://") {
        let parsed = url::Url::parse(trimmed).ok()?;
        if !matches!(parsed.scheme(), "http" | "https" | "ssh" | "git") {
            return None;
        }
        let host = parsed.host_str()?.to_ascii_lowercase();
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        let port = parsed
            .port()
            .map(|port| format!(":{port}"))
            .unwrap_or_default();
        let path = parsed.path().trim_matches('/');
        return canonical_repository_identifier(&format!("{host}{port}/{path}"));
    }

    // SCP-style Git remotes use `user@host:path`; the user component is not
    // part of repository identity and must never be persisted or logged.
    let host_and_path = trimmed
        .rsplit_once('@')
        .map(|(_, host_and_path)| host_and_path)
        .unwrap_or(trimmed);
    let (host, path) = if host_and_path.starts_with('[') {
        let close = host_and_path.find(']')?;
        let host = &host_and_path[..=close];
        let rest = host_and_path.get(close + 1..)?;
        (host, rest.strip_prefix(':')?)
    } else {
        host_and_path.split_once(':')?
    };
    if host.len() == 1 && path.starts_with('/') && !host.as_bytes()[0].is_ascii_alphabetic() {
        return None;
    }
    let path = path
        .split(['?', '#'])
        .next()
        .unwrap_or_default()
        .trim_matches('/');
    if host.contains('/') {
        return None;
    }

    canonical_repository_identifier(&format!("{}/{path}", host.to_ascii_lowercase()))
}

/// Return a canonical, credential-free repository identifier for metadata and matching.
pub(crate) fn safe_repository_identifier(value: &str) -> Option<String> {
    normalize_git_remote_url(value)
        .or_else(|| canonical_repository_identifier(value))
        .or_else(|| {
            let value = value.trim();
            (!value.is_empty()
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')))
            .then(|| value.to_string())
        })
}

pub(crate) fn repository_identifiers_match(stored: &str, expected: &str) -> bool {
    safe_repository_identifier(stored)
        .zip(safe_repository_identifier(expected))
        .is_some_and(|(stored, expected)| stored == expected)
}

pub fn detect_repository_remote(dir: &Path) -> Option<String> {
    let git_dir = find_git_dir(dir)?;
    let config_contents = std::fs::read_to_string(git_dir.join("config")).ok()?;
    let (remotes, branch_remotes) = parse_git_config(&config_contents);
    let current_branch = current_git_branch(&git_dir);
    let configured_remote = current_branch
        .as_deref()
        .and_then(|branch| branch_remotes.get(branch))
        .map(String::as_str);
    let selected_remote = select_git_remote_name(&remotes, configured_remote)?;
    normalize_git_remote_url(remotes.get(&selected_remote)?.as_str())
}

/// Detect the project name from the git root folder name, falling back to `dir`'s name.
pub fn detect_project_name(dir: &Path) -> Option<String> {
    find_git_root(dir)
        .and_then(|root| root.file_name().map(|n| n.to_string_lossy().into_owned()))
        .or_else(|| dir.file_name().map(|n| n.to_string_lossy().into_owned()))
}

fn format_credential_fetch_audit(
    env_path: &Path,
    dir: &Path,
    project: Option<&str>,
    backend: &str,
    key: &str,
) -> String {
    let project_root = find_git_root(dir).unwrap_or_else(|| dir.to_path_buf());
    let project_name = project
        .filter(|name| !name.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| {
            project_root
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| "unknown".to_string());

    format!(
        "AUDIT credential_fetch project={} project_root={} folder={} env_file={} backend={} key={}",
        project_name,
        project_root.display(),
        dir.display(),
        env_path.display(),
        backend,
        key
    )
}

fn log_credential_fetch_audit(
    env_path: &Path,
    dir: &Path,
    project: Option<&str>,
    backend: &str,
    key: &str,
) {
    info!(
        "{}",
        format_credential_fetch_audit(env_path, dir, project, backend, key)
    );
}

fn cache_entry_kind(entry: &EnvEntry) -> &'static str {
    match entry.kind {
        EntryKind::Empty => "empty",
        EntryKind::OpReference(_) => "op-reference",
        EntryKind::BwReference(_) => "bw-reference",
        EntryKind::Plaintext(_) => "plaintext",
    }
}

fn cache_backend_config(config: &Config, dir: &Path, backend: &str) -> String {
    let serialized = match backend {
        "op" => serde_json::to_string(config.effective_op(dir)),
        "bw" => serde_json::to_string(config.effective_bw(dir)),
        "gpg" => serde_json::to_string(config.effective_gpg(dir)),
        _ => Ok("{}".to_string()),
    };

    let serialized = serialized.unwrap_or_else(|_| "{}".to_string());
    if backend == "bw" {
        format!("{BITWARDEN_CACHE_KEY_VERSION}:{serialized}")
    } else {
        serialized
    }
}

fn bitwarden_cache_enabled(config: &Config, dir: &Path) -> bool {
    config
        .effective_bw(dir)
        .cache_identity
        .as_deref()
        .is_some_and(|identity| !identity.trim().is_empty())
}

fn build_secret_cache_key(
    env_path: &Path,
    entry: &EnvEntry,
    backend: &str,
    ctx: &ResolveContext,
) -> SecretCacheKey {
    SecretCacheKey {
        env_path: env_path.to_string_lossy().into_owned(),
        backend: backend.to_string(),
        entry_key: entry.key.clone(),
        entry_kind: cache_entry_kind(entry).to_string(),
        raw_value: entry.raw_value.clone(),
        project: ctx.project.clone(),
        repository: ctx.repository.clone(),
        effective_item: match backend {
            "op" | "bw" => ctx.config.effective_item(ctx.dir).map(ToOwned::to_owned),
            _ => None,
        },
        backend_config: cache_backend_config(ctx.config, ctx.dir, backend),
    }
}

/// Answer an entry from the cache, returning whether the backend can be skipped.
fn resolve_from_cache<'a>(
    secret_cache: &mut SecretValueCache,
    cache_key: &SecretCacheKey,
    entry: &'a EnvEntry,
    backend_name: &str,
    resolved: &mut BTreeMap<String, String>,
    cached_missing: &mut BTreeSet<&'a str>,
) -> bool {
    match secret_cache.lookup(cache_key) {
        CacheLookup::Found(value) => {
            debug!("Resolved {} via cached {backend_name} value", entry.key);
            resolved.insert(entry.key.clone(), value);
            true
        }
        CacheLookup::Missing => {
            info!(
                "Skipped {}: an earlier {backend_name} lookup found no such entry",
                entry.key
            );
            cached_missing.insert(&entry.key);
            true
        }
        CacheLookup::Miss => false,
    }
}

/// Cache a failed lookup only if the backend confirmed that the entry does not exist.
fn cache_if_not_found(
    secret_cache: &mut SecretValueCache,
    cache_key: Option<&SecretCacheKey>,
    error: &anyhow::Error,
) {
    if let Some(cache_key) = cache_key
        && error.is::<SecretNotFound>()
    {
        secret_cache.set_missing(cache_key);
    }
}

fn build_env_lookup_context<'a>(
    env_file: &'a EnvFile,
    config: &'a Config,
    interaction: Option<&'a dyn ResolutionInteraction>,
) -> ResolveContext<'a> {
    let dir = env_file.project_path();
    ResolveContext {
        dir,
        config,
        project: detect_project_name(dir),
        repository: detect_repository_remote(dir),
        interaction,
    }
}

/// Resolve all entries from an .env file to their secret values.
/// Returns a map of KEY -> resolved_value.
/// When `config.effective_source_all(dir)` is true, plaintext (non-secret) values from the
/// `.env` file are also included in the returned map alongside the resolved secret values.
pub fn resolve_env_file(
    env_file: &EnvFile,
    config: &Config,
    dir: &Path,
) -> Result<BTreeMap<String, String>> {
    resolve_env_file_with_options(env_file, config, dir, None, false)
}

/// Resolve all entries from an `.env` file with optional application-provided UI hooks.
pub fn resolve_env_file_with_interaction(
    env_file: &EnvFile,
    config: &Config,
    dir: &Path,
    interaction: Option<&dyn ResolutionInteraction>,
) -> Result<BTreeMap<String, String>> {
    resolve_env_file_with_options(env_file, config, dir, interaction, false)
}

/// Resolve all entries while permitting unresolved managed keys.
///
/// This is intended for diagnostic commands that need to report partial
/// results. Commands that export or execute with secrets should use the
/// fail-closed defaults in [`resolve_env_file`] instead.
pub fn resolve_env_file_allow_missing(
    env_file: &EnvFile,
    config: &Config,
    dir: &Path,
    interaction: Option<&dyn ResolutionInteraction>,
) -> Result<BTreeMap<String, String>> {
    resolve_env_file_with_options(env_file, config, dir, interaction, true)
}

fn resolve_env_file_with_options(
    env_file: &EnvFile,
    config: &Config,
    dir: &Path,
    interaction: Option<&dyn ResolutionInteraction>,
    allow_missing: bool,
) -> Result<BTreeMap<String, String>> {
    let started_at = Instant::now();
    let mut resolved = BTreeMap::new();
    let mut bitwarden_duration_ms = 0u128;
    let lookup_dir = env_file.project_path();
    let source_all = config.effective_source_all(lookup_dir);
    let entries = env_file.resolvable_entries();

    if entries.is_empty() && !source_all {
        debug!("No resolvable entries found in .env file");
        return Ok(resolved);
    }

    // When source_all is enabled but there are no resolvable (secret) entries,
    // skip backend resolution and just return the plaintext values.
    if entries.is_empty() {
        let has_plaintext_values = env_file
            .entries()
            .iter()
            .any(|entry| matches!(&entry.kind, EntryKind::Plaintext(_)));
        if source_all && has_plaintext_values {
            Config::ensure_secret_fetch_approved(env_file)?;
        }

        debug!("No resolvable entries found; returning plaintext values via source_all");
        for entry in env_file.entries() {
            if let EntryKind::Plaintext(value) = &entry.kind {
                resolved.insert(entry.key.clone(), value.clone());
            }
        }
        return Ok(resolved);
    }

    Config::ensure_secret_fetch_approved(env_file)?;

    let ctx = build_env_lookup_context(env_file, config, interaction);
    let project = ctx.project.clone();
    debug!("Detected project name: {:?}", project);

    let mut secret_cache = SecretValueCache::load(config.effective_cache(lookup_dir));
    let mut cached_missing: BTreeSet<&str> = BTreeSet::new();

    let default_backend_name = config.effective_backend(lookup_dir);
    info!(
        "Resolving {} entries using default backend '{}'",
        entries.len(),
        default_backend_name
    );

    // Group entries by which backend will handle them
    let mut op_entries: Vec<&EnvEntry> = Vec::new();
    let mut bw_entries: Vec<&EnvEntry> = Vec::new();
    let mut default_entries: Vec<&EnvEntry> = Vec::new();

    for entry in &entries {
        match &entry.kind {
            EntryKind::OpReference(_) => op_entries.push(entry),
            EntryKind::BwReference(_) => bw_entries.push(entry),
            EntryKind::Empty => default_entries.push(entry),
            EntryKind::Plaintext(_) => {} // skip plaintext, not resolvable
        }
    }

    // Resolve op:// references
    if !op_entries.is_empty() {
        let backend = backend::create_backend("op")?;
        for entry in &op_entries {
            let cache_key = build_secret_cache_key(env_file.path(), entry, "op", &ctx);
            if resolve_from_cache(
                &mut secret_cache,
                &cache_key,
                entry,
                "1Password",
                &mut resolved,
                &mut cached_missing,
            ) {
                continue;
            }

            let reference = match &entry.kind {
                EntryKind::OpReference(r) => Some(r.as_str()),
                _ => None,
            };
            match backend.resolve(&entry.key, reference, &ctx) {
                Ok(value) => {
                    info!("Resolved {} via 1Password", entry.key);
                    secret_cache.set(&cache_key, &value);
                    log_credential_fetch_audit(
                        env_file.path(),
                        dir,
                        project.as_deref(),
                        backend.name(),
                        &entry.key,
                    );
                    resolved.insert(entry.key.clone(), value);
                }
                Err(e) => {
                    cache_if_not_found(&mut secret_cache, Some(&cache_key), &e);
                    warn!("Failed to resolve {} via 1Password: {e}", entry.key);
                }
            }
        }
    }

    let use_bitwarden_batch_for_defaults = default_backend_name == "bw";
    let use_one_password_batch_for_defaults = default_backend_name == "op";
    if use_bitwarden_batch_for_defaults {
        bw_entries.extend(default_entries.iter().copied());
    }

    // Resolve all Bitwarden-backed entries through the batch path.
    if !bw_entries.is_empty() {
        let bw_started_at = Instant::now();
        let mut uncached_bw_entries: Vec<&EnvEntry> = Vec::new();
        let mut bw_cache_keys: BTreeMap<String, SecretCacheKey> = BTreeMap::new();
        let bw_cache_enabled = bitwarden_cache_enabled(config, dir);

        for entry in &bw_entries {
            if bw_cache_enabled {
                let cache_key = build_secret_cache_key(env_file.path(), entry, "bw", &ctx);
                if resolve_from_cache(
                    &mut secret_cache,
                    &cache_key,
                    entry,
                    "Bitwarden",
                    &mut resolved,
                    &mut cached_missing,
                ) {
                    continue;
                }
                bw_cache_keys.insert(entry.key.clone(), cache_key);
            }

            uncached_bw_entries.push(entry);
        }

        if !uncached_bw_entries.is_empty() {
            // Collect all (key, reference) pairs for the batch call
            let batch_keys: Vec<(&str, Option<&str>)> = uncached_bw_entries
                .iter()
                .map(|entry| {
                    let reference = match &entry.kind {
                        EntryKind::BwReference(r) => Some(r.as_str()),
                        _ => None,
                    };
                    (entry.key.as_str(), reference)
                })
                .collect();

            let mut progress = ctx.interaction.map(|interaction| {
                interaction.start_progress(&format!(
                    "Bitwarden: resolving {} uncached entries",
                    uncached_bw_entries.len()
                ))
            });
            let batch_results = BwBackend::resolve_batch(&batch_keys, &ctx);

            for entry in &uncached_bw_entries {
                if let Some(progress) = progress.as_mut() {
                    progress.set_message(&format!("Bitwarden: resolving {}", entry.key));
                }
                match batch_results.get(&entry.key) {
                    Some(Ok(value)) => {
                        if let Some(progress) = progress.as_mut() {
                            progress.set_message(&format!("Bitwarden: resolved {}", entry.key));
                        }
                        info!("Resolved {} via Bitwarden", entry.key);
                        if let Some(cache_key) = bw_cache_keys.get(&entry.key) {
                            secret_cache.set(cache_key, value);
                        }
                        log_credential_fetch_audit(
                            env_file.path(),
                            dir,
                            project.as_deref(),
                            "Bitwarden",
                            &entry.key,
                        );
                        resolved.insert(entry.key.clone(), value.clone());
                    }
                    Some(Err(e)) => {
                        cache_if_not_found(&mut secret_cache, bw_cache_keys.get(&entry.key), e);
                        warn!("Failed to resolve {} via Bitwarden: {e}", entry.key);
                    }
                    None => {
                        warn!("No result for {} from Bitwarden batch resolve", entry.key);
                    }
                }
            }
            if let Some(progress) = progress.as_mut() {
                progress.finish(&format!(
                    "Bitwarden: resolved {}/{} uncached entries",
                    uncached_bw_entries
                        .iter()
                        .filter(|entry| resolved.contains_key(&entry.key))
                        .count(),
                    uncached_bw_entries.len()
                ));
            }
            bitwarden_duration_ms = bw_started_at.elapsed().as_millis();
        }
    }

    if use_one_password_batch_for_defaults {
        let mut uncached_op_entries: Vec<&EnvEntry> = Vec::new();
        let mut op_cache_keys: BTreeMap<String, SecretCacheKey> = BTreeMap::new();

        for entry in &default_entries {
            let cache_key = build_secret_cache_key(env_file.path(), entry, "op", &ctx);
            if resolve_from_cache(
                &mut secret_cache,
                &cache_key,
                entry,
                "1Password",
                &mut resolved,
                &mut cached_missing,
            ) {
                continue;
            }

            op_cache_keys.insert(entry.key.clone(), cache_key);
            uncached_op_entries.push(entry);
        }

        if !uncached_op_entries.is_empty() {
            let batch_keys: Vec<&str> = uncached_op_entries
                .iter()
                .map(|entry| entry.key.as_str())
                .collect();
            let batch_results = crate::backend::op::OpBackend::resolve_batch(&batch_keys, &ctx);

            for entry in &uncached_op_entries {
                match batch_results.get(&entry.key) {
                    Some(Ok(value)) => {
                        info!("Resolved {} via 1Password", entry.key);
                        if let Some(cache_key) = op_cache_keys.get(&entry.key) {
                            secret_cache.set(cache_key, value);
                        }
                        log_credential_fetch_audit(
                            env_file.path(),
                            dir,
                            project.as_deref(),
                            "1Password",
                            &entry.key,
                        );
                        resolved.insert(entry.key.clone(), value.clone());
                    }
                    Some(Err(error)) => {
                        if error.is::<backend::op::AmbiguousItems>() {
                            anyhow::bail!("{error}");
                        }
                        cache_if_not_found(&mut secret_cache, op_cache_keys.get(&entry.key), error);
                        warn!("Failed to resolve {} via 1Password: {error}", entry.key);
                    }
                    None => {
                        warn!("No result for {} from 1Password batch resolve", entry.key);
                    }
                }
            }
        }
    }

    // Resolve empty entries via the default backend
    if !default_entries.is_empty()
        && !use_bitwarden_batch_for_defaults
        && !use_one_password_batch_for_defaults
    {
        // For GPG backend, resolve all at once since it decrypts the whole file
        if default_backend_name == "gpg" {
            let mut uncached_gpg_entries: Vec<&EnvEntry> = Vec::new();
            let mut gpg_cache_keys: BTreeMap<String, SecretCacheKey> = BTreeMap::new();

            for entry in &default_entries {
                let cache_key = build_secret_cache_key(env_file.path(), entry, "gpg", &ctx);
                if resolve_from_cache(
                    &mut secret_cache,
                    &cache_key,
                    entry,
                    "GPG",
                    &mut resolved,
                    &mut cached_missing,
                ) {
                    continue;
                }

                gpg_cache_keys.insert(entry.key.clone(), cache_key);
                uncached_gpg_entries.push(entry);
            }

            if uncached_gpg_entries.is_empty() {
                debug!("Resolved all GPG-backed entries from cache");
            } else {
                match crate::backend::gpg::GpgBackend::resolve_all(&ctx) {
                    Ok(all_values) => {
                        for entry in &uncached_gpg_entries {
                            if let Some(value) = all_values.get(&entry.key) {
                                info!("Resolved {} via GPG", entry.key);
                                if let Some(cache_key) = gpg_cache_keys.get(&entry.key) {
                                    secret_cache.set(cache_key, value);
                                }
                                log_credential_fetch_audit(
                                    env_file.path(),
                                    dir,
                                    project.as_deref(),
                                    "GPG",
                                    &entry.key,
                                );
                                resolved.insert(entry.key.clone(), value.clone());
                            } else {
                                if let Some(cache_key) = gpg_cache_keys.get(&entry.key) {
                                    secret_cache.set_missing(cache_key);
                                }
                                warn!("Key '{}' not found in GPG encrypted file", entry.key);
                            }
                        }
                    }
                    Err(e) => {
                        warn!("Failed to decrypt GPG file: {e}");
                    }
                }
            }
        } else {
            let backend = backend::create_backend(default_backend_name)?;
            let bitwarden_default_started_at =
                matches!(backend.name(), "Bitwarden").then(Instant::now);
            for entry in &default_entries {
                let cache_key =
                    build_secret_cache_key(env_file.path(), entry, default_backend_name, &ctx);
                if resolve_from_cache(
                    &mut secret_cache,
                    &cache_key,
                    entry,
                    backend.name(),
                    &mut resolved,
                    &mut cached_missing,
                ) {
                    continue;
                }

                match backend.resolve(&entry.key, None, &ctx) {
                    Ok(value) => {
                        info!("Resolved {} via {}", entry.key, backend.name());
                        secret_cache.set(&cache_key, &value);
                        log_credential_fetch_audit(
                            env_file.path(),
                            dir,
                            project.as_deref(),
                            backend.name(),
                            &entry.key,
                        );
                        resolved.insert(entry.key.clone(), value);
                    }
                    Err(e) => {
                        if e.is::<backend::op::AmbiguousItems>() {
                            return Err(e);
                        }
                        cache_if_not_found(&mut secret_cache, Some(&cache_key), &e);
                        warn!(
                            "Failed to resolve {} via {}: {e}",
                            entry.key,
                            backend.name()
                        );
                    }
                }
            }
            if let Some(backend_started_at) = bitwarden_default_started_at {
                bitwarden_duration_ms =
                    bitwarden_duration_ms.saturating_add(backend_started_at.elapsed().as_millis());
            }
        }
    }

    // When source_all is enabled, include plaintext values only for names without
    // a managed declaration. A failed managed lookup must remain unresolved.
    if source_all {
        let managed_keys = entries
            .iter()
            .map(|entry| entry.key.as_str())
            .collect::<BTreeSet<_>>();
        for entry in env_file.entries() {
            if let EntryKind::Plaintext(value) = &entry.kind
                && !managed_keys.contains(entry.key.as_str())
            {
                resolved
                    .entry(entry.key.clone())
                    .or_insert_with(|| value.clone());
            }
        }
    }

    if !allow_missing {
        let missing = entries
            .iter()
            .filter(|entry| !resolved.contains_key(&entry.key))
            .map(|entry| entry.key.as_str())
            .collect::<Vec<_>>();
        if !missing.is_empty() {
            let hint = if missing.iter().any(|key| cached_missing.contains(key)) {
                " (using a cached lookup; if you have added them since, run `pw-env cache clear`)"
            } else {
                ""
            };
            anyhow::bail!(
                "failed to resolve required environment entries: {}{hint}",
                missing.join(", ")
            );
        }
    }

    let total_duration_ms = started_at.elapsed().as_millis();
    debug!(
        total_entries = entries.len(),
        resolved_count = resolved.len(),
        unresolved_count = entries.len().saturating_sub(resolved.len()),
        total_duration_ms,
        bitwarden_duration_ms,
        bitwarden_share_percent = bitwarden_duration_ms
            .checked_mul(100)
            .and_then(|duration| duration.checked_div(total_duration_ms))
            .unwrap_or_default() as u64,
        "Resolve env file finished"
    );

    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn unique_subdir(name: &str) -> std::path::PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("current time should be after unix epoch")
            .as_nanos();
        std::env::temp_dir().join(format!("pw-env-{name}-{}-{nonce}", std::process::id()))
    }

    #[test]
    fn formats_audit_log_with_folder_and_env_file() {
        let unique = format!(
            "pw-env-audit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("current time should be after unix epoch")
                .as_nanos()
        );
        let root = std::env::temp_dir().join(unique);
        let dir = root.join("service");
        let env_path = dir.join(".env");

        fs::create_dir_all(root.join(".git")).expect("should create git root marker");
        fs::create_dir_all(&dir).expect("should create working directory");

        let line = format_credential_fetch_audit(
            &env_path,
            &dir,
            Some("pw-env"),
            "1Password",
            "DATABASE_URL",
        );

        assert!(line.contains("AUDIT credential_fetch"));
        assert!(line.contains("project=pw-env"));
        assert!(line.contains(&format!("project_root={}", root.display())));
        assert!(line.contains(&format!("folder={}", dir.display())));
        assert!(line.contains(&format!("env_file={}", env_path.display())));
        assert!(line.contains("backend=1Password"));
        assert!(line.contains("key=DATABASE_URL"));

        fs::remove_dir_all(&root).expect("should clean up temp directories");
    }

    #[test]
    fn find_git_root_returns_none_when_no_git_above() {
        let root = unique_subdir("no-git");
        let dir = root.join("a/b/c");
        fs::create_dir_all(&dir).unwrap();

        let result = find_git_root(&dir);
        let _ = fs::remove_dir_all(&root);
        assert!(result.is_none());
    }

    #[test]
    fn find_git_root_finds_root_above_subdir() {
        let root = unique_subdir("git-root");
        let repo_dir = root.join("repo");
        let subdir = repo_dir.join("src/components");

        fs::create_dir_all(repo_dir.join(".git")).unwrap();
        fs::create_dir_all(&subdir).unwrap();

        let result = find_git_root(&subdir);
        let _ = fs::remove_dir_all(&root);
        assert!(result.is_some());
        let found = result.unwrap();
        assert_eq!(found.file_name().unwrap(), "repo");
    }

    #[test]
    fn find_git_dir_resolves_relative_gitdir_file() {
        let root = unique_subdir("gitdir-relative");
        let repo_dir = root.join("repo");
        let worktree_dir = repo_dir.join("worktree");
        let actual_git_dir = repo_dir.join(".git/worktrees/worktree");

        fs::create_dir_all(&worktree_dir).unwrap();
        fs::create_dir_all(&actual_git_dir).unwrap();
        fs::write(
            worktree_dir.join(".git"),
            "gitdir: ../.git/worktrees/worktree\n",
        )
        .unwrap();

        let result = find_git_dir(&worktree_dir);
        let _ = fs::remove_dir_all(&root);

        assert_eq!(
            result,
            Some(worktree_dir.join("../.git/worktrees/worktree"))
        );
    }

    #[test]
    fn find_git_dir_resolves_absolute_gitdir_file() {
        let root = unique_subdir("gitdir-absolute");
        let repo_dir = root.join("repo");
        let actual_git_dir = root.join("actual.git");

        fs::create_dir_all(&repo_dir).unwrap();
        fs::create_dir_all(&actual_git_dir).unwrap();
        fs::write(
            repo_dir.join(".git"),
            format!("gitdir: {}\n", actual_git_dir.display()),
        )
        .unwrap();

        let result = find_git_dir(&repo_dir);
        let _ = fs::remove_dir_all(&root);

        assert_eq!(result, Some(actual_git_dir));
    }

    #[test]
    fn find_git_dir_returns_none_for_malformed_gitdir_file() {
        let root = unique_subdir("gitdir-malformed");
        let repo_dir = root.join("repo");

        fs::create_dir_all(&repo_dir).unwrap();
        fs::write(repo_dir.join(".git"), "not-a-gitdir-line\n").unwrap();

        let result = find_git_dir(&repo_dir);
        let _ = fs::remove_dir_all(&root);

        assert_eq!(result, None);
    }

    #[test]
    fn current_git_branch_returns_none_for_detached_head() {
        let root = unique_subdir("git-branch-detached");
        let git_dir = root.join(".git");

        fs::create_dir_all(&git_dir).unwrap();
        fs::write(git_dir.join("HEAD"), "0123456789abcdef\n").unwrap();

        let result = current_git_branch(&git_dir);
        let _ = fs::remove_dir_all(&root);

        assert_eq!(result, None);
    }

    #[test]
    fn current_git_branch_returns_none_for_non_branch_reference() {
        let root = unique_subdir("git-branch-non-head");
        let git_dir = root.join(".git");

        fs::create_dir_all(&git_dir).unwrap();
        fs::write(git_dir.join("HEAD"), "ref: refs/tags/v1.0.0\n").unwrap();

        let result = current_git_branch(&git_dir);
        let _ = fs::remove_dir_all(&root);

        assert_eq!(result, None);
    }

    #[test]
    fn detect_project_name_uses_folder_name_when_no_git() {
        let root = unique_subdir("proj-name");
        let dir = root.join("my-cool-project");
        fs::create_dir_all(&dir).unwrap();

        let name = detect_project_name(&dir);
        let _ = fs::remove_dir_all(&root);
        assert_eq!(name.as_deref(), Some("my-cool-project"));
    }

    #[test]
    fn detect_project_name_uses_git_root_name() {
        let root = unique_subdir("proj-git-name");
        let repo_dir = root.join("my-repo");
        let subdir = repo_dir.join("packages/api");

        fs::create_dir_all(repo_dir.join(".git")).unwrap();
        fs::create_dir_all(&subdir).unwrap();

        let name = detect_project_name(&subdir);
        let _ = fs::remove_dir_all(&root);
        assert_eq!(name.as_deref(), Some("my-repo"));
    }

    #[test]
    fn inherited_env_lookup_context_uses_the_approved_owner_repository() {
        let root = unique_subdir("inherited-env-owner-context");
        let owner = root.join("owner-project");
        let nested = owner.join("nested-project");
        fs::create_dir_all(owner.join(".git")).unwrap();
        fs::create_dir_all(nested.join(".git")).unwrap();
        fs::write(
            owner.join(".git/config"),
            "[remote \"origin\"]\n url = git@github.com:example/owner.git\n",
        )
        .unwrap();
        fs::write(
            nested.join(".git/config"),
            "[remote \"origin\"]\n url = git@github.com:example/nested.git\n",
        )
        .unwrap();
        let env_path = owner.join(".env");
        fs::write(&env_path, "API_KEY=\n").unwrap();
        let env_file = EnvFile::parse(&env_path).unwrap();
        let owner = owner.canonicalize().unwrap();
        let nested = nested.canonicalize().unwrap();
        let config = Config {
            defaults: crate::config::Defaults::default(),
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig::default(),
            projects: vec![
                crate::config::ProjectOverride {
                    path: owner.to_string_lossy().into_owned(),
                    op: Some(crate::config::OpConfig {
                        item: Some("owner-item".to_string()),
                        ..crate::config::OpConfig::default()
                    }),
                    ..crate::config::ProjectOverride::default()
                },
                crate::config::ProjectOverride {
                    path: nested.to_string_lossy().into_owned(),
                    op: Some(crate::config::OpConfig {
                        item: Some("nested-item".to_string()),
                        ..crate::config::OpConfig::default()
                    }),
                    ..crate::config::ProjectOverride::default()
                },
            ],
        };

        let context = build_env_lookup_context(&env_file, &config, None);

        assert_eq!(context.dir, owner);
        assert_eq!(context.project.as_deref(), Some("owner-project"));
        assert_eq!(
            context.repository.as_deref(),
            Some("github.com/example/owner.git")
        );
        assert_eq!(config.effective_item(context.dir), Some("owner-item"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detect_repository_remote_prefers_origin_when_multiple_remotes_exist() {
        let root = unique_subdir("remote-origin");
        let repo_dir = root.join("repo");
        let subdir = repo_dir.join("service");
        let git_dir = repo_dir.join(".git");

        fs::create_dir_all(&git_dir).unwrap();
        fs::create_dir_all(&subdir).unwrap();
        fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(
            git_dir.join("config"),
            "[remote \"backup\"]\n\turl = git@github.com:example/backup.git\n[remote \"origin\"]\n\turl = git@github.com:example/origin.git\n[branch \"main\"]\n\tremote = backup\n",
        )
        .unwrap();

        let remote = detect_repository_remote(&subdir);
        let _ = fs::remove_dir_all(&root);

        assert_eq!(remote.as_deref(), Some("github.com/example/origin.git"));
    }

    #[test]
    fn detect_repository_remote_uses_branch_remote_when_multiple_without_origin() {
        let root = unique_subdir("remote-branch");
        let repo_dir = root.join("repo");
        let subdir = repo_dir.join("service");
        let git_dir = repo_dir.join(".git");

        fs::create_dir_all(&git_dir).unwrap();
        fs::create_dir_all(&subdir).unwrap();
        fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(
            git_dir.join("config"),
            "[remote \"upstream\"]\n\turl = https://github.com/example/upstream.git\n[remote \"mirror\"]\n\turl = https://github.com/example/mirror.git\n[branch \"main\"]\n\tremote = upstream\n",
        )
        .unwrap();

        let remote = detect_repository_remote(&subdir);
        let _ = fs::remove_dir_all(&root);

        assert_eq!(remote.as_deref(), Some("github.com/example/upstream.git"));
    }

    #[test]
    fn detect_repository_remote_returns_none_for_local_path_remote() {
        let root = unique_subdir("remote-local");
        let repo_dir = root.join("repo");
        let subdir = repo_dir.join("service");
        let git_dir = repo_dir.join(".git");

        fs::create_dir_all(&git_dir).unwrap();
        fs::create_dir_all(&subdir).unwrap();
        fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(
            git_dir.join("config"),
            "[remote \"origin\"]\n\turl = ../local/repo.git\n[branch \"main\"]\n\tremote = origin\n",
        )
        .unwrap();

        let remote = detect_repository_remote(&subdir);
        let _ = fs::remove_dir_all(&root);

        assert!(remote.is_none());
    }

    #[test]
    fn parse_git_config_ignores_comments_and_malformed_sections() {
        let config = r#"
[remote "origin"]
  url = git@github.com:example/repo.git
[branch "main"]
  remote = origin
; comment line should be ignored
#[branch "shadow"]
branch "broken"]
  remote = backup
"#;

        let (remotes, branch_remotes) = parse_git_config(config);
        assert_eq!(remotes.len(), 1);
        assert_eq!(
            remotes.get("origin").map(String::as_str),
            Some("git@github.com:example/repo.git")
        );
        assert_eq!(branch_remotes.len(), 1);
        assert_eq!(
            branch_remotes.get("main").map(String::as_str),
            Some("backup")
        );
    }

    #[test]
    fn select_git_remote_name_handles_empty_and_single_remote_maps() {
        let empty = BTreeMap::new();
        assert_eq!(select_git_remote_name(&empty, Some("origin")), None);

        let mut single = BTreeMap::new();
        single.insert(
            "upstream".to_string(),
            "git@github.com:example/repo.git".to_string(),
        );
        assert_eq!(
            select_git_remote_name(&single, Some("origin")).as_deref(),
            Some("upstream")
        );
    }

    #[test]
    fn normalize_git_remote_url_rejects_local_and_windows_paths() {
        for candidate in [
            "",
            "file:///tmp/repo.git",
            "/tmp/repo.git",
            "./repo.git",
            "../repo.git",
            "~/repo.git",
            "C:/repo.git",
        ] {
            assert_eq!(
                normalize_git_remote_url(candidate),
                None,
                "candidate={candidate}"
            );
        }
    }

    #[test]
    fn normalize_git_remote_url_accepts_supported_remote_forms() {
        assert_eq!(
            normalize_git_remote_url("https://github.com/example/repo.git").as_deref(),
            Some("github.com/example/repo.git")
        );
        assert_eq!(
            normalize_git_remote_url("git@github.com:example/repo.git").as_deref(),
            Some("github.com/example/repo.git")
        );
        assert_eq!(
            normalize_git_remote_url("github.com:example/repo.git").as_deref(),
            Some("github.com/example/repo.git")
        );
    }

    #[test]
    fn canonical_repository_identifier_rejects_each_unsafe_path_value() {
        for candidate in [
            "example.com/",
            "example.com//repo",
            "example.com/repo/",
            "example.com/repo\\private",
            "example.com/repo?token=value",
            "example.com/repo#fragment",
            "example.com/repo@other-host",
            "example.com/repo name",
            "example.com/repo//nested",
            "example.com/repo/./nested",
            "example.com/repo/../nested",
        ] {
            assert_eq!(
                canonical_repository_identifier(candidate),
                None,
                "candidate={candidate}"
            );
        }
    }

    #[test]
    fn canonical_repository_identifier_validates_authorities_and_ipv6_ports() {
        assert_eq!(
            canonical_repository_identifier("example.com:8443/repo.git").as_deref(),
            Some("example.com:8443/repo.git")
        );
        assert_eq!(
            canonical_repository_identifier("[2001:DB8::1]/repo.git").as_deref(),
            Some("[2001:db8::1]/repo.git")
        );
        assert_eq!(
            canonical_repository_identifier("[::ffff:192.0.2.1]:8443/repo.git").as_deref(),
            Some("[::ffff:192.0.2.1]:8443/repo.git")
        );
        assert_eq!(
            canonical_repository_identifier("[2001:dbz::1]/repo.git"),
            None
        );
        assert_eq!(canonical_repository_identifier("[::1]:84x/repo.git"), None);
        assert_eq!(canonical_repository_identifier(":/repo.git"), None);
        assert_eq!(canonical_repository_identifier("_invalid/repo.git"), None);
    }

    #[test]
    fn normalize_git_remote_url_handles_bracketed_scp_hosts_and_paths() {
        assert_eq!(
            normalize_git_remote_url("[2001:db8::1]:example/repo.git").as_deref(),
            Some("[2001:db8::1]/example/repo.git")
        );
        assert_eq!(
            normalize_git_remote_url("user@a:/repo.git").as_deref(),
            Some("a/repo.git")
        );
        assert_eq!(normalize_git_remote_url("user@1:/repo.git"), None);
        assert_eq!(normalize_git_remote_url("user@bad/host:repo.git"), None);
    }

    #[test]
    fn normalize_git_remote_url_relies_on_canonical_validation_for_paths_and_hosts() {
        for candidate in [
            "file://example.com/repo.git",
            "/github.com/example/repo.git",
            "https://example.com",
            "user@:repo.git",
            "user@bad host:repo.git",
            "user@?bad:repo.git",
            "user@#bad:repo.git",
            "user@host:",
            "user@host:repo\\private",
            "user@host:repo name",
        ] {
            assert_eq!(
                normalize_git_remote_url(candidate),
                None,
                "candidate={candidate}"
            );
        }
    }

    #[test]
    fn repository_identifier_discards_credentials_query_and_fragment() {
        let https = normalize_git_remote_url(
            "https://build-user:ghp_dummy-secret@GitHub.com:443/example/repo.git?access_token=query-secret#fragment-secret",
        );
        assert_eq!(https.as_deref(), Some("github.com/example/repo.git"));

        let ssh = normalize_git_remote_url(
            "ssh://automation:private-token@github.com:2222/example/repo.git?token=other-secret#ignored",
        );
        assert_eq!(ssh.as_deref(), Some("github.com:2222/example/repo.git"));

        let scp = normalize_git_remote_url(
            "git:ghp_dummy-secret@github.com:example/repo.git?token=query-secret#fragment",
        );
        assert_eq!(scp.as_deref(), Some("github.com/example/repo.git"));

        for identifier in [&https, &ssh, &scp] {
            let value = identifier.as_deref().unwrap();
            assert!(!value.contains("ghp_dummy-secret"));
            assert!(!value.contains("private-token"));
            assert!(!value.contains("query-secret"));
            assert!(!value.contains("fragment-secret"));
        }
    }

    #[test]
    fn repository_identifier_matches_legacy_credential_bearing_metadata_safely() {
        assert!(repository_identifiers_match(
            "https://old-user:old-token@github.com/example/repo.git?token=also-old",
            "git@github.com:example/repo.git"
        ));
        assert!(!repository_identifiers_match(
            "https://old-user:old-token@github.com/example/other.git?token=also-old",
            "github.com/example/repo.git"
        ));
        assert!(!repository_identifiers_match(
            "git+https://user:token@host.example/repo.git",
            "git+https://user:token@host.example/repo.git"
        ));
    }

    #[test]
    fn detect_repository_remote_never_returns_url_credentials() {
        let root = unique_subdir("remote-credentials");
        let git_dir = root.join(".git");
        fs::create_dir_all(&git_dir).unwrap();
        fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(
            git_dir.join("config"),
            "[remote \"origin\"]\n\turl = https://deploy-user:ghp_dummy-secret@github.com/example/repo.git?access_token=query-secret#ignored\n[branch \"main\"]\n\tremote = origin\n",
        )
        .unwrap();

        let remote = detect_repository_remote(&root).unwrap();
        let _ = fs::remove_dir_all(&root);

        assert_eq!(remote, "github.com/example/repo.git");
        assert!(!remote.contains("ghp_dummy-secret"));
        assert!(!remote.contains("query-secret"));
    }

    #[test]
    fn normalize_git_remote_url_rejects_invalid_scp_like_hosts() {
        assert_eq!(normalize_git_remote_url("/github.com:repo.git"), None);
        assert_eq!(normalize_git_remote_url(":repo.git"), None);
    }

    #[test]
    fn normalize_git_remote_url_rejects_non_alphabetic_windows_drive_prefixes() {
        assert_eq!(normalize_git_remote_url("1:/repo.git"), None);
        assert_eq!(normalize_git_remote_url("_:/repo.git"), None);
    }

    #[test]
    fn normalize_git_remote_url_rejects_local_prefixes_even_with_protocol_like_content() {
        // Inputs that start with ./ ../ or ~ but also contain :// so they would
        // survive SCP/host:path fallback – only the prefix guard rejects them.
        assert_eq!(normalize_git_remote_url("./://x"), None);
        assert_eq!(normalize_git_remote_url("../://x"), None);
        assert_eq!(normalize_git_remote_url("~://x"), None);
    }

    #[test]
    fn normalize_git_remote_url_rejects_false_windows_drive_from_third_byte_slash() {
        assert_eq!(normalize_git_remote_url("ht://example.com"), None);
    }

    #[test]
    fn resolve_with_source_all_does_not_request_approval_for_comment_only_file() {
        let temp = unique_subdir("resolve-source-all-comment-only");
        let env_path = temp.join(".env");
        fs::create_dir_all(&temp).unwrap();
        fs::write(&env_path, "# no values to export\n").unwrap();

        let env_file = EnvFile::parse(&env_path).unwrap();
        let config = Config {
            defaults: crate::config::Defaults {
                source_all: true,
                ..crate::config::Defaults::default()
            },
            updates: crate::config::UpdateConfig::default(),
            log: crate::config::LogConfig::default(),
            projects: vec![],
        };
        crate::config::set_test_secret_fetch_store_path(Some(
            temp.join("approved-secret-fetches.json"),
        ));

        let result = resolve_env_file(&env_file, &config, &temp);
        crate::config::set_test_secret_fetch_store_path(None);
        let _ = fs::remove_dir_all(&temp);

        assert_eq!(result.unwrap(), BTreeMap::new());
    }

    #[test]
    fn normalize_git_remote_url_accepts_scheme_only_url() {
        assert_eq!(normalize_git_remote_url("://repo"), None);
    }

    #[test]
    fn normalize_git_remote_url_accepts_non_alpha_single_char_host_without_slash() {
        // "1:repo" is an SCP-style remote with a non-alphabetic single-char
        // host and a path that does NOT start with '/'.  The guard on line 151
        // must only reject when host.len()==1 AND path.starts_with('/') AND
        // !host[0].is_ascii_alphabetic().
        assert_eq!(
            normalize_git_remote_url("1:repo.git").as_deref(),
            Some("1/repo.git")
        );
    }

    #[test]
    fn cache_entry_kind_returns_expected_labels() {
        let mk_entry = |kind: EntryKind| EnvEntry {
            key: "K".to_string(),
            raw_value: "v".to_string(),
            trailing_comment: None,
            no_migrate: false,
            kind,
        };

        assert_eq!(cache_entry_kind(&mk_entry(EntryKind::Empty)), "empty");
        assert_eq!(
            cache_entry_kind(&mk_entry(EntryKind::OpReference("op://a/b/c".to_string()))),
            "op-reference"
        );
        assert_eq!(
            cache_entry_kind(&mk_entry(EntryKind::BwReference("bw://a/b".to_string()))),
            "bw-reference"
        );
        assert_eq!(
            cache_entry_kind(&mk_entry(EntryKind::Plaintext("x".to_string()))),
            "plaintext"
        );
    }

    #[test]
    fn cache_backend_config_serializes_known_backends_and_defaults_unknown() {
        let config = Config {
            defaults: crate::config::Defaults {
                op: crate::config::OpConfig {
                    item: Some("op-item".to_string()),
                    ..crate::config::OpConfig::default()
                },
                bw: crate::config::BwConfig {
                    item: Some("bw-item".to_string()),
                    ..crate::config::BwConfig::default()
                },
                gpg: crate::config::GpgConfig {
                    file_pattern: ".env.secrets.gpg".to_string(),
                    ..crate::config::GpgConfig::default()
                },
                ..crate::config::Defaults::default()
            },
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig::default(),
            projects: vec![],
        };
        let dir = Path::new("/tmp");

        let op = cache_backend_config(&config, dir, "op");
        let bw = cache_backend_config(&config, dir, "bw");
        let gpg = cache_backend_config(&config, dir, "gpg");
        let unknown = cache_backend_config(&config, dir, "unknown");

        assert!(op.contains("op-item"));
        assert!(bw.starts_with("bw-cache-v3-account-identity:"));
        assert!(bw.contains("bw-item"));
        assert!(gpg.contains(".env.secrets.gpg"));
        assert_eq!(unknown, "{}");
    }

    #[test]
    fn build_secret_cache_key_uses_effective_item_only_for_op_and_bw() {
        let entry = EnvEntry {
            key: "DATABASE_URL".to_string(),
            raw_value: "op://vault/item/field".to_string(),
            trailing_comment: None,
            no_migrate: false,
            kind: EntryKind::OpReference("op://vault/item/field".to_string()),
        };

        let op_config = Config {
            defaults: crate::config::Defaults {
                backend: "op".to_string(),
                op: crate::config::OpConfig {
                    item: Some("app-secrets".to_string()),
                    ..crate::config::OpConfig::default()
                },
                ..crate::config::Defaults::default()
            },
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig::default(),
            projects: vec![],
        };
        let dir = Path::new("/tmp");
        let op_ctx = ResolveContext {
            dir,
            config: &op_config,
            project: Some("proj".to_string()),
            repository: Some("git@github.com:example/repo.git".to_string()),
            interaction: None,
        };
        let op_key = build_secret_cache_key(Path::new("/tmp/.env"), &entry, "op", &op_ctx);
        assert_eq!(op_key.effective_item.as_deref(), Some("app-secrets"));

        let gpg_config = Config {
            defaults: crate::config::Defaults {
                backend: "gpg".to_string(),
                ..crate::config::Defaults::default()
            },
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig::default(),
            projects: vec![],
        };
        let gpg_ctx = ResolveContext {
            dir,
            config: &gpg_config,
            project: None,
            repository: None,
            interaction: None,
        };
        let gpg_key = build_secret_cache_key(Path::new("/tmp/.env"), &entry, "gpg", &gpg_ctx);
        assert_eq!(gpg_key.effective_item, None);
    }

    #[test]
    fn bitwarden_cache_key_is_account_scoped_and_rejects_pre_identity_namespace() {
        let entry = EnvEntry {
            key: "API_KEY".to_string(),
            raw_value: String::new(),
            trailing_comment: None,
            no_migrate: false,
            kind: EntryKind::Empty,
        };
        let dir = Path::new("/tmp");
        let config_for_identity = |identity: &str| Config {
            defaults: crate::config::Defaults {
                bw: crate::config::BwConfig {
                    cache_identity: Some(identity.to_string()),
                    ..crate::config::BwConfig::default()
                },
                ..crate::config::Defaults::default()
            },
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig::default(),
            projects: vec![],
        };
        let first_config = config_for_identity("vault.example:work");
        let second_config = config_for_identity("vault.example:personal");
        let first_ctx = ResolveContext {
            dir,
            config: &first_config,
            project: Some("project".to_string()),
            repository: None,
            interaction: None,
        };
        let second_ctx = ResolveContext {
            dir,
            config: &second_config,
            project: Some("project".to_string()),
            repository: None,
            interaction: None,
        };

        let first = build_secret_cache_key(Path::new("/tmp/.env"), &entry, "bw", &first_ctx);
        let second = build_secret_cache_key(Path::new("/tmp/.env"), &entry, "bw", &second_ctx);

        assert_ne!(first.fingerprint(), second.fingerprint());
        let old_namespace =
            first
                .backend_config
                .replacen(BITWARDEN_CACHE_KEY_VERSION, "bw-cache-v2", 1);
        let mut old_key = first.clone();
        old_key.backend_config = old_namespace;
        assert_ne!(first.fingerprint(), old_key.fingerprint());
        assert!(
            first
                .backend_config
                .starts_with(BITWARDEN_CACHE_KEY_VERSION)
        );
    }

    #[test]
    fn log_credential_fetch_audit_does_not_panic() {
        let root = unique_subdir("audit-log");
        let dir = root.join("service");
        let env_path = dir.join(".env");
        fs::create_dir_all(&dir).unwrap();

        // Should not panic even without a tracing subscriber
        log_credential_fetch_audit(&env_path, &dir, Some("my-project"), "1Password", "API_KEY");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn formats_audit_log_uses_dir_name_when_project_is_none() {
        let root = unique_subdir("no-proj");
        let dir = root.join("my-service");
        let env_path = dir.join(".env");
        fs::create_dir_all(&dir).unwrap();

        let line = format_credential_fetch_audit(&env_path, &dir, None, "op", "SECRET");

        let _ = fs::remove_dir_all(&root);
        assert!(line.contains("AUDIT credential_fetch"));
        assert!(line.contains("project=my-service"));
    }

    #[test]
    fn formats_audit_log_uses_dir_name_when_project_is_empty_string() {
        let root = unique_subdir("empty-proj");
        let dir = root.join("fallback-service");
        let env_path = dir.join(".env");
        fs::create_dir_all(&dir).unwrap();

        let line = format_credential_fetch_audit(&env_path, &dir, Some(""), "bw", "TOKEN");

        let _ = fs::remove_dir_all(&root);
        assert!(line.contains("project=fallback-service"));
    }

    #[test]
    fn resolve_env_file_returns_empty_for_all_plaintext_entries() {
        let temp = unique_subdir("resolve-plaintext");
        let env_path = temp.join(".env");
        fs::create_dir_all(&temp).unwrap();
        fs::write(
            &env_path,
            "API_KEY=plain-secret-value\nDB_URL=postgresql://localhost/db\n",
        )
        .unwrap();

        let env_file = crate::env_file::EnvFile::parse(&env_path).unwrap();
        let config = Config {
            defaults: crate::config::Defaults::default(),
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig::default(),
            projects: vec![],
        };
        // All entries are Plaintext, so resolvable_entries() returns empty → early return
        let result = resolve_env_file(&env_file, &config, &temp);
        let _ = fs::remove_dir_all(&temp);
        let resolved = result.unwrap();
        assert!(
            resolved.is_empty(),
            "expected empty map for all-plaintext file"
        );
    }

    #[test]
    fn resolve_env_file_with_source_all_includes_plaintext_entries() {
        let temp = unique_subdir("resolve-source-all-plaintext");
        let env_path = temp.join(".env");
        fs::create_dir_all(&temp).unwrap();
        fs::write(&env_path, "LOG_LEVEL=debug\nAPP_ENV=production\n").unwrap();

        let env_file = crate::env_file::EnvFile::parse(&env_path).unwrap();
        let config = Config {
            defaults: crate::config::Defaults {
                source_all: true,
                ..crate::config::Defaults::default()
            },
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig::default(),
            projects: vec![],
        };
        crate::config::set_test_secret_fetch_store_path(Some(
            temp.join("approved-secret-fetches.json"),
        ));

        let unapproved = resolve_env_file(&env_file, &config, &temp);
        Config::ensure_secret_fetch_approved_with(&env_file, |_| {
            Ok(Some(crate::config::SecretFetchApprovalMode::CurrentEnvHash))
        })
        .unwrap();
        let result = resolve_env_file(&env_file, &config, &temp);
        crate::config::set_test_secret_fetch_store_path(None);

        assert!(
            unapproved.is_err(),
            "source_all must not export plaintext from an unapproved file"
        );
        let _ = fs::remove_dir_all(&temp);
        let resolved = result.unwrap();
        assert_eq!(resolved.get("LOG_LEVEL").map(String::as_str), Some("debug"));
        assert_eq!(
            resolved.get("APP_ENV").map(String::as_str),
            Some("production")
        );
    }

    #[cfg(unix)]
    #[test]
    fn source_all_does_not_use_plaintext_duplicate_when_backend_lookup_fails() {
        let temp = unique_subdir("source-all-duplicate-backend-failure");
        let env_path = temp.join(".env");
        fs::create_dir_all(&temp).unwrap();
        fs::write(
            &env_path,
            "API_KEY=op://vault/item/api-key\nAPI_KEY=plaintext-fallback\nPLAIN_VALUE=available\n",
        )
        .unwrap();

        let env_file = EnvFile::parse(&env_path).unwrap();
        let config = Config {
            defaults: crate::config::Defaults {
                source_all: true,
                ..crate::config::Defaults::default()
            },
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig::default(),
            projects: vec![],
        };
        let op_script = "#!/bin/sh\nexit 1\n";

        let (strict, partial) =
            with_approval_and_mock_binaries(Some(op_script), None, None, &env_path, || {
                (
                    resolve_env_file_with_interaction(&env_file, &config, &temp, None),
                    resolve_env_file_allow_missing(&env_file, &config, &temp, None),
                )
            });

        let _ = fs::remove_dir_all(&temp);
        let strict_error = strict.expect_err("strict resolution must reject the failed secret");
        assert!(strict_error.to_string().contains("API_KEY"));
        let partial = partial.expect("allow-missing should preserve independent values");
        assert_eq!(partial.get("API_KEY"), None);
        assert_eq!(
            partial.get("PLAIN_VALUE").map(String::as_str),
            Some("available")
        );
    }

    #[test]
    fn resolve_env_file_without_source_all_omits_plaintext_entries() {
        let temp = unique_subdir("resolve-no-source-all-plaintext");
        let env_path = temp.join(".env");
        fs::create_dir_all(&temp).unwrap();
        fs::write(&env_path, "LOG_LEVEL=debug\nAPP_ENV=production\n").unwrap();

        let env_file = crate::env_file::EnvFile::parse(&env_path).unwrap();
        let config = Config {
            defaults: crate::config::Defaults::default(), // source_all = false
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig::default(),
            projects: vec![],
        };
        let result = resolve_env_file(&env_file, &config, &temp);
        let _ = fs::remove_dir_all(&temp);
        let resolved = result.unwrap();
        assert!(
            resolved.is_empty(),
            "expected plaintext entries to be omitted when source_all is false"
        );
    }

    #[test]
    fn resolve_env_file_returns_empty_for_empty_env_file() {
        let temp = unique_subdir("resolve-empty");
        let env_path = temp.join(".env");
        fs::create_dir_all(&temp).unwrap();
        fs::write(&env_path, "# just a comment\n").unwrap();

        let env_file = crate::env_file::EnvFile::parse(&env_path).unwrap();
        let config = Config {
            defaults: crate::config::Defaults::default(),
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig::default(),
            projects: vec![],
        };
        let result = resolve_env_file(&env_file, &config, &temp);
        let _ = fs::remove_dir_all(&temp);
        let resolved = result.unwrap();
        assert!(resolved.is_empty(), "expected empty map for empty env file");
    }

    #[test]
    fn resolve_env_file_with_interaction_fails_closed_for_unresolved_entries() {
        let temp = unique_subdir("resolve-interaction-strict");
        let env_path = temp.join(".env");
        fs::create_dir_all(&temp).unwrap();
        fs::write(&env_path, "API_KEY=\n").unwrap();

        let env_file = EnvFile::parse(&env_path).unwrap();
        let config = Config {
            defaults: crate::config::Defaults::default(),
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig::default(),
            projects: vec![],
        };

        let result = resolve_env_file_with_interaction(&env_file, &config, &temp, None);
        let _ = fs::remove_dir_all(&temp);

        assert!(result.is_err());
    }

    #[test]
    fn formats_audit_log_ignores_empty_project_string_and_uses_dir_name() {
        // When project is Some(""), the empty string must be filtered out
        // and the git root / dir name used instead.
        // This kills the `delete !` mutation at line 39 (filter keeps empty names without !).
        let root = unique_subdir("empty-proj");
        let repo_dir = root.join("my-repo");
        let dir = repo_dir.join("api");
        let env_path = dir.join(".env");

        fs::create_dir_all(repo_dir.join(".git")).unwrap();
        fs::create_dir_all(&dir).unwrap();

        let line = format_credential_fetch_audit(&env_path, &dir, Some(""), "op", "KEY");
        let _ = fs::remove_dir_all(&root);

        // Empty project string is filtered; should fall back to "my-repo" (git root name).
        assert!(
            line.contains("project=my-repo"),
            "expected project=my-repo in: {line}"
        );
    }

    /// Verify that `log_credential_fetch_audit` actually emits a tracing event.
    /// A mutant that replaces the function body with `()` would emit nothing and fail this test.
    #[test]
    fn log_credential_fetch_audit_emits_audit_message() {
        use std::io::Write;
        use std::sync::{Arc, Mutex};

        let buf: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));

        struct BufWriter(Arc<Mutex<Vec<u8>>>);
        impl Write for BufWriter {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        struct BufMakeWriter(Arc<Mutex<Vec<u8>>>);
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for BufMakeWriter {
            type Writer = BufWriter;
            fn make_writer(&'a self) -> BufWriter {
                BufWriter(self.0.clone())
            }
        }

        let root = unique_subdir("audit-emit");
        let dir = root.join("service");
        let env_path = dir.join(".env");
        fs::create_dir_all(&dir).unwrap();

        let subscriber = tracing_subscriber::fmt()
            .with_writer(BufMakeWriter(buf.clone()))
            .with_max_level(tracing::Level::INFO)
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            log_credential_fetch_audit(&env_path, &dir, Some("my-project"), "1Password", "API_KEY");
        });

        let _ = fs::remove_dir_all(&root);
        let output = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        assert!(
            output.contains("AUDIT credential_fetch"),
            "expected audit message in tracing output, got: {output:?}"
        );
    }

    /// Set up mock CLI binaries and an isolated approval store (via a temporary $HOME),
    /// then call `f`, returning its result. The `env_path` .env file must already exist.
    ///
    /// Used by tests that exercise `resolve_env_file` with resolvable entries so that
    /// `Config::ensure_secret_fetch_approved` does not block the test.
    #[cfg(unix)]
    fn with_approval_and_mock_binaries<T, F>(
        op_script: Option<&str>,
        bw_script: Option<&str>,
        gpg_script: Option<&str>,
        env_path: &std::path::Path,
        f: F,
    ) -> T
    where
        F: FnOnce() -> T,
    {
        use std::os::unix::fs::PermissionsExt;

        let _guard = crate::backend::MOCK_PATH_MUTEX
            .lock()
            .unwrap_or_else(|p| p.into_inner());

        // Redirect HOME so the approval store is written to a temp directory.
        let home_tmp = tempfile::TempDir::new().expect("should create temp HOME dir");
        let old_home = std::env::var_os("HOME");
        // SAFETY: serialised by MOCK_PATH_MUTEX — no concurrent HOME/PATH mutations.
        unsafe { std::env::set_var("HOME", home_tmp.path()) };

        // Pre-approve project-wide so ensure_secret_fetch_approved passes.
        crate::config::Config::approve_secret_fetch(
            env_path,
            crate::config::SecretFetchApprovalMode::ProjectWide,
        )
        .expect("should pre-approve env file in temp HOME");

        // Install mock binaries ahead of the real ones on PATH.
        let script_dir = tempfile::TempDir::new().expect("should create temp script dir");
        for (name, script) in [("op", op_script), ("bw", bw_script), ("gpg", gpg_script)] {
            if let Some(src) = script {
                let p = script_dir.path().join(name);
                fs::write(&p, src).expect("should write mock script");
                let mut perms = fs::metadata(&p).unwrap().permissions();
                perms.set_mode(0o755);
                fs::set_permissions(&p, perms).unwrap();
            }
        }

        let old_path = std::env::var_os("PATH").unwrap_or_default();
        let new_path = std::env::join_paths(
            std::iter::once(script_dir.path().to_path_buf())
                .chain(std::env::split_paths(&old_path)),
        )
        .expect("should construct new PATH");
        unsafe { std::env::set_var("PATH", &new_path) };

        let result = f();

        unsafe { std::env::set_var("PATH", &old_path) };
        match old_home {
            Some(h) => unsafe { std::env::set_var("HOME", h) },
            None => unsafe { std::env::remove_var("HOME") },
        }
        result
    }

    #[cfg(unix)]
    #[test]
    fn resolve_rejects_retained_replacement_snapshot_before_backend_call() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = crate::backend::MOCK_PATH_MUTEX
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let home_dir = tempfile::TempDir::new().unwrap();
        let bin_dir = tempfile::TempDir::new().unwrap();
        let project_dir = tempfile::TempDir::new().unwrap();
        let env_path = project_dir.path().join(".env");
        let marker = project_dir.path().join("op-called");
        let op_path = bin_dir.path().join("op");
        fs::write(
            &op_path,
            format!("#!/bin/sh\ntouch '{}'\nexit 1\n", marker.display()),
        )
        .unwrap();
        let mut permissions = fs::metadata(&op_path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&op_path, permissions).unwrap();

        let old_home = std::env::var_os("HOME");
        let old_path = std::env::var_os("PATH").unwrap_or_default();
        let new_path = std::env::join_paths(
            std::iter::once(bin_dir.path().to_path_buf()).chain(std::env::split_paths(&old_path)),
        )
        .unwrap();
        unsafe {
            std::env::set_var("HOME", home_dir.path());
            std::env::set_var("PATH", &new_path);
        }

        let approved_contents = "API_KEY=op://vault/item/approved\n";
        let replacement_contents = "API_KEY=op://vault/item/replacement\n";
        fs::write(&env_path, approved_contents).unwrap();
        let approved_snapshot = EnvFile::parse(&env_path).unwrap();
        Config::approve_secret_fetch(
            &env_path,
            crate::config::SecretFetchApprovalMode::CurrentEnvHash,
        )
        .unwrap();

        fs::write(&env_path, replacement_contents).unwrap();
        let replacement_snapshot = EnvFile::parse(&env_path).unwrap();
        fs::write(&env_path, approved_contents).unwrap();
        let config = Config {
            defaults: crate::config::Defaults::default(),
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig::default(),
            projects: vec![],
        };

        let error = resolve_env_file(&replacement_snapshot, &config, project_dir.path())
            .expect_err("a retained replacement snapshot must not be approved");
        assert!(error.to_string().contains("was not approved"));
        assert!(!marker.exists());
        assert_ne!(
            approved_snapshot.content_hash(),
            replacement_snapshot.content_hash()
        );

        match old_home {
            Some(value) => unsafe { std::env::set_var("HOME", value) },
            None => unsafe { std::env::remove_var("HOME") },
        }
        unsafe { std::env::set_var("PATH", old_path) };
    }

    /// The op:// reference in an entry must be forwarded to the backend's "read" command.
    /// A mutant that deletes the `EntryKind::OpReference(r)` match arm would make
    /// `reference` always `None`, causing the backend to fall back to key-based "item get"
    /// which the mock rejects — leaving API_KEY absent from the resolved map.
    #[cfg(unix)]
    #[test]
    fn resolve_env_file_passes_op_reference_to_backend() {
        let temp = unique_subdir("resolve-op-ref");
        let env_path = temp.join(".env");
        fs::create_dir_all(&temp).unwrap();
        fs::write(
            &env_path,
            "API_KEY=op://My Vault/my-item/field\nAPI_KEY=plaintext-fallback\nPLAIN_VALUE=available\n",
        )
        .unwrap();

        let op_script =
            "#!/bin/sh\nif [ \"$1\" = 'read' ]; then echo 'op-ref-secret'; else exit 1; fi\n";

        let env_file = crate::env_file::EnvFile::parse(&env_path).unwrap();
        let config = Config {
            defaults: crate::config::Defaults {
                source_all: true,
                ..crate::config::Defaults::default()
            },
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig::default(),
            projects: vec![],
        };

        let resolved =
            with_approval_and_mock_binaries(Some(op_script), None, None, &env_path, || {
                resolve_env_file(&env_file, &config, &temp).expect("should resolve env file")
            });

        let _ = fs::remove_dir_all(&temp);
        assert_eq!(
            resolved.get("API_KEY").map(String::as_str),
            Some("op-ref-secret"),
            "op:// reference should be forwarded to 'op read'"
        );
        assert_eq!(
            resolved.get("PLAIN_VALUE").map(String::as_str),
            Some("available")
        );
    }

    /// The bw:// reference in an entry must be forwarded to the backend's
    /// exact-name search and selected-item lookup path.
    ///
    /// This test covers two mutations:
    /// - `delete match arm EntryKind::BwReference(r)` → reference becomes None, the backend
    ///   falls back to searching for `BW_KEY` instead of `my-item`, which the mock rejects
    ///   → key absent.
    /// - `delete ! in !bw_entries.is_empty()` → the bw block only runs when bw_entries is
    ///   empty, so BW_KEY is never resolved → key absent.
    #[cfg(unix)]
    #[test]
    fn resolve_env_file_passes_bw_reference_to_backend() {
        let temp = unique_subdir("resolve-bw-ref");
        let env_path = temp.join(".env");
        fs::create_dir_all(&temp).unwrap();
        fs::write(&env_path, "BW_KEY=bw://my-item/password\n").unwrap();

        let bw_list_json = r#"[{"id":"item-1","name":"my-item","login":{"password":"bw-ref-secret"},"fields":[]}]"#;
        let bw_item_json =
            r#"{"type":1,"id":"item-1","name":"my-item","login":{"password":"bw-ref-secret"}}"#;
        // Match only the exact item name extracted from the bw:// reference ("my-item").
        // Without the BwReference arm the backend falls back to searching for "BW_KEY"
        // (the env key name), which does NOT match "my-item", so the mock exits with an
        // error and the key stays absent from the resolved map.
        let bw_script = format!(
            "#!/bin/sh\nif [ \"$1\" = 'status' ]; then echo '{{\"status\":\"unlocked\"}}'; elif [ \"$1\" = 'list' ] && [ \"$2\" = 'items' ] && [ \"$4\" = 'my-item' ]; then echo '{}'; elif [ \"$1\" = 'get' ] && [ \"$2\" = 'item' ] && [ \"$3\" = 'item-1' ]; then echo '{}'; else exit 1; fi\n",
            bw_list_json, bw_item_json
        );

        let env_file = crate::env_file::EnvFile::parse(&env_path).unwrap();
        let config = Config {
            defaults: crate::config::Defaults::default(),
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig::default(),
            projects: vec![],
        };

        let resolved =
            with_approval_and_mock_binaries(None, Some(&bw_script), None, &env_path, || {
                resolve_env_file(&env_file, &config, &temp).expect("should resolve env file")
            });

        let _ = fs::remove_dir_all(&temp);
        assert_eq!(
            resolved.get("BW_KEY").map(String::as_str),
            Some("bw-ref-secret"),
            "bw:// reference should be resolved via exact-name search and selected-item lookup"
        );
    }

    /// Empty-value entries must be resolved via the configured non-GPG default backend.
    ///
    /// This test covers two mutations:
    /// - `delete ! in !default_entries.is_empty()` → the default block only runs when the
    ///   list is empty, so DEFAULT_KEY is never resolved → key absent.
    /// - `replace == with != in default_backend_name == "gpg"` → the GPG code path is taken
    ///   even though the backend is "op"; GpgBackend::resolve_all fails (no .env.gpg file)
    ///   → key absent.
    #[cfg(unix)]
    #[test]
    fn resolve_env_file_resolves_default_entries_with_non_gpg_backend() {
        let temp = unique_subdir("resolve-default");
        let env_path = temp.join(".env");
        fs::create_dir_all(&temp).unwrap();
        fs::write(&env_path, "DEFAULT_KEY=\n").unwrap();

        let op_script = "#!/bin/sh\nif [ \"$1\" = 'item' ] && [ \"$2\" = 'list' ]; then\n  echo '[{\"id\":\"default-item\",\"title\":\"DEFAULT_KEY\"}]'\nelse\n  echo 'default-op-secret'\nfi\n";

        let env_file = crate::env_file::EnvFile::parse(&env_path).unwrap();
        let config = Config {
            defaults: crate::config::Defaults::default(), // default backend = "op"
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig::default(),
            projects: vec![],
        };

        let resolved =
            with_approval_and_mock_binaries(Some(op_script), None, None, &env_path, || {
                resolve_env_file(&env_file, &config, &temp).expect("should resolve env file")
            });

        let _ = fs::remove_dir_all(&temp);
        assert_eq!(
            resolved.get("DEFAULT_KEY").map(String::as_str),
            Some("default-op-secret"),
            "empty-value entries should be resolved via the configured non-gpg backend"
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolve_env_file_batches_default_onepassword_item_fields() {
        let temp = unique_subdir("resolve-default-op-batch");
        let env_path = temp.join(".env");
        let call_log = temp.join("op-calls.log");
        fs::create_dir_all(&temp).unwrap();
        fs::write(&env_path, "API_KEY=\nDB_PASS=\nUNASSIGNED=\n").unwrap();

        let item_json = r#"{"fields":[{"label":"API_KEY","value":"api-secret"},{"label":"DB_PASS","value":"db-secret"}]}"#;
        let op_script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nif [ \"$1\" = 'item' ] && [ \"$2\" = 'get' ] && [ \"$3\" = 'project-env' ] && [ \"$4\" = '--format=json' ]; then\n  echo '{}'\n  exit 0\nfi\nexit 1\n",
            call_log.display(),
            item_json
        );

        let env_file = crate::env_file::EnvFile::parse(&env_path).unwrap();
        let config = Config {
            defaults: crate::config::Defaults {
                op: crate::config::OpConfig {
                    vault: Some("Development".to_string()),
                    item: Some("project-env".to_string()),
                    ..crate::config::OpConfig::default()
                },
                ..crate::config::Defaults::default()
            },
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig::default(),
            projects: vec![],
        };

        let resolved =
            with_approval_and_mock_binaries(Some(&op_script), None, None, &env_path, || {
                resolve_env_file_allow_missing(&env_file, &config, &temp, None)
                    .expect("should resolve env file")
            });

        let log = fs::read_to_string(&call_log).unwrap();
        let _ = fs::remove_dir_all(&temp);
        assert_eq!(
            resolved.get("API_KEY").map(String::as_str),
            Some("api-secret")
        );
        assert_eq!(
            resolved.get("DB_PASS").map(String::as_str),
            Some("db-secret")
        );
        assert_eq!(resolved.get("UNASSIGNED"), None);
        assert_eq!(
            log.lines().collect::<Vec<_>>(),
            vec!["item get project-env --format=json --reveal --vault=Development"],
            "expected one shared-item fetch and no per-key lookups"
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolve_env_file_lists_onepassword_items_before_missing_key_lookups() {
        let temp = unique_subdir("resolve-default-op-list");
        let env_path = temp.join(".env");
        let call_log = temp.join("op-calls.log");
        fs::create_dir_all(&temp).unwrap();
        fs::write(&env_path, "API_KEY=\nUNASSIGNED=\n").unwrap();

        let items_json = r#"[{"id":"api-item","title":"API_KEY"}]"#;
        let op_script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nif [ \"$1\" = 'item' ] && [ \"$2\" = 'list' ]; then\n  echo '{}'\n  exit 0\nfi\nif [ \"$1\" = 'item' ] && [ \"$2\" = 'get' ] && [ \"$3\" = 'api-item' ] && [ \"$4\" = '--fields' ]; then\n  echo 'api-secret'\n  exit 0\nfi\nexit 1\n",
            call_log.display(),
            items_json
        );

        let env_file = crate::env_file::EnvFile::parse(&env_path).unwrap();
        let config = Config {
            defaults: crate::config::Defaults {
                op: crate::config::OpConfig {
                    vault: Some("Development".to_string()),
                    ..crate::config::OpConfig::default()
                },
                ..crate::config::Defaults::default()
            },
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig::default(),
            projects: vec![],
        };

        let resolved =
            with_approval_and_mock_binaries(Some(&op_script), None, None, &env_path, || {
                resolve_env_file_allow_missing(&env_file, &config, &temp, None)
                    .expect("should resolve env file")
            });

        let log = fs::read_to_string(&call_log).unwrap();
        let _ = fs::remove_dir_all(&temp);
        assert_eq!(
            resolved.get("API_KEY").map(String::as_str),
            Some("api-secret")
        );
        assert_eq!(resolved.get("UNASSIGNED"), None);
        assert_eq!(
            log.lines().collect::<Vec<_>>(),
            vec![
                "item list --format=json --vault=Development",
                "item get api-item --fields label=password --reveal --vault=Development"
            ],
            "expected one list and one fetch for the assigned item"
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolve_env_file_batches_default_bitwarden_entries() {
        let temp = unique_subdir("resolve-default-bw-batch");
        let env_path = temp.join(".env");
        let call_log = temp.join("bw-calls.log");
        fs::create_dir_all(&temp).unwrap();
        fs::write(&env_path, "API_KEY=\nDB_PASS=\n").unwrap();

        let items_json = r#"[{"name":"API_KEY","folderId":"folder-abc","login":{"password":"api-secret"},"fields":[]},{"name":"DB_PASS","folderId":"folder-abc","login":{"password":"db-secret"},"fields":[]}]"#;
        let bw_script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nif [ \"$1\" = 'status' ]; then\n  echo '{{\"status\":\"unlocked\"}}'\nelif [ \"$1\" = 'sync' ]; then\n  exit 0\nelif [ \"$1\" = 'list' ] && [ \"$2\" = 'folders' ] && [ \"$4\" = 'Secrets' ]; then\n  echo '[{{\"name\":\"Secrets\",\"id\":\"folder-abc\"}}]'\nelif [ \"$1\" = 'list' ] && [ \"$2\" = 'items' ] ; then\n  echo '{}'\nelse\n  exit 1\nfi\n",
            call_log.display(),
            items_json
        );

        let env_file = crate::env_file::EnvFile::parse(&env_path).unwrap();
        let config = Config {
            defaults: crate::config::Defaults {
                backend: "bw".to_string(),
                bw: crate::config::BwConfig {
                    folder: Some("Secrets".to_string()),
                    ..crate::config::BwConfig::default()
                },
                ..crate::config::Defaults::default()
            },
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig::default(),
            projects: vec![],
        };

        let resolved =
            with_approval_and_mock_binaries(None, Some(&bw_script), None, &env_path, || {
                resolve_env_file(&env_file, &config, &temp).expect("should resolve env file")
            });

        let log = fs::read_to_string(&call_log).unwrap();

        let _ = fs::remove_dir_all(&temp);
        assert_eq!(
            resolved.get("API_KEY").map(String::as_str),
            Some("api-secret")
        );
        assert_eq!(
            resolved.get("DB_PASS").map(String::as_str),
            Some("db-secret")
        );
        assert_eq!(
            log.lines()
                .filter(|line| line.starts_with("list items --folderid folder-abc"))
                .count(),
            1,
            "expected a single full item list fetch for default Bitwarden entries"
        );
        assert_eq!(
            log.lines()
                .filter(|line| line.starts_with("list items --search"))
                .count(),
            0,
            "default Bitwarden entries should not fall back to per-key search lookups"
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolve_env_file_uses_secret_cache_for_op_entries() {
        let _lock = crate::cache::keyring_test_lock()
            .lock()
            .expect("keyring test mutex poisoned");
        let temp = unique_subdir("resolve-op-cache");
        let env_path = temp.join(".env");
        let call_log = temp.join("op-calls.log");
        fs::create_dir_all(&temp).unwrap();
        fs::write(&env_path, "API_KEY=op://My Vault/my-item/field\n").unwrap();

        let op_script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nif [ \"$1\" = 'read' ]; then echo 'op-cache-secret'; else exit 1; fi\n",
            call_log.display()
        );

        let env_file = crate::env_file::EnvFile::parse(&env_path).unwrap();
        let config = Config {
            defaults: crate::config::Defaults::default(),
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig::default(),
            projects: vec![],
        };

        crate::cache::set_test_secret_cache_index_path(Some(
            temp.join("pw-env").join("resolved-secret-cache.json"),
        ));
        crate::cache::set_test_keyring_available(true);

        let (first, second) =
            with_approval_and_mock_binaries(Some(&op_script), None, None, &env_path, || {
                let first = resolve_env_file(&env_file, &config, &temp).unwrap();
                let second = resolve_env_file(&env_file, &config, &temp).unwrap();
                (first, second)
            });

        crate::cache::reset_test_keyring();
        crate::cache::set_test_secret_cache_index_path(None);

        let log = fs::read_to_string(&call_log).unwrap();
        let _ = fs::remove_dir_all(&temp);

        assert_eq!(
            first.get("API_KEY").map(String::as_str),
            Some("op-cache-secret")
        );
        assert_eq!(
            second.get("API_KEY").map(String::as_str),
            Some("op-cache-secret")
        );
        assert_eq!(log.lines().count(), 1, "expected exactly one op invocation");
    }

    /// Resolve `env` twice (allowing missing entries) against a mock `op`, running
    /// `between` in between, and return both results and the `op` calls made.
    #[cfg(unix)]
    fn resolve_op_twice(
        env: &str,
        op_body: &str,
        between: impl FnOnce(),
    ) -> ([BTreeMap<String, String>; 2], Vec<String>, String) {
        let _lock = crate::cache::keyring_test_lock()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let temp = tempfile::TempDir::new().unwrap();
        let env_path = temp.path().join(".env");
        let call_log = temp.path().join("op-calls.log");
        fs::write(&env_path, env).unwrap();
        let op_script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\n{op_body}\n",
            call_log.display()
        );
        let env_file = crate::env_file::EnvFile::parse(&env_path).unwrap();
        let config = Config {
            defaults: crate::config::Defaults::default(),
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig::default(),
            projects: vec![],
        };

        crate::cache::set_test_secret_cache_index_path(Some(
            temp.path()
                .join("pw-env")
                .join("resolved-secret-cache.json"),
        ));
        crate::cache::set_test_keyring_available(true);

        let (results, strict_error) =
            with_approval_and_mock_binaries(Some(&op_script), None, None, &env_path, || {
                let resolve = || {
                    resolve_env_file_allow_missing(&env_file, &config, temp.path(), None).unwrap()
                };
                let first = resolve();
                between();
                let second = resolve();
                let calls = fs::read_to_string(&call_log).unwrap();
                let strict_error = resolve_env_file(&env_file, &config, temp.path())
                    .map(|_| String::new())
                    .unwrap_or_else(|error| error.to_string());
                (([first, second], calls), strict_error)
            });

        crate::cache::reset_test_keyring();
        crate::cache::set_test_secret_cache_index_path(None);

        let (results, calls) = results;
        (
            results,
            calls.lines().map(ToOwned::to_owned).collect(),
            strict_error,
        )
    }

    #[cfg(unix)]
    const OP_WITH_ONLY_API_KEY: &str = r#"case "$2" in
list) echo '[{"id":"id-1","title":"API_KEY"}]' ;;
get) echo 'api-secret' ;;
esac"#;

    #[cfg(unix)]
    #[test]
    fn resolve_env_file_caches_missing_op_entries() {
        let (results, calls, strict_error) =
            resolve_op_twice("API_KEY=\nMISSING=\n", OP_WITH_ONLY_API_KEY, || {});

        for result in results {
            assert_eq!(
                result.get("API_KEY").map(String::as_str),
                Some("api-secret")
            );
            assert!(!result.contains_key("MISSING"));
        }
        assert_eq!(calls.len(), 2, "one list and one get, got {calls:?}");
        assert!(strict_error.contains("MISSING"), "{strict_error}");
        assert!(
            strict_error.contains("pw-env cache clear"),
            "{strict_error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolve_env_file_asks_op_again_after_missing_entries_are_cleared() {
        let (_, calls, _) = resolve_op_twice("API_KEY=\nMISSING=\n", OP_WITH_ONLY_API_KEY, || {
            crate::cache::clear_missing_entries().unwrap();
        });

        let lists = calls.iter().filter(|call| call.starts_with("item list"));
        assert_eq!(lists.count(), 2);
        let gets = calls.iter().filter(|call| call.starts_with("item get"));
        assert_eq!(gets.count(), 1, "the cached value must be kept");
    }

    #[cfg(unix)]
    #[test]
    fn resolve_env_file_caches_missing_op_references() {
        let (_, calls, _) = resolve_op_twice(
            "API_KEY=op://Work/item/field\n",
            r#"echo "[ERROR] could not read secret 'op://Work/item/field': \"item\" isn't an item in the \"Work\" vault." >&2; exit 1"#,
            || {},
        );
        assert_eq!(calls.len(), 1, "{calls:?}");
    }

    #[cfg(unix)]
    #[test]
    fn resolve_env_file_does_not_cache_failed_op_lookups_as_missing() {
        for env in ["API_KEY=\n", "API_KEY=op://Work/item/field\n"] {
            let (_, calls, strict_error) = resolve_op_twice(
                env,
                "echo '[ERROR] authorization prompt dismissed, please try again' >&2; exit 1",
                || {},
            );
            assert_eq!(calls.len(), 2, "{env}: {calls:?}");
            assert!(!strict_error.contains("cache clear"), "{strict_error}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn resolve_env_file_uses_secret_cache_for_bitwarden_entries() {
        let _lock = crate::cache::keyring_test_lock()
            .lock()
            .expect("keyring test mutex poisoned");
        let temp = unique_subdir("resolve-bw-cache");
        let env_path = temp.join(".env");
        let call_log = temp.join("bw-calls.log");
        fs::create_dir_all(&temp).unwrap();
        fs::write(&env_path, "API_KEY=\n").unwrap();

        let items_json = r#"[{"name":"API_KEY","folderId":"folder-abc","login":{"password":"bw-cache-secret"},"fields":[]}]"#;
        let bw_script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nif [ \"$1\" = 'status' ]; then\n  echo '{{\"status\":\"unlocked\"}}'\nelif [ \"$1\" = 'sync' ]; then\n  exit 0\nelif [ \"$1\" = 'list' ] && [ \"$2\" = 'folders' ] && [ \"$4\" = 'Secrets' ]; then\n  echo '[{{\"name\":\"Secrets\",\"id\":\"folder-abc\"}}]'\nelif [ \"$1\" = 'list' ] && [ \"$2\" = 'items' ] ; then\n  echo '{}'\nelse\n  exit 1\nfi\n",
            call_log.display(),
            items_json
        );

        let env_file = crate::env_file::EnvFile::parse(&env_path).unwrap();
        let config = Config {
            defaults: crate::config::Defaults {
                backend: "bw".to_string(),
                bw: crate::config::BwConfig {
                    folder: Some("Secrets".to_string()),
                    cache_identity: Some("vault.example:work".to_string()),
                    ..crate::config::BwConfig::default()
                },
                ..crate::config::Defaults::default()
            },
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig::default(),
            projects: vec![],
        };

        crate::cache::set_test_secret_cache_index_path(Some(
            temp.join("pw-env").join("resolved-secret-cache.json"),
        ));
        crate::cache::set_test_keyring_available(true);

        let (first, second) =
            with_approval_and_mock_binaries(None, Some(&bw_script), None, &env_path, || {
                let first = resolve_env_file(&env_file, &config, &temp).unwrap();
                let second = resolve_env_file(&env_file, &config, &temp).unwrap();
                (first, second)
            });

        crate::cache::reset_test_keyring();
        crate::cache::set_test_secret_cache_index_path(None);

        let log = fs::read_to_string(&call_log).unwrap();
        let _ = fs::remove_dir_all(&temp);

        assert_eq!(
            first.get("API_KEY").map(String::as_str),
            Some("bw-cache-secret")
        );
        assert_eq!(
            second.get("API_KEY").map(String::as_str),
            Some("bw-cache-secret")
        );
        assert_eq!(
            log.lines()
                .filter(|line| line.starts_with("list items --folderid folder-abc"))
                .count(),
            1,
            "expected the Bitwarden item list to be fetched only once"
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolve_env_file_skips_bitwarden_cache_without_account_identity() {
        let _lock = crate::cache::keyring_test_lock()
            .lock()
            .expect("keyring test mutex poisoned");
        let temp = unique_subdir("resolve-bw-cache-no-identity");
        let env_path = temp.join(".env");
        let call_log = temp.join("bw-calls.log");
        fs::create_dir_all(&temp).unwrap();
        fs::write(&env_path, "API_KEY=\n").unwrap();

        let items_json = r#"[{"name":"API_KEY","folderId":"folder-abc","login":{"password":"backend-secret"},"fields":[]}]"#;
        let bw_script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nif [ \"$1\" = 'status' ]; then\n  echo '{{\"status\":\"unlocked\"}}'\nelif [ \"$1\" = 'sync' ]; then\n  exit 0\nelif [ \"$1\" = 'list' ] && [ \"$2\" = 'folders' ] && [ \"$4\" = 'Secrets' ]; then\n  echo '[{{\"name\":\"Secrets\",\"id\":\"folder-abc\"}}]'\nelif [ \"$1\" = 'list' ] && [ \"$2\" = 'items' ] ; then\n  echo '{}'\nelse\n  exit 1\nfi\n",
            call_log.display(),
            items_json
        );

        let env_file = crate::env_file::EnvFile::parse(&env_path).unwrap();
        let config = Config {
            defaults: crate::config::Defaults {
                backend: "bw".to_string(),
                bw: crate::config::BwConfig {
                    folder: Some("Secrets".to_string()),
                    ..crate::config::BwConfig::default()
                },
                ..crate::config::Defaults::default()
            },
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig::default(),
            projects: vec![],
        };

        let cache_index_path = temp.join("pw-env").join("resolved-secret-cache.json");
        crate::cache::set_test_secret_cache_index_path(Some(cache_index_path));
        crate::cache::set_test_keyring_available(true);

        let ctx = ResolveContext {
            dir: &temp,
            config: &config,
            project: detect_project_name(&temp),
            repository: detect_repository_remote(&temp),
            interaction: None,
        };
        let cache_key = build_secret_cache_key(
            env_file.path(),
            env_file.entries().first().unwrap(),
            "bw",
            &ctx,
        );
        SecretValueCache::load(config.effective_cache(&temp))
            .set(&cache_key, "stale-cached-secret");

        let resolved =
            with_approval_and_mock_binaries(None, Some(&bw_script), None, &env_path, || {
                resolve_env_file(&env_file, &config, &temp).expect("should fetch from Bitwarden")
            });
        let cached_after_resolve =
            SecretValueCache::load(config.effective_cache(&temp)).get(&cache_key);
        crate::cache::reset_test_keyring();
        crate::cache::set_test_secret_cache_index_path(None);

        let log = fs::read_to_string(&call_log).unwrap();
        let _ = fs::remove_dir_all(&temp);

        assert_eq!(
            resolved.get("API_KEY").map(String::as_str),
            Some("backend-secret"),
            "an unbound Bitwarden cache entry must not be used"
        );
        assert_eq!(
            cached_after_resolve.as_deref(),
            Some("stale-cached-secret"),
            "an unbound Bitwarden result must not overwrite the cache"
        );
        assert_eq!(
            log.lines()
                .filter(|line| line.starts_with("list items --folderid folder-abc"))
                .count(),
            1,
            "the stale cached value must not avoid a Bitwarden lookup"
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolve_env_file_uses_secret_cache_for_gpg_entries() {
        let _lock = crate::cache::keyring_test_lock()
            .lock()
            .expect("keyring test mutex poisoned");
        let temp = unique_subdir("resolve-gpg-cache");
        let env_path = temp.join(".env");
        let encrypted_path = temp.join(".env.gpg");
        let call_log = temp.join("gpg-calls.log");
        fs::create_dir_all(&temp).unwrap();
        fs::write(&env_path, "GPG_KEY=\n").unwrap();
        fs::write(&encrypted_path, "placeholder").unwrap();

        let gpg_script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nif [ \"$1\" = '--decrypt' ]; then\n  printf 'GPG_KEY=gpg-cache-secret\\n'\n  exit 0\nfi\nexit 1\n",
            call_log.display()
        );

        let env_file = crate::env_file::EnvFile::parse(&env_path).unwrap();
        let config = Config {
            defaults: crate::config::Defaults {
                backend: "gpg".to_string(),
                ..crate::config::Defaults::default()
            },
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig::default(),
            projects: vec![],
        };

        crate::cache::set_test_secret_cache_index_path(Some(
            temp.join("pw-env").join("resolved-secret-cache.json"),
        ));
        crate::cache::set_test_keyring_available(true);

        let (first, second) =
            with_approval_and_mock_binaries(None, None, Some(&gpg_script), &env_path, || {
                let first = resolve_env_file(&env_file, &config, &temp).unwrap();
                let second = resolve_env_file(&env_file, &config, &temp).unwrap();
                (first, second)
            });

        crate::cache::reset_test_keyring();
        crate::cache::set_test_secret_cache_index_path(None);

        let log = fs::read_to_string(&call_log).unwrap();
        let _ = fs::remove_dir_all(&temp);

        assert_eq!(
            first.get("GPG_KEY").map(String::as_str),
            Some("gpg-cache-secret")
        );
        assert_eq!(
            second.get("GPG_KEY").map(String::as_str),
            Some("gpg-cache-secret")
        );
        assert_eq!(
            log.lines()
                .filter(|line| line.starts_with("--decrypt"))
                .count(),
            1,
            "expected a single gpg decrypt across cached resolves"
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolve_env_file_batches_default_gpg_entries() {
        let _lock = crate::cache::keyring_test_lock()
            .lock()
            .expect("keyring test mutex poisoned");
        let temp = unique_subdir("resolve-gpg-batch");
        let env_path = temp.join(".env");
        let encrypted_path = temp.join(".env.gpg");
        let call_log = temp.join("gpg-calls.log");
        fs::create_dir_all(&temp).unwrap();
        fs::write(&env_path, "FIRST_KEY=\nSECOND_KEY=\n").unwrap();
        fs::write(&encrypted_path, "placeholder").unwrap();

        let gpg_script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nif [ \"$1\" = '--decrypt' ]; then\n  printf 'FIRST_KEY=first-secret\\nSECOND_KEY=second-secret\\n'\n  exit 0\nfi\nexit 1\n",
            call_log.display()
        );

        let env_file = crate::env_file::EnvFile::parse(&env_path).unwrap();
        let config = Config {
            defaults: crate::config::Defaults {
                backend: "gpg".to_string(),
                ..crate::config::Defaults::default()
            },
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig::default(),
            projects: vec![],
        };

        crate::cache::set_test_secret_cache_index_path(Some(
            temp.join("pw-env").join("resolved-secret-cache.json"),
        ));
        crate::cache::set_test_keyring_available(true);

        let resolved =
            with_approval_and_mock_binaries(None, None, Some(&gpg_script), &env_path, || {
                resolve_env_file(&env_file, &config, &temp).unwrap()
            });

        crate::cache::reset_test_keyring();
        crate::cache::set_test_secret_cache_index_path(None);

        let log = fs::read_to_string(&call_log).unwrap();
        let _ = fs::remove_dir_all(&temp);

        assert_eq!(
            resolved.get("FIRST_KEY").map(String::as_str),
            Some("first-secret")
        );
        assert_eq!(
            resolved.get("SECOND_KEY").map(String::as_str),
            Some("second-secret")
        );
        assert_eq!(
            log.lines()
                .filter(|line| line.starts_with("--decrypt"))
                .count(),
            1,
            "expected default GPG entries to be decrypted in one batch"
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolve_env_file_falls_back_when_keyring_is_unavailable() {
        let _lock = crate::cache::keyring_test_lock()
            .lock()
            .expect("keyring test mutex poisoned");
        let temp = unique_subdir("resolve-cache-unavailable");
        let env_path = temp.join(".env");
        let call_log = temp.join("op-calls.log");
        fs::create_dir_all(&temp).unwrap();
        fs::write(&env_path, "API_KEY=op://My Vault/my-item/field\n").unwrap();

        let op_script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\nif [ \"$1\" = 'read' ]; then echo 'op-fallback-secret'; else exit 1; fi\n",
            call_log.display()
        );

        let env_file = crate::env_file::EnvFile::parse(&env_path).unwrap();
        let config = Config {
            defaults: crate::config::Defaults::default(),
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig::default(),
            projects: vec![],
        };

        crate::cache::set_test_secret_cache_index_path(Some(
            temp.join("pw-env").join("resolved-secret-cache.json"),
        ));
        crate::cache::set_test_keyring_available(false);

        let (first, second) =
            with_approval_and_mock_binaries(Some(&op_script), None, None, &env_path, || {
                let first = resolve_env_file(&env_file, &config, &temp).unwrap();
                let second = resolve_env_file(&env_file, &config, &temp).unwrap();
                (first, second)
            });

        crate::cache::reset_test_keyring();
        crate::cache::set_test_secret_cache_index_path(None);

        let log = fs::read_to_string(&call_log).unwrap();
        let _ = fs::remove_dir_all(&temp);

        assert_eq!(
            first.get("API_KEY").map(String::as_str),
            Some("op-fallback-secret")
        );
        assert_eq!(
            second.get("API_KEY").map(String::as_str),
            Some("op-fallback-secret")
        );
        assert_eq!(
            log.lines().count(),
            2,
            "expected backend resolution to continue when the keyring is unavailable"
        );
    }
}
