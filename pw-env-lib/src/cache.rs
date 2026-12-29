use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::path::PathBuf;
use std::sync::Once;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{debug, warn};

use crate::config::{CacheConfig, state_dir, write_private_file};

const SECRET_CACHE_SERVICE: &str = "pw-env-resolved-secret-cache";
const SECRET_CACHE_FILE_NAME: &str = "resolved-secret-cache.json";

static KEYRING_DISABLED: AtomicBool = AtomicBool::new(false);
static KEYRING_WARNING_ONCE: Once = Once::new();

#[derive(Debug, Clone, Serialize)]
pub struct SecretCacheKey {
    pub env_path: String,
    pub backend: String,
    pub entry_key: String,
    pub entry_kind: String,
    pub raw_value: String,
    pub project: Option<String>,
    pub repository: Option<String>,
    pub effective_item: Option<String>,
    pub backend_config: String,
}

impl SecretCacheKey {
    pub fn fingerprint(&self) -> String {
        let serialized = serde_json::to_vec(self).unwrap_or_else(|_| {
            format!(
                "{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}",
                self.env_path,
                self.backend,
                self.entry_key,
                self.entry_kind,
                self.raw_value,
                self.project.as_deref().unwrap_or_default(),
                self.repository.as_deref().unwrap_or_default(),
                self.effective_item.as_deref().unwrap_or_default(),
                self.backend_config,
            )
            .into_bytes()
        });
        let digest = Sha256::digest(serialized);
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[derive(Debug, Default, Deserialize, Serialize)]
struct SecretCacheIndex {
    #[serde(default)]
    entries: BTreeMap<String, SecretCacheIndexEntry>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct SecretCacheIndexEntry {
    cached_at_unix_secs: u64,
    #[serde(default)]
    pending_deletion: bool,
    /// The backend had no such entry. These records have no keyring credential.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    missing: bool,
}

/// Outcome of a cache lookup. Deliberately not `Debug`, since it can hold a secret.
pub enum CacheLookup {
    /// The cached secret value.
    Found(String),
    /// The backend recently reported that this entry does not exist.
    Missing,
    /// Nothing usable is cached; ask the backend.
    Miss,
}

pub struct SecretValueCache {
    enabled: bool,
    ttl_secs: u64,
    index: SecretCacheIndex,
}

#[derive(Debug, Default)]
pub struct ClearSecretCacheResult {
    pub cleared_index_file: bool,
    pub deleted_credentials: usize,
    pub keyring_delete_failures: usize,
    pub keyring_unavailable: bool,
}

impl SecretValueCache {
    pub fn load(config: &CacheConfig) -> Self {
        if !config.enabled {
            return Self {
                enabled: false,
                ttl_secs: 0,
                index: SecretCacheIndex::default(),
            };
        }

        let index = SecretCacheIndex::load().unwrap_or_else(|error| {
            warn!("Failed to load resolved-secret cache index: {error}");
            SecretCacheIndex::default()
        });

        Self {
            enabled: true,
            ttl_secs: config.ttl_hours.saturating_mul(3600),
            index,
        }
    }

    /// Look up a cached value or a cached "does not exist" answer.
    pub fn lookup(&mut self, key: &SecretCacheKey) -> CacheLookup {
        if !self.enabled {
            return CacheLookup::Miss;
        }

        let _index_lock = match lock_secret_cache_index() {
            Ok(lock) => lock,
            Err(error) => {
                warn!("Failed to lock resolved-secret cache index: {error}");
                return CacheLookup::Miss;
            }
        };
        self.index = match SecretCacheIndex::load() {
            Ok(index) => index,
            Err(error) => {
                warn!("Failed to reload resolved-secret cache index: {error}");
                return CacheLookup::Miss;
            }
        };

        let fingerprint = key.fingerprint();
        let Some(entry) = self.index.entries.get(&fingerprint).cloned() else {
            return CacheLookup::Miss;
        };

        if entry.missing {
            if !self.is_expired(entry.cached_at_unix_secs) {
                return CacheLookup::Missing;
            }
            self.index.entries.remove(&fingerprint);
            self.save_index();
            return CacheLookup::Miss;
        }

        if entry.pending_deletion {
            match delete_secret(&fingerprint) {
                Ok(_) => {
                    self.index.entries.remove(&fingerprint);
                    self.save_index();
                }
                Err(KeyringAccess::Unavailable) => {}
            }
            return CacheLookup::Miss;
        }

        if self.is_expired(entry.cached_at_unix_secs) {
            debug!("Resolved-secret cache expired for {}", key.entry_key);
            let mut pending_entry = entry;
            pending_entry.pending_deletion = true;
            self.index
                .entries
                .insert(fingerprint.clone(), pending_entry);
            if let Err(error) = self.index.save() {
                warn!(
                    "Failed to persist expired cache deletion for {}: {error}",
                    key.entry_key
                );
                return CacheLookup::Miss;
            }
            match delete_secret(&fingerprint) {
                Ok(_) => {
                    self.index.entries.remove(&fingerprint);
                    self.save_index();
                }
                Err(KeyringAccess::Unavailable) => {
                    warn!(
                        "Expired cache entry for {} could not be deleted; retaining its index entry for retry",
                        key.entry_key
                    );
                }
            }
            return CacheLookup::Miss;
        }

        match get_secret(&fingerprint) {
            Ok(Some(value)) => CacheLookup::Found(value),
            Ok(None) => {
                self.index.entries.remove(&fingerprint);
                self.save_index();
                CacheLookup::Miss
            }
            Err(KeyringAccess::Unavailable) => CacheLookup::Miss,
        }
    }

    /// Return the cached secret value, if there is one.
    pub fn get(&mut self, key: &SecretCacheKey) -> Option<String> {
        match self.lookup(key) {
            CacheLookup::Found(value) => Some(value),
            CacheLookup::Missing | CacheLookup::Miss => None,
        }
    }

    pub fn set(&mut self, key: &SecretCacheKey, value: &str) {
        if !self.enabled {
            return;
        }

        let _index_lock = match lock_secret_cache_index() {
            Ok(lock) => lock,
            Err(error) => {
                warn!("Failed to lock resolved-secret cache index: {error}");
                return;
            }
        };
        self.index = match SecretCacheIndex::load() {
            Ok(index) => index,
            Err(error) => {
                warn!("Failed to reload resolved-secret cache index: {error}");
                return;
            }
        };

        let fingerprint = key.fingerprint();
        if self
            .index
            .entries
            .get(&fingerprint)
            .is_some_and(|entry| entry.pending_deletion)
        {
            return;
        }

        self.index.entries.insert(
            fingerprint.clone(),
            SecretCacheIndexEntry {
                cached_at_unix_secs: now_unix_secs(),
                pending_deletion: true,
                missing: false,
            },
        );
        if let Err(error) = self.index.save() {
            warn!("Failed to reserve resolved-secret cache entry: {error}");
            return;
        }

        match set_secret(&fingerprint, value) {
            Ok(()) => {
                if let Some(entry) = self.index.entries.get_mut(&fingerprint) {
                    entry.cached_at_unix_secs = now_unix_secs();
                    entry.pending_deletion = false;
                }
                if let Err(error) = self.index.save() {
                    warn!("Failed to persist resolved-secret cache index: {error}");
                }
            }
            Err(KeyringAccess::Unavailable) => {
                self.index.entries.remove(&fingerprint);
                self.save_index();
            }
        }
    }

    /// Remember that the backend has no such entry.
    ///
    /// Only the index is written, so this also works without an OS keyring.
    pub fn set_missing(&mut self, key: &SecretCacheKey) {
        if !self.enabled {
            return;
        }

        let _index_lock = match lock_secret_cache_index() {
            Ok(lock) => lock,
            Err(error) => {
                warn!("Failed to lock resolved-secret cache index: {error}");
                return;
            }
        };
        self.index = match SecretCacheIndex::load() {
            Ok(index) => index,
            Err(error) => {
                warn!("Failed to reload resolved-secret cache index: {error}");
                return;
            }
        };

        let fingerprint = key.fingerprint();
        // An entry with a value still tracks a keyring credential. Replacing it
        // would leave that credential behind with nothing left to delete it.
        if self
            .index
            .entries
            .get(&fingerprint)
            .is_some_and(|entry| !entry.missing)
        {
            return;
        }

        self.index.entries.insert(
            fingerprint,
            SecretCacheIndexEntry {
                cached_at_unix_secs: now_unix_secs(),
                pending_deletion: false,
                missing: true,
            },
        );
        self.save_index();
    }

    fn is_expired(&self, cached_at_unix_secs: u64) -> bool {
        let age_secs = now_unix_secs().saturating_sub(cached_at_unix_secs);
        age_secs >= self.ttl_secs
    }

    fn save_index(&self) {
        if let Err(error) = self.index.save() {
            warn!("Failed to persist resolved-secret cache index: {error}");
        }
    }
}

impl SecretCacheIndex {
    fn load() -> Result<Self> {
        let Some(path) = Self::path() else {
            return Ok(Self::default());
        };

        if !path.exists() {
            return Ok(Self::default());
        }

        let contents = std::fs::read_to_string(&path).with_context(|| {
            format!(
                "Failed to read resolved-secret cache index from {}",
                path.display()
            )
        })?;
        serde_json::from_str(&contents).with_context(|| {
            format!(
                "Failed to parse resolved-secret cache index from {}",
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
            .context("Failed to serialize resolved-secret cache index")?;
        write_private_file(&path, &contents).with_context(|| {
            format!(
                "Failed to write resolved-secret cache index to {}",
                path.display()
            )
        })
    }

    fn path() -> Option<PathBuf> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(path) = TEST_SECRET_CACHE_INDEX_PATH.with(|value| value.borrow().clone()) {
            return Some(path);
        }

        Some(state_dir().join("pw-env").join(SECRET_CACHE_FILE_NAME))
    }

    fn lock_path() -> Option<PathBuf> {
        let index_path = Self::path()?;
        let mut lock_name = index_path.file_name()?.to_os_string();
        lock_name.push(".lock");
        Some(index_path.with_file_name(lock_name))
    }
}

fn lock_secret_cache_index() -> Result<File> {
    let path = SecretCacheIndex::lock_path()
        .context("Resolved-secret cache index lock path is unavailable")?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create state directory {}", parent.display()))?;
    }

    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let file = options.open(&path).with_context(|| {
        format!(
            "Failed to open resolved-secret cache lock {}",
            path.display()
        )
    })?;
    file.lock().with_context(|| {
        format!(
            "Failed to lock resolved-secret cache index {}",
            path.display()
        )
    })?;
    Ok(file)
}

pub fn secret_cache_index_path() -> Option<PathBuf> {
    SecretCacheIndex::path()
}

/// Forget every cached "does not exist" answer, keeping cached values.
///
/// Call this after storing a secret, so that an entry which was missing before
/// is looked up again.
pub fn clear_missing_entries() -> Result<()> {
    if !SecretCacheIndex::path().is_some_and(|path| path.exists()) {
        return Ok(());
    }

    let _index_lock = lock_secret_cache_index()?;
    let mut index = SecretCacheIndex::load()?;
    let count = index.entries.len();
    index.entries.retain(|_, entry| !entry.missing);
    if index.entries.len() != count {
        index.save()?;
    }
    Ok(())
}

pub fn clear_secret_cache() -> Result<ClearSecretCacheResult> {
    let _index_lock = lock_secret_cache_index()?;
    let mut result = ClearSecretCacheResult::default();
    let path = SecretCacheIndex::path();
    let mut index = SecretCacheIndex::load()?;
    // Missing entries have no keyring credential to delete.
    index.entries.retain(|_, entry| !entry.missing);

    if !index.entries.is_empty() {
        for entry in index.entries.values_mut() {
            entry.pending_deletion = true;
        }
        index.save()?;
    }

    let fingerprints = index.entries.keys().cloned().collect::<Vec<_>>();
    for fingerprint in fingerprints {
        match delete_secret(&fingerprint) {
            Ok(true) => {
                result.deleted_credentials += 1;
                index.entries.remove(&fingerprint);
            }
            Ok(false) => {
                index.entries.remove(&fingerprint);
            }
            Err(KeyringAccess::Unavailable) => {
                result.keyring_unavailable = true;
                result.keyring_delete_failures += 1;
            }
        }
    }

    if !index.entries.is_empty() {
        index.save()?;
    } else if let Some(path) = path
        && path.exists()
    {
        std::fs::remove_file(&path).with_context(|| {
            format!(
                "Failed to remove resolved-secret cache index {}",
                path.display()
            )
        })?;
        result.cleared_index_file = true;
    }

    Ok(result)
}

#[derive(Debug)]
enum KeyringAccess {
    Unavailable,
}

fn get_secret(fingerprint: &str) -> std::result::Result<Option<String>, KeyringAccess> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(value) = test_keyring_get(fingerprint) {
        return value;
    }

    if KEYRING_DISABLED.load(Ordering::Relaxed) {
        return Err(KeyringAccess::Unavailable);
    }

    let entry =
        keyring::Entry::new(SECRET_CACHE_SERVICE, fingerprint).map_err(handle_keyring_error)?;
    match entry.get_password() {
        Ok(value) => Ok(Some(value)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(error) => Err(handle_keyring_error(error)),
    }
}

fn set_secret(fingerprint: &str, value: &str) -> std::result::Result<(), KeyringAccess> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(result) = test_keyring_set(fingerprint, value) {
        return result;
    }

    if KEYRING_DISABLED.load(Ordering::Relaxed) {
        return Err(KeyringAccess::Unavailable);
    }

    let entry =
        keyring::Entry::new(SECRET_CACHE_SERVICE, fingerprint).map_err(handle_keyring_error)?;
    entry.set_password(value).map_err(handle_keyring_error)
}

fn delete_secret(fingerprint: &str) -> std::result::Result<bool, KeyringAccess> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(result) = test_keyring_delete(fingerprint) {
        return result;
    }

    if KEYRING_DISABLED.load(Ordering::Relaxed) {
        return Err(KeyringAccess::Unavailable);
    }

    let entry =
        keyring::Entry::new(SECRET_CACHE_SERVICE, fingerprint).map_err(handle_keyring_error)?;
    match entry.delete_credential() {
        Ok(()) => Ok(true),
        Err(keyring::Error::NoEntry) => Ok(false),
        Err(error) => Err(handle_keyring_error(error)),
    }
}

fn handle_keyring_error(error: keyring::Error) -> KeyringAccess {
    KEYRING_DISABLED.store(true, Ordering::Relaxed);
    KEYRING_WARNING_ONCE.call_once(|| {
        warn!("OS keyring unavailable; resolved-secret caching is disabled for this run: {error}");
    });
    KeyringAccess::Unavailable
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static TEST_SECRET_CACHE_INDEX_PATH: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// A process-wide mutex that serialises every test touching the keyring mock
/// or the secret-cache index path.  All such tests must hold this lock for
/// their entire duration so that `TEST_KEYRING` mutations are never
/// interleaved across threads.
#[cfg(any(test, feature = "test-support"))]
pub fn keyring_test_lock() -> &'static std::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
}

/// Process-global keyring test state, protected by a mutex.
///
/// Thread-local storage was previously used here, but tests across `cache`,
/// `resolve`, and `main` modules all touch the keyring mock concurrently
/// without holding a shared lock, causing intermittent failures where a
/// later test on a different thread didn't see values stored by an earlier
/// test on its own thread.  A global mutex eliminates that class of race.
#[cfg(any(test, feature = "test-support"))]
struct TestKeyringGlobal {
    /// `None` means the test keyring is not active (fall through to real
    /// keyring); `true` = available, `false` = unavailable.
    active: Option<bool>,
    values: BTreeMap<String, String>,
}

#[cfg(any(test, feature = "test-support"))]
static TEST_KEYRING: std::sync::LazyLock<std::sync::Mutex<TestKeyringGlobal>> =
    std::sync::LazyLock::new(|| {
        std::sync::Mutex::new(TestKeyringGlobal {
            active: None,
            values: BTreeMap::new(),
        })
    });

#[cfg(any(test, feature = "test-support"))]
fn test_keyring_get(
    fingerprint: &str,
) -> Option<std::result::Result<Option<String>, KeyringAccess>> {
    let guard = TEST_KEYRING.lock().unwrap_or_else(|p| p.into_inner());
    match guard.active {
        None => None,
        Some(false) => Some(Err(KeyringAccess::Unavailable)),
        Some(true) => Some(Ok(guard.values.get(fingerprint).cloned())),
    }
}

#[cfg(any(test, feature = "test-support"))]
fn test_keyring_set(
    fingerprint: &str,
    value: &str,
) -> Option<std::result::Result<(), KeyringAccess>> {
    let mut guard = TEST_KEYRING.lock().unwrap_or_else(|p| p.into_inner());
    match guard.active {
        None => None,
        Some(false) => Some(Err(KeyringAccess::Unavailable)),
        Some(true) => {
            guard
                .values
                .insert(fingerprint.to_string(), value.to_string());
            Some(Ok(()))
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
fn test_keyring_delete(fingerprint: &str) -> Option<std::result::Result<bool, KeyringAccess>> {
    let mut guard = TEST_KEYRING.lock().unwrap_or_else(|p| p.into_inner());
    match guard.active {
        None => None,
        Some(false) => Some(Err(KeyringAccess::Unavailable)),
        Some(true) => Some(Ok(guard.values.remove(fingerprint).is_some())),
    }
}

#[cfg(any(test, feature = "test-support"))]
pub fn set_test_secret_cache_index_path(path: Option<PathBuf>) {
    TEST_SECRET_CACHE_INDEX_PATH.with(|value| *value.borrow_mut() = path);
}

#[cfg(any(test, feature = "test-support"))]
pub fn set_test_keyring_available(available: bool) {
    let mut guard = TEST_KEYRING.lock().unwrap_or_else(|p| p.into_inner());
    guard.active = Some(available);
}

#[cfg(any(test, feature = "test-support"))]
pub fn reset_test_keyring() {
    let mut guard = TEST_KEYRING.lock().unwrap_or_else(|p| p.into_inner());
    guard.active = None;
    guard.values.clear();
    drop(guard);
    KEYRING_DISABLED.store(false, Ordering::Relaxed);
}

#[cfg(test)]
pub(crate) fn test_keyring_contains(fingerprint: &str) -> bool {
    let guard = TEST_KEYRING.lock().unwrap_or_else(|p| p.into_inner());
    guard.values.contains_key(fingerprint)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_key() -> SecretCacheKey {
        SecretCacheKey {
            env_path: "/tmp/project/.env".to_string(),
            backend: "op".to_string(),
            entry_key: "API_KEY".to_string(),
            entry_kind: "empty".to_string(),
            raw_value: "".to_string(),
            project: Some("project".to_string()),
            repository: Some("git@github.com:example/project.git".to_string()),
            effective_item: Some("project-env".to_string()),
            backend_config: "{\"vault\":\"Work\"}".to_string(),
        }
    }

    #[test]
    fn secret_cache_key_fingerprint_changes_with_backend_config() {
        let mut first = sample_key();
        let mut second = sample_key();
        second.backend_config = "{\"vault\":\"Other\"}".to_string();

        assert_ne!(first.fingerprint(), second.fingerprint());
        first.backend_config = second.backend_config.clone();
        assert_eq!(first.fingerprint(), second.fingerprint());
    }

    #[test]
    fn secret_value_cache_round_trips_with_test_keyring() {
        let _lock = keyring_test_lock()
            .lock()
            .expect("keyring test mutex poisoned");
        let temp_dir = tempfile::TempDir::new().unwrap();
        let index_path = temp_dir.path().join("pw-env").join(SECRET_CACHE_FILE_NAME);
        set_test_secret_cache_index_path(Some(index_path.clone()));
        set_test_keyring_available(true);

        let mut cache = SecretValueCache::load(&CacheConfig::default());
        let key = sample_key();
        cache.set(&key, "secret-value");

        let cached = cache.get(&key);

        reset_test_keyring();
        set_test_secret_cache_index_path(None);

        assert_eq!(cached.as_deref(), Some("secret-value"));
    }

    #[test]
    fn stale_cache_writer_reloads_index_before_adding_entries() {
        let _lock = keyring_test_lock()
            .lock()
            .expect("keyring test mutex poisoned");
        let temp_dir = tempfile::TempDir::new().unwrap();
        let index_path = temp_dir.path().join("pw-env").join(SECRET_CACHE_FILE_NAME);
        set_test_secret_cache_index_path(Some(index_path));
        set_test_keyring_available(true);

        let mut first_cache = SecretValueCache::load(&CacheConfig::default());
        let mut stale_cache = SecretValueCache::load(&CacheConfig::default());
        let first = sample_key();
        let mut second = sample_key();
        second.entry_key = "SECOND_KEY".to_string();
        first_cache.set(&first, "first-value");
        stale_cache.set(&second, "second-value");

        let saved_index = SecretCacheIndex::load().unwrap();
        assert_eq!(saved_index.entries.len(), 2);

        reset_test_keyring();
        set_test_secret_cache_index_path(None);
    }

    #[test]
    fn reset_test_keyring_clears_state_and_reenables_keyring() {
        let _lock = keyring_test_lock()
            .lock()
            .expect("keyring test mutex poisoned");
        set_test_keyring_available(true);
        set_secret("fingerprint", "secret-value").unwrap();
        KEYRING_DISABLED.store(true, Ordering::Relaxed);

        reset_test_keyring();

        assert!(test_keyring_get("fingerprint").is_none());
        assert!(!KEYRING_DISABLED.load(Ordering::Relaxed));
    }

    #[test]
    fn clear_secret_cache_removes_index_and_keyring_entries() {
        let _lock = keyring_test_lock()
            .lock()
            .expect("keyring test mutex poisoned");
        let temp_dir = tempfile::TempDir::new().unwrap();
        let index_path = temp_dir.path().join("pw-env").join(SECRET_CACHE_FILE_NAME);
        set_test_secret_cache_index_path(Some(index_path.clone()));
        set_test_keyring_available(true);

        let mut cache = SecretValueCache::load(&CacheConfig::default());
        let key = sample_key();
        let fingerprint = key.fingerprint();
        cache.set(&key, "secret-value");
        assert!(test_keyring_contains(&fingerprint));

        let result = clear_secret_cache().unwrap();

        assert!(!test_keyring_contains(&fingerprint));
        assert!(result.cleared_index_file);
        assert_eq!(result.deleted_credentials, 1);
        assert!(!index_path.exists());

        reset_test_keyring();
        set_test_secret_cache_index_path(None);
    }

    #[test]
    fn secret_value_cache_ignores_unavailable_keyring() {
        let _lock = keyring_test_lock()
            .lock()
            .expect("keyring test mutex poisoned");
        let temp_dir = tempfile::TempDir::new().unwrap();
        let index_path = temp_dir.path().join("pw-env").join(SECRET_CACHE_FILE_NAME);
        set_test_secret_cache_index_path(Some(index_path));
        set_test_keyring_available(false);

        let mut cache = SecretValueCache::load(&CacheConfig::default());
        let key = sample_key();
        cache.set(&key, "secret-value");

        let cached = cache.get(&key);

        reset_test_keyring();
        set_test_secret_cache_index_path(None);

        assert!(cached.is_none());
    }

    #[test]
    fn secret_value_cache_expired_entry_is_removed_and_persisted() {
        let _lock = keyring_test_lock()
            .lock()
            .expect("keyring test mutex poisoned");
        let temp_dir = tempfile::TempDir::new().unwrap();
        let index_path = temp_dir.path().join("pw-env").join(SECRET_CACHE_FILE_NAME);
        set_test_secret_cache_index_path(Some(index_path));
        set_test_keyring_available(true);

        let key = sample_key();
        let fingerprint = key.fingerprint();

        let mut index = SecretCacheIndex::default();
        index.entries.insert(
            fingerprint.clone(),
            SecretCacheIndexEntry {
                cached_at_unix_secs: 0,
                pending_deletion: false,
                missing: false,
            },
        );
        index.save().unwrap();

        // Directly insert into the global keyring store (already holding the lock).
        TEST_KEYRING
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values
            .insert(fingerprint, "stale-secret".to_string());

        let mut cache = SecretValueCache::load(&CacheConfig::default());
        let cached = cache.get(&key);
        let saved_index = SecretCacheIndex::load().unwrap();

        assert!(cached.is_none());
        assert!(saved_index.entries.is_empty());

        reset_test_keyring();
        set_test_secret_cache_index_path(None);
    }

    #[test]
    fn secret_value_cache_expired_entry_keeps_index_when_delete_fails() {
        let _lock = keyring_test_lock()
            .lock()
            .expect("keyring test mutex poisoned");
        let temp_dir = tempfile::TempDir::new().unwrap();
        let index_path = temp_dir.path().join("pw-env").join(SECRET_CACHE_FILE_NAME);
        set_test_secret_cache_index_path(Some(index_path.clone()));
        set_test_keyring_available(true);

        let key = sample_key();
        let fingerprint = key.fingerprint();
        let mut index = SecretCacheIndex::default();
        index.entries.insert(
            fingerprint.clone(),
            SecretCacheIndexEntry {
                cached_at_unix_secs: 0,
                pending_deletion: false,
                missing: false,
            },
        );
        index.save().unwrap();
        TEST_KEYRING
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values
            .insert(fingerprint.clone(), "stale-secret".to_string());

        set_test_keyring_available(false);
        let mut cache = SecretValueCache::load(&CacheConfig::default());
        assert!(cache.get(&key).is_none());
        let saved_index = SecretCacheIndex::load().unwrap();

        assert!(saved_index.entries.contains_key(&fingerprint));
        assert!(saved_index.entries[&fingerprint].pending_deletion);
        assert!(index_path.exists());

        set_test_keyring_available(true);
        assert!(cache.get(&key).is_none());
        assert!(!test_keyring_contains(&fingerprint));
        assert!(SecretCacheIndex::load().unwrap().entries.is_empty());

        reset_test_keyring();
        set_test_secret_cache_index_path(None);
    }

    #[test]
    fn secret_value_cache_removes_stale_index_when_keyring_entry_is_missing() {
        let _lock = keyring_test_lock()
            .lock()
            .expect("keyring test mutex poisoned");
        let temp_dir = tempfile::TempDir::new().unwrap();
        let index_path = temp_dir.path().join("pw-env").join(SECRET_CACHE_FILE_NAME);
        set_test_secret_cache_index_path(Some(index_path.clone()));
        set_test_keyring_available(true);

        let key = sample_key();
        let fingerprint = key.fingerprint();

        let mut cache = SecretValueCache::load(&CacheConfig::default());
        cache.set(&key, "secret-value");

        TEST_KEYRING
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values
            .remove(&fingerprint);

        let mut reloaded = SecretValueCache::load(&CacheConfig::default());
        let cached = reloaded.get(&key);
        let saved_index = SecretCacheIndex::load().unwrap();

        assert!(cached.is_none());
        assert!(saved_index.entries.is_empty());

        reset_test_keyring();
        set_test_secret_cache_index_path(None);
    }

    #[test]
    fn secret_cache_index_path_returns_configured_test_path() {
        let _lock = keyring_test_lock()
            .lock()
            .expect("keyring test mutex poisoned");
        let temp_dir = tempfile::TempDir::new().unwrap();
        let index_path = temp_dir.path().join("pw-env").join(SECRET_CACHE_FILE_NAME);
        set_test_secret_cache_index_path(Some(index_path.clone()));

        let resolved = secret_cache_index_path();

        assert_eq!(resolved, Some(index_path));

        set_test_secret_cache_index_path(None);
    }

    #[test]
    fn clear_secret_cache_counts_keyring_failures_per_entry() {
        let _lock = keyring_test_lock()
            .lock()
            .expect("keyring test mutex poisoned");
        let temp_dir = tempfile::TempDir::new().unwrap();
        let index_path = temp_dir.path().join("pw-env").join(SECRET_CACHE_FILE_NAME);
        set_test_secret_cache_index_path(Some(index_path.clone()));
        set_test_keyring_available(true);

        let mut cache = SecretValueCache::load(&CacheConfig::default());
        let first = sample_key();
        let mut second = sample_key();
        second.entry_key = "SECOND_KEY".to_string();

        cache.set(&first, "value-1");
        cache.set(&second, "value-2");

        set_test_keyring_available(false);
        let result = clear_secret_cache().unwrap();

        assert!(result.keyring_unavailable);
        assert_eq!(result.keyring_delete_failures, 2);
        assert!(!result.cleared_index_file);
        assert!(index_path.exists());
        let pending_index = SecretCacheIndex::load().unwrap();
        assert_eq!(pending_index.entries.len(), 2);
        assert!(
            pending_index
                .entries
                .values()
                .all(|entry| entry.pending_deletion)
        );

        set_test_keyring_available(true);
        assert!(cache.get(&first).is_none());
        assert!(cache.get(&second).is_none());
        let retry_result = clear_secret_cache().unwrap();
        assert!(retry_result.cleared_index_file);
        assert!(!index_path.exists());

        reset_test_keyring();
        set_test_secret_cache_index_path(None);
    }

    /// Run `test` with an isolated index and an available test keyring.
    fn with_test_cache(test: impl FnOnce(&mut SecretValueCache)) {
        let _lock = keyring_test_lock()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let temp_dir = tempfile::TempDir::new().unwrap();
        set_test_secret_cache_index_path(Some(temp_dir.path().join(SECRET_CACHE_FILE_NAME)));
        set_test_keyring_available(true);

        test(&mut SecretValueCache::load(&CacheConfig::default()));

        reset_test_keyring();
        set_test_secret_cache_index_path(None);
    }

    #[test]
    fn missing_entry_is_remembered_without_a_keyring() {
        with_test_cache(|cache| {
            set_test_keyring_available(false);
            let key = sample_key();
            assert!(matches!(cache.lookup(&key), CacheLookup::Miss));
            cache.set_missing(&key);

            let mut reloaded = SecretValueCache::load(&CacheConfig::default());
            assert!(matches!(reloaded.lookup(&key), CacheLookup::Missing));
            assert!(reloaded.get(&key).is_none());

            let result = clear_secret_cache().unwrap();
            assert!(result.cleared_index_file);
            assert_eq!(result.keyring_delete_failures, 0);
            assert!(matches!(cache.lookup(&key), CacheLookup::Miss));
        });
    }

    #[test]
    fn missing_entry_expires() {
        with_test_cache(|cache| {
            let key = sample_key();
            cache.set_missing(&key);
            cache.ttl_secs = 0;

            assert!(matches!(cache.lookup(&key), CacheLookup::Miss));
            assert!(SecretCacheIndex::load().unwrap().entries.is_empty());
        });
    }

    #[test]
    fn missing_entry_is_replaced_by_a_value_but_not_the_reverse() {
        with_test_cache(|cache| {
            let key = sample_key();
            cache.set_missing(&key);
            cache.set(&key, "secret-value");
            assert_eq!(cache.get(&key).as_deref(), Some("secret-value"));

            cache.set_missing(&key);
            assert_eq!(cache.get(&key).as_deref(), Some("secret-value"));
        });
    }

    #[test]
    fn disabled_cache_does_not_remember_missing_entries() {
        with_test_cache(|_| {
            let mut disabled = SecretValueCache::load(&CacheConfig {
                enabled: false,
                ..CacheConfig::default()
            });
            disabled.set_missing(&sample_key());
            assert!(SecretCacheIndex::load().unwrap().entries.is_empty());
        });
    }

    #[test]
    fn clear_missing_entries_keeps_values() {
        with_test_cache(|cache| {
            let found = sample_key();
            let mut missing = sample_key();
            missing.entry_key = "MISSING".to_string();
            cache.set(&found, "secret-value");
            cache.set_missing(&missing);

            clear_missing_entries().unwrap();

            assert_eq!(cache.get(&found).as_deref(), Some("secret-value"));
            assert!(matches!(cache.lookup(&missing), CacheLookup::Miss));
        });
    }

    #[test]
    fn now_unix_secs_returns_current_epoch_seconds() {
        assert!(now_unix_secs() > 1_000_000_000);
    }
}
