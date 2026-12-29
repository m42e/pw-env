use crate::config;
use anyhow::{Context, Result};
use flate2::read::GzDecoder;
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, BufRead};
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tar::Archive;
use tempfile::TempDir;
#[cfg(target_os = "windows")]
use zip::ZipArchive;

const RELEASE_CHECK_STATE_FILE: &str = "release-check.json";
const GITHUB_OWNER: &str = "m42e";
const GITHUB_REPO: &str = "pw-env";
const RELEASE_API_URL: &str = "https://api.github.com/repos/m42e/pw-env/releases/latest";
const RELEASES_URL: &str = "https://github.com/m42e/pw-env/releases/latest";
const RELEASE_CHECKSUMS_FILE: &str = "SHA256SUMS";
const REQUEST_TIMEOUT_SECS: u64 = 2;
const DOWNLOAD_TIMEOUT_SECS: u64 = 120;

#[derive(Debug, Default, Deserialize, Serialize)]
struct ReleaseCheckState {
    last_checked_at: Option<u64>,
    last_notified_version: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    html_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReleaseInfo {
    version: String,
    html_url: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum ArchiveFormat {
    TarGz,
    Zip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReleaseAsset {
    target: &'static str,
    archive_format: ArchiveFormat,
    binary_name: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedRelease {
    tag: String,
    version: String,
}

pub fn maybe_check_for_update(config: &config::Config) -> Result<()> {
    if !config.updates.enabled {
        return Ok(());
    }

    let Some(state_path) = state_path() else {
        return Ok(());
    };

    let interval = Duration::from_secs(config.updates.check_interval_hours.saturating_mul(3600));
    let now = now_unix_timestamp();

    let mut state = ReleaseCheckState::load(&state_path)?;
    if !state.is_due(now, interval) {
        return Ok(());
    }

    state.last_checked_at = Some(now);

    match fetch_latest_release() {
        Ok(release) => {
            if is_newer_release(&release.version)? {
                if state.last_notified_version.as_deref() != Some(release.version.as_str()) {
                    eprintln!(
                        "pw-env: update available: v{} (installed: v{})",
                        release.version,
                        env!("CARGO_PKG_VERSION")
                    );
                    eprintln!("pw-env: latest release: {}", release.html_url);
                    state.last_notified_version = Some(release.version);
                }
            } else {
                state.last_notified_version = None;
            }
        }
        Err(error) => {
            tracing::debug!(error = %error, "release check request failed");
        }
    }

    state.save(&state_path)
}

pub fn update(requested_version: Option<&str>) -> Result<()> {
    let current_version = env!("CARGO_PKG_VERSION");
    let release = resolve_release(requested_version)?;

    if should_skip_update(&release.version, current_version) {
        eprintln!("pw-env is already at v{}", current_version);
        return Ok(());
    }

    let asset = detect_release_asset()?;
    let archive_name = release_archive_name(&release.tag, &asset);
    let download_url = release_download_url(&release.tag, &archive_name);
    let current_exe =
        std::env::current_exe().context("failed to determine the current executable path")?;
    let tempdir = tempfile::Builder::new()
        .prefix("pw-env-update-")
        .tempdir()
        .context("failed to create a temporary directory for the update")?;
    let archive_path = tempdir.path().join(&archive_name);

    eprintln!(
        "pw-env: downloading v{} for {}",
        release.version, asset.target
    );
    download_file(&download_url, &archive_path)?;
    verify_release_checksum(&release.tag, &archive_name, &archive_path, None)?;

    let extracted_binary_path = extract_binary_from_archive(&archive_path, &tempdir, &asset)
        .with_context(|| format!("failed to extract {}", archive_name))?;

    self_replace::self_replace(&extracted_binary_path).with_context(|| {
        format!(
            "failed to replace the current binary at {}",
            current_exe.display()
        )
    })?;

    eprintln!(
        "pw-env: updated {} from v{} to v{}",
        current_exe.display(),
        current_version,
        release.version
    );

    Ok(())
}

fn should_skip_update(release_version: &str, current_version: &str) -> bool {
    release_version == current_version
}

fn fetch_latest_release() -> Result<ReleaseInfo> {
    #[cfg(test)]
    {
        let mut guard = latest_release_mock()
            .lock()
            .expect("latest release mock mutex poisoned");
        if let Some(mock) = guard.take() {
            return Ok(mock);
        }
    }

    let client = http_client(Duration::from_secs(REQUEST_TIMEOUT_SECS))?;

    let release = client
        .get(RELEASE_API_URL)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .header(reqwest::header::USER_AGENT, user_agent())
        .send()
        .context("failed to query the latest GitHub release")?
        .error_for_status()
        .context("GitHub release API returned an error")?
        .json::<GithubRelease>()
        .context("failed to decode the latest GitHub release response")?;

    let version = normalize_version(&release.tag_name)?;
    let html_url = if release.html_url.trim().is_empty() {
        RELEASES_URL.to_string()
    } else {
        release.html_url
    };

    Ok(ReleaseInfo { version, html_url })
}

#[cfg(test)]
fn latest_release_mock() -> &'static Mutex<Option<ReleaseInfo>> {
    static MOCK: OnceLock<Mutex<Option<ReleaseInfo>>> = OnceLock::new();
    MOCK.get_or_init(|| Mutex::new(None))
}

fn resolve_release(requested_version: Option<&str>) -> Result<ResolvedRelease> {
    match requested_version {
        None => {
            let latest = fetch_latest_release()?;
            Ok(ResolvedRelease {
                tag: format!("v{}", latest.version),
                version: latest.version,
            })
        }
        Some(version) if version.trim().eq_ignore_ascii_case("latest") => {
            let latest = fetch_latest_release()?;
            Ok(ResolvedRelease {
                tag: format!("v{}", latest.version),
                version: latest.version,
            })
        }
        Some(version) => {
            let tag = normalize_tag(version);
            let normalized_version = normalize_version(&tag)?;
            Ok(ResolvedRelease {
                tag,
                version: normalized_version,
            })
        }
    }
}

fn detect_release_asset() -> Result<ReleaseAsset> {
    detect_release_asset_impl()
}

fn detect_release_asset_impl() -> Result<ReleaseAsset> {
    detect_release_asset_for(std::env::consts::OS, std::env::consts::ARCH)
}

fn detect_release_asset_for(os: &str, arch: &str) -> Result<ReleaseAsset> {
    match (os, arch) {
        ("windows", "x86_64") => Ok(ReleaseAsset {
            target: "x86_64-pc-windows-msvc",
            archive_format: ArchiveFormat::Zip,
            binary_name: "pw-env.exe",
        }),
        ("macos", "aarch64") => Ok(ReleaseAsset {
            target: "aarch64-apple-darwin",
            archive_format: ArchiveFormat::TarGz,
            binary_name: "pw-env",
        }),
        ("macos", "x86_64") => Ok(ReleaseAsset {
            target: "x86_64-apple-darwin",
            archive_format: ArchiveFormat::TarGz,
            binary_name: "pw-env",
        }),
        ("linux", "aarch64") => Ok(ReleaseAsset {
            target: "aarch64-unknown-linux-gnu",
            archive_format: ArchiveFormat::TarGz,
            binary_name: "pw-env",
        }),
        ("linux", "x86_64") => Ok(ReleaseAsset {
            target: "x86_64-unknown-linux-gnu",
            archive_format: ArchiveFormat::TarGz,
            binary_name: "pw-env",
        }),
        _ => Err(anyhow::anyhow!(
            "self-update is not supported for this platform"
        )),
    }
}

fn release_archive_name(tag: &str, asset: &ReleaseAsset) -> String {
    format!(
        "pw-env-{tag}-{}.{}",
        asset.target,
        asset.archive_format.extension()
    )
}

fn release_download_url(tag: &str, archive_name: &str) -> String {
    format!(
        "https://github.com/{}/{}/releases/download/{}/{}",
        GITHUB_OWNER, GITHUB_REPO, tag, archive_name
    )
}

fn release_checksums_url(tag: &str) -> String {
    format!(
        "https://github.com/{}/{}/releases/download/{}/{}",
        GITHUB_OWNER, GITHUB_REPO, tag, RELEASE_CHECKSUMS_FILE
    )
}

fn verify_release_checksum(
    tag: &str,
    archive_name: &str,
    archive_path: &Path,
    checksums_url_override: Option<&str>,
) -> Result<()> {
    let client = http_client(Duration::from_secs(DOWNLOAD_TIMEOUT_SECS))?;
    let checksums_url = checksums_url_override
        .map(str::to_owned)
        .unwrap_or_else(|| release_checksums_url(tag));
    let checksums = client
        .get(&checksums_url)
        .header(reqwest::header::USER_AGENT, user_agent())
        .send()
        .with_context(|| format!("failed to download {}", checksums_url))?
        .error_for_status()
        .with_context(|| format!("checksum manifest returned an error for {}", checksums_url))?
        .text()
        .context("failed to read release checksum manifest")?;

    let expected = expected_release_checksum(&checksums, archive_name)?;

    let file = File::open(archive_path).with_context(|| {
        format!(
            "failed to open {} for checksum verification",
            archive_path.display()
        )
    })?;
    let mut hasher = Sha256::new();
    let mut reader = io::BufReader::new(file);
    loop {
        let buffer_len = {
            let buffer = reader.fill_buf().with_context(|| {
                format!(
                    "failed to read {} for checksum verification",
                    archive_path.display()
                )
            })?;
            if buffer.is_empty() {
                break;
            }
            hasher.update(buffer);
            buffer.len()
        };
        reader.consume(buffer_len);
    }
    let actual = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    if !actual.eq_ignore_ascii_case(expected) {
        anyhow::bail!(
            "checksum verification failed for {archive_name}: expected {expected}, got {actual}"
        );
    }

    Ok(())
}

fn expected_release_checksum<'a>(manifest: &'a str, archive_name: &str) -> Result<&'a str> {
    let expected = manifest
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let digest = fields.next()?;
            let filename = fields.next()?.trim_start_matches('*');
            (filename == archive_name).then_some(digest)
        })
        .next()
        .ok_or_else(|| anyhow::anyhow!("checksum manifest does not contain {archive_name}"))?;

    if expected.len() != 64 || !expected.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        anyhow::bail!("checksum manifest contains an invalid digest for {archive_name}");
    }
    Ok(expected)
}

fn download_file(url: &str, destination: &Path) -> Result<()> {
    let client = http_client(Duration::from_secs(DOWNLOAD_TIMEOUT_SECS))?;
    let mut response = client
        .get(url)
        .header(reqwest::header::USER_AGENT, user_agent())
        .send()
        .with_context(|| format!("failed to download {}", url))?
        .error_for_status()
        .with_context(|| format!("release download returned an error for {}", url))?;

    let mut file = File::create(destination)
        .with_context(|| format!("failed to create {}", destination.display()))?;
    io::copy(&mut response, &mut file)
        .with_context(|| format!("failed to write {}", destination.display()))?;
    Ok(())
}

fn extract_binary_from_archive(
    archive_path: &Path,
    tempdir: &TempDir,
    asset: &ReleaseAsset,
) -> Result<PathBuf> {
    let extracted_binary_path = tempdir.path().join(asset.binary_name);

    match asset.archive_format {
        ArchiveFormat::TarGz => {
            let archive_file = File::open(archive_path)
                .with_context(|| format!("failed to open {}", archive_path.display()))?;
            let decoder = GzDecoder::new(archive_file);
            let mut archive = Archive::new(decoder);

            for entry in archive.entries().context("failed to read tar archive")? {
                let mut entry = entry.context("failed to read tar archive entry")?;
                let entry_path = entry
                    .path()
                    .context("failed to read tar archive entry path")?;
                let entry_name = entry_path.to_string_lossy();
                if archive_entry_is_extractable(
                    &entry_name,
                    entry.header().entry_type().is_file(),
                    asset.binary_name,
                ) {
                    let mut output = File::create(&extracted_binary_path).with_context(|| {
                        format!("failed to create {}", extracted_binary_path.display())
                    })?;
                    io::copy(&mut entry, &mut output).with_context(|| {
                        format!(
                            "failed to unpack {} to {}",
                            asset.binary_name,
                            extracted_binary_path.display()
                        )
                    })?;
                    return Ok(extracted_binary_path);
                }
            }
        }
        #[cfg(target_os = "windows")]
        ArchiveFormat::Zip => {
            let archive_file = File::open(archive_path)
                .with_context(|| format!("failed to open {}", archive_path.display()))?;
            let mut archive =
                ZipArchive::new(archive_file).context("failed to read zip archive")?;

            for index in 0..archive.len() {
                let mut entry = archive
                    .by_index(index)
                    .context("failed to read zip archive entry")?;
                let entry_name = entry
                    .name()
                    .context("failed to read zip archive entry name")?
                    .replace('\\', "/");
                if archive_entry_is_extractable(&entry_name, entry.is_file(), asset.binary_name) {
                    let mut output = File::create(&extracted_binary_path).with_context(|| {
                        format!("failed to create {}", extracted_binary_path.display())
                    })?;
                    io::copy(&mut entry, &mut output)
                        .with_context(|| format!("failed to unpack {}", asset.binary_name))?;
                    return Ok(extracted_binary_path);
                }
            }
        }
        #[cfg(not(target_os = "windows"))]
        ArchiveFormat::Zip => {
            return Err(anyhow::anyhow!(
                "zip release archives are only supported on Windows builds"
            ));
        }
    }

    Err(anyhow::anyhow!(
        "archive did not contain {}",
        asset.binary_name
    ))
}

fn is_newer_release(latest_version: &str) -> Result<bool> {
    let current = Version::parse(env!("CARGO_PKG_VERSION"))
        .context("failed to parse the current application version")?;
    let latest = Version::parse(latest_version)
        .with_context(|| format!("failed to parse release version `{latest_version}`"))?;
    Ok(latest > current)
}

fn normalize_version(tag_name: &str) -> Result<String> {
    let version = tag_name.trim().trim_start_matches('v');
    Version::parse(version).with_context(|| format!("failed to parse release tag `{tag_name}`"))?;
    Ok(version.to_string())
}

fn normalize_tag(input: &str) -> String {
    let trimmed = input.trim();
    if trimmed.starts_with('v') {
        trimmed.to_string()
    } else {
        format!("v{trimmed}")
    }
}

fn archive_entry_matches_binary_name(entry_name: &str, binary_name: &str) -> bool {
    entry_name.rsplit('/').next() == Some(binary_name)
}

fn archive_entry_is_extractable(entry_name: &str, is_file: bool, binary_name: &str) -> bool {
    archive_entry_is_safe(entry_name)
        && is_file
        && archive_entry_matches_binary_name(entry_name, binary_name)
}

fn archive_entry_is_safe(entry_name: &str) -> bool {
    if entry_name.is_empty() {
        return false;
    }

    // Archive names use POSIX separators, but ZIP files may contain Windows
    // separators as well. Keep this check independent of the host platform so
    // a name safe on Unix cannot become absolute when extracted on Windows.
    let normalized = entry_name.replace('\\', "/");
    let is_windows_drive_path = normalized.len() >= 2
        && normalized.as_bytes()[1] == b':'
        && normalized.as_bytes()[0].is_ascii_alphabetic();
    !normalized.starts_with('/')
        && !is_windows_drive_path
        && !normalized.split('/').any(|component| component == "..")
}

fn http_client(timeout: Duration) -> Result<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder()
        .timeout(timeout)
        .build()
        .context("failed to build release HTTP client")
}

fn user_agent() -> String {
    format!("{}/{}", GITHUB_REPO, env!("CARGO_PKG_VERSION"))
}

impl ArchiveFormat {
    fn extension(self) -> &'static str {
        match self {
            ArchiveFormat::TarGz => "tar.gz",
            ArchiveFormat::Zip => "zip",
        }
    }
}

fn state_path() -> Option<PathBuf> {
    Some(
        config::state_dir()
            .join("pw-env")
            .join(RELEASE_CHECK_STATE_FILE),
    )
}

fn now_unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl ReleaseCheckState {
    fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }

        let contents = std::fs::read_to_string(path).with_context(|| {
            format!("failed to read release check state from {}", path.display())
        })?;
        serde_json::from_str(&contents).with_context(|| {
            format!(
                "failed to parse release check state from {}",
                path.display()
            )
        })
    }

    fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("failed to create state directory {}", parent.display())
            })?;
        }

        let contents = serde_json::to_string_pretty(self)
            .context("failed to serialize release check state")?;
        config::write_private_file(path, &contents)
            .with_context(|| format!("failed to write release check state to {}", path.display()))
    }

    fn is_due(&self, now: u64, interval: Duration) -> bool {
        let Some(last_checked_at) = self.last_checked_at else {
            return true;
        };

        let interval_secs = interval.as_secs();
        if interval_secs == 0 {
            return true;
        }

        now.saturating_sub(last_checked_at) >= interval_secs
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;
    use std::time::Instant;

    fn serve_http_body(body: String) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let handle = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(2);
            let (mut stream, _) = loop {
                match listener.accept() {
                    Ok(connection) => break connection,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("HTTP test server did not receive a request: {error}"),
                }
            };
            let mut request_buf = [0_u8; 1024];
            let mut request = Vec::new();
            loop {
                let bytes_read = stream.read(&mut request_buf).unwrap();
                if bytes_read == 0 {
                    break;
                }
                request.extend_from_slice(&request_buf[..bytes_read]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).unwrap();
        });
        (format!("http://{addr}/SHA256SUMS"), handle)
    }

    #[test]
    fn strips_v_prefix_from_release_tags() {
        assert_eq!(normalize_version("v1.2.3").unwrap(), "1.2.3");
    }

    #[test]
    fn accepts_release_tags_without_v_prefix() {
        assert_eq!(normalize_version("1.2.3").unwrap(), "1.2.3");
    }

    #[test]
    fn adds_v_prefix_to_requested_tags() {
        assert_eq!(normalize_tag("1.2.3"), "v1.2.3");
    }

    #[test]
    fn keeps_existing_v_prefix_on_requested_tags() {
        assert_eq!(normalize_tag("v1.2.3"), "v1.2.3");
    }

    #[test]
    fn rejects_invalid_release_tags() {
        assert!(normalize_version("latest").is_err());
    }

    #[test]
    fn release_archive_name_matches_installer_convention() {
        let asset = ReleaseAsset {
            target: "x86_64-apple-darwin",
            archive_format: ArchiveFormat::TarGz,
            binary_name: "pw-env",
        };

        assert_eq!(
            release_archive_name("v1.2.3", &asset),
            "pw-env-v1.2.3-x86_64-apple-darwin.tar.gz"
        );
    }

    #[test]
    fn state_is_due_when_never_checked() {
        let state = ReleaseCheckState::default();
        assert!(state.is_due(1_000, Duration::from_secs(60)));
    }

    #[test]
    fn state_is_not_due_before_interval_elapses() {
        let state = ReleaseCheckState {
            last_checked_at: Some(1_000),
            last_notified_version: None,
        };
        assert!(!state.is_due(1_030, Duration::from_secs(60)));
    }

    #[test]
    fn state_is_due_after_interval_elapses() {
        let state = ReleaseCheckState {
            last_checked_at: Some(1_000),
            last_notified_version: None,
        };
        assert!(state.is_due(1_060, Duration::from_secs(60)));
    }

    #[test]
    fn user_agent_mentions_binary_and_version() {
        let agent = user_agent();
        assert!(agent.contains(GITHUB_REPO));
        assert!(agent.contains(env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn is_newer_release_returns_true_for_higher_patch() {
        let current = Version::parse(env!("CARGO_PKG_VERSION")).unwrap();
        let newer = Version::new(current.major, current.minor, current.patch + 1);
        assert!(is_newer_release(&newer.to_string()).unwrap());
    }

    #[test]
    fn is_newer_release_returns_false_for_current_version() {
        assert!(!is_newer_release(env!("CARGO_PKG_VERSION")).unwrap());
    }

    #[test]
    fn is_newer_release_returns_false_for_older_version() {
        let current = Version::parse(env!("CARGO_PKG_VERSION")).unwrap();
        // Build a version guaranteed to be older: major.minor.0 unless already patch 0.
        let older = if current.patch > 0 {
            Version::new(current.major, current.minor, current.patch - 1)
        } else if current.minor > 0 {
            Version::new(current.major, current.minor - 1, 0)
        } else {
            // Current is 0.0.0; no older version to construct — skip the assertion.
            return;
        };
        assert!(!is_newer_release(&older.to_string()).unwrap());
    }

    #[test]
    fn is_newer_release_returns_true_for_higher_major() {
        let current = Version::parse(env!("CARGO_PKG_VERSION")).unwrap();
        let newer = Version::new(current.major + 1, 0, 0);
        assert!(is_newer_release(&newer.to_string()).unwrap());
    }

    #[test]
    fn github_release_owner_constant_matches_repo_url() {
        assert!(RELEASE_API_URL.contains("/m42e/"));
    }

    #[test]
    fn release_download_url_has_expected_format() {
        let url = release_download_url("v1.2.3", "pw-env-v1.2.3-x86_64-apple-darwin.tar.gz");
        assert!(url.contains("github.com"));
        assert!(url.contains("m42e/pw-env"));
        assert!(url.contains("v1.2.3"));
        assert!(url.contains("pw-env-v1.2.3-x86_64-apple-darwin.tar.gz"));
    }

    #[test]
    fn checksum_manifest_selects_the_exact_archive() {
        let first_digest = "0000000000000000000000000000000000000000000000000000000000000000";
        let second_digest = "1111111111111111111111111111111111111111111111111111111111111111";
        let manifest = format!("{first_digest}  first.tar.gz\n{second_digest} *second.tar.gz\n");
        assert_eq!(
            expected_release_checksum(&manifest, "second.tar.gz").unwrap(),
            second_digest
        );
    }

    #[test]
    fn release_checksums_url_uses_the_release_tag_and_manifest_name() {
        assert_eq!(
            release_checksums_url("v1.2.3"),
            "https://github.com/m42e/pw-env/releases/download/v1.2.3/SHA256SUMS"
        );
    }

    #[test]
    fn verify_release_checksum_accepts_matching_and_rejects_mismatching_archives() {
        let temp_dir = TempDir::new().unwrap();
        let archive_name = "pw-env-test.tar.gz";
        let archive_path = temp_dir.path().join(archive_name);
        let archive_contents = vec![b'a'; 70_000];
        std::fs::write(&archive_path, &archive_contents).unwrap();

        let actual_digest = Sha256::digest(&archive_contents);
        let actual_digest = actual_digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let matching_manifest = format!("{actual_digest} *{archive_name}\n");
        let (matching_url, matching_server) = serve_http_body(matching_manifest);

        verify_release_checksum("v-test", archive_name, &archive_path, Some(&matching_url))
            .unwrap();
        matching_server.join().unwrap();

        let mismatching_manifest = format!(
            "0000000000000000000000000000000000000000000000000000000000000000 *{archive_name}\n"
        );
        let (mismatching_url, mismatching_server) = serve_http_body(mismatching_manifest);
        assert!(
            verify_release_checksum(
                "v-test",
                archive_name,
                &archive_path,
                Some(&mismatching_url)
            )
            .is_err()
        );
        mismatching_server.join().unwrap();
    }

    #[test]
    fn checksum_manifest_rejects_missing_or_invalid_entries() {
        assert!(expected_release_checksum("abcd  archive.tar.gz\n", "archive.tar.gz").is_err());
        assert!(expected_release_checksum("", "archive.tar.gz").is_err());
    }

    #[test]
    fn archive_entry_safety_rejects_traversal_and_absolute_paths() {
        assert!(archive_entry_is_safe("pw-env"));
        assert!(archive_entry_is_safe("release/pw-env"));
        assert!(!archive_entry_is_safe("../pw-env"));
        assert!(!archive_entry_is_safe("release/../../pw-env"));
        assert!(!archive_entry_is_safe("/tmp/pw-env"));
        assert!(!archive_entry_is_safe(r"release\..\pw-env"));
        assert!(!archive_entry_is_safe(r"C:\tmp\pw-env"));
    }

    #[test]
    fn archive_entry_is_extractable_requires_a_safe_regular_matching_file() {
        assert!(archive_entry_is_extractable(
            "nested/pw-env",
            true,
            "pw-env"
        ));
        assert!(!archive_entry_is_extractable(
            "nested/pw-env",
            false,
            "pw-env"
        ));
        assert!(!archive_entry_is_extractable(
            "nested/not-pw-env",
            true,
            "pw-env"
        ));
        assert!(!archive_entry_is_extractable("../pw-env", true, "pw-env"));
    }

    #[test]
    fn is_newer_release_returns_false_for_same_version() {
        let current = env!("CARGO_PKG_VERSION");
        let result = is_newer_release(current).unwrap();
        assert!(!result);
    }

    #[test]
    fn is_newer_release_returns_true_for_higher_version() {
        let result = is_newer_release("999.0.0").unwrap();
        assert!(result);
    }

    #[test]
    fn is_newer_release_returns_false_for_lower_version() {
        // Current version is 0.2.10, so 0.0.1 should be lower
        let result = is_newer_release("0.0.1").unwrap();
        assert!(!result);
    }

    #[test]
    fn is_newer_release_rejects_invalid_version() {
        let result = is_newer_release("not-a-version");
        assert!(result.is_err());
    }

    #[test]
    fn archive_format_extension_tar_gz() {
        assert_eq!(ArchiveFormat::TarGz.extension(), "tar.gz");
    }

    #[test]
    fn release_check_state_is_due_with_zero_interval() {
        let state = ReleaseCheckState {
            last_checked_at: Some(1_000),
            last_notified_version: None,
        };
        // interval of 0 seconds means always due
        assert!(state.is_due(1_000, Duration::from_secs(0)));
    }

    #[test]
    fn release_check_state_load_returns_default_for_missing_path() {
        let path = PathBuf::from("/nonexistent/path/that/does/not/exist/release-check.json");
        let state = ReleaseCheckState::load(&path).unwrap();
        assert!(state.last_checked_at.is_none());
        assert!(state.last_notified_version.is_none());
    }

    #[test]
    fn release_check_state_save_and_load_round_trips() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("state.json");

        let state = ReleaseCheckState {
            last_checked_at: Some(12345),
            last_notified_version: Some("1.0.0".to_string()),
        };
        state.save(&path).unwrap();

        let loaded = ReleaseCheckState::load(&path).unwrap();
        assert_eq!(loaded.last_checked_at, Some(12345));
        assert_eq!(loaded.last_notified_version.as_deref(), Some("1.0.0"));
    }

    #[test]
    fn release_check_state_load_returns_error_for_invalid_json() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("bad-state.json");
        std::fs::write(&path, "not valid json { ").unwrap();

        let result = ReleaseCheckState::load(&path);
        assert!(result.is_err());
    }

    #[test]
    fn now_unix_timestamp_is_reasonable() {
        let ts = now_unix_timestamp();
        // After 2024-01-01
        assert!(ts > 1_700_000_000);
        // Before 2100-01-01
        assert!(ts < 4_100_000_000);
    }

    #[test]
    fn resolve_release_with_explicit_version_no_network() {
        // Passing an explicit version should not require network access
        let result = resolve_release(Some("1.2.3"));
        let resolved = result.unwrap();
        assert_eq!(resolved.version, "1.2.3");
        assert_eq!(resolved.tag, "v1.2.3");
    }

    #[test]
    fn detect_release_asset_returns_asset_for_current_platform() {
        let result = detect_release_asset();
        assert!(result.is_ok(), "platform should be supported");
        let asset = result.unwrap();
        assert!(!asset.target.is_empty());
        assert!(!asset.binary_name.is_empty());
    }

    #[test]
    fn maybe_check_for_update_returns_ok_immediately_when_updates_disabled() {
        let config = crate::config::Config {
            defaults: crate::config::Defaults::default(),
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig {
                enabled: false,
                check_interval_hours: 24,
            },
            projects: vec![],
        };
        let result = maybe_check_for_update(&config);
        assert!(result.is_ok());
    }

    #[test]
    fn maybe_check_for_update_returns_ok_when_state_is_not_due() {
        let _lock = shared_release_test_lock()
            .lock()
            .expect("release test mutex poisoned");
        // Write a "just checked" state to the actual state path so is_due() returns false
        // and no network call is made.
        let Some(state_path) = state_path() else {
            return; // platform has no state dir; skip
        };

        let original = if state_path.exists() {
            std::fs::read_to_string(&state_path).ok()
        } else {
            None
        };

        let fresh = ReleaseCheckState {
            last_checked_at: Some(now_unix_timestamp()),
            last_notified_version: None,
        };
        if fresh.save(&state_path).is_err() {
            return; // can't write state; skip
        }

        let config = crate::config::Config {
            defaults: crate::config::Defaults::default(),
            log: crate::config::LogConfig::default(),
            updates: crate::config::UpdateConfig {
                enabled: true,
                check_interval_hours: 24,
            },
            projects: vec![],
        };
        let result = maybe_check_for_update(&config);

        // Restore the original state
        match original {
            Some(content) => {
                let _ = std::fs::write(&state_path, content);
            }
            None => {
                let _ = std::fs::remove_file(&state_path);
            }
        }

        assert!(result.is_ok());
    }

    #[test]
    fn http_client_builds_successfully_with_short_timeout() {
        let result = http_client(Duration::from_secs(1));
        assert!(result.is_ok());
    }

    #[test]
    fn state_path_does_not_panic() {
        let _path = state_path(); // May be Some or None depending on platform; must not panic
    }

    #[test]
    fn release_check_state_is_not_due_when_checked_just_now() {
        let now = now_unix_timestamp();
        let state = ReleaseCheckState {
            last_checked_at: Some(now),
            last_notified_version: None,
        };
        let interval = Duration::from_secs(3600);
        assert!(!state.is_due(now, interval));
    }

    #[test]
    fn release_check_state_save_creates_parent_directory() {
        let temp_dir = TempDir::new().unwrap();
        let nested = temp_dir.path().join("a/b/c/state.json");
        let state = ReleaseCheckState {
            last_checked_at: Some(99),
            last_notified_version: Some("0.1.0".to_string()),
        };
        state.save(&nested).unwrap();
        assert!(nested.exists());
    }

    #[test]
    fn normalize_tag_handles_whitespace() {
        assert_eq!(normalize_tag("  1.2.3  "), "v1.2.3");
        assert_eq!(normalize_tag("  v1.2.3  "), "v1.2.3");
    }

    #[test]
    fn resolve_release_with_explicit_v_prefix() {
        let result = resolve_release(Some("v1.5.0")).unwrap();
        assert_eq!(result.version, "1.5.0");
        assert_eq!(result.tag, "v1.5.0");
    }

    #[test]
    fn release_archive_name_uses_extension_from_asset() {
        let asset = ReleaseAsset {
            target: "x86_64-unknown-linux-gnu",
            archive_format: ArchiveFormat::TarGz,
            binary_name: "pw-env",
        };
        let name = release_archive_name("v0.2.0", &asset);
        assert!(name.ends_with(".tar.gz"));
        assert!(name.contains("x86_64-unknown-linux-gnu"));
    }

    fn with_mock_latest_release(release: ReleaseInfo, test: impl FnOnce()) {
        {
            let mut guard = latest_release_mock()
                .lock()
                .expect("latest release mock mutex poisoned");
            *guard = Some(release);
        }

        test();

        let mut guard = latest_release_mock()
            .lock()
            .expect("latest release mock mutex poisoned");
        *guard = None;
    }

    fn shared_release_test_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    fn with_state_file_setup(test: impl FnOnce(PathBuf)) {
        let Some(state_path) = state_path() else {
            return;
        };

        let original = if state_path.exists() {
            std::fs::read_to_string(&state_path).ok()
        } else {
            None
        };

        test(state_path.clone());

        match original {
            Some(content) => {
                let _ = std::fs::write(&state_path, content);
            }
            None => {
                let _ = std::fs::remove_file(&state_path);
            }
        }
    }

    #[test]
    fn maybe_check_for_update_updates_state_and_notified_version_when_due() {
        let _lock = shared_release_test_lock()
            .lock()
            .expect("release test mutex poisoned");
        with_state_file_setup(|state_path| {
            let state = ReleaseCheckState {
                last_checked_at: Some(1),
                last_notified_version: Some("0.0.1".to_string()),
            };
            state.save(&state_path).unwrap();

            let config = crate::config::Config {
                defaults: crate::config::Defaults::default(),
                log: crate::config::LogConfig::default(),
                updates: crate::config::UpdateConfig {
                    enabled: true,
                    check_interval_hours: 0,
                },
                projects: vec![],
            };

            with_mock_latest_release(
                ReleaseInfo {
                    version: "999.0.0".to_string(),
                    html_url: "https://example.invalid/release".to_string(),
                },
                || {
                    maybe_check_for_update(&config).unwrap();
                },
            );

            let updated = ReleaseCheckState::load(&state_path).unwrap();
            assert_eq!(updated.last_notified_version.as_deref(), Some("999.0.0"));
            assert!(updated.last_checked_at.unwrap_or(0) > 1);
        });
    }

    #[test]
    fn update_rejects_invalid_requested_version() {
        let result = update(Some("not-a-semver"));
        assert!(result.is_err());
    }

    #[test]
    fn update_short_circuits_when_already_on_requested_version() {
        let result = update(Some(env!("CARGO_PKG_VERSION")));
        assert!(result.is_ok());
    }

    #[test]
    fn should_skip_update_only_for_matching_versions() {
        assert!(should_skip_update("1.2.3", "1.2.3"));
        assert!(!should_skip_update("1.2.4", "1.2.3"));
    }

    #[test]
    fn resolve_release_latest_uses_latest_selector() {
        with_mock_latest_release(
            ReleaseInfo {
                version: "9.8.7".to_string(),
                html_url: "https://example.invalid/release".to_string(),
            },
            || {
                let resolved = resolve_release(Some("latest")).unwrap();
                assert_eq!(resolved.version, "9.8.7");
                assert_eq!(resolved.tag, "v9.8.7");
            },
        );
    }

    #[test]
    fn state_path_has_expected_location_and_filename() {
        let path = state_path().expect("state path should exist on supported platforms");
        assert_eq!(
            path.file_name().and_then(|name| name.to_str()),
            Some(RELEASE_CHECK_STATE_FILE)
        );
        assert!(path.to_string_lossy().contains("pw-env"));
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn detect_release_asset_matches_macos_arm64_target() {
        let asset = detect_release_asset().unwrap();
        assert_eq!(asset.target, "aarch64-apple-darwin");
        assert_eq!(asset.archive_format, ArchiveFormat::TarGz);
        assert_eq!(asset.binary_name, "pw-env");
    }

    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    #[test]
    fn detect_release_asset_matches_macos_x64_target() {
        let asset = detect_release_asset().unwrap();
        assert_eq!(asset.target, "x86_64-apple-darwin");
        assert_eq!(asset.archive_format, ArchiveFormat::TarGz);
        assert_eq!(asset.binary_name, "pw-env");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn detect_release_asset_linux_binary_name_is_pw_env() {
        let asset = detect_release_asset().unwrap();
        assert_eq!(asset.binary_name, "pw-env");
        assert_eq!(asset.archive_format, ArchiveFormat::TarGz);
    }

    #[test]
    fn detect_release_asset_for_supported_targets_returns_expected_assets() {
        let cases = [
            (
                "windows",
                "x86_64",
                ReleaseAsset {
                    target: "x86_64-pc-windows-msvc",
                    archive_format: ArchiveFormat::Zip,
                    binary_name: "pw-env.exe",
                },
            ),
            (
                "macos",
                "aarch64",
                ReleaseAsset {
                    target: "aarch64-apple-darwin",
                    archive_format: ArchiveFormat::TarGz,
                    binary_name: "pw-env",
                },
            ),
            (
                "macos",
                "x86_64",
                ReleaseAsset {
                    target: "x86_64-apple-darwin",
                    archive_format: ArchiveFormat::TarGz,
                    binary_name: "pw-env",
                },
            ),
            (
                "linux",
                "aarch64",
                ReleaseAsset {
                    target: "aarch64-unknown-linux-gnu",
                    archive_format: ArchiveFormat::TarGz,
                    binary_name: "pw-env",
                },
            ),
            (
                "linux",
                "x86_64",
                ReleaseAsset {
                    target: "x86_64-unknown-linux-gnu",
                    archive_format: ArchiveFormat::TarGz,
                    binary_name: "pw-env",
                },
            ),
        ];

        for (os, arch, expected) in cases {
            assert_eq!(detect_release_asset_for(os, arch).unwrap(), expected);
        }
    }

    #[test]
    fn detect_release_asset_for_rejects_unsupported_targets() {
        assert!(detect_release_asset_for("linux", "riscv64").is_err());
    }

    #[test]
    fn download_file_writes_response_body() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request_buf = [0_u8; 1024];
            let mut request = Vec::new();
            loop {
                let bytes_read = stream.read(&mut request_buf).unwrap();
                if bytes_read == 0 {
                    break;
                }
                request.extend_from_slice(&request_buf[..bytes_read]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let response = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Content-Length: 11\r\n",
                "Connection: close\r\n\r\n",
                "hello world"
            );
            stream.write_all(response.as_bytes()).unwrap();
        });

        let temp_dir = TempDir::new().unwrap();
        let destination = temp_dir.path().join("release.tar.gz");
        let url = format!("http://{addr}/artifact");

        download_file(&url, &destination).unwrap();
        handle.join().unwrap();

        assert!(destination.exists());
        assert_eq!(std::fs::read(&destination).unwrap(), b"hello world");
    }

    #[test]
    fn extract_binary_from_archive_tar_gz_extracts_expected_binary_entry() {
        let temp_dir = TempDir::new().unwrap();
        let archive_path = temp_dir.path().join("archive.tar.gz");

        let archive_file = File::create(&archive_path).unwrap();
        let encoder = GzEncoder::new(archive_file, Compression::default());
        let mut builder = tar::Builder::new(encoder);

        let other_content = b"not-the-binary";
        let mut other_header = tar::Header::new_gnu();
        other_header.set_size(other_content.len() as u64);
        other_header.set_mode(0o644);
        other_header.set_cksum();
        builder
            .append_data(&mut other_header, "nested/readme.txt", &other_content[..])
            .unwrap();

        let binary_content = b"expected-binary-content";
        let mut binary_header = tar::Header::new_gnu();
        binary_header.set_size(binary_content.len() as u64);
        binary_header.set_mode(0o755);
        binary_header.set_cksum();
        builder
            .append_data(&mut binary_header, "nested/pw-env", &binary_content[..])
            .unwrap();
        let encoder = builder.into_inner().unwrap();
        encoder.finish().unwrap();

        let asset = ReleaseAsset {
            target: "x86_64-apple-darwin",
            archive_format: ArchiveFormat::TarGz,
            binary_name: "pw-env",
        };

        let extracted_path = extract_binary_from_archive(&archive_path, &temp_dir, &asset).unwrap();
        assert_eq!(extracted_path, temp_dir.path().join("pw-env"));
        assert_eq!(std::fs::read(extracted_path).unwrap(), binary_content);
    }

    #[test]
    fn archive_entry_matches_binary_name_checks_only_the_basename() {
        assert!(archive_entry_matches_binary_name("nested/pw-env", "pw-env"));
        assert!(archive_entry_matches_binary_name("pw-env", "pw-env"));
        assert!(!archive_entry_matches_binary_name(
            "nested/not-pw-env",
            "pw-env"
        ));
        assert!(!archive_entry_matches_binary_name(
            "nested/pw-env.sig",
            "pw-env"
        ));
    }

    #[test]
    fn http_client_applies_timeout_to_requests() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_millis(250));
            let response = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Content-Length: 2\r\n",
                "Connection: close\r\n\r\n",
                "ok"
            );
            let _ = stream.write_all(response.as_bytes());
        });

        let client = http_client(Duration::from_millis(25)).unwrap();
        let result = client
            .get(format!("http://{addr}/slow"))
            .header(reqwest::header::USER_AGENT, user_agent())
            .send();

        handle.join().unwrap();
        assert!(result.is_err());
    }
}
