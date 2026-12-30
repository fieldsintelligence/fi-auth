//! In-place self-update through the official installer.
//!
//! `--upgrade` resolves the latest GitHub Release tag, skips the reinstall
//! when this binary is already that version, refuses a downgrade unless
//! `--allow-downgrade` is set, refuses cargo installs, verifies the GitHub
//! attestation for `SHA256SUMS.txt`, downloads the platform archive once,
//! and otherwise downloads the installer at the attested commit SHA over HTTPS to a temp
//! file and runs it with `FI_AUTH_INSTALL_DIR` set to this executable's
//! directory and `FI_AUTH_ARCHIVE` / `FI_AUTH_SUMS` set to the verified
//! local files. `--force` reinstalls when the latest release is the same
//! version or newer. Provider files and tokens are not touched.
//! The address guard does not apply: this command sends no tokens.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(unix)]
use std::process::Stdio;
use url::Url;

/// GitHub Releases latest URL. The installer follows the same redirect.
pub const LATEST_RELEASE_URL: &str =
    "https://github.com/fieldsintelligence/fi-auth/releases/latest";
/// Connect timeout for upgrade downloads.
pub const DOWNLOAD_CONNECT_TIMEOUT_SECS: u64 = 10;
/// Total timeout for one upgrade download hop.
pub const DOWNLOAD_TOTAL_TIMEOUT_SECS: u64 = 120;
/// Size cap for the installer script.
pub const MAX_INSTALLER_BYTES: u64 = 1024 * 1024;
/// Size cap for `SHA256SUMS.txt`.
pub const MAX_SUMS_BYTES: u64 = 256 * 1024;
/// Size cap for the platform release archive.
pub const MAX_ARCHIVE_BYTES: u64 = 32 * 1024 * 1024;
/// Size cap for a GitHub attestations API response.
pub const MAX_ATTESTATION_BYTES: u64 = 2 * 1024 * 1024;

/// Verified local release files passed to the installer.
pub struct VerifiedRelease {
    pub archive: PathBuf,
    pub sums: PathBuf,
    /// Commit SHA from the verified SLSA provenance of `SHA256SUMS.txt`.
    pub commit: String,
}

const CARGO_REFUSAL: &str = "installed by cargo; run: cargo install fi-auth --force";
const MAX_REDIRECTS: usize = 8;

/// Injected host for `--upgrade`. Tests supply fakes; production uses [`SystemHost`].
pub trait UpgradeHost {
    fn current_exe(&self) -> Result<PathBuf, String>;
    fn current_version(&self) -> &str;
    fn cargo_home(&self) -> Option<PathBuf>;
    fn home_dir(&self) -> Option<PathBuf>;
    fn latest_release_tag(&self) -> Result<String, String>;
    fn verify_release(&self, tag: &str, dest_dir: &Path) -> Result<VerifiedRelease, String>;
    fn fetch_installer(&self, url: &str, dest: &Path) -> Result<(), String>;
    fn run_installer(
        &self,
        script: &Path,
        install_dir: &Path,
        version_tag: &str,
        archive: &Path,
        sums: &Path,
    ) -> Result<i32, String>;
    fn installed_binary_version(&self, bin: &Path) -> Result<String, String>;
}

/// Production host: real executable path, GitHub latest redirect, HTTPS download.
pub struct SystemHost;

impl UpgradeHost for SystemHost {
    fn current_exe(&self) -> Result<PathBuf, String> {
        std::env::current_exe().map_err(|e| format!("cannot resolve this executable: {e}"))
    }

    fn current_version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }

    fn cargo_home(&self) -> Option<PathBuf> {
        std::env::var_os("CARGO_HOME").map(PathBuf::from)
    }

    fn home_dir(&self) -> Option<PathBuf> {
        std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from)
    }

    fn latest_release_tag(&self) -> Result<String, String> {
        resolve_latest_tag(LATEST_RELEASE_URL)
    }

    fn verify_release(&self, tag: &str, dest_dir: &Path) -> Result<VerifiedRelease, String> {
        let archive = crate::attest::platform_archive_name(tag)?;
        let files = crate::attest::verify_release_downloads(tag, &archive, dest_dir)?;
        Ok(VerifiedRelease {
            archive: files.archive,
            sums: files.sums,
            commit: files.commit,
        })
    }

    fn fetch_installer(&self, url: &str, dest: &Path) -> Result<(), String> {
        fetch_installer(url, dest)
    }

    fn run_installer(
        &self,
        script: &Path,
        install_dir: &Path,
        version_tag: &str,
        archive: &Path,
        sums: &Path,
    ) -> Result<i32, String> {
        run_installer(script, install_dir, version_tag, Some(archive), Some(sums))
    }

    fn installed_binary_version(&self, bin: &Path) -> Result<String, String> {
        let output = Command::new(bin)
            .arg("--version")
            .output()
            .map_err(|e| format!("cannot run {} --version: {e}", bin.display()))?;
        if !output.status.success() {
            return Err(format!("{} --version failed", bin.display()));
        }
        let line = String::from_utf8(output.stdout)
            .map_err(|_| format!("{} --version wrote non-UTF-8", bin.display()))?;
        Ok(line.trim().to_string())
    }
}

/// Tag-pinned installer URL. Always https, and never a moving branch or site redirect.
pub fn installer_url(tag: &str) -> Result<String, String> {
    if !valid_release_tag(tag) {
        return Err(format!("latest release tag is invalid: {tag}"));
    }
    installer_raw_url(tag)
}

/// Installer URL pinned to the attested commit SHA, not a mutable ref.
pub fn installer_url_at_commit(commit: &str) -> Result<String, String> {
    if !valid_git_commit(commit) {
        return Err(format!("attested commit is invalid: {commit}"));
    }
    installer_raw_url(&commit.to_ascii_lowercase())
}

fn installer_raw_url(rev: &str) -> Result<String, String> {
    let script = if cfg!(windows) {
        "install.ps1"
    } else {
        "install.sh"
    };
    Ok(format!(
        "https://raw.githubusercontent.com/fieldsintelligence/fi-auth/{rev}/{script}"
    ))
}

fn valid_git_commit(commit: &str) -> bool {
    commit.len() == 40 && commit.chars().all(|c| c.is_ascii_hexdigit())
}

/// True when `raw` is an https URL on the upgrade download allow-list.
pub fn allowed_upgrade_url(raw: &str) -> Result<(), String> {
    let url = require_https_url(raw)?;
    let host = url.host_str().unwrap_or("");
    let path = url.path();
    let repo_path =
        path == "/fieldsintelligence/fi-auth" || path.starts_with("/fieldsintelligence/fi-auth/");
    let allowed = match host {
        "github.com" | "raw.githubusercontent.com" => repo_path,
        "objects.githubusercontent.com" | "release-assets.githubusercontent.com" => true,
        _ => false,
    };
    if allowed {
        Ok(())
    } else {
        Err(format!("refusing download URL {url}"))
    }
}

/// `$CARGO_HOME/bin`, or `$HOME/.cargo/bin` when `CARGO_HOME` is unset.
pub fn cargo_bin_dir(cargo_home: Option<&Path>, home: Option<&Path>) -> Option<PathBuf> {
    if let Some(cargo_home) = cargo_home {
        if cargo_home.as_os_str().is_empty() {
            return home.map(|home| home.join(".cargo").join("bin"));
        }
        return Some(cargo_home.join("bin"));
    }
    home.map(|home| home.join(".cargo").join("bin"))
}

/// True when `exe` is the cargo bin directory or a path under it.
pub fn is_cargo_install(exe: &Path, cargo_bin: &Path) -> bool {
    let exe = canonicalize_existing(exe);
    let cargo_bin = canonicalize_existing(cargo_bin);
    exe.starts_with(&cargo_bin)
}

/// Parse the `/tag/<tag>` suffix from a GitHub Releases URL.
pub fn parse_release_tag(url: &str) -> Result<String, String> {
    let mut trimmed = url;
    if let Some(idx) = trimmed.find(['?', '#']) {
        trimmed = &trimmed[..idx];
    }
    let trimmed = trimmed.trim_end_matches('/');
    let tag = trimmed
        .rsplit_once("/tag/")
        .map(|(_, tag)| tag)
        .ok_or_else(|| format!("could not parse a release tag from: {url}"))?;
    if tag.is_empty() || !valid_release_tag(tag) {
        return Err(format!(
            "latest release URL did not contain a valid tag: {url}"
        ));
    }
    Ok(tag.to_string())
}

/// Compare a package version (`0.4.9`) with a release tag (`v0.4.9`).
pub fn versions_match(current: &str, latest_tag: &str) -> bool {
    strip_v(current) == strip_v(latest_tag)
}

/// Parse a package version or release tag as SemVer 2.0, ignoring one leading `v`.
fn parse_semver(raw: &str) -> Result<semver::Version, String> {
    semver::Version::parse(strip_v(raw)).map_err(|_| format!("unparseable version: {raw}"))
}

/// `--upgrade` downloads and runs only https URLs.
pub fn require_https_url(raw: &str) -> Result<Url, String> {
    let url: Url = raw.parse().map_err(|e| format!("not a URL: {raw}: {e}"))?;
    if url.scheme() != "https" {
        return Err(format!("refusing non-https URL {url}"));
    }
    if url.host().is_none() {
        return Err(format!("URL has no host: {url}"));
    }
    Ok(url)
}

/// Best-effort delete of `fi-auth.exe.old` left by a Windows in-place upgrade.
pub fn cleanup_windows_old_exe() {
    if let Ok(exe) = std::env::current_exe() {
        cleanup_old_windows_binary(&exe);
    }
}

/// Delete `fi-auth.exe.old` beside `exe` only when `exe` is named `fi-auth.exe`
/// and the old path is a regular file, not a reparse point.
pub fn cleanup_old_windows_binary(exe: &Path) {
    #[cfg(windows)]
    {
        if exe.file_name().and_then(|name| name.to_str()) != Some("fi-auth.exe") {
            return;
        }
        let Some(dir) = exe.parent() else {
            return;
        };
        let old = dir.join("fi-auth.exe.old");
        let Ok(meta) = std::fs::symlink_metadata(&old) else {
            return;
        };
        if !meta.file_type().is_file() || is_reparse_point(&meta) {
            return;
        }
        let _ = std::fs::remove_file(&old);
    }
    #[cfg(not(windows))]
    {
        let _ = exe;
    }
}

#[cfg(windows)]
fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// Run `--upgrade`. `force` reinstalls when the latest release is the same
/// version or newer. `allow_downgrade` permits installing a lower latest
/// release. `--force` does not imply `--allow-downgrade`.
pub fn run(
    host: &dyn UpgradeHost,
    force: bool,
    allow_downgrade: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    match run_inner(host, force, allow_downgrade, stdout, stderr) {
        Ok(code) => code,
        Err(err) => {
            let _ = writeln!(stderr, "fi-auth: {err}");
            1
        }
    }
}

fn run_inner(
    host: &dyn UpgradeHost,
    force: bool,
    allow_downgrade: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<i32, String> {
    let exe = canonicalize_existing(&host.current_exe()?);
    if let Some(cargo_bin) = cargo_bin_dir(host.cargo_home().as_deref(), host.home_dir().as_deref())
    {
        if is_cargo_install(&exe, &cargo_bin) {
            let _ = writeln!(stderr, "{CARGO_REFUSAL}");
            return Ok(1);
        }
    }

    let latest_tag = host.latest_release_tag()?;
    if !valid_release_tag(&latest_tag) {
        return Err(format!("latest release tag is invalid: {latest_tag}"));
    }
    let current = host.current_version();
    let latest = parse_semver(&latest_tag)?;
    let installed = parse_semver(current)?;
    match latest.cmp_precedence(&installed) {
        std::cmp::Ordering::Less if !allow_downgrade => {
            let _ = writeln!(
                stderr,
                "latest {} is older than installed {}; use --allow-downgrade to downgrade",
                strip_v(&latest_tag),
                strip_v(current)
            );
            return Ok(1);
        }
        std::cmp::Ordering::Equal if !force => {
            let _ = writeln!(stdout, "fi-auth {current} is up to date");
            return Ok(0);
        }
        std::cmp::Ordering::Less | std::cmp::Ordering::Equal | std::cmp::Ordering::Greater => {}
    }

    let install_dir = exe
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .ok_or_else(|| "this executable has no parent directory".to_string())?
        .to_path_buf();

    let tmp = private_tempdir()?;
    let verified = host.verify_release(&latest_tag, tmp.path())?;

    let url = installer_url_at_commit(&verified.commit)?;
    allowed_upgrade_url(&url)?;

    let script_name = if cfg!(windows) {
        "fi-auth-install.ps1"
    } else {
        "fi-auth-install.sh"
    };
    let script = tmp.path().join(script_name);
    host.fetch_installer(&url, &script)?;
    if !script.is_file() {
        return Err("installer download did not produce a file".into());
    }

    let installer_code = host.run_installer(
        &script,
        &install_dir,
        &latest_tag,
        &verified.archive,
        &verified.sums,
    )?;
    if installer_code != 0 {
        let _ = writeln!(stderr, "fi-auth: upgrade failed");
        return Ok(installer_code);
    }

    let new_bin = install_dir.join(binary_name());
    let new_version = host.installed_binary_version(&new_bin)?;
    if !installed_version_matches_tag(&new_version, &latest_tag) {
        return Err(format!(
            "installed version {new_version} does not match release {latest_tag}"
        ));
    }
    let old_line = format!("fi-auth {current}");
    let new_line = if new_version.starts_with("fi-auth ") {
        new_version
    } else {
        format!("fi-auth {new_version}")
    };
    let _ = writeln!(stdout, "{old_line} -> {new_line}");
    Ok(0)
}

fn binary_name() -> &'static str {
    if cfg!(windows) {
        "fi-auth.exe"
    } else {
        "fi-auth"
    }
}

fn strip_v(version: &str) -> &str {
    version.strip_prefix('v').unwrap_or(version)
}

fn canonicalize_existing(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn valid_release_tag(tag: &str) -> bool {
    // Same shape as the installer: vMAJOR.MINOR.PATCH with an optional
    // pre-release or build suffix starting with '.' or '-'.
    let Some(rest) = tag.strip_prefix('v') else {
        return false;
    };
    let mut parts = rest.splitn(3, '.');
    let Some(major) = parts.next() else {
        return false;
    };
    let Some(minor) = parts.next() else {
        return false;
    };
    let Some(patch_and_suffix) = parts.next() else {
        return false;
    };
    if !is_numeric_id(major) || !is_numeric_id(minor) {
        return false;
    }
    let (patch, suffix) = match patch_and_suffix.find(['.', '-']) {
        Some(idx) => (&patch_and_suffix[..idx], Some(&patch_and_suffix[idx..])),
        None => (patch_and_suffix, None),
    };
    if !is_numeric_id(patch) {
        return false;
    }
    match suffix {
        None => true,
        Some(suffix) => {
            let Some(body) = suffix.get(1..) else {
                return false;
            };
            !body.is_empty()
                && suffix.starts_with(['.', '-'])
                && body
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        }
    }
}

fn is_numeric_id(part: &str) -> bool {
    !part.is_empty() && part.chars().all(|c| c.is_ascii_digit())
}

fn resolve_latest_tag(latest_url: &str) -> Result<String, String> {
    require_https_url(latest_url)?;
    let client = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .connect_timeout(std::time::Duration::from_secs(
            DOWNLOAD_CONNECT_TIMEOUT_SECS,
        ))
        .timeout(std::time::Duration::from_secs(DOWNLOAD_TOTAL_TIMEOUT_SECS))
        .user_agent(concat!("fi-auth/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("cannot build HTTP client: {e}"))?;

    let mut current = latest_url.to_string();
    for _ in 0..MAX_REDIRECTS {
        allowed_upgrade_url(&current)?;
        let response = client
            .get(&current)
            .send()
            .map_err(|_| format!("could not resolve the latest release from {latest_url}"))?;
        let status = response.status();
        if status.is_redirection() {
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| format!("could not resolve the latest release from {latest_url}"))?;
            current = Url::parse(&current)
                .and_then(|base| base.join(location))
                .map_err(|_| format!("could not resolve the latest release from {latest_url}"))?
                .to_string();
            allowed_upgrade_url(&current)?;
            continue;
        }
        if !status.is_success() {
            return Err(format!(
                "could not resolve the latest release from {latest_url}"
            ));
        }
        return parse_release_tag(&current);
    }
    Err(format!(
        "could not resolve the latest release from {latest_url}"
    ))
}

fn fetch_installer(url: &str, dest: &Path) -> Result<(), String> {
    let bytes = download_allowed(url, MAX_INSTALLER_BYTES)?;
    std::fs::write(dest, bytes).map_err(|e| format!("cannot write {}: {e}", dest.display()))?;
    if dest.is_file() {
        Ok(())
    } else {
        Err(format!("download did not produce a file: {url}"))
    }
}

/// Download an allow-listed upgrade URL, following redirects only onto the allow-list.
pub(crate) fn download_allowed(url: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
    download_https(url, max_bytes, true)
}

/// Download an https URL. When `allow_list` is true, every hop must pass [`allowed_upgrade_url`].
pub(crate) fn download_https(
    url: &str,
    max_bytes: u64,
    allow_list: bool,
) -> Result<Vec<u8>, String> {
    if allow_list {
        download_checked(url, max_bytes, allowed_upgrade_url)
    } else {
        download_checked(url, max_bytes, |hop| {
            require_https_url(hop)?;
            Ok(())
        })
    }
}

/// Download `url`, checking every hop including redirects with `check`.
pub(crate) fn download_checked(
    url: &str,
    max_bytes: u64,
    check: impl Fn(&str) -> Result<(), String>,
) -> Result<Vec<u8>, String> {
    let mut current = url.to_string();
    for _ in 0..MAX_REDIRECTS {
        check(&current)?;
        let hop = download_one_hop(&current, max_bytes)?;
        if let Some(next) = hop.redirect {
            current = next;
            continue;
        }
        return Ok(hop.body);
    }
    Err(format!("download failed: {url}"))
}

struct DownloadHop {
    body: Vec<u8>,
    redirect: Option<String>,
}

fn download_one_hop(url: &str, max_bytes: u64) -> Result<DownloadHop, String> {
    #[cfg(unix)]
    {
        download_one_hop_curl(url, max_bytes)
    }
    #[cfg(not(unix))]
    {
        download_one_hop_reqwest(url, max_bytes)
    }
}

/// Read at most `max_bytes` from `reader`. Fail closed if any more bytes arrive.
fn read_capped(mut reader: impl Read, max_bytes: u64, url: &str) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    let mut limited = reader.by_ref().take(max_bytes.saturating_add(1));
    limited
        .read_to_end(&mut body)
        .map_err(|_| format!("download failed: {url}"))?;
    if body.len() as u64 > max_bytes {
        return Err(format!("download exceeded size cap: {url}"));
    }
    Ok(body)
}

#[cfg(unix)]
fn download_one_hop_curl(url: &str, max_bytes: u64) -> Result<DownloadHop, String> {
    let tmp = private_tempdir()?;
    let header_path = tmp.path().join("headers");
    let mut child = match Command::new("curl")
        .args([
            "-sS",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            &DOWNLOAD_CONNECT_TIMEOUT_SECS.to_string(),
            "--max-time",
            &DOWNLOAD_TOTAL_TIMEOUT_SECS.to_string(),
            "--max-filesize",
            &max_bytes.to_string(),
            "--max-redirs",
            "0",
            "-A",
            concat!("fi-auth/", env!("CARGO_PKG_VERSION")),
            "-D",
        ])
        .arg(&header_path)
        .arg("-o")
        .arg("-")
        .arg(url)
        .stdout(Stdio::piped())
        .spawn()
    {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err("curl is required for --upgrade".into());
        }
        Err(err) => return Err(format!("cannot run curl: {err}")),
        Ok(child) => child,
    };
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| format!("download failed: {url}"))?;
    let body = match read_capped(stdout, max_bytes, url) {
        Ok(body) => body,
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
    };
    let status = child
        .wait()
        .map_err(|err| format!("cannot run curl: {err}"))?;
    if !status.success() {
        if status.code() == Some(63) {
            return Err(format!("download exceeded size cap: {url}"));
        }
        return Err(format!("download failed: {url}"));
    }
    let headers = std::fs::read_to_string(&header_path)
        .map_err(|e| format!("cannot read download headers: {e}"))?;
    let code = headers
        .lines()
        .find(|line| line.starts_with("HTTP/"))
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| format!("download failed: {url}"))?;
    if (300..400).contains(&code) {
        let location = headers.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("location")
                .then(|| value.trim().to_string())
        });
        let location = location.ok_or_else(|| format!("download failed: {url}"))?;
        let next = Url::parse(url)
            .and_then(|base| base.join(&location))
            .map_err(|_| format!("download failed: {url}"))?
            .to_string();
        return Ok(DownloadHop {
            body: Vec::new(),
            redirect: Some(next),
        });
    }
    if !(200..300).contains(&code) {
        return Err(format!("download failed: {url}"));
    }
    Ok(DownloadHop {
        body,
        redirect: None,
    })
}

#[cfg(not(unix))]
fn download_one_hop_reqwest(url: &str, max_bytes: u64) -> Result<DownloadHop, String> {
    let client = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .connect_timeout(std::time::Duration::from_secs(
            DOWNLOAD_CONNECT_TIMEOUT_SECS,
        ))
        .timeout(std::time::Duration::from_secs(DOWNLOAD_TOTAL_TIMEOUT_SECS))
        .user_agent(concat!("fi-auth/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("cannot build HTTP client: {e}"))?;
    let response = client
        .get(url)
        .send()
        .map_err(|_| format!("download failed: {url}"))?;
    let status = response.status();
    if status.is_redirection() {
        let location = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| format!("download failed: {url}"))?;
        let next = Url::parse(url)
            .and_then(|base| base.join(location))
            .map_err(|_| format!("download failed: {url}"))?
            .to_string();
        return Ok(DownloadHop {
            body: Vec::new(),
            redirect: Some(next),
        });
    }
    if !status.is_success() {
        return Err(format!("download failed: {url}"));
    }
    let body = read_capped(response, max_bytes, url)?;
    Ok(DownloadHop {
        body,
        redirect: None,
    })
}

fn private_tempdir() -> Result<tempfile::TempDir, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut builder = tempfile::Builder::new();
        builder.permissions(std::fs::Permissions::from_mode(0o700));
        builder
            .tempdir()
            .map_err(|e| format!("cannot create temp dir: {e}"))
    }
    #[cfg(not(unix))]
    {
        tempfile::Builder::new()
            .tempdir()
            .map_err(|e| format!("cannot create temp dir: {e}"))
    }
}

fn installed_version_matches_tag(version_line: &str, tag: &str) -> bool {
    let version = version_line
        .strip_prefix("fi-auth ")
        .unwrap_or(version_line)
        .trim();
    strip_v(version) == strip_v(tag)
}

/// Run the installer with the verified local archive and checksum file.
pub fn run_installer_with_local_files(
    script: &Path,
    install_dir: &Path,
    version_tag: &str,
    archive: &Path,
    sums: &Path,
) -> Result<i32, String> {
    run_installer(script, install_dir, version_tag, Some(archive), Some(sums))
}

fn run_installer(
    script: &Path,
    install_dir: &Path,
    version_tag: &str,
    archive: Option<&Path>,
    sums: Option<&Path>,
) -> Result<i32, String> {
    let mut cmd = installer_command(script)?;
    cmd.env("FI_AUTH_INSTALL_DIR", install_dir);
    cmd.env("FI_AUTH_VERSION", version_tag);
    cmd.env_remove("FI_AUTH_DOWNLOAD_BASE");
    cmd.env_remove("FI_AUTH_LATEST_URL");
    cmd.env_remove("FI_AUTH_INSTALL_LIB");
    cmd.env_remove("FI_AUTH_ARCHIVE");
    cmd.env_remove("FI_AUTH_SUMS");
    if let (Some(archive), Some(sums)) = (archive, sums) {
        cmd.env("FI_AUTH_ARCHIVE", archive);
        cmd.env("FI_AUTH_SUMS", sums);
    }
    let status = cmd
        .status()
        .map_err(|e| format!("cannot run the installer: {e}"))?;
    Ok(status.code().unwrap_or(1))
}

fn installer_command(script: &Path) -> Result<Command, String> {
    #[cfg(unix)]
    {
        let mut cmd = Command::new("sh");
        cmd.arg(script);
        Ok(cmd)
    }
    #[cfg(windows)]
    {
        let mut cmd = Command::new("powershell");
        cmd.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"]);
        cmd.arg(script);
        Ok(cmd)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = script;
        Err("fi-auth --upgrade supports Linux, macOS, and Windows only".into())
    }
}

#[cfg(all(test, unix))]
mod unix_download_cap_tests {
    use super::download_https;
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn unix_download_caps_streamed_bytes_without_content_length() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        let status = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                key.to_str().unwrap(),
                "-out",
                cert.to_str().unwrap(),
                "-days",
                "1",
                "-nodes",
                "-subj",
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("openssl");
        assert!(
            status.success(),
            "openssl could not make a test certificate"
        );

        let mut server = Command::new("python3")
            .arg("-c")
            .arg(
                r#"
import ssl, socket, sys, time
cert, key = sys.argv[1], sys.argv[2]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
sock = socket.socket()
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(("127.0.0.1", 0))
sock.listen(1)
print(sock.getsockname()[1], flush=True)
conn, _ = sock.accept()
tls = ctx.wrap_socket(conn, server_side=True)
data = b""
while b"\r\n\r\n" not in data:
    chunk = tls.recv(4096)
    if not chunk:
        break
    data += chunk
# No Content-Length: curl --max-filesize does not apply.
tls.sendall(b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n\r\n" + b"x" * 65)
time.sleep(30)
"#,
            )
            .arg(cert.to_str().unwrap())
            .arg(key.to_str().unwrap())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("python3 https server");
        let mut port_line = String::new();
        BufReader::new(server.stdout.take().unwrap())
            .read_line(&mut port_line)
            .unwrap();
        let port: u16 = port_line.trim().parse().expect("server port");

        let previous = std::env::var_os("CURL_CA_BUNDLE");
        std::env::set_var("CURL_CA_BUNDLE", &cert);
        let url = format!("https://127.0.0.1:{port}/oversized");
        let started = Instant::now();
        let result = download_https(&url, 64, false);
        let elapsed = started.elapsed();
        match previous {
            Some(value) => std::env::set_var("CURL_CA_BUNDLE", value),
            None => std::env::remove_var("CURL_CA_BUNDLE"),
        }
        let _ = server.kill();
        let _ = server.wait();

        assert!(
            result.is_err(),
            "oversized body without Content-Length must fail closed: {result:?}"
        );
        let err = result.unwrap_err();
        assert!(err.contains("size cap"), "{err}");
        assert!(
            elapsed < Duration::from_secs(15),
            "size cap must abort the stream instead of waiting for curl --max-time; elapsed={elapsed:?}"
        );
    }
}
