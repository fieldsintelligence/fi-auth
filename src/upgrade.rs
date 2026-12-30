//! In-place self-update through the official installer.
//!
//! `--upgrade` resolves the latest GitHub Release tag, skips the reinstall
//! when this binary is already that version, refuses a downgrade unless
//! `--allow-downgrade` is set, refuses cargo installs, and otherwise
//! downloads the platform installer over HTTPS to a temp file and runs it
//! with `FI_AUTH_INSTALL_DIR` set to this executable's directory.
//! `--force` reinstalls when the latest release is the same version or newer.
//! Checksums stay the installer's job. Provider files and tokens are not
//! touched. The address guard does not apply: this command sends no tokens.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use url::Url;

/// GitHub Releases latest URL. The installer follows the same redirect.
pub const LATEST_RELEASE_URL: &str =
    "https://github.com/fieldsintelligence/fi-auth/releases/latest";
/// Official macOS/Linux installer documented in the README.
pub const INSTALL_SH_URL: &str = "https://fieldsintelligence.com/install/fi-auth.sh";
/// Official Windows installer documented in the README.
pub const INSTALL_PS1_URL: &str = "https://fieldsintelligence.com/install/fi-auth.ps1";

const CARGO_REFUSAL: &str = "installed by cargo; run: cargo install fi-auth --force";
const MAX_REDIRECTS: usize = 8;

/// Injected host for `--upgrade`. Tests supply fakes; production uses [`SystemHost`].
pub trait UpgradeHost {
    fn current_exe(&self) -> Result<PathBuf, String>;
    fn current_version(&self) -> &str;
    fn cargo_home(&self) -> Option<PathBuf>;
    fn home_dir(&self) -> Option<PathBuf>;
    fn latest_release_tag(&self) -> Result<String, String>;
    fn fetch_installer(&self, url: &str, dest: &Path) -> Result<(), String>;
    fn run_installer(
        &self,
        script: &Path,
        install_dir: &Path,
        version_tag: &str,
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

    fn fetch_installer(&self, url: &str, dest: &Path) -> Result<(), String> {
        fetch_installer(url, dest)
    }

    fn run_installer(
        &self,
        script: &Path,
        install_dir: &Path,
        version_tag: &str,
    ) -> Result<i32, String> {
        run_installer(script, install_dir, version_tag)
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

/// Platform installer URL. Always https.
pub fn installer_url() -> &'static str {
    if cfg!(windows) {
        INSTALL_PS1_URL
    } else {
        INSTALL_SH_URL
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
    #[cfg(windows)]
    {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let _ = std::fs::remove_file(dir.join("fi-auth.exe.old"));
            }
        }
    }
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

    let url = installer_url();
    require_https_url(url)?;

    let tmp = tempfile::tempdir().map_err(|e| format!("cannot create temp dir: {e}"))?;
    let script_name = if cfg!(windows) {
        "fi-auth-install.ps1"
    } else {
        "fi-auth-install.sh"
    };
    let script = tmp.path().join(script_name);
    host.fetch_installer(url, &script)?;
    if !script.is_file() {
        return Err("installer download did not produce a file".into());
    }

    let installer_code = host.run_installer(&script, &install_dir, &latest_tag)?;
    if installer_code != 0 {
        let _ = writeln!(stderr, "fi-auth: upgrade failed");
        return Ok(installer_code);
    }

    let new_bin = install_dir.join(binary_name());
    let new_version = host.installed_binary_version(&new_bin)?;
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
        .connect_timeout(std::time::Duration::from_secs(10))
        .timeout(std::time::Duration::from_secs(30))
        .user_agent(concat!("fi-auth/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("cannot build HTTP client: {e}"))?;

    let mut current = latest_url.to_string();
    for _ in 0..MAX_REDIRECTS {
        require_https_url(&current)?;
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
    require_https_url(url)?;
    #[cfg(unix)]
    {
        fetch_installer_unix(url, dest)
    }
    #[cfg(windows)]
    {
        fetch_installer_windows(url, dest)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (url, dest);
        Err("fi-auth --upgrade supports Linux, macOS, and Windows only".into())
    }
}

#[cfg(unix)]
fn fetch_installer_unix(url: &str, dest: &Path) -> Result<(), String> {
    let status = Command::new("curl")
        .args([
            "-fsSL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "-o",
        ])
        .arg(dest)
        .arg(url)
        .status();
    match status {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            Err("curl is required for --upgrade".into())
        }
        Err(err) => Err(format!("cannot run curl: {err}")),
        Ok(status) if status.success() => {
            if dest.is_file() {
                Ok(())
            } else {
                Err(format!("download did not produce a file: {url}"))
            }
        }
        Ok(_) => Err(format!("download failed: {url}")),
    }
}

#[cfg(windows)]
fn fetch_installer_windows(url: &str, dest: &Path) -> Result<(), String> {
    let client = reqwest::blocking::Client::builder()
        .https_only(true)
        .connect_timeout(std::time::Duration::from_secs(10))
        .timeout(std::time::Duration::from_secs(120))
        .user_agent(concat!("fi-auth/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("cannot build HTTP client: {e}"))?;
    let response = client
        .get(url)
        .send()
        .map_err(|_| format!("download failed: {url}"))?;
    if !response.status().is_success() {
        return Err(format!("download failed: {url}"));
    }
    require_https_url(response.url().as_str())?;
    let bytes = response
        .bytes()
        .map_err(|_| format!("download failed: {url}"))?;
    std::fs::write(dest, &bytes).map_err(|e| format!("cannot write {}: {e}", dest.display()))?;
    if dest.is_file() {
        Ok(())
    } else {
        Err(format!("download did not produce a file: {url}"))
    }
}

fn run_installer(script: &Path, install_dir: &Path, version_tag: &str) -> Result<i32, String> {
    let mut cmd = installer_command(script)?;
    cmd.env("FI_AUTH_INSTALL_DIR", install_dir);
    cmd.env("FI_AUTH_VERSION", version_tag);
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
