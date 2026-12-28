//! Shared helpers for harness install commands.
//!
//! `--install goose` and `--install grok` both resolve an absolute
//! `fi-auth` path, require an `https://` model `base_url`, run the same
//! preflight checks, and write the target file atomically.

use crate::config::{self, OidcConfig};
use crate::preflight::{self, Connector, Resolver};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Absolute path written into a harness auth command.
///
/// `--bin` wins when present. Otherwise `current_exe` is used. Both must be
/// absolute so the harness can run the command without a shell or `PATH`
/// lookup.
pub fn resolve_bin(bin_override: Option<&Path>, current_exe: &Path) -> Result<PathBuf, String> {
    let (path, label) = match bin_override {
        Some(path) => (path, "--bin"),
        None => (current_exe, "fi-auth binary"),
    };
    if path.as_os_str().is_empty() {
        return Err(format!("{label} path is empty"));
    }
    if !path.is_absolute() {
        return Err(format!("{label} path must be absolute: {}", path.display()));
    }
    if path.to_str().is_none() {
        return Err(format!("{label} path is not valid UTF-8"));
    }
    Ok(path.to_path_buf())
}

/// `base_url` must start with `https://` before any preflight runs.
pub fn require_https_base_url(what: &str, base_url: &str) -> Result<(), String> {
    if base_url.starts_with("https://") {
        Ok(())
    } else {
        Err(format!("{what} must start with https://, got {base_url}"))
    }
}

/// Warn on stderr when a stale previous binary is still on `PATH`.
///
/// The check reads `PATH` from `env` so tests can supply a controlled value.
/// Finding the old binary is non-fatal.
pub fn warn_stale_previous_binary(env: impl Fn(&str) -> Option<String>, err: &mut dyn Write) {
    let Some(path) = env("PATH") else {
        return;
    };
    let sep = if cfg!(windows) { ';' } else { ':' };
    let names: &[&str] = if cfg!(windows) {
        &["fi-token.exe", "fi-token"]
    } else {
        &["fi-token"]
    };
    for dir in path.split(sep) {
        if dir.is_empty() {
            continue;
        }
        for name in names {
            let candidate = Path::new(dir).join(name);
            if candidate.is_file() {
                let _ = writeln!(
                    err,
                    "fi-auth: warning: found stale {name} on PATH at {}; remove it so clients use fi-auth --token",
                    candidate.display()
                );
                return;
            }
        }
    }
}

/// Configured issuer, then the model `base_url`, through [`preflight::run`].
pub fn run_install_preflight(
    issuer: &str,
    base_url: &str,
    resolver: &dyn Resolver,
    connector: &dyn Connector,
    err: &mut dyn Write,
) -> Result<(), String> {
    preflight::run(&[issuer], resolver, connector, err)?;
    preflight::run(&[base_url], resolver, connector, err)
}

pub(crate) fn load_install_config(
    env: impl Fn(&str) -> Option<String>,
) -> Result<OidcConfig, String> {
    let path = config::default_config_path(&env);
    config::load(env, path.as_deref())
}

/// Write `body` to `path` atomically. On Unix the file is mode `0600`, and
/// missing parent directories are created mode `0700` (existing directories
/// are not chmodded). On Windows, replacement uses `NamedTempFile::persist`
/// so existing target files are replaced atomically.
pub fn write_atomic_private(path: &Path, body: &str, tmp_stem: &str) -> Result<(), String> {
    #[cfg(unix)]
    {
        write_atomic_private_unix(path, body, tmp_stem)
    }
    #[cfg(windows)]
    {
        write_atomic_private_windows(path, body, tmp_stem)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, body, tmp_stem);
        Err("fi-auth supports Linux, macOS, and Windows only".into())
    }
}

#[cfg(unix)]
fn write_atomic_private_unix(path: &Path, body: &str, tmp_stem: &str) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .ok_or_else(|| "install path has no parent directory".to_string())?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;

    let tmp = dir.join(format!(".{tmp_stem}.{}.tmp", random_suffix()?));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)
            .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
        file.write_all(body.as_bytes())
            .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
        file.sync_all()
            .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, path)
            .map_err(|e| format!("cannot install {}: {e}", path.display()))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[cfg(windows)]
fn write_atomic_private_windows(path: &Path, body: &str, tmp_stem: &str) -> Result<(), String> {
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .ok_or_else(|| "install path has no parent directory".to_string())?;
    std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;

    let mut tmp = tempfile::Builder::new()
        .prefix(&format!(".{tmp_stem}."))
        .suffix(".tmp")
        .tempfile_in(dir)
        .map_err(|e| format!("cannot create temp file in {}: {e}", dir.display()))?;
    tmp.write_all(body.as_bytes())
        .map_err(|e| format!("cannot write {}: {e}", tmp.path().display()))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| format!("cannot write {}: {e}", tmp.path().display()))?;
    tmp.persist(path)
        .map_err(|e| format!("cannot install {}: {}", path.display(), e.error))?;
    Ok(())
}

#[cfg(unix)]
fn random_suffix() -> Result<String, String> {
    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).map_err(|e| e.to_string())?;
    Ok(suffix.iter().map(|b| format!("{b:02x}")).collect())
}
