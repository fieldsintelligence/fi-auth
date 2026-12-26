//! The token cache file: access token, expiry, and the ID token when the
//! issuer sent one. The refresh token is never written here.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};

/// Env var naming the cache file (absolute path).
pub const ENV_CACHE: &str = "FI_TOKEN_CACHE";
/// Exit status of `fi-token preflight --cache` when the path is not usable.
pub const PREFLIGHT_CACHE_EXIT: u8 = 5;
/// Longest token `print` will hand out.
pub const MAX_TOKEN_LEN: usize = 8 * 1024;
/// Largest cache file `print` will read.
const MAX_CACHE_BYTES: u64 = 64 * 1024;

/// What `login` stores. The refresh token is not here; it lives in the keychain.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CachedToken {
    pub access_token: String,
    /// Unix seconds.
    pub expires_at: u64,
    /// ID token, kept so logout can send `id_token_hint`. Omitted when the
    /// issuer did not send one. Never printed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
}

impl fmt::Debug for CachedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedToken")
            .field("access_token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field("id_token", &self.id_token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Access token and ID token read back for logout. Missing pieces are `None`.
/// Debug output redacts both.
#[derive(Default)]
pub struct StoredTokens {
    pub access_token: Option<String>,
    pub id_token: Option<String>,
}

impl fmt::Debug for StoredTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredTokens")
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "<redacted>"),
            )
            .field("id_token", &self.id_token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Why `print` refused. The text never contains the token.
#[derive(Debug, PartialEq, Eq)]
pub enum PrintError {
    Missing,
    Unreadable,
    NotRegularFile,
    BadPermissions(u32),
    Malformed,
    InvalidToken,
    Expired,
    NoCachePath,
    /// No usable cached token and no refresh token in the keychain.
    NotLoggedIn,
    /// The keychain could not be read or written.
    KeychainUnavailable,
    /// The token endpoint answered `invalid_grant`; the entry was deleted.
    RefreshRejected,
    /// Refresh failed for another reason (network, timeout, discovery...).
    RefreshFailed(String),
    /// Config could not be loaded.
    Config(String),
    /// The refresh token was deleted. The user has to sign in again.
    SignInRequired,
}

impl fmt::Display for PrintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => write!(f, "no cached token; run `fi-token login`"),
            Self::Unreadable => write!(f, "token cache is unreadable"),
            Self::NotRegularFile => write!(f, "token cache is not a regular file; refusing it"),
            Self::BadPermissions(m) => write!(
                f,
                "token cache has mode {m:o}; it must not be group/world accessible (chmod 600, or run `fi-token login` again)"
            ),
            Self::Malformed => write!(f, "token cache is malformed; run `fi-token login`"),
            Self::InvalidToken => write!(f, "cached token is not usable; run `fi-token login`"),
            Self::Expired => write!(f, "cached token expired or about to; run `fi-token login`"),
            Self::NoCachePath => write!(
                f,
                "cannot locate the token cache (set HOME or {ENV_CACHE} to an absolute path)"
            ),
            Self::NotLoggedIn => write!(f, "not logged in; run `fi-token login`"),
            Self::KeychainUnavailable => write!(
                f,
                "keychain unavailable, cannot refresh; unlock it or run `fi-token login`"
            ),
            Self::RefreshRejected => write!(
                f,
                "session ended (refresh token rejected); run `fi-token login`"
            ),
            Self::RefreshFailed(why) => write!(f, "token refresh failed: {why}"),
            Self::Config(why) => write!(f, "config error: {why}"),
            Self::SignInRequired => write!(f, "sign in again; run `fi-token login`"),
        }
    }
}

impl std::error::Error for PrintError {}

/// True if `token` is non-empty, at most 8 KiB, and only visible ASCII, so
/// it is safe to put in an `Authorization: Bearer` header.
pub fn is_valid_token(token: &str) -> bool {
    !token.is_empty() && token.len() <= MAX_TOKEN_LEN && token.bytes().all(|b| b.is_ascii_graphic())
}

fn absolute(v: Option<String>) -> Option<PathBuf> {
    v.map(PathBuf::from).filter(|p| p.is_absolute())
}

/// Why the cache path could not be resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CachePathError {
    /// [`ENV_CACHE`] is set, including to an empty string, and is not absolute.
    NotAbsolute,
    /// No absolute `XDG_CACHE_HOME` and no absolute `HOME`.
    NoHome,
}

impl fmt::Display for CachePathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAbsolute => write!(f, "{ENV_CACHE} is set but is not an absolute path"),
            Self::NoHome => write!(
                f,
                "cannot locate the token cache (set HOME or {ENV_CACHE} to an absolute path)"
            ),
        }
    }
}

impl std::error::Error for CachePathError {}

impl CachePathError {
    /// One stderr line. No token.
    pub fn stderr_line(self) -> String {
        format!("fi-token: {self}")
    }
}

#[cfg(windows)]
fn platform_cache_base(env: &impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    absolute(env("LOCALAPPDATA"))
        .or_else(|| absolute(env("USERPROFILE")).map(|h| h.join(".cache")))
        .or_else(|| absolute(env("HOME")).map(|h| h.join(".cache")))
}

#[cfg(not(windows))]
fn platform_cache_base(env: &impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    absolute(env("HOME")).map(|h| h.join(".cache"))
}

/// Cache path.
///
/// `$FI_TOKEN_CACHE`, when set (including empty), must be absolute. A
/// relative or empty value is [`CachePathError::NotAbsolute`] and does not
/// fall back. `$XDG_CACHE_HOME` follows the XDG spec: a relative value is
/// ignored. On Windows, falls back to `%LOCALAPPDATA%\fi-token\token.json`,
/// then `%USERPROFILE%\.cache\fi-token\token.json`. Otherwise
/// `$HOME/.cache/fi-token/token.json` when `HOME` is absolute.
pub fn default_cache_path(env: impl Fn(&str) -> Option<String>) -> Result<PathBuf, CachePathError> {
    if let Some(value) = env(ENV_CACHE) {
        let path = PathBuf::from(&value);
        if path.is_absolute() {
            return Ok(path);
        }
        return Err(CachePathError::NotAbsolute);
    }
    let base = absolute(env("XDG_CACHE_HOME"))
        .or_else(|| platform_cache_base(&env))
        .ok_or(CachePathError::NoHome)?;
    Ok(base.join("fi-token").join("token.json"))
}

/// Whether `login` or `preflight --cache` can use `path`.
///
/// No keychain and no network: the signature takes neither a store nor a
/// client. An existing regular file is left untouched. A symlink at `path`
/// is not followed. Existing ancestors may be symlinks; they are resolved,
/// and each directory on that path must be root- or user-owned and not
/// group- or world-writable, except a root-owned sticky directory. The
/// final cache directory must not be a symlink, must be owned by the
/// current user, and must not be group- or world-writable. This function
/// does not chmod a directory that already existed. Missing directories
/// are created mode 0700 under the resolved path.
pub fn check_cache_path(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        check_cache_path_unix(path)
    }
    #[cfg(windows)]
    {
        check_cache_path_windows(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Err("fi-token: cache path checks require Linux, macOS, or Windows".into())
    }
}

#[cfg(any(unix, windows))]
fn parse_valid_token(raw: &str, now: u64, margin: u64) -> Result<String, PrintError> {
    let cached: CachedToken = serde_json::from_str(raw).map_err(|_| PrintError::Malformed)?;
    if !is_valid_token(&cached.access_token) {
        return Err(PrintError::InvalidToken);
    }
    if cached.expires_at <= now.saturating_add(margin) {
        return Err(PrintError::Expired);
    }
    Ok(cached.access_token)
}

#[cfg(any(unix, windows))]
fn parse_stored_tokens(raw: &str) -> StoredTokens {
    let Ok(cached) = serde_json::from_str::<CachedToken>(raw) else {
        return StoredTokens::default();
    };
    StoredTokens {
        access_token: usable(cached.access_token),
        id_token: cached.id_token.and_then(usable),
    }
}

#[cfg(any(unix, windows))]
fn usable(token: String) -> Option<String> {
    if is_valid_token(&token) {
        Some(token)
    } else {
        None
    }
}

/// Returns the token if the cache file is a private regular file holding a
/// valid token that expires more than `margin` seconds after `now`.
pub fn read_valid_token(path: &Path, now: u64, margin: u64) -> Result<String, PrintError> {
    #[cfg(unix)]
    {
        read_valid_token_unix(path, now, margin)
    }
    #[cfg(windows)]
    {
        read_valid_token_windows(path, now, margin)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, now, margin);
        Err(PrintError::Unreadable)
    }
}

#[cfg(unix)]
fn read_valid_token_unix(path: &Path, now: u64, margin: u64) -> Result<String, PrintError> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    // Open without following a symlink, then check what was opened, so the
    // file checked is the file read.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path);
    let file = match file {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(PrintError::Missing),
        Err(_) => {
            // ELOOP from O_NOFOLLOW on a symlink, or no permission.
            return match std::fs::symlink_metadata(path) {
                Ok(m) if !m.file_type().is_file() => Err(PrintError::NotRegularFile),
                _ => Err(PrintError::Unreadable),
            };
        }
    };
    let meta = file.metadata().map_err(|_| PrintError::Unreadable)?;
    if !meta.file_type().is_file() {
        return Err(PrintError::NotRegularFile);
    }
    let mode = meta.mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(PrintError::BadPermissions(mode));
    }
    let mut raw = String::new();
    file.take(MAX_CACHE_BYTES)
        .read_to_string(&mut raw)
        .map_err(|_| PrintError::Unreadable)?;
    parse_valid_token(&raw, now, margin)
}

/// Reads tokens logout may send to the issuer.
///
/// Missing, unreadable, or malformed files yield empty material. Expiry and
/// mode are ignored: logout is about to delete the file, and an expired
/// token still has to be revoked. A symlink or reparse point is not
/// followed. Nothing is logged.
pub fn read_stored_tokens(path: &Path) -> StoredTokens {
    #[cfg(unix)]
    {
        read_stored_tokens_unix(path)
    }
    #[cfg(windows)]
    {
        read_stored_tokens_windows(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        StoredTokens::default()
    }
}

#[cfg(unix)]
fn read_stored_tokens_unix(path: &Path) -> StoredTokens {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(_) => return StoredTokens::default(),
    };
    let Ok(meta) = file.metadata() else {
        return StoredTokens::default();
    };
    if !meta.file_type().is_file() {
        return StoredTokens::default();
    }
    let mut raw = String::new();
    if file.take(MAX_CACHE_BYTES).read_to_string(&mut raw).is_err() {
        return StoredTokens::default();
    }
    parse_stored_tokens(&raw)
}

/// Writes the cache atomically. Directories this call creates are mode 0700.
/// An existing parent is not chmodded. The file is a 0600 temporary opened
/// with `O_NOFOLLOW`, then renamed over `path` (a symlink there is replaced,
/// not followed).
#[cfg(unix)]
pub fn write_cache(path: &Path, token: &CachedToken) -> std::io::Result<()> {
    use std::io::Write;

    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .ok_or_else(|| std::io::Error::other("cache path has no parent directory"))?;
    prepare_cache_parent(dir).map_err(|e| std::io::Error::other(e.to_string()))?;

    let tmp = dir.join(format!(".token.{}.tmp", random_suffix()?));
    let body = serde_json::to_vec(token).map_err(std::io::Error::other)?;
    let result = (|| {
        let mut f = open_new_private(&tmp)?;
        f.write_all(&body)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[cfg(unix)]
fn check_cache_path_unix(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;

    if let Ok(meta) = std::fs::symlink_metadata(path) {
        let kind = meta.file_type();
        if kind.is_symlink() {
            // Renamed over later. Do not follow it and do not chmod its target.
        } else if kind.is_dir() {
            return Err(format!(
                "fi-token: cache path {}: is a directory",
                path.display()
            ));
        } else if !kind.is_file() {
            return Err(format!(
                "fi-token: cache path {}: is not a regular file",
                path.display()
            ));
        }
    }
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .ok_or_else(|| {
            format!(
                "fi-token: cache path {}: has no parent directory",
                path.display()
            )
        })?;
    prepare_cache_parent(parent).map_err(|err| match err {
        ParentError::Symlink(dir) => format!(
            "fi-token: cache path {}: parent {} is a symlink",
            path.display(),
            dir.display()
        ),
        ParentError::NotDir(dir) => format!(
            "fi-token: cache path {}: parent {} is not a directory",
            path.display(),
            dir.display()
        ),
        ParentError::Writable(dir) => format!(
            "fi-token: cache path {}: ancestor {} is group or world writable",
            path.display(),
            dir.display()
        ),
        ParentError::NotOwner(dir) => format!(
            "fi-token: cache path {}: ancestor {} is not owned by root or the current user",
            path.display(),
            dir.display()
        ),
        ParentError::Io { dir, err } => format!(
            "fi-token: cache path {}: cannot create parent {}: {err}",
            path.display(),
            dir.display()
        ),
    })?;
    let meta = std::fs::symlink_metadata(parent).map_err(|err| {
        format!(
            "fi-token: cache path {}: cannot create parent {}: {err}",
            path.display(),
            parent.display()
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "fi-token: cache path {}: parent {} is a symlink",
            path.display(),
            parent.display()
        ));
    }
    if !meta.is_dir() {
        return Err(format!(
            "fi-token: cache path {}: parent {} is not a directory",
            path.display(),
            parent.display()
        ));
    }
    // Files this process creates are owned by the effective uid.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        return Err(format!(
            "fi-token: cache path {}: parent {} is not owned by the current user",
            path.display(),
            parent.display()
        ));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(format!(
            "fi-token: cache path {}: parent {} is group or world writable",
            path.display(),
            parent.display()
        ));
    }
    probe_private_file(path, parent)
}

#[cfg(unix)]
fn probe_private_file(path: &Path, parent: &Path) -> Result<(), String> {
    let tmp = parent.join(format!(
        ".token.{}.probe",
        random_suffix().map_err(|err| {
            format!(
                "fi-token: cache path {}: cannot create a private file in {}: {err}",
                path.display(),
                parent.display()
            )
        })?
    ));
    let opened = open_new_private(&tmp).map(drop);
    let _ = std::fs::remove_file(&tmp);
    opened.map_err(|err| {
        format!(
            "fi-token: cache path {}: cannot create a private file in {}: {err}",
            path.display(),
            parent.display()
        )
    })
}

#[cfg(unix)]
enum ParentError {
    Symlink(PathBuf),
    NotDir(PathBuf),
    Writable(PathBuf),
    NotOwner(PathBuf),
    Io { dir: PathBuf, err: std::io::Error },
}

#[cfg(unix)]
impl fmt::Display for ParentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Symlink(dir) => write!(f, "parent {} is a symlink", dir.display()),
            Self::NotDir(dir) => write!(f, "parent {} is not a directory", dir.display()),
            Self::Writable(dir) => {
                write!(f, "ancestor {} is group or world writable", dir.display())
            }
            Self::NotOwner(dir) => write!(
                f,
                "ancestor {} is not owned by root or the current user",
                dir.display()
            ),
            Self::Io { dir, err } => write!(f, "cannot create parent {}: {err}", dir.display()),
        }
    }
}

/// Whether a resolved ancestor directory may sit above the cache directory.
///
/// Root (`uid` 0) or `current_uid` may own it. Group and world write are
/// refused, except a root-owned directory with the sticky bit set, which is
/// how `/tmp` (mode 1777) is shared. `mode` is `st_mode` (file-type bits
/// are ignored).
#[cfg(unix)]
pub fn resolved_ancestor_allowed(uid: u32, mode: u32, current_uid: u32) -> bool {
    if uid != 0 && uid != current_uid {
        return false;
    }
    if mode & 0o022 == 0 {
        return true;
    }
    uid == 0 && mode & 0o1000 != 0
}

/// Resolves existing ancestors of `dir` and creates missing ones at mode 0700.
///
/// A symlink at `dir` (the final cache directory) is refused. Ancestors may
/// be symlinks. Does not chmod a directory that already existed.
#[cfg(unix)]
fn prepare_cache_parent(dir: &Path) -> Result<(), ParentError> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    let existing = deepest_existing(dir)?;
    let final_exists = existing == dir;
    let resolved = std::fs::canonicalize(&existing).map_err(|err| ParentError::Io {
        dir: existing.clone(),
        err,
    })?;
    let euid = unsafe { libc::geteuid() };
    check_resolved_ancestors(&resolved, final_exists, euid)?;
    if final_exists {
        return Ok(());
    }
    let missing = dir.strip_prefix(&existing).map_err(|_| ParentError::Io {
        dir: dir.to_path_buf(),
        err: std::io::Error::other("cache directory is not under its existing ancestor"),
    })?;
    let parts: Vec<_> = missing.components().collect();
    let mut at = resolved;
    for (i, component) in parts.iter().enumerate() {
        let is_final = i + 1 == parts.len();
        at.push(component);
        match std::fs::symlink_metadata(&at) {
            Ok(meta) if meta.file_type().is_symlink() => return Err(ParentError::Symlink(at)),
            Ok(meta) if !meta.is_dir() => return Err(ParentError::NotDir(at)),
            Ok(_) => {
                if !is_final {
                    ensure_ancestor(&at, euid)?;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&at)
                    .map_err(|err| ParentError::Io {
                        dir: at.clone(),
                        err,
                    })?;
                std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o700)).map_err(
                    |err| ParentError::Io {
                        dir: at.clone(),
                        err,
                    },
                )?;
            }
            Err(err) => return Err(ParentError::Io { dir: at, err }),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn deepest_existing(dir: &Path) -> Result<PathBuf, ParentError> {
    let mut cur = dir.to_path_buf();
    loop {
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                let symlink = meta.file_type().is_symlink();
                if cur == dir && symlink {
                    return Err(ParentError::Symlink(cur));
                }
                if symlink || meta.is_dir() {
                    return Ok(cur);
                }
                return Err(ParentError::NotDir(cur));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if !cur.pop() || cur.as_os_str().is_empty() {
                    return Err(ParentError::Io {
                        dir: dir.to_path_buf(),
                        err,
                    });
                }
            }
            Err(err) => return Err(ParentError::Io { dir: cur, err }),
        }
    }
}

#[cfg(unix)]
fn check_resolved_ancestors(
    resolved: &Path,
    skip_final: bool,
    euid: u32,
) -> Result<(), ParentError> {
    let mut parts: Vec<_> = resolved.components().collect();
    if skip_final {
        parts.pop();
    }
    let mut acc = PathBuf::new();
    for part in parts {
        acc.push(part);
        if acc.as_os_str().is_empty() {
            continue;
        }
        ensure_ancestor(&acc, euid)?;
    }
    Ok(())
}

#[cfg(unix)]
fn ensure_ancestor(path: &Path, euid: u32) -> Result<(), ParentError> {
    use std::os::unix::fs::MetadataExt;

    let meta = std::fs::symlink_metadata(path).map_err(|err| ParentError::Io {
        dir: path.to_path_buf(),
        err,
    })?;
    if meta.file_type().is_symlink() {
        return Err(ParentError::Symlink(path.to_path_buf()));
    }
    if !meta.is_dir() {
        return Err(ParentError::NotDir(path.to_path_buf()));
    }
    if resolved_ancestor_allowed(meta.uid(), meta.mode(), euid) {
        return Ok(());
    }
    if meta.uid() != 0 && meta.uid() != euid {
        return Err(ParentError::NotOwner(path.to_path_buf()));
    }
    Err(ParentError::Writable(path.to_path_buf()))
}

#[cfg(unix)]
fn random_suffix() -> std::io::Result<String> {
    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(suffix.iter().map(|b| format!("{b:02x}")).collect())
}

/// `O_NOFOLLOW` so a symlink planted on this name is not followed.
#[cfg(unix)]
fn open_new_private(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

#[cfg(windows)]
fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(windows)]
fn read_valid_token_windows(path: &Path, now: u64, margin: u64) -> Result<String, PrintError> {
    use std::io::Read;

    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(PrintError::Missing),
        Err(_) => return Err(PrintError::Unreadable),
    };
    if is_reparse_point(&meta) || !meta.file_type().is_file() {
        return Err(PrintError::NotRegularFile);
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(|_| PrintError::Unreadable)?;
    let fmeta = file.metadata().map_err(|_| PrintError::Unreadable)?;
    if is_reparse_point(&fmeta) || !fmeta.file_type().is_file() {
        return Err(PrintError::NotRegularFile);
    }
    let mut raw = String::new();
    file.take(MAX_CACHE_BYTES)
        .read_to_string(&mut raw)
        .map_err(|_| PrintError::Unreadable)?;
    parse_valid_token(&raw, now, margin)
}

#[cfg(windows)]
fn read_stored_tokens_windows(path: &Path) -> StoredTokens {
    use std::io::Read;

    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return StoredTokens::default();
    };
    if is_reparse_point(&meta) || !meta.file_type().is_file() {
        return StoredTokens::default();
    }
    let Ok(file) = std::fs::OpenOptions::new().read(true).open(path) else {
        return StoredTokens::default();
    };
    let Ok(fmeta) = file.metadata() else {
        return StoredTokens::default();
    };
    if is_reparse_point(&fmeta) || !fmeta.file_type().is_file() {
        return StoredTokens::default();
    }
    let mut raw = String::new();
    if file.take(MAX_CACHE_BYTES).read_to_string(&mut raw).is_err() {
        return StoredTokens::default();
    }
    parse_stored_tokens(&raw)
}

#[cfg(windows)]
fn prepare_cache_parent_windows(dir: &Path) -> Result<(), String> {
    use std::path::Component;

    let mut cur = dir.to_path_buf();
    let existing = loop {
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if is_reparse_point(&meta) {
                    return Err(format!("parent {} is a reparse point", cur.display()));
                }
                if !meta.is_dir() {
                    return Err(format!("parent {} is not a directory", cur.display()));
                }
                break cur;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if !cur.pop() || cur.as_os_str().is_empty() {
                    return Err(format!("cannot create parent {}: {err}", dir.display()));
                }
            }
            Err(err) => return Err(format!("cannot create parent {}: {err}", cur.display())),
        }
    };

    // Check every directory component along the existing ancestor path for
    // reparse points (symlinks or directory junctions).
    let mut acc = PathBuf::new();
    for part in existing.components() {
        acc.push(part);
        if matches!(part, Component::Normal(_)) {
            let meta = std::fs::symlink_metadata(&acc)
                .map_err(|err| format!("cannot inspect ancestor {}: {err}", acc.display()))?;
            if is_reparse_point(&meta) {
                return Err(format!("ancestor {} is a reparse point", acc.display()));
            }
            if !meta.is_dir() {
                return Err(format!("ancestor {} is not a directory", acc.display()));
            }
        }
    }

    if existing == dir {
        return Ok(());
    }
    let missing = dir
        .strip_prefix(&existing)
        .map_err(|_| "cache directory is not under its existing ancestor".to_string())?;
    let mut at = existing;
    for component in missing.components() {
        at.push(component);
        match std::fs::symlink_metadata(&at) {
            Ok(meta) if is_reparse_point(&meta) => {
                return Err(format!("parent {} is a reparse point", at.display()));
            }
            Ok(meta) if !meta.is_dir() => {
                return Err(format!("parent {} is not a directory", at.display()));
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&at)
                    .map_err(|err| format!("cannot create parent {}: {err}", at.display()))?;
            }
            Err(err) => return Err(format!("cannot create parent {}: {err}", at.display())),
        }
    }
    Ok(())
}

#[cfg(windows)]
fn check_cache_path_windows(path: &Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if is_reparse_point(&meta) {
            return Err(format!(
                "fi-token: cache path {}: is a reparse point",
                path.display()
            ));
        } else if meta.is_dir() {
            return Err(format!(
                "fi-token: cache path {}: is a directory",
                path.display()
            ));
        } else if !meta.is_file() {
            return Err(format!(
                "fi-token: cache path {}: is not a regular file",
                path.display()
            ));
        }
    }
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .ok_or_else(|| {
            format!(
                "fi-token: cache path {}: has no parent directory",
                path.display()
            )
        })?;
    prepare_cache_parent_windows(parent)
        .map_err(|err| format!("fi-token: cache path {}: {err}", path.display()))?;
    tempfile::Builder::new()
        .prefix(".token.")
        .suffix(".probe")
        .tempfile_in(parent)
        .map(drop)
        .map_err(|err| {
            format!(
                "fi-token: cache path {}: cannot create a private file in {}: {err}",
                path.display(),
                parent.display()
            )
        })
}

/// Writes the cache atomically on Windows using `NamedTempFile::persist`,
/// rejecting reparse points on ancestor directories and the cache path.
#[cfg(windows)]
pub fn write_cache(path: &Path, token: &CachedToken) -> std::io::Result<()> {
    use std::io::Write;

    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .ok_or_else(|| std::io::Error::other("cache path has no parent directory"))?;
    prepare_cache_parent_windows(dir).map_err(std::io::Error::other)?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if is_reparse_point(&meta) {
            return Err(std::io::Error::other("cache path is a reparse point"));
        }
    }

    let body = serde_json::to_vec(token).map_err(std::io::Error::other)?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".token.")
        .suffix(".tmp")
        .tempfile_in(dir)?;
    tmp.write_all(&body)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub fn write_cache(_path: &Path, _token: &CachedToken) -> std::io::Result<()> {
    Err(std::io::Error::other(
        "fi-token supports Linux, macOS, and Windows only",
    ))
}
