//! `fi-auth --token`: cached access token, else a refresh through the
//! keychain's refresh token, else fail closed.

use crate::cache::{read_valid_token, write_cache, PrintError};
use crate::config::OidcConfig;
use crate::oidc::{
    check_access_token, fetch_discovery_within, http_client_pinned, refresh_grant,
    AccessTokenCheck, RefreshError,
};
use crate::preflight::{self, Connector, Resolver};
use crate::store::SecretStore;
use crate::EXPIRY_MARGIN_SECS;
use std::fs::File;
use std::path::Path;
use std::time::{Duration, Instant};

/// Wall-clock budget for a refresh (lock wait, discovery, token request).
/// Kept well under the provider file's `timeout_seconds` (15), so `--token`
/// gives up on its own before Goose kills it.
pub const REFRESH_BUDGET: Duration = Duration::from_secs(8);

fn failed(why: impl Into<String>) -> PrintError {
    PrintError::RefreshFailed(why.into())
}

/// Cache states that are refused outright rather than repaired by a
/// refresh: they suggest tampering, and a person should look.
fn refuse_without_refresh(e: &PrintError) -> bool {
    matches!(
        e,
        PrintError::BadPermissions(_) | PrintError::NotRegularFile | PrintError::NoCachePath
    )
}

fn remaining(deadline: Instant) -> Result<Duration, PrintError> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(failed("timed out"))
    } else {
        Ok(left)
    }
}

#[cfg(unix)]
fn open_lock_file(dir: &Path) -> Result<File, PrintError> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|_| failed("cannot create the cache directory"))?;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join(".token.lock"))
        .map_err(|_| failed("cannot open the refresh lock"))
}

#[cfg(windows)]
fn open_lock_file(dir: &Path) -> Result<File, PrintError> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    std::fs::create_dir_all(dir).map_err(|_| failed("cannot create the cache directory"))?;
    let lock_path = dir.join(".token.lock");
    if let Ok(meta) = std::fs::symlink_metadata(&lock_path) {
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(failed("cannot open the refresh lock"));
        }
    }
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|_| failed("cannot open the refresh lock"))
}

#[cfg(not(any(unix, windows)))]
fn open_lock_file(_dir: &Path) -> Result<File, PrintError> {
    Err(failed("unsupported platform"))
}

/// Holds an exclusive OS file lock on `<cache dir>/.token.lock` until
/// dropped, so concurrent prints spend a rotating refresh token only once.
fn lock(cache_path: &Path, deadline: Instant) -> Result<File, PrintError> {
    let dir = cache_path
        .parent()
        .ok_or_else(|| failed("cache path has no directory"))?;
    let file = open_lock_file(dir)?;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return Err(failed("timed out waiting for another refresh"));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(std::fs::TryLockError::Error(_)) => {
                return Err(failed("cannot lock the refresh lock"));
            }
        }
    }
}

/// Returns the token to print, refreshing it if the cache is missing,
/// expired, malformed or unreadable and the keychain holds a refresh token.
/// A cache with loose permissions or that is not a regular file is refused
/// without refreshing.
pub fn run_print(
    cache_path: &Path,
    config: &OidcConfig,
    store: &dyn SecretStore,
    now: u64,
    budget: Duration,
) -> Result<String, PrintError> {
    run_print_with(
        cache_path,
        config,
        store,
        now,
        budget,
        &crate::preflight::SystemResolver,
        &crate::preflight::SystemConnector,
        &mut std::io::stderr(),
    )
}

/// [`run_print`] with an injected resolver and connector.
///
/// Tests pass fakes. Production uses [`run_print`].
#[allow(clippy::too_many_arguments)]
pub fn run_print_with(
    cache_path: &Path,
    config: &OidcConfig,
    store: &dyn SecretStore,
    now: u64,
    budget: Duration,
    resolver: &dyn Resolver,
    connector: &dyn Connector,
    diag: &mut dyn std::io::Write,
) -> Result<String, PrintError> {
    match read_valid_token(cache_path, now, EXPIRY_MARGIN_SECS) {
        Ok(token) => return Ok(token),
        Err(e) if refuse_without_refresh(&e) => return Err(e),
        Err(_) => {}
    }
    let deadline = Instant::now() + budget;
    let _lock = lock(cache_path, deadline)?;

    // Another print may have refreshed while we waited.
    match read_valid_token(cache_path, now, EXPIRY_MARGIN_SECS) {
        Ok(token) => return Ok(token),
        Err(e) if refuse_without_refresh(&e) => return Err(e),
        Err(_) => {}
    }

    let refresh_token = store
        .get()
        .map_err(|_| PrintError::KeychainUnavailable)?
        .ok_or(PrintError::NotLoggedIn)?;

    let mut pins = preflight::run(&[&config.issuer], resolver, connector, diag).map_err(failed)?;

    let client = http_client_pinned(&pins).map_err(failed)?;
    let endpoints =
        fetch_discovery_within(&client, &config.issuer, remaining(deadline)?).map_err(failed)?;
    let issuer_host = preflight::host_key(&config.issuer).map_err(failed)?;
    let token_host = preflight::host_key(endpoints.token_endpoint.as_str()).map_err(failed)?;
    if token_host != issuer_host {
        pins.extend(
            preflight::run(
                &[endpoints.token_endpoint.as_str()],
                resolver,
                connector,
                diag,
            )
            .map_err(failed)?,
        );
    }
    let client = http_client_pinned(&pins).map_err(failed)?;
    let tokens = match refresh_grant(
        &client,
        &endpoints.token_endpoint,
        &refresh_token,
        &config.client_id,
        remaining(deadline)?,
        now,
    ) {
        Ok(t) => t,
        Err(RefreshError::Rejected) => {
            // Only drop the entry we actually used.
            if matches!(store.get(), Ok(Some(ref cur)) if *cur == refresh_token) {
                let _ = store.delete();
            }
            return Err(PrintError::RefreshRejected);
        }
        Err(RefreshError::Failed(why)) => return Err(failed(why)),
    };

    match check_access_token(&tokens.cached.access_token, &config.client_id) {
        AccessTokenCheck::Usable => {}
        AccessTokenCheck::MissingSid => {
            if matches!(store.get(), Ok(Some(ref cur)) if *cur == refresh_token) {
                let _ = store.delete();
            }
            return Err(PrintError::SignInRequired);
        }
        AccessTokenCheck::ForeignClient => return Err(PrintError::SignInRequired),
    }

    // Keychain first: if the rotated refresh token cannot be kept, print
    // nothing rather than run on an access token with no way to renew.
    if let Some(rotated) = &tokens.refresh_token {
        store
            .set(rotated)
            .map_err(|_| PrintError::KeychainUnavailable)?;
    }
    if tokens.cached.expires_at <= now.saturating_add(EXPIRY_MARGIN_SECS) {
        return Err(failed("refreshed token expires too soon"));
    }
    let mut cached = tokens.cached;
    // A refresh that omits the ID token must not drop the one login stored.
    if cached.id_token.is_none() {
        cached.id_token = crate::cache::read_stored_tokens(cache_path).id_token;
    }
    write_cache(cache_path, &cached).map_err(|_| failed("cannot write the token cache"))?;
    Ok(cached.access_token)
}
