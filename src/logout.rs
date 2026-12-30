//! `fi-auth --logout`: revoke at the issuer, end the browser session, then
//! delete the keychain entry and the cache file.
//!
//! `--local-only` skips the issuer and the browser. Remote failures still
//! delete local state. They print a warning and do not change the exit status
//! when the local delete succeeded. Token values are never written.

use crate::cache::{self, StoredTokens};
use crate::config::OidcConfig;
use crate::login::BrowserOpener;
use crate::oidc::{self, Endpoints};
use crate::preflight::{self, Connector, Resolver};
use crate::store::{SecretStore, StoreError};
use std::io::Write;
use std::path::Path;

/// Printed when the refresh token was not revoked. Logout still exits 0 if
/// the local delete succeeded.
pub const REVOKE_INCOMPLETE: &str = "fi-auth: warning: issuer revoke did not complete";

/// Printed when logout opens (or prints) the provider's end-session URL.
pub const BROWSER_SIGNOUT_NOTE: &str =
    "fi-auth: this also signs the browser out of other FI web apps (Fields Chat)";

/// Printed by `--logout --local-only` when this host has no token store.
pub const NO_TOKEN_STORE_WARNING: &str =
    "fi-auth: warning: no token store backend is available on this host; removed the local token cache";

/// Store used when the keychain entry cannot be opened. Logout can still
/// revoke an access token read from the cache and can still end the browser
/// session. `get` and `delete` fail with `reason`.
pub struct UnopenedKeychain {
    pub reason: String,
}

impl SecretStore for UnopenedKeychain {
    fn get(&self) -> Result<Option<String>, StoreError> {
        Err(StoreError::Unavailable(self.reason.clone()))
    }
    fn set(&self, _secret: &str) -> Result<(), StoreError> {
        Err(StoreError::Unavailable(self.reason.clone()))
    }
    fn delete(&self) -> Result<(), StoreError> {
        Err(StoreError::Unavailable(self.reason.clone()))
    }
    fn can_persist_refresh(&self) -> bool {
        false
    }
}

/// Deletes the keychain entry and the cache file. Missing entries are fine.
/// The cache file is removed even if the keychain fails; the keychain failure
/// is then returned. No network.
#[doc(hidden)]
pub fn run_logout(cache_path: Option<&Path>, store: &dyn SecretStore) -> Result<(), String> {
    let keychain = store.delete();
    let file = match cache_path.map(std::fs::remove_file) {
        None | Some(Ok(())) => Ok(()),
        Some(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Some(Err(e)) => Err(format!("cannot remove the token cache: {e}")),
    };
    keychain.map_err(|e| e.to_string())?;
    file
}

/// Issuer revoke, browser sign-out, then [`run_logout`].
///
/// `local_only` is the old behavior: no discovery, no revocation, no browser.
/// Returns true when the local delete succeeded. A failed revoke still returns
/// true in that case; the warning is written to `err`.
#[allow(clippy::too_many_arguments)]
pub fn logout_command(
    config: &OidcConfig,
    cache_path: Option<&Path>,
    store: &dyn SecretStore,
    local_only: bool,
    opener: &dyn BrowserOpener,
    resolver: &dyn Resolver,
    connector: &dyn Connector,
    err: &mut dyn Write,
) -> bool {
    let revoke_warning = if local_only {
        None
    } else {
        remote_logout(config, cache_path, store, opener, resolver, connector, err)
    };
    let local = run_logout(cache_path, store);
    if let Some(reason) = revoke_warning {
        let _ = writeln!(err, "{REVOKE_INCOMPLETE}: {reason}");
    }
    match local {
        Ok(()) => {
            let _ = writeln!(err, "fi-auth: logged out");
            true
        }
        Err(e) if local_only && e == no_backend_message() => {
            let _ = writeln!(err, "{NO_TOKEN_STORE_WARNING}");
            let _ = writeln!(err, "fi-auth: logged out");
            true
        }
        Err(e) => {
            let _ = writeln!(err, "fi-auth: logout incomplete: {e}");
            false
        }
    }
}

/// Revoke, then open the end-session URL. Returns a warning reason when the
/// issuer revoke did not complete. `None` means there was nothing to revoke
/// or every revocation POST succeeded.
fn remote_logout(
    config: &OidcConfig,
    cache_path: Option<&Path>,
    store: &dyn SecretStore,
    opener: &dyn BrowserOpener,
    resolver: &dyn Resolver,
    connector: &dyn Connector,
    err: &mut dyn Write,
) -> Option<String> {
    let (refresh, keychain_problem) = match store.get() {
        Ok(token) => (token, None),
        Err(e) => (None, Some(plain_reason(e.to_string()))),
    };
    let stored = cache_path
        .map(cache::read_stored_tokens)
        .unwrap_or_default();

    let mut pins = match preflight::run(&[&config.issuer], resolver, connector, err) {
        Ok(pins) => pins,
        Err(e) => return Some(redact(&plain_reason(e), &refresh, &stored)),
    };
    let client = match oidc::http_client_pinned(&pins) {
        Ok(client) => client,
        Err(e) => return Some(redact(&plain_reason(e), &refresh, &stored)),
    };
    let endpoints = match oidc::fetch_discovery(&client, &config.issuer) {
        Ok(endpoints) => endpoints,
        Err(e) => return Some(redact(&plain_reason(e), &refresh, &stored)),
    };

    let mut problems = Vec::new();
    if let Some(problem) = keychain_problem {
        problems.push(problem);
    }
    match &endpoints.revocation_endpoint {
        None => {
            if refresh.is_some() || stored.access_token.is_some() || !problems.is_empty() {
                problems.push("discovery document has no revocation_endpoint".into());
            }
        }
        Some(endpoint) => match ensure_host(&config.issuer, endpoint, resolver, connector, err) {
            Err(e) => problems.push(plain_reason(e)),
            Ok(extra) => {
                pins.extend(extra);
                let client = match oidc::http_client_pinned(&pins) {
                    Ok(client) => client,
                    Err(e) => {
                        problems.push(plain_reason(e));
                        end_browser_session(
                            config,
                            &endpoints,
                            stored.id_token.as_deref(),
                            opener,
                            resolver,
                            connector,
                            err,
                        );
                        return Some(redact(&problems.join("; "), &refresh, &stored));
                    }
                };
                if let Some(token) = &refresh {
                    if let Err(e) = oidc::revoke_token(
                        &client,
                        endpoint,
                        token,
                        "refresh_token",
                        &config.client_id,
                    ) {
                        problems.push(e);
                    }
                }
                if let Some(token) = &stored.access_token {
                    if let Err(e) = oidc::revoke_token(
                        &client,
                        endpoint,
                        token,
                        "access_token",
                        &config.client_id,
                    ) {
                        problems.push(e);
                    }
                }
            }
        },
    }

    end_browser_session(
        config,
        &endpoints,
        stored.id_token.as_deref(),
        opener,
        resolver,
        connector,
        err,
    );

    if problems.is_empty() {
        None
    } else {
        Some(redact(&problems.join("; "), &refresh, &stored))
    }
}

fn end_browser_session(
    config: &OidcConfig,
    endpoints: &Endpoints,
    id_token: Option<&str>,
    opener: &dyn BrowserOpener,
    resolver: &dyn Resolver,
    connector: &dyn Connector,
    err: &mut dyn Write,
) {
    let Some(endpoint) = &endpoints.end_session_endpoint else {
        let _ = writeln!(
            err,
            "fi-auth: warning: issuer did not advertise end_session_endpoint; the browser session was not ended"
        );
        return;
    };
    if let Err(e) = ensure_host(&config.issuer, endpoint, resolver, connector, err) {
        let _ = writeln!(
            err,
            "fi-auth: warning: browser session was not ended: {}",
            plain_reason(e)
        );
        return;
    }
    // id_token_hint goes only to the browser opener. The printed fallback is
    // client_id only, so no token is written to stderr.
    let open_url = oidc::end_session_url(endpoint, &config.client_id, id_token);
    let print_url = oidc::end_session_url(endpoint, &config.client_id, None);
    let _ = writeln!(err, "{BROWSER_SIGNOUT_NOTE}");
    match opener.open(open_url.as_str()) {
        Ok(()) => {
            let _ = writeln!(err, "fi-auth: opening your browser to sign out");
        }
        Err(_) => {
            let _ = writeln!(
                err,
                "fi-auth: open this link in your browser to sign out:\n\n  {print_url}\n"
            );
        }
    }
}

/// Preflight a discovered host that is not the issuer. The issuer was already
/// checked. A same-host endpoint is not checked again.
fn ensure_host(
    issuer: &str,
    endpoint: &url::Url,
    resolver: &dyn Resolver,
    connector: &dyn Connector,
    err: &mut dyn Write,
) -> Result<Vec<preflight::HostPin>, String> {
    let issuer_host = preflight::host_key(issuer)?;
    let endpoint_host = preflight::host_key(endpoint.as_str())?;
    if endpoint_host == issuer_host {
        return Ok(Vec::new());
    }
    preflight::run(&[endpoint.as_str()], resolver, connector, err)
}

fn no_backend_message() -> String {
    StoreError::NoBackend.to_string()
}

fn plain_reason(text: String) -> String {
    let text = text.replace(['\n', '\r'], " ");
    text.strip_prefix("fi-auth: ").unwrap_or(&text).to_string()
}

/// Removes token material from a warning. Short secrets are left alone so a
/// one-character value cannot punch holes in the sentence.
fn redact(text: &str, refresh: &Option<String>, stored: &StoredTokens) -> String {
    let mut out = text.to_string();
    for secret in [
        refresh.as_deref(),
        stored.access_token.as_deref(),
        stored.id_token.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if secret.len() < 8 {
            continue;
        }
        if out.contains(secret) {
            out = out.replace(secret, "[redacted]");
        }
        let encoded: String = url::form_urlencoded::byte_serialize(secret.as_bytes()).collect();
        if encoded != secret && out.contains(&encoded) {
            out = out.replace(&encoded, "[redacted]");
        }
    }
    out
}
