//! The interactive login flow, wired from the pieces in the other modules.

use crate::callback::CallbackError;
use crate::callback::{Limits, LoginServer, START_PATH};
use crate::config::OidcConfig;
use crate::messages::REFRESH_TOKEN_MAY_BE_LIVE;
use crate::preflight::{self, Connector, Resolver};
use crate::store::SecretStore;
use crate::{cache, now_unix, oidc, pkce};
use std::cell::RefCell;
use std::io::Write;
use std::net::TcpListener;
use std::path::Path;

/// Opens a URL in the user's browser.
///
/// `login` depends on this trait. The composition root (`main`) wires
/// [`SystemBrowserOpener`]; tests inject a fake and never spawn a browser.
pub trait BrowserOpener {
    fn open(&self, url: &str) -> Result<(), String>;
}

/// Production opener: `open` on macOS, `xdg-open` on Linux, `cmd /c start`
/// on Windows. Tests must not call this; they inject a fake.
pub struct SystemBrowserOpener;

impl BrowserOpener for SystemBrowserOpener {
    fn open(&self, url: &str) -> Result<(), String> {
        let status = browser_command(url).status().map_err(|e| e.to_string())?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("browser opener exited {status}"))
        }
    }
}

fn browser_command(url: &str) -> std::process::Command {
    let mut cmd = std::process::Command::new(browser_program());
    browser_args(&mut cmd, url);
    cmd.stdin(std::process::Stdio::null());
    cmd.stdout(std::process::Stdio::null());
    cmd.stderr(std::process::Stdio::null());
    cmd
}

#[cfg(target_os = "macos")]
fn browser_program() -> &'static str {
    "open"
}

#[cfg(target_os = "linux")]
fn browser_program() -> &'static str {
    "xdg-open"
}

#[cfg(target_os = "windows")]
fn browser_program() -> &'static str {
    "cmd"
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn browser_program() -> &'static str {
    "false"
}

#[cfg(target_os = "windows")]
fn browser_args(cmd: &mut std::process::Command, url: &str) {
    cmd.args(["/c", "start", "", url]);
}

#[cfg(not(target_os = "windows"))]
fn browser_args(cmd: &mut std::process::Command, url: &str) {
    cmd.arg(url);
}

/// What a login produced.
#[derive(Debug, PartialEq, Eq)]
pub struct LoginOutcome {
    /// Access token expiry, Unix seconds.
    pub expires_at: u64,
    /// True if a refresh token was saved to the keychain.
    pub refresh_saved: bool,
}

/// Checks the issuer, then the cache path, then whether `store` can keep a
/// refresh token, before discovery or the browser. `offline_access` is
/// requested only when that probe succeeds. Passes the loopback `/start` URL
/// to `show_url` (that path redirects the browser to the authorize URL),
/// waits on `listener` for the callback, and exchanges the code. A refresh
/// token that cannot be stored is dropped: the cache is not written, and the
/// error is [`REFRESH_TOKEN_MAY_BE_LIVE`].
#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn run_login(
    config: &OidcConfig,
    cache_path: &Path,
    store: &dyn SecretStore,
    listener: TcpListener,
    redirect_uri: &str,
    limits: Limits,
    show_url: impl FnOnce(&url::Url),
    resolver: &dyn Resolver,
    connector: &dyn Connector,
    diag: &mut dyn std::io::Write,
) -> Result<LoginOutcome, String> {
    run_login_with(
        config,
        cache_path,
        store,
        listener,
        redirect_uri,
        limits,
        show_url,
        resolver,
        connector,
        diag,
        false,
    )
}

/// [`run_login`] with `fresh`: when set, the first authorize hop uses
/// `prompt=none`. A `login_required` probe continues to a plain authorize
/// URL. A successful probe discards that code and continues to authorize
/// with `prompt=login`.
#[allow(clippy::too_many_arguments)]
pub fn run_login_with(
    config: &OidcConfig,
    cache_path: &Path,
    store: &dyn SecretStore,
    listener: TcpListener,
    redirect_uri: &str,
    limits: Limits,
    show_url: impl FnOnce(&url::Url),
    resolver: &dyn Resolver,
    connector: &dyn Connector,
    diag: &mut dyn std::io::Write,
    fresh: bool,
) -> Result<LoginOutcome, String> {
    // Issuer, cache path, then the store probe, before discovery or the browser.
    let mut pins = preflight::run(&[&config.issuer], resolver, connector, diag)?;
    cache::check_cache_path(cache_path)?;
    let can_store = store.can_persist_refresh();
    let client = oidc::http_client_pinned(&pins)?;
    let endpoints = oidc::fetch_discovery(&client, &config.issuer)?;
    pins.extend(preflight_discovered(
        &config.issuer,
        &endpoints,
        resolver,
        connector,
        diag,
    )?);
    let client = oidc::http_client_pinned(&pins)?;

    let issuer: url::Url = config
        .issuer
        .parse()
        .map_err(|e| format!("issuer is not a URL: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let (mut server, verifier, nonce) = if fresh {
        start_fresh_login(
            listener,
            &endpoints,
            config,
            redirect_uri,
            can_store,
            &issuer,
            limits,
        )?
    } else {
        let verifier = pkce::generate_verifier()?;
        let state = pkce::generate_state()?;
        let nonce = pkce::generate_state()?;
        let url = oidc::authorize_url_with_nonce(
            &endpoints,
            &config.client_id,
            redirect_uri,
            &config.scope,
            &state,
            &verifier,
            can_store,
            &nonce,
        );
        // The authorize URL (state, challenge, nonce) is only the redirect target.
        // Callers show or open the loopback /start URL, never this one.
        let server = LoginServer::start_with_limits(listener, &url, &issuer, &state, limits)
            .map_err(|e| e.to_string())?;
        (server, verifier, nonce)
    };
    let start: url::Url = format!("http://{addr}{START_PATH}?csrf={}", server.launch_csrf())
        .parse()
        .map_err(|_| "bad start URL".to_string())?;
    show_url(&start);

    let code = server.wait().map_err(|e| e.to_string())?;
    let tokens = oidc::exchange_code_with_nonce(
        &client,
        &endpoints.token_endpoint,
        &code,
        &verifier,
        &config.client_id,
        redirect_uri,
        now_unix(),
        &nonce,
    )?;
    let refresh_saved = if let Some(rt) = tokens.refresh_token {
        let stored = can_store && store.set(&rt).is_ok();
        if !stored {
            drop(rt);
            return Err(REFRESH_TOKEN_MAY_BE_LIVE.to_string());
        }
        true
    } else {
        // A refresh token from an earlier login belongs to another session.
        let _ = store.delete();
        false
    };
    cache::write_cache(cache_path, &tokens.cached)
        .map_err(|e| format!("cannot write {}: {e}", cache_path.display()))?;
    Ok(LoginOutcome {
        expires_at: tokens.cached.expires_at,
        refresh_saved,
    })
}

/// The whole `--login` command as `main` runs it, writing every message to
/// `err` (stderr in `main`). Messages never contain the code, state,
/// verifier, callback query, or any token. Returns true on success.
#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn login_command(
    config: &OidcConfig,
    cache_path: &Path,
    store: &dyn SecretStore,
    listener: TcpListener,
    redirect_uri: &str,
    limits: Limits,
    opener: &dyn BrowserOpener,
    err: &mut dyn std::io::Write,
    resolver: &dyn Resolver,
    connector: &dyn Connector,
) -> bool {
    login_command_with(
        config,
        cache_path,
        store,
        listener,
        redirect_uri,
        limits,
        opener,
        err,
        resolver,
        connector,
        false,
    )
}

/// [`login_command`] with [`run_login_with`]'s `fresh` flag.
#[allow(clippy::too_many_arguments)]
pub fn login_command_with(
    config: &OidcConfig,
    cache_path: &Path,
    store: &dyn SecretStore,
    listener: TcpListener,
    redirect_uri: &str,
    limits: Limits,
    opener: &dyn BrowserOpener,
    err: &mut dyn std::io::Write,
    resolver: &dyn Resolver,
    connector: &dyn Connector,
    fresh: bool,
) -> bool {
    // Preflight writes the mesh warning before the closure writes the
    // browser lines. One `err` cannot be borrowed both ways, so both go
    // through this cell.
    let err = RefCell::new(err);
    // Held until login finishes. Dropped when the only stderr line allowed
    // is the unstored-refresh failure. The fallback link is written
    // immediately, because the person needs it while the wait is still going.
    let progress = RefCell::new(Vec::new());
    let mut diag = SharedWrite { inner: &err };
    let waiting = limits.login_timeout.as_secs();
    let result = run_login_with(
        config,
        cache_path,
        store,
        listener,
        redirect_uri,
        limits,
        |start| {
            // /start, not the authorize URL: state and the PKCE challenge
            // stay out of the opener argv and out of stderr.
            match opener.open(start.as_str()) {
                Ok(()) => {
                    let mut buf = progress.borrow_mut();
                    let _ = writeln!(buf, "Opening your browser to sign in...");
                    let _ = writeln!(buf, "Waiting up to {waiting}s ...");
                }
                Err(_) => {
                    let mut err = err.borrow_mut();
                    let _ = writeln!(
                        err,
                        "Open this link in your browser to sign in:\n\n  {start}\n"
                    );
                    let _ = writeln!(
                        err,
                        "It forwards to the Fields sign-in page. Waiting up to {waiting}s ..."
                    );
                }
            }
        },
        resolver,
        connector,
        &mut diag,
        fresh,
    );
    let buffered = progress.into_inner();
    let mut err = err.borrow_mut();
    match result {
        Ok(outcome) => {
            let _ = err.write_all(&buffered);
            let left = outcome.expires_at.saturating_sub(now_unix());
            let _ = writeln!(
                err,
                "fi-auth: signed in; access token valid for about {}m",
                left / 60
            );
            if !outcome.refresh_saved {
                let _ = writeln!(
                    err,
                    "fi-auth: warning: refresh unavailable (no refresh token issued, or keychain unavailable); run fi-auth --login again when the access token expires"
                );
            }
            true
        }
        Err(e) if e == REFRESH_TOKEN_MAY_BE_LIVE => {
            let _ = writeln!(err, "{e}");
            false
        }
        Err(e) if e.starts_with("fi-auth: ") => {
            let _ = err.write_all(&buffered);
            let _ = writeln!(err, "{e}");
            false
        }
        Err(e) => {
            // Error texts are fixed strings, HTTP statuses, sanitized OAuth
            // error codes and paths; none carries a code, state, verifier or
            // token.
            let _ = err.write_all(&buffered);
            let _ = writeln!(err, "fi-auth: login failed: {e}");
            false
        }
    }
}

struct SharedWrite<'a, 'b> {
    inner: &'a RefCell<&'b mut dyn Write>,
}

impl Write for SharedWrite<'_, '_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.borrow_mut().write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.borrow_mut().flush()
    }
}

fn with_prompt(mut url: url::Url, prompt: &str) -> url::Url {
    url.query_pairs_mut().append_pair("prompt", prompt);
    url
}

#[allow(clippy::too_many_arguments)]
fn start_fresh_login(
    listener: TcpListener,
    endpoints: &oidc::Endpoints,
    config: &OidcConfig,
    redirect_uri: &str,
    can_store: bool,
    issuer: &url::Url,
    limits: Limits,
) -> Result<(LoginServer, String, String), String> {
    let probe_verifier = pkce::generate_verifier()?;
    let probe_state = pkce::generate_state()?;
    let probe_nonce = pkce::generate_state()?;
    let probe_url = with_prompt(
        oidc::authorize_url_with_nonce(
            endpoints,
            &config.client_id,
            redirect_uri,
            &config.scope,
            &probe_state,
            &probe_verifier,
            can_store,
            &probe_nonce,
        ),
        "none",
    );
    let final_verifier = pkce::generate_verifier()?;
    let final_state = pkce::generate_state()?;
    let final_nonce = pkce::generate_state()?;
    let final_plain = oidc::authorize_url_with_nonce(
        endpoints,
        &config.client_id,
        redirect_uri,
        &config.scope,
        &final_state,
        &final_verifier,
        can_store,
        &final_nonce,
    );
    let final_prompt_login = with_prompt(final_plain.clone(), "login");
    let server = LoginServer::start_fresh_with_limits(
        listener,
        &probe_url,
        issuer,
        &probe_state,
        &final_state,
        &final_plain,
        &final_prompt_login,
        limits,
    )
    .map_err(|e: CallbackError| e.to_string())?;
    Ok((server, final_verifier, final_nonce))
}

/// Authorize and token hosts that are not the issuer host.
fn preflight_discovered(
    issuer: &str,
    endpoints: &oidc::Endpoints,
    resolver: &dyn Resolver,
    connector: &dyn Connector,
    diag: &mut dyn std::io::Write,
) -> Result<Vec<preflight::HostPin>, String> {
    let issuer_host = preflight::host_key(issuer)?;
    let mut extra: Vec<(String, String)> = Vec::new();
    for raw in [
        endpoints.authorization_endpoint.as_str(),
        endpoints.token_endpoint.as_str(),
    ] {
        let key = preflight::host_key(raw)?;
        if key != issuer_host && extra.iter().all(|(seen, _)| seen != &key) {
            extra.push((key, raw.to_string()));
        }
    }
    if extra.is_empty() {
        return Ok(Vec::new());
    }
    let refs: Vec<&str> = extra.iter().map(|(_, raw)| raw.as_str()).collect();
    preflight::run(&refs, resolver, connector, diag)
}

#[cfg(test)]
mod tests {
    #[test]
    fn system_opener_uses_the_platform_command_without_spawning() {
        let cmd = super::browser_command("http://127.0.0.1:8765/start");
        let program = cmd.get_program().to_string_lossy().into_owned();
        let args: Vec<String> = cmd
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        #[cfg(target_os = "linux")]
        {
            assert_eq!(program, "xdg-open");
            assert_eq!(args, ["http://127.0.0.1:8765/start"]);
        }
        #[cfg(target_os = "macos")]
        {
            assert_eq!(program, "open");
            assert_eq!(args, ["http://127.0.0.1:8765/start"]);
        }
        #[cfg(target_os = "windows")]
        {
            assert_eq!(program, "cmd");
            assert_eq!(args, ["/c", "start", "", "http://127.0.0.1:8765/start"]);
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            let _ = (program, args);
        }
    }
}
