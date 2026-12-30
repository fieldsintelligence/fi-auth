//! Identity-provider self-service flows opened in the system browser.
//!
//! `fi-auth` never prompts for, reads, or stores a password, and it never
//! talks to a hardware security key. Commands such as `--password` and
//! `--mfa-register` resolve a provider URL, preflight the host, probe the
//! browser session with `prompt=none`, sign in when needed, and then open
//! the self-service page. Authorization codes from that probe are discarded
//! and never exchanged. Later self-service commands can reuse
//! [`open_self_service_flow`].

use crate::callback::{Limits, LoginServer, START_PATH};
use crate::config::{check_url_scheme, OidcConfig};
use crate::login::BrowserOpener;
use crate::preflight::{self, Connector, Resolver};
use crate::{oidc, pkce};
use std::io::Write;
use std::net::TcpListener;
use url::Url;

/// Authentik's default password-change flow path on the issuer origin.
pub const AUTHENTIK_PASSWORD_CHANGE_PATH: &str = "/if/flow/default-password-change/";

/// Authentik's default WebAuthn authenticator setup flow path on the issuer origin.
pub const AUTHENTIK_MFA_REGISTER_PATH: &str = "/if/flow/default-authenticator-webauthn-setup/";

/// Printed after the password-change page is opened or shown.
pub const PASSWORD_CHANGE_GUIDANCE: &str = "fi-auth: if the identity provider revokes active sessions after a password change, run fi-auth --login --fresh to refresh local tokens";

/// Printed after the WebAuthn enrollment page is opened or shown.
pub const MFA_REGISTER_GUIDANCE: &str = "fi-auth: insert and touch your YubiKey when prompted in the browser, then verify 2FA by running fi-auth --login --fresh";

/// Resolve the password-change URL from config, or from an Authentik issuer.
///
/// An explicit `password_change_url` wins. Otherwise an Authentik OIDC issuer
/// (`<origin>/application/o/<slug>/`, with or without the trailing slash)
/// maps to `<origin>/if/flow/default-password-change/`. Any other issuer
/// needs `FIELDS_PASSWORD_CHANGE_URL` or `password_change_url` in
/// `config.json`.
pub fn resolve_password_change_url(cfg: &OidcConfig) -> Result<Url, String> {
    if let Some(raw) = cfg.password_change_url.as_deref() {
        return parse_checked_url(raw, "password_change_url");
    }
    derive_authentik_flow_url(&cfg.issuer, AUTHENTIK_PASSWORD_CHANGE_PATH).ok_or_else(|| {
        format!(
            "cannot derive a password-change URL from issuer {}; set FIELDS_PASSWORD_CHANGE_URL or password_change_url in config.json",
            cfg.issuer
        )
    })
}

/// Resolve the WebAuthn enrollment URL from config, or from an Authentik issuer.
///
/// An explicit `mfa_register_url` wins. Otherwise an Authentik OIDC issuer
/// (`<origin>/application/o/<slug>/`, with or without the trailing slash)
/// maps to `<origin>/if/flow/default-authenticator-webauthn-setup/`. Any
/// other issuer needs `FIELDS_MFA_REGISTER_URL` or `mfa_register_url` in
/// `config.json`.
pub fn resolve_mfa_register_url(cfg: &OidcConfig) -> Result<Url, String> {
    if let Some(raw) = cfg.mfa_register_url.as_deref() {
        return parse_checked_url(raw, "mfa_register_url");
    }
    derive_authentik_flow_url(&cfg.issuer, AUTHENTIK_MFA_REGISTER_PATH).ok_or_else(|| {
        format!(
            "cannot derive a WebAuthn enrollment URL from issuer {}; set FIELDS_MFA_REGISTER_URL or mfa_register_url in config.json",
            cfg.issuer
        )
    })
}

fn parse_checked_url(raw: &str, what: &str) -> Result<Url, String> {
    let url: Url = raw
        .parse()
        .map_err(|e| format!("{what} is not a URL: {e}"))?;
    check_url_scheme(&url)?;
    Ok(url)
}

fn derive_authentik_flow_url(issuer: &str, path: &str) -> Option<Url> {
    let mut url: Url = issuer.parse().ok()?;
    if !is_authentik_issuer_path(url.path()) {
        return None;
    }
    url.set_path(path);
    url.set_query(None);
    url.set_fragment(None);
    check_url_scheme(&url).ok()?;
    Some(url)
}

/// `/application/o/<slug>` or `/application/o/<slug>/`, with a single slug.
fn is_authentik_issuer_path(path: &str) -> bool {
    let path = path.strip_suffix('/').unwrap_or(path);
    let Some(slug) = path.strip_prefix("/application/o/") else {
        return false;
    };
    !slug.is_empty() && !slug.contains('/')
}

/// Preflight `url`, open it in the browser, and write fallback or guidance
/// to `err`. Does not write to stdout.
///
/// `flow` is a short verb phrase such as `change your password`. `after` is
/// optional post-flow guidance printed on both opener success and failure.
pub fn open_self_service_flow(
    url: &Url,
    flow: &str,
    after: &str,
    opener: &dyn BrowserOpener,
    resolver: &dyn Resolver,
    connector: &dyn Connector,
    err: &mut dyn Write,
) -> Result<(), String> {
    let _pins = preflight::run(&[url.as_str()], resolver, connector, err)?;
    match opener.open(url.as_str()) {
        Ok(()) => {
            let _ = writeln!(err, "fi-auth: opening your browser to {flow}");
            let _ = writeln!(err, "fi-auth: {url}");
        }
        Err(_) => {
            let _ = writeln!(
                err,
                "fi-auth: open this link in your browser to {flow}:\n\n  {url}\n"
            );
        }
    }
    if !after.is_empty() {
        let _ = writeln!(err, "{after}");
    }
    Ok(())
}

/// The whole `--password` command as `main` runs it. Messages go to `err`.
/// Returns true on success. Stdout is unused.
#[allow(clippy::too_many_arguments)]
pub fn password_command(
    cfg: &OidcConfig,
    listener: TcpListener,
    redirect_uri: &str,
    limits: Limits,
    opener: &dyn BrowserOpener,
    resolver: &dyn Resolver,
    connector: &dyn Connector,
    err: &mut dyn Write,
) -> bool {
    let url = match resolve_password_change_url(cfg) {
        Ok(url) => url,
        Err(e) => {
            let _ = writeln!(err, "fi-auth: password failed: {e}");
            return false;
        }
    };
    match open_login_first_flow(
        cfg,
        &url,
        "change your password",
        PASSWORD_CHANGE_GUIDANCE,
        listener,
        redirect_uri,
        limits,
        opener,
        resolver,
        connector,
        err,
    ) {
        Ok(()) => true,
        Err(e) if e.starts_with("fi-auth: ") => {
            let _ = writeln!(err, "{e}");
            false
        }
        Err(e) => {
            let _ = writeln!(err, "fi-auth: password failed: {e}");
            false
        }
    }
}

/// The whole `--mfa-register` command as `main` runs it. Messages go to
/// `err`. Returns true on success. Stdout is unused.
#[allow(clippy::too_many_arguments)]
pub fn mfa_register_command(
    cfg: &OidcConfig,
    listener: TcpListener,
    redirect_uri: &str,
    limits: Limits,
    opener: &dyn BrowserOpener,
    resolver: &dyn Resolver,
    connector: &dyn Connector,
    err: &mut dyn Write,
) -> bool {
    let url = match resolve_mfa_register_url(cfg) {
        Ok(url) => url,
        Err(e) => {
            let _ = writeln!(err, "fi-auth: mfa-register failed: {e}");
            return false;
        }
    };
    match open_login_first_flow(
        cfg,
        &url,
        "register your YubiKey",
        MFA_REGISTER_GUIDANCE,
        listener,
        redirect_uri,
        limits,
        opener,
        resolver,
        connector,
        err,
    ) {
        Ok(()) => true,
        Err(e) if e.starts_with("fi-auth: ") => {
            let _ = writeln!(err, "{e}");
            false
        }
        Err(e) => {
            let _ = writeln!(err, "fi-auth: mfa-register failed: {e}");
            false
        }
    }
}

/// Preflight the target, probe the browser session, sign in when the probe
/// reports `login_required`, then redirect the same tab to `url`.
/// Authorization codes are discarded and never sent to the token endpoint.
#[allow(clippy::too_many_arguments)]
fn open_login_first_flow(
    cfg: &OidcConfig,
    url: &Url,
    flow: &str,
    after: &str,
    listener: TcpListener,
    redirect_uri: &str,
    limits: Limits,
    opener: &dyn BrowserOpener,
    resolver: &dyn Resolver,
    connector: &dyn Connector,
    err: &mut dyn Write,
) -> Result<(), String> {
    let pins = preflight::run(
        &[cfg.issuer.as_str(), url.as_str()],
        resolver,
        connector,
        err,
    )?;
    let client = oidc::http_client_pinned(&pins)?;
    let endpoints = oidc::fetch_discovery(&client, &cfg.issuer)?;
    let _authorize_pins = preflight_authorize(&cfg.issuer, &endpoints, resolver, connector, err)?;

    let issuer: Url = cfg
        .issuer
        .parse()
        .map_err(|e| format!("issuer is not a URL: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;

    let probe_verifier = pkce::generate_verifier()?;
    let probe_state = pkce::generate_state()?;
    let probe_nonce = pkce::generate_state()?;
    let mut probe_url = oidc::authorize_url_with_nonce(
        &endpoints,
        &cfg.client_id,
        redirect_uri,
        &cfg.scope,
        &probe_state,
        &probe_verifier,
        false,
        &probe_nonce,
    );
    probe_url.query_pairs_mut().append_pair("prompt", "none");

    let login_verifier = pkce::generate_verifier()?;
    let login_state = pkce::generate_state()?;
    let login_nonce = pkce::generate_state()?;
    let login_url = oidc::authorize_url_with_nonce(
        &endpoints,
        &cfg.client_id,
        redirect_uri,
        &cfg.scope,
        &login_state,
        &login_verifier,
        false,
        &login_nonce,
    );

    let mut server = LoginServer::start_self_service_with_limits(
        listener,
        &probe_url,
        &issuer,
        &probe_state,
        &login_state,
        &login_url,
        url,
        limits,
    )
    .map_err(|e| e.to_string())?;
    let start: Url = format!("http://{addr}{START_PATH}?csrf={}", server.launch_csrf())
        .parse()
        .map_err(|_| "bad start URL".to_string())?;
    match opener.open(start.as_str()) {
        Ok(()) => {
            let _ = writeln!(err, "fi-auth: opening your browser to {flow}");
        }
        Err(_) => {
            let _ = writeln!(
                err,
                "fi-auth: open this link in your browser to {flow}:\n\n  {start}\n"
            );
        }
    }
    server.wait().map_err(|e| e.to_string())?;
    if !after.is_empty() {
        let _ = writeln!(err, "{after}");
    }
    Ok(())
}

fn preflight_authorize(
    issuer: &str,
    endpoints: &oidc::Endpoints,
    resolver: &dyn Resolver,
    connector: &dyn Connector,
    diag: &mut dyn Write,
) -> Result<Vec<preflight::HostPin>, String> {
    let issuer_host = preflight::host_key(issuer)?;
    let authorize_host = preflight::host_key(endpoints.authorization_endpoint.as_str())?;
    if authorize_host == issuer_host {
        return Ok(Vec::new());
    }
    preflight::run(
        &[endpoints.authorization_endpoint.as_str()],
        resolver,
        connector,
        diag,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::callback::Limits;
    use crate::config::OidcConfig;
    use std::net::{IpAddr, SocketAddr, TcpListener};
    use std::sync::Mutex;
    use std::time::Duration;

    fn dummy_listener() -> (TcpListener, String) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let redirect = format!("http://{}/callback", listener.local_addr().unwrap());
        (listener, redirect)
    }

    fn short_limits() -> Limits {
        Limits {
            login_timeout: Duration::from_millis(200),
            ..Limits::production()
        }
    }

    fn cfg(issuer: &str, password_change_url: Option<&str>) -> OidcConfig {
        OidcConfig {
            issuer: issuer.into(),
            client_id: "fi-auth".into(),
            scope: "openid".into(),
            password_change_url: password_change_url.map(str::to_string),
            mfa_register_url: None,
        }
    }

    fn mfa_cfg(issuer: &str, mfa_register_url: Option<&str>) -> OidcConfig {
        OidcConfig {
            issuer: issuer.into(),
            client_id: "fi-auth".into(),
            scope: "openid".into(),
            password_change_url: None,
            mfa_register_url: mfa_register_url.map(str::to_string),
        }
    }

    struct Rec {
        urls: Mutex<Vec<String>>,
    }

    impl Rec {
        fn ok() -> Self {
            Self {
                urls: Mutex::new(Vec::new()),
            }
        }

        fn urls(&self) -> Vec<String> {
            self.urls.lock().unwrap().clone()
        }
    }

    impl BrowserOpener for Rec {
        fn open(&self, url: &str) -> Result<(), String> {
            self.urls.lock().unwrap().push(url.to_string());
            Ok(())
        }
    }

    struct PublicResolver;

    impl Resolver for PublicResolver {
        fn resolve(&self, _host: &str) -> Result<Vec<IpAddr>, String> {
            Ok(vec!["209.97.151.153".parse().unwrap()])
        }
    }

    struct PrivateResolver;

    impl Resolver for PrivateResolver {
        fn resolve(&self, _host: &str) -> Result<Vec<IpAddr>, String> {
            Ok(vec!["192.168.1.1".parse().unwrap()])
        }
    }

    struct NoConnector;

    impl Connector for NoConnector {
        fn connect(&self, addr: SocketAddr, _: Duration) -> bool {
            panic!("preflight probed {addr}");
        }
    }

    #[test]
    fn authentik_issuer_with_trailing_slash() {
        let url = resolve_password_change_url(&cfg(
            "https://ai.fieldsintelligence.com/application/o/fi-auth/",
            None,
        ))
        .unwrap();
        assert_eq!(
            url.as_str(),
            "https://ai.fieldsintelligence.com/if/flow/default-password-change/"
        );
    }

    #[test]
    fn authentik_issuer_without_trailing_slash() {
        let url =
            resolve_password_change_url(&cfg("https://idp.example/application/o/fi-auth", None))
                .unwrap();
        assert_eq!(
            url.as_str(),
            "https://idp.example/if/flow/default-password-change/"
        );
    }

    #[test]
    fn authentik_issuer_keeps_custom_port() {
        let url = resolve_password_change_url(&cfg(
            "https://idp.example:8443/application/o/fi-auth/",
            None,
        ))
        .unwrap();
        assert_eq!(
            url.as_str(),
            "https://idp.example:8443/if/flow/default-password-change/"
        );
    }

    #[test]
    fn non_authentik_issuer_asks_for_override() {
        let err = resolve_password_change_url(&cfg(
            "https://login.microsoftonline.com/tenant/v2.0",
            None,
        ))
        .unwrap_err();
        assert!(err.contains("FIELDS_PASSWORD_CHANGE_URL"), "{err}");
        assert!(err.contains("password_change_url"), "{err}");
    }

    #[test]
    fn explicit_override_beats_authentik_issuer() {
        let url = resolve_password_change_url(&cfg(
            "https://idp.example/application/o/fi-auth/",
            Some("https://idp.example/custom/password"),
        ))
        .unwrap();
        assert_eq!(url.as_str(), "https://idp.example/custom/password");
    }

    #[test]
    fn loopback_http_override_is_allowed() {
        let url = resolve_password_change_url(&cfg(
            "https://login.microsoftonline.com/tenant/v2.0",
            Some("http://127.0.0.1:9/password"),
        ))
        .unwrap();
        assert_eq!(url.as_str(), "http://127.0.0.1:9/password");
    }

    #[test]
    fn preflight_failure_does_not_open_the_browser() {
        let opener = Rec::ok();
        let mut err = Vec::new();
        let (listener, redirect) = dummy_listener();
        let ok = password_command(
            &cfg("https://idp.example/application/o/fi-auth/", None),
            listener,
            &redirect,
            short_limits(),
            &opener,
            &PrivateResolver,
            &NoConnector,
            &mut err,
        );
        let stderr = String::from_utf8(err).unwrap();
        assert!(!ok, "{stderr}");
        assert!(opener.urls().is_empty(), "{:?}", opener.urls());
        assert!(stderr.contains("private or mesh"), "{stderr}");
        assert!(!stderr.contains("login --fresh"), "{stderr}");
    }

    #[test]
    fn password_discovery_failure_does_not_open_the_browser() {
        let opener = Rec::ok();
        let mut err = Vec::new();
        let (listener, redirect) = dummy_listener();
        let ok = password_command(
            &cfg("https://idp.example/application/o/fi-auth/", None),
            listener,
            &redirect,
            short_limits(),
            &opener,
            &PublicResolver,
            &NoConnector,
            &mut err,
        );
        let stderr = String::from_utf8(err).unwrap();
        assert!(!ok, "{stderr}");
        assert!(opener.urls().is_empty(), "{:?}", opener.urls());
        assert!(stderr.contains("password failed"), "{stderr}");
    }

    #[test]
    fn mfa_authentik_issuer_with_trailing_slash() {
        let url = resolve_mfa_register_url(&mfa_cfg(
            "https://ai.fieldsintelligence.com/application/o/fi-auth/",
            None,
        ))
        .unwrap();
        assert_eq!(
            url.as_str(),
            "https://ai.fieldsintelligence.com/if/flow/default-authenticator-webauthn-setup/"
        );
    }

    #[test]
    fn mfa_authentik_issuer_without_trailing_slash() {
        let url =
            resolve_mfa_register_url(&mfa_cfg("https://idp.example/application/o/fi-auth", None))
                .unwrap();
        assert_eq!(
            url.as_str(),
            "https://idp.example/if/flow/default-authenticator-webauthn-setup/"
        );
    }

    #[test]
    fn mfa_authentik_issuer_keeps_custom_port() {
        let url = resolve_mfa_register_url(&mfa_cfg(
            "https://idp.example:8443/application/o/fi-auth/",
            None,
        ))
        .unwrap();
        assert_eq!(
            url.as_str(),
            "https://idp.example:8443/if/flow/default-authenticator-webauthn-setup/"
        );
    }

    #[test]
    fn mfa_non_authentik_issuer_asks_for_override() {
        let err = resolve_mfa_register_url(&mfa_cfg(
            "https://login.microsoftonline.com/tenant/v2.0",
            None,
        ))
        .unwrap_err();
        assert!(err.contains("FIELDS_MFA_REGISTER_URL"), "{err}");
        assert!(err.contains("mfa_register_url"), "{err}");
    }

    #[test]
    fn mfa_explicit_override_beats_authentik_issuer() {
        let url = resolve_mfa_register_url(&mfa_cfg(
            "https://idp.example/application/o/fi-auth/",
            Some("https://idp.example/custom/webauthn"),
        ))
        .unwrap();
        assert_eq!(url.as_str(), "https://idp.example/custom/webauthn");
    }

    #[test]
    fn mfa_loopback_http_override_is_allowed() {
        let url = resolve_mfa_register_url(&mfa_cfg(
            "https://login.microsoftonline.com/tenant/v2.0",
            Some("http://127.0.0.1:9/mfa"),
        ))
        .unwrap();
        assert_eq!(url.as_str(), "http://127.0.0.1:9/mfa");
    }

    #[test]
    fn mfa_preflight_failure_does_not_open_the_browser() {
        let opener = Rec::ok();
        let mut err = Vec::new();
        let (listener, redirect) = dummy_listener();
        let ok = mfa_register_command(
            &mfa_cfg("https://idp.example/application/o/fi-auth/", None),
            listener,
            &redirect,
            short_limits(),
            &opener,
            &PrivateResolver,
            &NoConnector,
            &mut err,
        );
        let stderr = String::from_utf8(err).unwrap();
        assert!(!ok, "{stderr}");
        assert!(opener.urls().is_empty(), "{:?}", opener.urls());
        assert!(stderr.contains("private or mesh"), "{stderr}");
        assert!(!stderr.contains("login --fresh"), "{stderr}");
    }

    #[test]
    fn mfa_discovery_failure_does_not_open_the_browser() {
        let opener = Rec::ok();
        let mut err = Vec::new();
        let (listener, redirect) = dummy_listener();
        let ok = mfa_register_command(
            &mfa_cfg("https://idp.example/application/o/fi-auth/", None),
            listener,
            &redirect,
            short_limits(),
            &opener,
            &PublicResolver,
            &NoConnector,
            &mut err,
        );
        let stderr = String::from_utf8(err).unwrap();
        assert!(!ok, "{stderr}");
        assert!(opener.urls().is_empty(), "{:?}", opener.urls());
        assert!(stderr.contains("mfa-register failed"), "{stderr}");
    }
}
