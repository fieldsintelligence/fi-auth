//! `fi-auth --mfa-register` URL resolution, login-first browser launch, and CLI dispatch.
//!
//! Fakes only: no real browser, DNS, or identity provider.

mod common;

use common::{browse_self_service, discovery_doc, MockServer, SelfServiceRun};
use fi_auth::account::{
    mfa_register_command, open_self_service_flow, resolve_mfa_register_url, MFA_REGISTER_GUIDANCE,
};
use fi_auth::callback::Limits;
use fi_auth::config::OidcConfig;
use fi_auth::login::BrowserOpener;
use fi_auth::preflight::{Connector, Resolver};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::process::Command;
use std::sync::Mutex;
use std::thread::JoinHandle;
use std::time::Duration;

fn cfg(issuer: &str, mfa_register_url: Option<&str>) -> OidcConfig {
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
fn resolve_authentik_with_and_without_slash_and_port() {
    let with_slash =
        resolve_mfa_register_url(&cfg("https://idp.example/application/o/fi-auth/", None)).unwrap();
    assert_eq!(
        with_slash.as_str(),
        "https://idp.example/if/flow/default-authenticator-webauthn-setup/"
    );
    let without =
        resolve_mfa_register_url(&cfg("https://idp.example/application/o/fi-auth", None)).unwrap();
    assert_eq!(without.as_str(), with_slash.as_str());
    let port = resolve_mfa_register_url(&cfg(
        "https://idp.example:8443/application/o/fi-auth/",
        None,
    ))
    .unwrap();
    assert_eq!(
        port.as_str(),
        "https://idp.example:8443/if/flow/default-authenticator-webauthn-setup/"
    );
}

#[test]
fn resolve_non_authentik_requires_override() {
    let err = resolve_mfa_register_url(&cfg("https://login.microsoftonline.com/tenant/v2.0", None))
        .unwrap_err();
    assert!(err.contains("FIELDS_MFA_REGISTER_URL"), "{err}");
    assert!(err.contains("mfa_register_url"), "{err}");
}

#[test]
fn resolve_override_wins() {
    let url = resolve_mfa_register_url(&cfg(
        "https://idp.example/application/o/fi-auth/",
        Some("https://accounts.example/webauthn"),
    ))
    .unwrap();
    assert_eq!(url.as_str(), "https://accounts.example/webauthn");
}

#[test]
fn flow_preflight_failure_skips_browser() {
    let opener = Rec::ok();
    let mut err = Vec::new();
    let url = "https://idp.example/if/flow/default-authenticator-webauthn-setup/"
        .parse()
        .unwrap();
    let result = open_self_service_flow(
        &url,
        "register your YubiKey",
        MFA_REGISTER_GUIDANCE,
        &opener,
        &PrivateResolver,
        &NoConnector,
        &mut err,
    );
    assert!(result.is_err());
    assert!(opener.urls().is_empty());
}

fn login_limits() -> Limits {
    Limits {
        login_timeout: Duration::from_secs(20),
        ..Limits::production()
    }
}

fn callback_listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let redirect = format!("http://{}/callback", listener.local_addr().unwrap());
    (listener, redirect)
}

fn idp() -> MockServer {
    MockServer::start_idle(|method, target, base| {
        if method == "GET" && target.ends_with("/.well-known/openid-configuration") {
            (
                200,
                "application/json",
                discovery_doc(
                    &format!("{base}/application/o/fields/"),
                    base,
                    Some(&["S256"]),
                ),
            )
        } else {
            (500, "text/plain", "unexpected request".into())
        }
    })
}

fn mfa_cfg(server: &MockServer) -> OidcConfig {
    cfg(&format!("{}/application/o/fields/", server.base), None)
}

fn target_url(server: &MockServer) -> String {
    format!(
        "{}/if/flow/default-authenticator-webauthn-setup/",
        server.base
    )
}

struct DrivingOpener {
    urls: Mutex<Vec<String>>,
    fail: bool,
    probe: fn(&str) -> String,
    login: fn(&str) -> String,
    browser: Mutex<Option<JoinHandle<SelfServiceRun>>>,
}

impl DrivingOpener {
    fn new(fail: bool, probe: fn(&str) -> String, login: fn(&str) -> String) -> Self {
        Self {
            urls: Mutex::new(Vec::new()),
            fail,
            probe,
            login,
            browser: Mutex::new(None),
        }
    }
}

impl BrowserOpener for DrivingOpener {
    fn open(&self, url: &str) -> Result<(), String> {
        self.urls.lock().unwrap().push(url.to_string());
        let start: url::Url = url.parse().map_err(|_| "bad url".to_string())?;
        *self.browser.lock().unwrap() = Some(browse_self_service(start, self.probe, self.login));
        if self.fail {
            Err("browser unavailable".into())
        } else {
            Ok(())
        }
    }
}

fn signed_in_probe(state: &str) -> String {
    format!("code=probe-code-must-not-exchange&state={state}")
}

fn login_required_probe(state: &str) -> String {
    format!("error=login_required&state={state}")
}

fn login_code(state: &str) -> String {
    format!("code=login-code-must-not-exchange&state={state}")
}

fn unused_login(_state: &str) -> String {
    "code=unused&state=unused".into()
}

fn prompt_values(url: &url::Url) -> Vec<String> {
    url.query_pairs()
        .filter(|(key, _)| key == "prompt")
        .map(|(_, value)| value.into_owned())
        .collect()
}

fn token_posts(requests: &[common::Recorded]) -> usize {
    requests
        .iter()
        .filter(|r| r.method == "POST" && r.target.contains("/token"))
        .count()
}

fn run_mfa(opener: &DrivingOpener, limits: Limits) -> (bool, String, MockServer, SelfServiceRun) {
    let server = idp();
    let (listener, redirect) = callback_listener();
    let mut err = Vec::new();
    let ok = mfa_register_command(
        &mfa_cfg(&server),
        listener,
        &redirect,
        limits,
        opener,
        &common::PublicResolver,
        &common::NoConnector,
        &mut err,
    );
    let seen = opener
        .browser
        .lock()
        .unwrap()
        .take()
        .expect("browser started")
        .join()
        .unwrap();
    (ok, String::from_utf8(err).unwrap(), server, seen)
}

#[test]
fn mfa_register_success_writes_guidance_only_to_stderr() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let opener = DrivingOpener::new(false, signed_in_probe, unused_login);
    let (ok, stderr, server, seen) = run_mfa(&opener, login_limits());
    assert!(ok, "{stderr}");
    assert_eq!(opener.urls.lock().unwrap().len(), 1);
    assert!(stderr.contains("touch your YubiKey"), "{stderr}");
    assert!(stderr.contains("fi-auth --login --fresh"), "{stderr}");
    assert!(
        stderr.contains("opening your browser to register your YubiKey"),
        "{stderr}"
    );
    assert_eq!(
        seen.target_location.as_deref(),
        Some(target_url(&server).as_str())
    );
    let requests = server.finish();
    assert_eq!(token_posts(&requests), 0, "{requests:?}");
}

#[test]
fn mfa_register_opener_failure_prints_fallback_url() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let opener = DrivingOpener::new(true, signed_in_probe, unused_login);
    let (ok, stderr, server, seen) = run_mfa(&opener, login_limits());
    assert!(ok, "{stderr}");
    let opened = opener.urls.lock().unwrap()[0].clone();
    assert!(opened.contains("/start?csrf="), "{opened}");
    assert!(
        stderr.contains("open this link in your browser to register your YubiKey"),
        "{stderr}"
    );
    assert!(stderr.contains(&opened), "{stderr}");
    assert!(stderr.contains("touch your YubiKey"), "{stderr}");
    assert_eq!(
        seen.target_location.as_deref(),
        Some(target_url(&server).as_str())
    );
    let requests = server.finish();
    assert_eq!(token_posts(&requests), 0, "{requests:?}");
}

#[test]
fn mfa_register_preflight_failure_exits_nonzero_without_browser() {
    let opener = Rec::ok();
    let mut err = Vec::new();
    let (listener, redirect) = callback_listener();
    let ok = mfa_register_command(
        &cfg("https://idp.example/application/o/fi-auth/", None),
        listener,
        &redirect,
        login_limits(),
        &opener,
        &PrivateResolver,
        &NoConnector,
        &mut err,
    );
    let stderr = String::from_utf8(err).unwrap();
    assert!(!ok, "{stderr}");
    assert!(opener.urls().is_empty());
    assert!(stderr.contains("private or mesh"), "{stderr}");
}

#[test]
fn mfa_signed_in_probe_redirects_to_webauthn_setup_without_token_exchange() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let opener = DrivingOpener::new(false, signed_in_probe, unused_login);
    let (ok, stderr, server, seen) = run_mfa(&opener, login_limits());
    assert!(ok, "{stderr}");
    assert_eq!(
        prompt_values(&seen.probe_authorize),
        vec!["none".to_string()]
    );
    assert!(
        seen.probe_callback_response.starts_with("HTTP/1.1 302"),
        "{}",
        seen.probe_callback_response
    );
    assert!(seen.login_authorize.is_none());
    assert_eq!(
        seen.target_location.as_deref(),
        Some(target_url(&server).as_str())
    );
    let requests = server.finish();
    assert_eq!(token_posts(&requests), 0, "{requests:?}");
    for req in &requests {
        assert!(
            !req.body.contains("probe-code-must-not-exchange"),
            "probe code was sent to the identity provider: {}",
            req.body
        );
    }
}

#[test]
fn mfa_logged_out_probe_signs_in_then_redirects_without_token_exchange() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let opener = DrivingOpener::new(false, login_required_probe, login_code);
    let (ok, stderr, server, seen) = run_mfa(&opener, login_limits());
    assert!(ok, "{stderr}");
    assert_eq!(
        prompt_values(&seen.probe_authorize),
        vec!["none".to_string()]
    );
    assert!(
        seen.probe_callback_response.starts_with("HTTP/1.1 302"),
        "{}",
        seen.probe_callback_response
    );
    let login = seen.login_authorize.expect("plain authorize URL");
    assert!(
        prompt_values(&login).is_empty(),
        "login hop must omit prompt: {login}"
    );
    assert!(!login.as_str().contains("prompt=login"));
    assert!(!login.as_str().contains("prompt=none"));
    assert!(!login.as_str().contains("max_age=0"));
    assert_ne!(
        login
            .query_pairs()
            .find(|(k, _)| k == "state")
            .map(|(_, v)| v.into_owned()),
        seen.probe_authorize
            .query_pairs()
            .find(|(k, _)| k == "state")
            .map(|(_, v)| v.into_owned())
    );
    assert!(
        seen.login_callback_response
            .as_deref()
            .unwrap()
            .starts_with("HTTP/1.1 302"),
        "{:?}",
        seen.login_callback_response
    );
    assert_eq!(
        seen.target_location.as_deref(),
        Some(target_url(&server).as_str())
    );
    let requests = server.finish();
    assert_eq!(token_posts(&requests), 0, "{requests:?}");
    for req in &requests {
        assert!(
            !req.body.contains("login-code-must-not-exchange"),
            "login code was sent to the identity provider: {}",
            req.body
        );
    }
}

fn forged_probe(_state: &str) -> String {
    "code=c&state=forged".into()
}

fn forged_login(_state: &str) -> String {
    "code=c&state=forged".into()
}

#[test]
fn mfa_invalid_probe_state_is_rejected() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let opener = DrivingOpener::new(false, forged_probe, unused_login);
    let (ok, stderr, server, seen) = run_mfa(&opener, common::fast_login_limits());
    assert!(!ok, "{stderr}");
    assert!(
        seen.probe_callback_response.starts_with("HTTP/1.1 400"),
        "{}",
        seen.probe_callback_response
    );
    assert!(
        !seen.probe_callback_response.contains("/if/flow/"),
        "{}",
        seen.probe_callback_response
    );
    assert!(seen.target_location.is_none());
    let requests = server.finish();
    assert_eq!(token_posts(&requests), 0, "{requests:?}");
}

#[test]
fn mfa_invalid_login_state_is_rejected() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let opener = DrivingOpener::new(false, login_required_probe, forged_login);
    let (ok, stderr, server, seen) = run_mfa(&opener, common::fast_login_limits());
    assert!(!ok, "{stderr}");
    let login_callback = seen
        .login_callback_response
        .as_deref()
        .expect("post-login callback");
    assert!(
        login_callback.starts_with("HTTP/1.1 400"),
        "{login_callback}"
    );
    assert!(!login_callback.contains("/if/flow/"), "{login_callback}");
    assert!(seen.target_location.is_none());
    let requests = server.finish();
    assert_eq!(token_posts(&requests), 0, "{requests:?}");
}

#[test]
fn bin_mfa_subcommand_is_rejected() {
    for args in [vec!["mfa"], vec!["mfa", "register"], vec!["mfa", "list"]] {
        let out = Command::new(env!("CARGO_BIN_EXE_fi-auth"))
            .args(&args)
            .env_clear()
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(err.contains("usage: fi-auth"), "{args:?}: {err}");
    }
}

#[test]
fn bin_mfa_register_extra_args_exit_2() {
    let out = Command::new(env!("CARGO_BIN_EXE_fi-auth"))
        .args(["--mfa-register", "--bogus"])
        .env_clear()
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("usage: fi-auth"), "{err}");
}

#[test]
fn bin_help_documents_mfa_register() {
    let out = Command::new(env!("CARGO_BIN_EXE_fi-auth"))
        .arg("--help")
        .env_clear()
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(out.stdout.is_empty());
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("--mfa-register"), "{err}");
    assert!(err.contains("YubiKey"), "{err}");
    assert!(err.contains("--login --fresh"), "{err}");
}

#[test]
fn bin_mfa_register_non_authentik_without_override_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fi-auth"));
    cmd.arg("--mfa-register")
        .env_clear()
        .env("HOME", dir.path())
        .env(
            "FIELDS_OIDC_ISSUER",
            "https://login.microsoftonline.com/tenant/v2.0",
        )
        .env("FIELDS_OIDC_CLIENT_ID", "fi-auth-test");
    #[cfg(windows)]
    if let Ok(system_root) = std::env::var("SystemRoot") {
        cmd.env("SystemRoot", system_root);
    }
    let out = cmd.output().unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("FIELDS_MFA_REGISTER_URL"), "{err}");
    assert!(err.contains("mfa_register_url"), "{err}");
}
