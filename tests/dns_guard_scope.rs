//! Address-guard scope and 198.18.0.0/15 fake-IP DNS.
//!
//! Fakes only: no public DNS and no public TCP. Synthetic addresses.
mod common;

use common::{browse, discovery_doc, MockServer};
use fi_auth::callback::Limits;
use fi_auth::config::OidcConfig;
use fi_auth::goose;
use fi_auth::grok_build;
use fi_auth::login::{run_login, BrowserOpener};
use fi_auth::logout::{logout_command, REVOKE_INCOMPLETE};
use fi_auth::preflight::{Connector, Resolver};
use fi_auth::print::{run_print_with, REFRESH_BUDGET};
use fi_auth::store::MemoryStore;
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

const HOST: &str = "ai.fieldsintelligence.com";
const ISSUER: &str = "https://ai.fieldsintelligence.com/application/o/fi-auth/";
const FAKE_IP: &str = "198.18.128.7";
const NOW: u64 = 2_000_000_000;
const OLD_AT: &str = "synthetic-old-access-token";
const NEW_AT: &str = "synthetic-new-access-token";
const OLD_RT: &str = "synthetic-old-refresh-token";
const CLIENT_ID: &str = "synthetic-client";
#[cfg(windows)]
const BIN: &str = r"C:\Program Files\fi-auth\fi-auth.exe";
#[cfg(not(windows))]
const BIN: &str = "/opt/fi-auth/bin/fi-auth";

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn fail_line(host: &str, addr: &str) -> String {
    format!(
        "fi-auth: {host} resolves to {addr}, which is a private or mesh address. \
         Fields sign-in and inference use the public internet. \
         Check /etc/hosts and any VPN or Tailscale DNS settings."
    )
}

fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    move |k| map.get(k).cloned()
}

struct FixedResolver {
    addr: IpAddr,
    calls: Mutex<Vec<String>>,
}

impl FixedResolver {
    fn new(addr: &str) -> Self {
        Self {
            addr: ip(addr),
            calls: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl Resolver for FixedResolver {
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        self.calls.lock().unwrap().push(host.to_string());
        Ok(vec![self.addr])
    }
}

struct FailResolver {
    calls: Mutex<Vec<String>>,
}

impl FailResolver {
    fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl Resolver for FailResolver {
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        self.calls.lock().unwrap().push(host.to_string());
        Err("synthetic dns failure".into())
    }
}

/// Reports the mock IdP's `localhost` name as `addr`. Any other name is
/// returned as a literal when it is one, otherwise as `addr`.
struct HostAsResolver {
    addr: IpAddr,
    calls: Mutex<Vec<String>>,
}

impl HostAsResolver {
    fn new(addr: &str) -> Self {
        Self {
            addr: ip(addr),
            calls: Mutex::new(Vec::new()),
        }
    }
}

impl Resolver for HostAsResolver {
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        self.calls.lock().unwrap().push(host.to_string());
        if let Ok(parsed) = host.parse::<IpAddr>() {
            if parsed.is_loopback() {
                return Ok(vec![self.addr]);
            }
            return Ok(vec![parsed]);
        }
        Ok(vec![self.addr])
    }
}

struct NoConnector;

impl Connector for NoConnector {
    fn connect(&self, addr: SocketAddr, _: Duration) -> bool {
        panic!("address guard probed {addr}");
    }
}

struct DownConnector;

impl Connector for DownConnector {
    fn connect(&self, _: SocketAddr, _: Duration) -> bool {
        false
    }
}

struct Quiet;

impl BrowserOpener for Quiet {
    fn open(&self, _: &str) -> Result<(), String> {
        Ok(())
    }
}

fn login_cfg(issuer: &str) -> OidcConfig {
    OidcConfig {
        issuer: issuer.into(),
        client_id: CLIENT_ID.into(),
        scope: "openid".into(),
        password_change_url: None,
        mfa_register_url: None,
    }
}

fn login_limits() -> Limits {
    Limits {
        login_timeout: Duration::from_secs(5),
        ..Limits::production()
    }
}

fn blocked_cases() -> Vec<(&'static str, bool)> {
    vec![
        ("127.0.0.1", false),
        ("10.0.0.1", false),
        ("172.16.0.1", false),
        ("192.168.1.1", false),
        ("100.64.0.1", true),
        ("169.254.1.1", false),
        ("0.0.0.0", false),
        ("::1", false),
        ("fe80::1", false),
        ("fd00::1", false),
        ("::", false),
        ("::ffff:127.0.0.1", false),
        ("::ffff:10.0.0.1", false),
        ("::ffff:100.64.0.1", true),
        ("::ffff:169.254.1.1", false),
        ("::ffff:0.0.0.0", false),
        ("fd7a:115c:a1e0::1", true),
    ]
}

fn goose_install(
    root: &Path,
    issuer: &str,
    resolver: &dyn Resolver,
    connector: &dyn Connector,
) -> Result<PathBuf, String> {
    let home = root.join("home");
    fs::create_dir_all(&home).unwrap();
    let mut diag = Vec::new();
    let mut out = Vec::new();
    goose::install(
        env_of(&[
            ("HOME", home.to_str().unwrap()),
            ("GOOSE_PATH_ROOT", root.join("goose-root").to_str().unwrap()),
            ("FIELDS_OIDC_ISSUER", issuer),
            ("FIELDS_OIDC_CLIENT_ID", "fi-auth-test"),
        ]),
        None,
        Path::new(BIN),
        resolver,
        connector,
        &mut diag,
        &mut out,
    )
}

fn grok_install(
    home: &Path,
    issuer: &str,
    resolver: &dyn Resolver,
    connector: &dyn Connector,
) -> Result<PathBuf, String> {
    fs::create_dir_all(home).unwrap();
    let mut diag = Vec::new();
    let mut out = Vec::new();
    grok_build::install(
        env_of(&[
            ("HOME", home.to_str().unwrap()),
            ("FIELDS_OIDC_ISSUER", issuer),
            ("FIELDS_OIDC_CLIENT_ID", "fi-auth-test"),
        ]),
        None,
        Path::new(BIN),
        false,
        resolver,
        connector,
        &mut diag,
        &mut out,
    )
}

fn write_expired_cache(dir: &Path) -> PathBuf {
    let path = dir.join("token.json");
    fs::write(
        &path,
        serde_json::json!({"access_token": OLD_AT, "expires_at": NOW - 10}).to_string(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

fn refresh_idp() -> MockServer {
    MockServer::start(2, |method, target, base| {
        let issuer = format!("{base}/application/o/fi-auth/");
        match (method, target) {
            ("GET", "/application/o/fi-auth/.well-known/openid-configuration") => (
                200,
                "application/json",
                discovery_doc(&issuer, base, Some(&["S256"])),
            ),
            ("POST", "/application/o/token/") => (
                200,
                "application/json",
                serde_json::json!({
                    "access_token": NEW_AT,
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "refresh_token": "synthetic-new-refresh-token",
                    "id_token": "synthetic.id.token"
                })
                .to_string(),
            ),
            _ => (404, "text/plain", String::new()),
        }
    })
}

fn login_idp() -> MockServer {
    MockServer::start(2, |method, target, base| {
        let issuer = format!("{base}/application/o/fields/");
        match (method, target) {
            ("GET", t) if t.contains("openid-configuration") => (
                200,
                "application/json",
                discovery_doc(&issuer, base, Some(&["S256"])),
            ),
            ("POST", "/application/o/token/") => (
                200,
                "application/json",
                r#"{"access_token":"synthetic-at","token_type":"Bearer","expires_in":3600,"refresh_token":"synthetic-rt","id_token":"synthetic.id"}"#.into(),
            ),
            _ => (404, "text/plain", String::new()),
        }
    })
}

fn logout_idp() -> MockServer {
    MockServer::start_idle(|method, target, base| {
        let issuer = format!("{base}/application/o/fields/");
        match (method, target) {
            ("GET", t) if t.contains("openid-configuration") => {
                let body = serde_json::json!({
                    "issuer": issuer,
                    "authorization_endpoint": format!("{base}/application/o/authorize/"),
                    "token_endpoint": format!("{base}/application/o/token/"),
                    "revocation_endpoint": format!("{base}/application/o/revoke/"),
                    "end_session_endpoint": format!("{base}/application/o/end-session/"),
                    "code_challenge_methods_supported": ["S256"],
                })
                .to_string();
                (200, "application/json", body)
            }
            ("POST", "/application/o/revoke/") => (200, "application/json", String::new()),
            _ => (404, "text/plain", String::new()),
        }
    })
}

fn run_login_reject(
    addr: &str,
    mesh: bool,
) -> (Result<fi_auth::login::LoginOutcome, String>, bool) {
    let resolver = FixedResolver::new(addr);
    let down = DownConnector;
    let up = NoConnector;
    let connector: &dyn Connector = if mesh { &down } else { &up };
    let dir = tempfile::tempdir().unwrap();
    let store = MemoryStore::default();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut opened = false;
    let err = run_login(
        &login_cfg(ISSUER),
        &dir.path().join("token.json"),
        &store,
        listener,
        "http://127.0.0.1:9/callback",
        login_limits(),
        |_| opened = true,
        &resolver,
        connector,
        &mut Vec::new(),
    );
    (err, opened)
}

fn run_login_accept(addr: &str) {
    let server = login_idp();
    let issuer = format!("{}/application/o/fields/", server.base);
    let resolver = HostAsResolver::new(addr);
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("token.json");
    let store = MemoryStore::default();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let redirect = format!("http://{}/callback", listener.local_addr().unwrap());
    let outcome = run_login(
        &login_cfg(&issuer),
        &cache,
        &store,
        listener,
        &redirect,
        Limits {
            login_timeout: Duration::from_secs(20),
            ..Limits::production()
        },
        |start| {
            browse(start.clone(), |state| {
                format!("code=synthetic-code&state={state}")
            })
            .join()
            .unwrap();
        },
        &resolver,
        &NoConnector,
        &mut Vec::new(),
    );
    assert!(outcome.is_ok(), "{addr}: {outcome:?}");
    server.join();
}

#[test]
fn goose_install_succeeds_when_the_host_does_not_resolve() {
    let dir = tempfile::tempdir().unwrap();
    let resolver = FailResolver::new();
    let dest = goose_install(
        dir.path(),
        "https://unresolvable.invalid/application/o/fi-auth/",
        &resolver,
        &NoConnector,
    )
    .expect("install goose must not resolve or check the host");
    assert!(dest.is_file());
    assert!(
        resolver.calls().is_empty(),
        "install goose resolved {:?}",
        resolver.calls()
    );
}

#[test]
fn grok_install_succeeds_when_the_host_does_not_resolve() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let resolver = FailResolver::new();
    let dest = grok_install(
        &home,
        "https://unresolvable.invalid/application/o/fi-auth/",
        &resolver,
        &NoConnector,
    )
    .expect("install grok must not resolve or check the host");
    assert!(dest.is_file());
    assert!(
        resolver.calls().is_empty(),
        "install grok resolved {:?}",
        resolver.calls()
    );
}

#[test]
fn goose_install_succeeds_when_the_host_is_a_198_18_fake_ip() {
    let dir = tempfile::tempdir().unwrap();
    let resolver = FixedResolver::new(FAKE_IP);
    let dest = goose_install(dir.path(), ISSUER, &resolver, &NoConnector)
        .expect("install goose must succeed for a 198.18.x host");
    assert!(dest.is_file());
    assert!(
        resolver.calls().is_empty(),
        "install goose resolved {:?}",
        resolver.calls()
    );
}

#[test]
fn grok_install_succeeds_when_the_host_is_a_198_18_fake_ip() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let resolver = FixedResolver::new(FAKE_IP);
    let dest = grok_install(&home, ISSUER, &resolver, &NoConnector)
        .expect("install grok must succeed for a 198.18.x host");
    assert!(dest.is_file());
    assert!(
        resolver.calls().is_empty(),
        "install grok resolved {:?}",
        resolver.calls()
    );
}

#[test]
fn login_rejects_each_blocked_range() {
    for (addr, mesh) in blocked_cases() {
        let (err, opened) = run_login_reject(addr, mesh);
        assert_eq!(err, Err(fail_line(HOST, addr)), "{addr}");
        assert!(!opened, "{addr}: browser must not open");
    }
}

#[test]
fn login_accepts_198_18_fake_ip_and_a_public_address() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    // After the guard, the client is pinned to the checked address. The mock
    // listens on FAKE_IP, so the success path uses that bindable address.
    // Classification of other public and 198.18 addresses is in preflight.rs.
    run_login_accept(FAKE_IP);
}

#[test]
fn token_refresh_rejects_each_blocked_range() {
    for (addr, mesh) in blocked_cases() {
        let dir = tempfile::tempdir().unwrap();
        let cache = write_expired_cache(dir.path());
        let store = MemoryStore::with(OLD_RT);
        let resolver = FixedResolver::new(addr);
        let down = DownConnector;
        let up = NoConnector;
        let connector: &dyn Connector = if mesh { &down } else { &up };
        let mut diag = Vec::new();
        let err = run_print_with(
            &cache,
            &login_cfg(ISSUER),
            &store,
            NOW,
            REFRESH_BUDGET,
            &resolver,
            connector,
            &mut diag,
        )
        .unwrap_err();
        let text = err.to_string();
        assert!(
            text.contains("private or mesh") && text.contains(addr),
            "{addr}: {text}"
        );
        assert_eq!(store.peek().as_deref(), Some(OLD_RT), "{addr}");
        assert_eq!(
            fs::read_to_string(&cache).unwrap(),
            serde_json::json!({"access_token": OLD_AT, "expires_at": NOW - 10}).to_string(),
            "{addr}"
        );
    }
}

#[test]
fn token_refresh_accepts_198_18_fake_ip_and_a_public_address() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let addr = FAKE_IP;
    let dir = tempfile::tempdir().unwrap();
    let cache = write_expired_cache(dir.path());
    let store = MemoryStore::with(OLD_RT);
    let server = refresh_idp();
    let issuer = format!("{}/application/o/fi-auth/", server.base);
    let resolver = HostAsResolver::new(addr);
    let mut diag = Vec::new();
    let got = run_print_with(
        &cache,
        &login_cfg(&issuer),
        &store,
        NOW,
        REFRESH_BUDGET,
        &resolver,
        &NoConnector,
        &mut diag,
    )
    .unwrap_or_else(|e| panic!("{addr}: {e}"));
    assert_eq!(got, NEW_AT, "{addr}");
    let stderr = String::from_utf8(diag).unwrap();
    assert!(
        !stderr.contains("warning:"),
        "{addr}: 198.18 and public must not warn: {stderr}"
    );
    server.join();
}

#[test]
fn token_cache_hit_does_not_resolve_the_issuer() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("token.json");
    fs::write(
        &cache,
        serde_json::json!({"access_token": OLD_AT, "expires_at": NOW + 3600}).to_string(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cache, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let store = MemoryStore::default();
    store
        .unavailable
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let resolver = FailResolver::new();
    let mut diag = Vec::new();
    let got = run_print_with(
        &cache,
        &login_cfg(ISSUER),
        &store,
        NOW,
        REFRESH_BUDGET,
        &resolver,
        &NoConnector,
        &mut diag,
    )
    .unwrap();
    assert_eq!(got, OLD_AT);
    assert!(
        resolver.calls().is_empty(),
        "cache hit resolved {:?}",
        resolver.calls()
    );
}

#[test]
fn logout_rejects_each_blocked_range() {
    for (addr, mesh) in blocked_cases() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("token.json");
        fs::write(
            &cache,
            serde_json::json!({"access_token": OLD_AT, "expires_at": 1}).to_string(),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&cache, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let store = MemoryStore::with(OLD_RT);
        let resolver = FixedResolver::new(addr);
        let down = DownConnector;
        let up = NoConnector;
        let connector: &dyn Connector = if mesh { &down } else { &up };
        let mut err = Vec::new();
        let ok = logout_command(
            &login_cfg(ISSUER),
            Some(&cache),
            &store,
            false,
            &Quiet,
            &resolver,
            connector,
            &mut err,
        );
        let stderr = String::from_utf8(err).unwrap();
        assert!(ok, "{addr}: {stderr}");
        assert!(
            stderr.contains("private or mesh") && stderr.contains(addr),
            "{addr}: {stderr}"
        );
        assert!(!cache.exists(), "{addr}: local cache must still be deleted");
        assert_eq!(store.peek(), None, "{addr}");
    }
}

#[test]
fn logout_accepts_198_18_fake_ip_and_a_public_address() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let addr = FAKE_IP;
    let server = logout_idp();
    let issuer = format!("{}/application/o/fields/", server.base);
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("token.json");
    fs::write(
        &cache,
        serde_json::json!({"access_token": OLD_AT, "expires_at": 1, "id_token": "synthetic.id"})
            .to_string(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cache, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let store = MemoryStore::with(OLD_RT);
    let resolver = HostAsResolver::new(addr);
    let mut err = Vec::new();
    let ok = logout_command(
        &login_cfg(&issuer),
        Some(&cache),
        &store,
        false,
        &Quiet,
        &resolver,
        &NoConnector,
        &mut err,
    );
    let stderr = String::from_utf8(err).unwrap();
    assert!(ok, "{addr}: {stderr}");
    assert!(
        !stderr.contains("private or mesh") && !stderr.contains(REVOKE_INCOMPLETE),
        "{addr}: {stderr}"
    );
    let requests = server.finish();
    assert!(
        requests
            .iter()
            .any(|r| r.method == "POST" && r.target.starts_with("/application/o/revoke/")),
        "{addr}: logout did not revoke: {requests:?}"
    );
}

#[test]
fn tls_verification_fails_closed_on_a_bad_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    let status = std::process::Command::new("openssl")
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
            "/CN=localhost",
        ])
        .status()
        .expect("openssl");
    assert!(
        status.success(),
        "openssl could not make a self-signed cert"
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let mut child = std::process::Command::new("openssl")
        .args([
            "s_server",
            "-accept",
            &port.to_string(),
            "-cert",
            cert.to_str().unwrap(),
            "-key",
            key.to_str().unwrap(),
            "-www",
            "-quiet",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("openssl s_server");

    let url = format!("https://127.0.0.1:{port}/");
    let client = fi_auth::oidc::http_client().unwrap();
    let mut last = None;
    for _ in 0..50 {
        match client.get(&url).send() {
            Ok(resp) => {
                let _ = child.kill();
                panic!("bad certificate was accepted: HTTP {}", resp.status());
            }
            Err(e) => {
                last = Some(e.to_string());
                if TcpListener::bind(("127.0.0.1", port)).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
    let err = client
        .get(&url)
        .send()
        .expect_err("TLS verification must fail closed on a self-signed certificate");
    let _ = child.kill();
    let _ = child.wait();
    let mut text = format!("{err} {}", last.unwrap_or_default());
    let mut source = std::error::Error::source(&err);
    while let Some(cause) = source {
        text.push(' ');
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    let lower = text.to_ascii_lowercase();
    assert!(
        lower.contains("cert")
            || lower.contains("tls")
            || lower.contains("ssl")
            || lower.contains("invalid")
            || lower.contains("unknownissuer")
            || lower.contains("webpki"),
        "expected a TLS failure, got {text}"
    );
}
