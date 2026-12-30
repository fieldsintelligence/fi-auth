//! The cache path is checked before any code is issued, and the write does
//! not follow a symlink or chmod a directory it did not create.
//! Synthetic values only.
#![cfg(unix)]
mod common;

use common::{browse, discovery_doc, BrowserRun, MockServer, Recorded};
use fi_auth::callback::Limits;
use fi_auth::config::OidcConfig;
use fi_auth::login::{login_command, run_login, BrowserOpener};
use fi_auth::store::MemoryStore;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::thread::JoinHandle;
use std::time::Duration;

const AT: &str = "synthetic-access-token-cache";
const RT: &str = "synthetic-refresh-token-cache";

fn mode_of(path: &Path) -> u32 {
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777
}

fn is_regular(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .unwrap()
        .file_type()
        .is_file()
}

fn token_body() -> String {
    serde_json::json!({
        "access_token": AT,
        "token_type": "Bearer",
        "expires_in": 3600,
        "refresh_token": RT
    })
    .to_string()
}

fn route(
    body: String,
) -> impl Fn(&str, &str, &str) -> (u16, &'static str, String) + Send + 'static {
    move |method, target, base| match (method, target) {
        ("GET", "/application/o/fields/.well-known/openid-configuration") => (
            200,
            "application/json",
            discovery_doc(
                &format!("{base}/application/o/fields/"),
                base,
                Some(&["S256"]),
            ),
        ),
        ("POST", "/application/o/token/") => (200, "application/json", body.clone()),
        _ => (404, "text/plain", String::new()),
    }
}

struct DrivingOpener {
    browser: Mutex<Option<JoinHandle<BrowserRun>>>,
}

impl BrowserOpener for DrivingOpener {
    fn open(&self, url: &str) -> Result<(), String> {
        let start: url::Url = url.parse().map_err(|_| "bad url".to_string())?;
        let handle = browse(start, |state| format!("code=synthetic-code&state={state}"));
        *self.browser.lock().unwrap() = Some(handle);
        Ok(())
    }
}

fn callback_listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0")
        .unwrap_or_else(|e| panic!("callback listener failed to bind 127.0.0.1: {e}"))
}

fn login_limits(login_timeout: Duration) -> Limits {
    Limits {
        login_timeout,
        ..Limits::production()
    }
}

struct Ran {
    ok: bool,
    stderr: String,
    requests: Vec<Recorded>,
}

fn run_against(server: MockServer, cache: &Path) -> Ran {
    let cfg = OidcConfig {
        issuer: format!("{}/application/o/fields/", server.base),
        client_id: "synthetic-client".into(),
        scope: "openid offline_access tenant_id".into(),
        password_change_url: None,
        mfa_register_url: None,
    };
    let listener = callback_listener();
    let redirect = format!("http://{}/callback", listener.local_addr().unwrap());
    let store = MemoryStore::default();
    let opener = DrivingOpener {
        browser: Mutex::new(None),
    };
    let mut err = Vec::new();
    let ok = login_command(
        &cfg,
        cache,
        &store,
        listener,
        &redirect,
        login_limits(Duration::from_secs(20)),
        &opener,
        &mut err,
        &common::PublicResolver,
        &common::NoConnector,
    );
    if let Some(handle) = opener.browser.lock().unwrap().take() {
        handle.join().unwrap();
    }
    Ran {
        ok,
        stderr: String::from_utf8(err).unwrap(),
        requests: server.finish(),
    }
}

fn endpoint_counts(reqs: &[Recorded]) -> (usize, usize, Vec<String>) {
    let token = reqs.iter().filter(|r| r.target.contains("/token")).count();
    let authorize = reqs
        .iter()
        .filter(|r| r.target.contains("/authorize"))
        .count();
    let brief = reqs
        .iter()
        .map(|r| format!("{} {}", r.method, r.target))
        .collect();
    (token, authorize, brief)
}

fn assert_nothing_issued(run: &Ran) {
    let (token, authorize, brief) = endpoint_counts(&run.requests);
    assert_eq!(token, 0, "token endpoint was called: {brief:?}");
    assert_eq!(authorize, 0, "authorize endpoint was called: {brief:?}");
    assert!(
        run.requests.is_empty(),
        "a request was issued before the cache path was accepted: {brief:?}"
    );
    assert!(!run.ok, "login exit was zero:\n{}", run.stderr);
    let lines: Vec<_> = run.stderr.lines().collect();
    assert_eq!(lines.len(), 1, "stderr:\n{}", run.stderr);
    assert!(!run.stderr.contains(AT), "{}", run.stderr);
    assert!(!run.stderr.contains(RT), "{}", run.stderr);
    assert!(!run.stderr.contains("synthetic-code"), "{}", run.stderr);
}

#[test]
fn login_relative_cache_override_issues_nothing() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let home = tempfile::tempdir().unwrap();
    for value in ["rel.json", ""] {
        let server = MockServer::start_idle(route(token_body()));
        let out = Command::new(env!("CARGO_BIN_EXE_fi-auth"))
            .arg("--login")
            .env_clear()
            .env("HOME", home.path())
            .env("XDG_CACHE_HOME", home.path().join("xdg"))
            .env("FI_AUTH_CACHE", value)
            .env(
                "FIELDS_OIDC_ISSUER",
                format!("{}/application/o/fields/", server.base),
            )
            .env("FIELDS_OIDC_CLIENT_ID", "synthetic-client")
            .output()
            .unwrap();
        let reqs = server.finish();
        let (token, authorize, brief) = endpoint_counts(&reqs);
        let err = String::from_utf8(out.stderr).unwrap();
        assert_eq!(token, 0, "{value:?} token endpoint was called: {brief:?}");
        assert_eq!(
            authorize, 0,
            "{value:?} authorize endpoint was called: {brief:?}"
        );
        assert!(reqs.is_empty(), "{value:?} a request was issued: {brief:?}");
        assert!(
            !out.status.success(),
            "{value:?} login exit was zero:\n{err}"
        );
        assert_eq!(err.lines().count(), 1, "{value:?} stderr:\n{err}");
        assert!(
            err.contains("FI_AUTH_CACHE"),
            "{value:?} stderr did not name the variable:\n{err}"
        );
        assert!(!err.contains(AT), "{err}");
        assert!(!err.contains(RT), "{err}");
    }
}

#[test]
fn directory_cache_path_is_refused_before_any_request() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("token-dir");
    std::fs::create_dir(&cache).unwrap();
    let server = MockServer::start_idle(route(token_body()));
    let run = run_against(server, &cache);
    assert_nothing_issued(&run);
    assert!(
        run.stderr.contains("directory"),
        "stderr did not name the directory: {}",
        run.stderr
    );
    assert!(
        run.stderr.contains(&cache.display().to_string()),
        "{}",
        run.stderr
    );
}

#[test]
fn uncreatable_parent_is_refused_before_any_request() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path().join("not-a-directory");
    std::fs::write(&parent, b"not-a-directory").unwrap();
    let cache = parent.join("token.json");
    let server = MockServer::start_idle(route(token_body()));
    let run = run_against(server, &cache);
    assert_nothing_issued(&run);
    assert!(
        run.stderr.contains(&parent.display().to_string())
            || run.stderr.contains(&cache.display().to_string()),
        "{}",
        run.stderr
    );
    assert!(parent.is_file(), "the uncreatable parent was replaced");
    assert_eq!(std::fs::read(&parent).unwrap(), b"not-a-directory");
}

#[test]
fn pre_existing_private_parent_is_not_chmodded() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path().join("cache");
    std::fs::create_dir(&parent).unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(mode_of(&parent), 0o755);
    let cache = parent.join("token.json");
    let server = MockServer::start(2, route(token_body()));
    let cfg = OidcConfig {
        issuer: format!("{}/application/o/fields/", server.base),
        client_id: "synthetic-client".into(),
        scope: "openid".into(),
        password_change_url: None,
        mfa_register_url: None,
    };
    let listener = callback_listener();
    let redirect = format!("http://{}/callback", listener.local_addr().unwrap());
    let store = MemoryStore::default();
    let mut browser = None;
    let result = run_login(
        &cfg,
        &cache,
        &store,
        listener,
        &redirect,
        login_limits(Duration::from_secs(20)),
        |start| {
            browser = Some(browse(start.clone(), |state| {
                format!("code=synthetic-code&state={state}")
            }));
        },
        &common::PublicResolver,
        &common::NoConnector,
        &mut Vec::new(),
    );
    browser.unwrap().join().unwrap();
    server.join();
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(
        mode_of(&parent),
        0o755,
        "login chmodded a pre-existing parent"
    );
    assert!(is_regular(&cache));
    assert_eq!(mode_of(&cache), 0o600);
    assert_eq!(store.peek().as_deref(), Some(RT));
}

#[test]
fn symlink_parent_is_refused_and_its_target_is_not_chmodded() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    std::fs::create_dir(&real).unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o755)).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let cache = link.join("token.json");
    let server = MockServer::start_idle(route(token_body()));
    let run = run_against(server, &cache);
    assert_nothing_issued(&run);
    assert!(
        run.stderr.contains("symlink"),
        "stderr did not say the parent is a symlink:\n{}",
        run.stderr
    );
    assert_eq!(mode_of(&real), 0o755, "chmod followed the parent symlink");
    assert!(
        !real.join("token.json").exists(),
        "login wrote through the parent symlink"
    );
}

#[test]
fn group_writable_parent_is_refused_without_chmod() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path().join("loose");
    std::fs::create_dir(&parent).unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o775)).unwrap();
    let cache = parent.join("token.json");
    let server = MockServer::start_idle(route(token_body()));
    let run = run_against(server, &cache);
    assert_nothing_issued(&run);
    assert!(
        run.stderr.contains("writable"),
        "stderr did not name the writable parent:\n{}",
        run.stderr
    );
    assert_eq!(
        mode_of(&parent),
        0o775,
        "login chmodded a pre-existing parent"
    );
}

#[test]
fn symlink_cache_path_does_not_follow_into_the_sentinel() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let sentinel = dir.path().join("sentinel");
    std::fs::write(&sentinel, b"sentinel-bytes").unwrap();
    std::fs::set_permissions(&sentinel, std::fs::Permissions::from_mode(0o640)).unwrap();
    let parent = dir.path().join("cache");
    std::fs::create_dir(&parent).unwrap();
    let cache = parent.join("token.json");
    std::os::unix::fs::symlink(&sentinel, &cache).unwrap();
    let server = MockServer::start(2, route(token_body()));
    let cfg = OidcConfig {
        issuer: format!("{}/application/o/fields/", server.base),
        client_id: "synthetic-client".into(),
        scope: "openid".into(),
        password_change_url: None,
        mfa_register_url: None,
    };
    let listener = callback_listener();
    let redirect = format!("http://{}/callback", listener.local_addr().unwrap());
    let store = MemoryStore::default();
    let mut browser = None;
    let result = run_login(
        &cfg,
        &cache,
        &store,
        listener,
        &redirect,
        login_limits(Duration::from_secs(20)),
        |start| {
            browser = Some(browse(start.clone(), |state| {
                format!("code=synthetic-code&state={state}")
            }));
        },
        &common::PublicResolver,
        &common::NoConnector,
        &mut Vec::new(),
    );
    browser.unwrap().join().unwrap();
    server.join();
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"sentinel-bytes");
    assert_eq!(mode_of(&sentinel), 0o640);
    assert!(
        is_regular(&cache),
        "cache path is still a symlink: {:?}",
        std::fs::symlink_metadata(&cache).unwrap().file_type()
    );
    assert_eq!(mode_of(&cache), 0o600);
    let raw = std::fs::read_to_string(&cache).unwrap();
    assert!(raw.contains(AT));
    assert!(!raw.contains(RT));
    assert_ne!(
        std::fs::read(&sentinel).unwrap(),
        std::fs::read(&cache).unwrap()
    );
}
