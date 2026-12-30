//! Headless login must not ask for `offline_access`, and a refresh token
//! that cannot be stored must not be kept or cached.
//! Synthetic values only.
#![cfg(unix)]
mod common;

use common::{browse, discovery_doc, BrowserRun, MockServer};
use fi_auth::callback::Limits;
use fi_auth::config::OidcConfig;
use fi_auth::login::{login_command, BrowserOpener};
use fi_auth::store::MemoryStore;
use std::net::TcpListener;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Mutex;
use std::thread::JoinHandle;
use std::time::Duration;

const AT: &str = "synthetic-access-token-offline";
const RT: &str = "synthetic-refresh-token-offline";
const ID: &str = "synthetic-id-token-offline";
const CODE: &str = "synthetic-code-offline";
const LINE: &str = "fi-auth: a refresh token may still be live at the issuer; it was not stored";

fn token_body(refresh: bool) -> String {
    let mut body = serde_json::json!({
        "access_token": AT,
        "token_type": "Bearer",
        "expires_in": 3600,
        "id_token": ID,
    });
    if refresh {
        body["refresh_token"] = serde_json::json!(RT);
    }
    body.to_string()
}

fn idp(body: String) -> MockServer {
    MockServer::start(2, move |method, target, base| match (method, target) {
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
    })
}

struct DrivingOpener {
    browser: Mutex<Option<JoinHandle<BrowserRun>>>,
}

impl BrowserOpener for DrivingOpener {
    fn open(&self, url: &str) -> Result<(), String> {
        let start: url::Url = url.parse().map_err(|_| "bad url".to_string())?;
        let handle = browse(start, |state| format!("code={CODE}&state={state}"));
        *self.browser.lock().unwrap() = Some(handle);
        Ok(())
    }
}

fn callback_listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0")
        .unwrap_or_else(|e| panic!("callback listener failed to bind 127.0.0.1: {e}"))
}

struct CommandRun {
    ok: bool,
    stderr: String,
    authorize: url::Url,
}

fn login_cmd(server: MockServer, cache: &Path, store: &MemoryStore, scope: &str) -> CommandRun {
    let cfg = OidcConfig {
        issuer: format!("{}/application/o/fields/", server.base),
        client_id: "synthetic-client".into(),
        scope: scope.into(),
        password_change_url: None,
        mfa_register_url: None,
    };
    let listener = callback_listener();
    let redirect = format!("http://{}/callback", listener.local_addr().unwrap());
    let opener = DrivingOpener {
        browser: Mutex::new(None),
    };
    let mut err = Vec::new();
    let ok = login_command(
        &cfg,
        cache,
        store,
        listener,
        &redirect,
        Limits {
            login_timeout: Duration::from_secs(20),
            ..Limits::production()
        },
        &opener,
        &mut err,
        &common::PublicResolver,
        &common::NoConnector,
    );
    let seen = opener
        .browser
        .lock()
        .unwrap()
        .take()
        .expect("browser was not driven")
        .join()
        .unwrap();
    server.join();
    CommandRun {
        ok,
        stderr: String::from_utf8(err).unwrap(),
        authorize: seen.authorize,
    }
}

fn scope_param(url: &url::Url) -> String {
    url.query_pairs()
        .find(|(k, _)| k == "scope")
        .unwrap()
        .1
        .into_owned()
}

fn assert_unstored(run: &CommandRun, cache: &Path, store: &MemoryStore) {
    assert!(
        !cache.exists(),
        "cache file does not exist when the refresh token was not stored"
    );
    assert!(!run.ok, "login exit was zero:\n{}", run.stderr);
    assert_eq!(store.peek(), None, "refresh token was kept in the store");
    assert_eq!(run.stderr, format!("{LINE}\n"), "stderr:\n{}", run.stderr);
    for secret in [AT, RT, ID, CODE] {
        assert!(
            !run.stderr.contains(secret),
            "stderr contains {secret}:\n{}",
            run.stderr
        );
    }
}

#[test]
fn headless_authorize_scope_omits_offline_access_even_when_configured() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("t.json");
    let store = MemoryStore::default();
    store.unavailable.store(true, Ordering::SeqCst);
    let run = login_cmd(
        idp(token_body(false)),
        &cache,
        &store,
        "openid offline_access tenant_id",
    );
    let scope = scope_param(&run.authorize);
    let parts: Vec<&str> = scope.split_whitespace().collect();
    assert!(
        !parts.contains(&"offline_access"),
        "headless scope still asked for a refresh token: {scope}"
    );
    assert!(parts.contains(&"openid"), "{scope}");
    assert!(parts.contains(&"tenant_id"), "{scope}");
    assert_eq!(scope, "openid tenant_id");
    assert!(run.ok, "{}", run.stderr);
    assert!(
        cache.exists(),
        "access-token-only login should write the cache"
    );
    let raw = std::fs::read_to_string(&cache).unwrap();
    assert!(raw.contains(AT));
    assert!(!raw.contains(RT));
    assert!(
        run.stderr.to_lowercase().contains("warning"),
        "missing refresh-unavailable warning:\n{}",
        run.stderr
    );
    assert!(run.stderr.contains("refresh unavailable"), "{}", run.stderr);
    assert_eq!(store.peek(), None);
}

#[test]
fn headless_refresh_token_is_not_stored_and_cache_is_not_written() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("t.json");
    let store = MemoryStore::default();
    store.unavailable.store(true, Ordering::SeqCst);
    let run = login_cmd(
        idp(token_body(true)),
        &cache,
        &store,
        "openid offline_access tenant_id",
    );
    assert_unstored(&run, &cache, &store);
}

#[test]
fn probe_true_requests_offline_access_and_stores_the_refresh_token() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("t.json");
    let store = MemoryStore::default();
    let run = login_cmd(
        idp(token_body(true)),
        &cache,
        &store,
        "openid offline_access tenant_id",
    );
    let scope = scope_param(&run.authorize);
    assert!(
        scope.split_whitespace().any(|s| s == "offline_access"),
        "{scope}"
    );
    assert_eq!(scope, "openid offline_access tenant_id");
    assert!(run.ok, "{}", run.stderr);
    assert_eq!(store.peek().as_deref(), Some(RT));
    assert!(cache.exists());
    let raw = std::fs::read_to_string(&cache).unwrap();
    assert!(raw.contains(AT));
    assert!(!raw.contains(RT));
    assert!(!run.stderr.contains(AT), "{}", run.stderr);
    assert!(!run.stderr.contains(RT), "{}", run.stderr);
}

#[test]
fn refresh_token_is_not_stored_when_set_fails() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("t.json");
    let store = MemoryStore::default();
    store.fail_set.store(true, Ordering::SeqCst);
    let run = login_cmd(
        idp(token_body(true)),
        &cache,
        &store,
        "openid offline_access",
    );
    let scope = scope_param(&run.authorize);
    assert!(
        scope.split_whitespace().any(|s| s == "offline_access"),
        "a store that can be probed still asks for offline_access: {scope}"
    );
    assert_unstored(&run, &cache, &store);
}
