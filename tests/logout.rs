#![cfg(unix)]

mod common;

use common::MockServer;
use fi_auth::config::OidcConfig;
use fi_auth::login::BrowserOpener;
use fi_auth::logout::{
    logout_command, run_logout, BROWSER_SIGNOUT_NOTE, NO_TOKEN_STORE_WARNING, REVOKE_INCOMPLETE,
};
use fi_auth::store::{keychain_account, MemoryStore, KEYCHAIN_SERVICE};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::Ordering;
use std::sync::Mutex;

#[test]
fn logout_deletes_keychain_entry_and_cache_file() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("token.json");
    std::fs::write(&p, "{}").unwrap();
    let store = MemoryStore::with("synthetic-refresh-token");
    run_logout(Some(&p), &store).unwrap();
    assert!(!p.exists());
    assert_eq!(store.peek(), None);
}

#[test]
fn logout_is_fine_when_already_logged_out() {
    let d = tempfile::tempdir().unwrap();
    let store = MemoryStore::default();
    run_logout(Some(&d.path().join("absent.json")), &store).unwrap();
    run_logout(None, &store).unwrap();
}

#[test]
fn logout_removes_the_file_even_if_keychain_fails() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("token.json");
    std::fs::write(&p, "{}").unwrap();
    let store = MemoryStore::with("synthetic-refresh-token");
    store.unavailable.store(true, Ordering::SeqCst);
    let e = run_logout(Some(&p), &store).unwrap_err();
    assert!(!p.exists());
    assert!(e.contains("keychain"));
    assert!(!e.contains("synthetic-refresh-token"));
}

#[test]
fn logout_local_only_succeeds_with_warning_when_no_token_store_exists() {
    let dir = tempfile::tempdir().unwrap();
    let cache = cache_file(dir.path(), true);
    let store = MemoryStore::with(RT);
    store.no_backend.store(true, Ordering::SeqCst);
    let opener = Rec::ok();
    let mut err = Vec::new();
    let ok = logout_command(
        &cfg("http://127.0.0.1:9"),
        Some(&cache),
        &store,
        true,
        &opener,
        &common::PublicResolver,
        &common::NoConnector,
        &mut err,
    );
    let stderr = String::from_utf8(err).unwrap();
    assert!(ok, "{stderr}");
    assert!(!cache.exists());
    assert!(stderr.contains(NO_TOKEN_STORE_WARNING), "{stderr}");
    assert!(stderr.contains("fi-auth: logged out"), "{stderr}");
    assert!(!stderr.contains("logout incomplete"), "{stderr}");
    assert_no_tokens(&stderr);
    assert!(opener.urls().is_empty());
}

#[test]
fn logout_local_only_fails_when_an_existing_store_cannot_delete() {
    let dir = tempfile::tempdir().unwrap();
    let cache = cache_file(dir.path(), true);
    let store = MemoryStore::with(RT);
    store.unavailable.store(true, Ordering::SeqCst);
    let opener = Rec::ok();
    let mut err = Vec::new();
    let ok = logout_command(
        &cfg("http://127.0.0.1:9"),
        Some(&cache),
        &store,
        true,
        &opener,
        &common::PublicResolver,
        &common::NoConnector,
        &mut err,
    );
    let stderr = String::from_utf8(err).unwrap();
    assert!(!ok, "{stderr}");
    assert!(!cache.exists());
    assert!(stderr.contains("logout incomplete"), "{stderr}");
    assert!(stderr.contains("keychain"), "{stderr}");
    assert!(!stderr.contains(NO_TOKEN_STORE_WARNING), "{stderr}");
    assert_no_tokens(&stderr);
}

const RT: &str = "synthetic-refresh-token";
const AT: &str = "synthetic-access-token";
const ID: &str = "synthetic-id-token";
const CLIENT: &str = "synthetic-client";

struct Rec {
    urls: Mutex<Vec<String>>,
    fail: bool,
}

impl Rec {
    fn ok() -> Self {
        Self {
            urls: Mutex::new(Vec::new()),
            fail: false,
        }
    }

    fn fail() -> Self {
        Self {
            urls: Mutex::new(Vec::new()),
            fail: true,
        }
    }

    fn urls(&self) -> Vec<String> {
        self.urls.lock().unwrap().clone()
    }
}

impl BrowserOpener for Rec {
    fn open(&self, url: &str) -> Result<(), String> {
        self.urls.lock().unwrap().push(url.to_string());
        if self.fail {
            Err("browser unavailable".into())
        } else {
            Ok(())
        }
    }
}

fn cache_file(dir: &Path, id_token: bool) -> std::path::PathBuf {
    let p = dir.join("token.json");
    let body = if id_token {
        serde_json::json!({"access_token": AT, "expires_at": 1, "id_token": ID})
    } else {
        serde_json::json!({"access_token": AT, "expires_at": 1})
    };
    std::fs::write(&p, body.to_string()).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    p
}

fn discovery(base: &str, revocation: bool, end_session: bool) -> String {
    let issuer = format!("{base}/application/o/fields/");
    let mut doc = serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{base}/application/o/authorize/"),
        "token_endpoint": format!("{base}/application/o/token/"),
        "code_challenge_methods_supported": ["S256"],
    });
    if revocation {
        doc["revocation_endpoint"] = serde_json::json!(format!("{base}/application/o/revoke/"));
    }
    if end_session {
        doc["end_session_endpoint"] =
            serde_json::json!(format!("{base}/application/o/end-session/"));
    }
    doc.to_string()
}

fn cfg(base: &str) -> OidcConfig {
    OidcConfig {
        issuer: format!("{base}/application/o/fields/"),
        client_id: CLIENT.into(),
        scope: "openid".into(),
        password_change_url: None,
        mfa_register_url: None,
    }
}

struct Out {
    ok: bool,
    stderr: String,
    urls: Vec<String>,
    requests: Vec<common::Recorded>,
}

fn logout_against(
    server: MockServer,
    cache: Option<&Path>,
    store: &MemoryStore,
    opener: &Rec,
    local_only: bool,
) -> Out {
    let config = cfg(&server.base);
    let mut err = Vec::new();
    let ok = logout_command(
        &config,
        cache,
        store,
        local_only,
        opener,
        &common::PublicResolver,
        &common::NoConnector,
        &mut err,
    );
    let requests = server.finish();
    Out {
        ok,
        stderr: String::from_utf8(err).unwrap(),
        urls: opener.urls(),
        requests,
    }
}

fn assert_no_tokens(stderr: &str) {
    assert!(!stderr.contains(RT), "refresh token leaked:\n{stderr}");
    assert!(!stderr.contains(AT), "access token leaked:\n{stderr}");
    assert!(!stderr.contains(ID), "id token leaked:\n{stderr}");
}

fn form_get(r: &common::Recorded, key: &str) -> Option<String> {
    r.form()
        .into_iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

fn revoke_posts(out: &Out) -> Vec<&common::Recorded> {
    out.requests
        .iter()
        .filter(|r| r.method == "POST" && r.target.starts_with("/application/o/revoke/"))
        .collect()
}

#[test]
fn logout_revoke_success_opens_end_session_and_deletes_local_state() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let cache = cache_file(dir.path(), true);
    let store = MemoryStore::with(RT);
    let server = MockServer::start_idle(|method, target, base| match (method, target) {
        ("GET", "/application/o/fields/.well-known/openid-configuration") => {
            (200, "application/json", discovery(base, true, true))
        }
        ("POST", "/application/o/revoke/") => (200, "application/json", "{}".into()),
        _ => (404, "text/plain", String::new()),
    });
    let opener = Rec::ok();
    let out = logout_against(server, Some(&cache), &store, &opener, false);

    assert!(out.ok, "{}", out.stderr);
    assert_no_tokens(&out.stderr);
    assert!(!out.stderr.contains(REVOKE_INCOMPLETE), "{}", out.stderr);
    assert!(out.stderr.contains("fi-auth: logged out"), "{}", out.stderr);
    assert!(out.stderr.contains(BROWSER_SIGNOUT_NOTE), "{}", out.stderr);
    assert!(
        out.stderr.contains("opening your browser to sign out"),
        "{}",
        out.stderr
    );
    assert!(!cache.exists());
    assert_eq!(store.peek(), None);

    let posts = revoke_posts(&out);
    assert_eq!(posts.len(), 2, "{:?}", out.requests);
    assert_eq!(form_get(posts[0], "token").as_deref(), Some(RT));
    assert_eq!(
        form_get(posts[0], "token_type_hint").as_deref(),
        Some("refresh_token")
    );
    assert_eq!(form_get(posts[0], "client_id").as_deref(), Some(CLIENT));
    assert!(form_get(posts[0], "client_secret").is_none());
    assert_eq!(form_get(posts[1], "token").as_deref(), Some(AT));
    assert_eq!(
        form_get(posts[1], "token_type_hint").as_deref(),
        Some("access_token")
    );
    assert_eq!(form_get(posts[1], "client_id").as_deref(), Some(CLIENT));

    assert_eq!(out.urls.len(), 1, "{}", out.stderr);
    let url: url::Url = out.urls[0].parse().unwrap();
    assert!(url.path().ends_with("/end-session/"), "{url}");
    let hint = url
        .query_pairs()
        .find(|(k, _)| k == "id_token_hint")
        .map(|(_, v)| v.into_owned());
    let client = url
        .query_pairs()
        .find(|(k, _)| k == "client_id")
        .map(|(_, v)| v.into_owned());
    assert_eq!(hint.as_deref(), Some(ID));
    assert_eq!(client.as_deref(), Some(CLIENT));
    assert!(
        !out.stderr.contains(&out.urls[0]),
        "url printed though the browser opened"
    );
}

#[test]
fn logout_without_id_token_still_opens_end_session_with_client_id() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let cache = cache_file(dir.path(), false);
    let store = MemoryStore::with(RT);
    let server = MockServer::start_idle(|method, target, base| match (method, target) {
        ("GET", "/application/o/fields/.well-known/openid-configuration") => {
            (200, "application/json", discovery(base, true, true))
        }
        ("POST", "/application/o/revoke/") => (200, "application/json", "{}".into()),
        _ => (404, "text/plain", String::new()),
    });
    let opener = Rec::ok();
    let out = logout_against(server, Some(&cache), &store, &opener, false);
    assert!(out.ok, "{}", out.stderr);
    assert_no_tokens(&out.stderr);
    let url: url::Url = out.urls[0].parse().unwrap();
    assert!(url
        .query_pairs()
        .any(|(k, v)| k == "client_id" && v == CLIENT));
    assert!(url.query_pairs().all(|(k, _)| k != "id_token_hint"));
    assert!(!cache.exists());
    assert_eq!(store.peek(), None);
}

#[test]
fn logout_printed_end_session_url_omits_id_token_hint() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let cache = cache_file(dir.path(), true);
    let store = MemoryStore::with(RT);
    let server = MockServer::start_idle(|method, target, base| match (method, target) {
        ("GET", "/application/o/fields/.well-known/openid-configuration") => {
            (200, "application/json", discovery(base, true, true))
        }
        ("POST", "/application/o/revoke/") => (200, "application/json", "{}".into()),
        _ => (404, "text/plain", String::new()),
    });
    let opener = Rec::fail();
    let out = logout_against(server, Some(&cache), &store, &opener, false);
    assert!(out.ok, "{}", out.stderr);
    // logout writes only this buffer (stderr in main). It must not contain
    // any cached token, including the ID token.
    assert_no_tokens(&out.stderr);
    assert!(!out.stderr.contains("id_token_hint"), "{}", out.stderr);
    assert!(out.stderr.contains(BROWSER_SIGNOUT_NOTE), "{}", out.stderr);
    assert!(
        !out.stderr.contains("opening your browser"),
        "{}",
        out.stderr
    );
    assert_eq!(out.urls.len(), 1);
    let opened: url::Url = out.urls[0].parse().unwrap();
    assert!(
        opened
            .query_pairs()
            .any(|(k, v)| k == "id_token_hint" && v == ID),
        "opener URL lost id_token_hint: {opened}"
    );
    assert!(opened
        .query_pairs()
        .any(|(k, v)| k == "client_id" && v == CLIENT));
    assert!(
        !out.stderr.contains(&out.urls[0]),
        "stderr printed the opener URL:\n{}",
        out.stderr
    );
    let printed = printed_end_session_url(&out.stderr);
    assert!(
        printed.query_pairs().all(|(k, _)| k != "id_token_hint"),
        "printed URL has id_token_hint: {printed}"
    );
    assert!(printed
        .query_pairs()
        .any(|(k, v)| k == "client_id" && v == CLIENT));
    assert!(!cache.exists());
    assert_eq!(store.peek(), None);
}

fn printed_end_session_url(stderr: &str) -> url::Url {
    let line = stderr
        .lines()
        .map(str::trim)
        .find(|line| line.contains("/end-session/"))
        .unwrap_or_else(|| panic!("fallback did not print the end-session URL:\n{stderr}"));
    line.parse()
        .unwrap_or_else(|e| panic!("printed end-session line is not a URL ({e}): {line}"))
}

fn logout_revoke_status(status: u16) {
    let dir = tempfile::tempdir().unwrap();
    let cache = cache_file(dir.path(), true);
    let store = MemoryStore::with(RT);
    let echoed = format!(r#"{{"error":"invalid_token","error_description":"{RT} {AT} {ID}"}}"#);
    let server = MockServer::start_idle(move |method, target, base| match (method, target) {
        ("GET", "/application/o/fields/.well-known/openid-configuration") => {
            (200, "application/json", discovery(base, true, true))
        }
        ("POST", "/application/o/revoke/") => (status, "application/json", echoed.clone()),
        _ => (404, "text/plain", String::new()),
    });
    let opener = Rec::ok();
    let out = logout_against(server, Some(&cache), &store, &opener, false);
    assert!(out.ok, "remote failure must still exit 0:\n{}", out.stderr);
    assert_no_tokens(&out.stderr);
    assert!(
        out.stderr.contains(REVOKE_INCOMPLETE),
        "missing warning:\n{}",
        out.stderr
    );
    assert!(
        out.stderr.contains(&format!("HTTP {status}")),
        "{}",
        out.stderr
    );
    assert!(out.stderr.contains("fi-auth: logged out"), "{}", out.stderr);
    assert!(!cache.exists(), "cache survived a failed revoke");
    assert_eq!(store.peek(), None, "keychain survived a failed revoke");
    assert_eq!(out.urls.len(), 1, "end-session still opens");
}

#[test]
fn logout_revoke_4xx_deletes_local_state_and_warns() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    logout_revoke_status(400);
}

#[test]
fn logout_revoke_5xx_deletes_local_state_and_warns() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    logout_revoke_status(503);
}

#[test]
fn logout_revoke_network_failure_deletes_local_state_and_warns() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let cache = cache_file(dir.path(), true);
    let store = MemoryStore::with(RT);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let config = OidcConfig {
        issuer: format!("http://127.0.0.1:{port}/application/o/fields/"),
        client_id: CLIENT.into(),
        scope: "openid".into(),
        password_change_url: None,
        mfa_register_url: None,
    };
    let opener = Rec::ok();
    let mut err = Vec::new();
    let ok = logout_command(
        &config,
        Some(&cache),
        &store,
        false,
        &opener,
        &common::PublicResolver,
        &common::NoConnector,
        &mut err,
    );
    let stderr = String::from_utf8(err).unwrap();
    assert!(ok, "{stderr}");
    assert_no_tokens(&stderr);
    assert!(stderr.contains(REVOKE_INCOMPLETE), "{stderr}");
    assert!(stderr.contains("fi-auth: logged out"), "{stderr}");
    assert!(opener.urls().is_empty(), "browser opened without discovery");
    assert!(!cache.exists());
    assert_eq!(store.peek(), None);
}

#[test]
fn logout_missing_revocation_endpoint_warns_and_still_ends_the_browser_session() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let cache = cache_file(dir.path(), true);
    let store = MemoryStore::with(RT);
    let server = MockServer::start_idle(|method, target, base| match (method, target) {
        ("GET", "/application/o/fields/.well-known/openid-configuration") => {
            (200, "application/json", discovery(base, false, true))
        }
        _ => (404, "text/plain", String::new()),
    });
    let opener = Rec::ok();
    let out = logout_against(server, Some(&cache), &store, &opener, false);
    assert!(out.ok, "{}", out.stderr);
    assert_no_tokens(&out.stderr);
    assert!(out.stderr.contains(REVOKE_INCOMPLETE), "{}", out.stderr);
    assert!(out.stderr.contains("revocation_endpoint"), "{}", out.stderr);
    assert!(revoke_posts(&out).is_empty(), "posted without an endpoint");
    assert_eq!(out.urls.len(), 1, "{}", out.stderr);
    assert!(out.stderr.contains(BROWSER_SIGNOUT_NOTE), "{}", out.stderr);
    assert!(!cache.exists());
    assert_eq!(store.peek(), None);
}

#[test]
fn logout_local_only_skips_remote_calls() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let cache = cache_file(dir.path(), true);
    let store = MemoryStore::with(RT);
    let server =
        MockServer::start_idle(|_, _, _| (500, "text/plain", "should not be called".into()));
    let opener = Rec::ok();
    let out = logout_against(server, Some(&cache), &store, &opener, true);
    assert!(out.ok, "{}", out.stderr);
    assert!(out.requests.is_empty(), "{:?}", out.requests);
    assert!(out.urls.is_empty(), "{:?}", out.urls);
    assert_no_tokens(&out.stderr);
    assert!(!out.stderr.contains(REVOKE_INCOMPLETE), "{}", out.stderr);
    assert!(!out.stderr.contains("Fields Chat"), "{}", out.stderr);
    assert!(out.stderr.contains("fi-auth: logged out"), "{}", out.stderr);
    assert!(!cache.exists());
    assert_eq!(store.peek(), None);
}

#[test]
fn bin_help_documents_fresh_and_local_only() {
    let out = Command::new(env!("CARGO_BIN_EXE_fi-auth"))
        .arg("--help")
        .env_clear()
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(out.stdout.is_empty());
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.starts_with("usage: fi-auth "), "{err}");
    assert!(err.contains("--fresh"), "{err}");
    assert!(err.contains("--local-only"), "{err}");
    assert!(err.contains("Fields Chat"), "{err}");
    assert!(err.contains("prompt=login"), "{err}");
}

#[test]
fn bin_logout_local_only_does_not_call_the_issuer_or_print_tokens() {
    let dir = tempfile::tempdir().unwrap();
    let cache = cache_file(dir.path(), true);
    let out = Command::new(env!("CARGO_BIN_EXE_fi-auth"))
        .args(["--logout", "--local-only"])
        .env_clear()
        .env("HOME", dir.path())
        .env("FI_AUTH_CACHE", &cache)
        .env(
            "FIELDS_OIDC_ISSUER",
            "http://127.0.0.1:9/application/o/test/",
        )
        .env("FIELDS_OIDC_CLIENT_ID", "fi-auth-test")
        .output()
        .unwrap();
    assert!(out.stdout.is_empty());
    let err = String::from_utf8(out.stderr).unwrap();
    assert_no_tokens(&err);
    assert!(
        !err.contains(REVOKE_INCOMPLETE) && !err.contains("private or mesh"),
        "local-only reached the issuer:\n{err}"
    );
    assert!(!err.contains("Fields Chat"), "{err}");
    assert!(!cache.exists(), "cache remains: {err}");
    assert!(
        out.status.success() || err.contains("logout incomplete"),
        "{err}"
    );
    assert!(
        err.contains("logged out") || err.contains("logout incomplete"),
        "{err}"
    );
    if err.contains("no token store backend is available") {
        assert!(out.status.success(), "{err}");
        assert!(err.contains("logged out"), "{err}");
    }
}

#[test]
fn bin_unknown_logout_and_login_flags_are_usage() {
    for args in [
        ["--logout", "--local-only", "--extra"],
        ["--login", "--fresh", "--extra"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_fi-auth"))
            .args(args)
            .env_clear()
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty());
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(err.contains("usage: fi-auth"), "{err}");
        assert_no_tokens(&err);
    }
}

#[test]
fn keychain_entry_is_per_client_and_issuer() {
    assert_eq!(KEYCHAIN_SERVICE, "com.fieldsintelligence.fi-auth");
    assert_eq!(
        keychain_account(
            "https://ai.fieldsintelligence.com/application/o/fi-auth/",
            "fi-auth"
        ),
        "fi-auth@https://ai.fieldsintelligence.com/application/o/fi-auth/"
    );
}
