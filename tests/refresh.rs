//! `print` with refresh: the refresh token comes only from the keychain
//! (an in-memory fake here), is sent only to the discovered token endpoint,
//! and every failure fails closed. Synthetic values only.
#![cfg(unix)]
mod common;

use common::{discovery_doc, MockServer};
use fi_auth::cache::{CachedToken, PrintError};
use fi_auth::config::OidcConfig;
use fi_auth::oidc::{http_client, refresh_grant, RefreshError};
use fi_auth::print::{run_print_with, REFRESH_BUDGET};
use fi_auth::store::{MemoryStore, SecretStore};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

const NOW: u64 = 2_000_000_000;
const OLD_AT: &str = "synthetic-old-access-token";
const NEW_AT: &str = "synthetic-new-access-token";
const OLD_RT: &str = "synthetic-old-refresh-token";
const NEW_RT: &str = "synthetic-new-refresh-token";
const CLIENT_ID: &str = "synthetic-client";
const ISSUER_PATH: &str = "/application/o/fi-auth/";

fn run_print(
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
        &common::PublicResolver,
        &common::NoConnector,
        &mut Vec::new(),
    )
}

fn cfg(base: &str) -> OidcConfig {
    OidcConfig {
        issuer: format!("{base}{ISSUER_PATH}"),
        client_id: CLIENT_ID.into(),
        scope: "openid offline_access".into(),
        password_change_url: None,
        mfa_register_url: None,
    }
}

fn dead_base() -> String {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    format!("http://127.0.0.1:{port}")
}

fn write_cache(dir: &Path, token: &str, expires_at: u64) -> PathBuf {
    let p = dir.join("token.json");
    fs::write(
        &p,
        serde_json::json!({"access_token": token, "expires_at": expires_at}).to_string(),
    )
    .unwrap();
    #[cfg(unix)]
    #[cfg(unix)]
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    p
}

/// Discovery (endpoints outside the issuer path) and a token endpoint that
/// answers with `token_body`.
fn idp(token_status: u16, token_body: String) -> MockServer {
    MockServer::start(2, move |method, target, base| match (method, target) {
        ("GET", t) if t == format!("{ISSUER_PATH}.well-known/openid-configuration") => (
            200,
            "application/json",
            discovery_doc(&format!("{base}{ISSUER_PATH}"), base, Some(&["S256"])),
        ),
        ("POST", "/application/o/token/") => (token_status, "application/json", token_body.clone()),
        _ => (404, "text/plain", String::new()),
    })
}

fn refreshed(rotate: bool) -> String {
    let mut v = serde_json::json!({
        "access_token": NEW_AT,
        "token_type": "Bearer",
        "expires_in": 3600,
        "id_token": "synthetic.id.token"
    });
    if rotate {
        v["refresh_token"] = NEW_RT.into();
    }
    v.to_string()
}

fn assert_no_token_material(e: &PrintError) {
    let s = e.to_string();
    for t in [OLD_AT, NEW_AT, OLD_RT, NEW_RT] {
        assert!(!s.contains(t), "{s}");
    }
}

#[test]
fn valid_cache_is_printed_without_keychain_or_network() {
    let d = tempfile::tempdir().unwrap();
    let p = write_cache(d.path(), OLD_AT, NOW + 3600);
    let store = MemoryStore::default();
    store.unavailable.store(true, Ordering::SeqCst);
    let got = run_print(&p, &cfg(&dead_base()), &store, NOW, REFRESH_BUDGET).unwrap();
    assert_eq!(got, OLD_AT);
}

#[test]
fn expired_cache_refreshes_and_rotates() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let p = write_cache(d.path(), OLD_AT, NOW - 10);
    let store = MemoryStore::with(OLD_RT);
    let server = idp(200, refreshed(true));
    let got = run_print(&p, &cfg(&server.base), &store, NOW, REFRESH_BUDGET).unwrap();
    assert_eq!(got, NEW_AT);
    assert_eq!(
        store.peek().as_deref(),
        Some(NEW_RT),
        "rotated refresh token stored"
    );

    let raw = fs::read_to_string(&p).unwrap();
    let c: CachedToken = serde_json::from_str(&raw).unwrap();
    assert_eq!(c.access_token, NEW_AT);
    assert_eq!(c.expires_at, NOW + 3600);
    assert!(
        !raw.contains(OLD_RT) && !raw.contains(NEW_RT),
        "no refresh token in the file"
    );
    assert!(
        raw.contains("synthetic.id.token"),
        "id token from the refresh response is stored"
    );
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let reqs = server.join();
    assert_eq!(reqs.len(), 2);
    let r = &reqs[1];
    assert_eq!(r.target, "/application/o/token/", "the discovered endpoint");
    assert_eq!(
        r.header("authorization"),
        None,
        "no client secret / basic auth"
    );
    let mut form = r.form();
    form.sort();
    assert_eq!(
        form,
        vec![
            ("client_id".to_string(), CLIENT_ID.to_string()),
            ("grant_type".to_string(), "refresh_token".to_string()),
            ("refresh_token".to_string(), OLD_RT.to_string()),
        ]
    );
}

#[test]
fn missing_cache_refreshes() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("sub").join("token.json");
    let store = MemoryStore::with(OLD_RT);
    let server = idp(200, refreshed(true));
    assert_eq!(
        run_print(&p, &cfg(&server.base), &store, NOW, REFRESH_BUDGET).unwrap(),
        NEW_AT
    );
    server.join();
}

#[test]
fn malformed_cache_refreshes() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("token.json");
    fs::write(&p, "garbage").unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    let store = MemoryStore::with(OLD_RT);
    let server = idp(200, refreshed(false));
    assert_eq!(
        run_print(&p, &cfg(&server.base), &store, NOW, REFRESH_BUDGET).unwrap(),
        NEW_AT
    );
    server.join();
}

#[test]
fn no_rotation_keeps_the_old_refresh_token() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let p = write_cache(d.path(), OLD_AT, NOW - 10);
    let store = MemoryStore::with(OLD_RT);
    let server = idp(200, refreshed(false));
    assert_eq!(
        run_print(&p, &cfg(&server.base), &store, NOW, REFRESH_BUDGET).unwrap(),
        NEW_AT
    );
    assert_eq!(store.peek().as_deref(), Some(OLD_RT));
    server.join();
}

#[test]
fn no_refresh_token_fails_closed_without_network() {
    let d = tempfile::tempdir().unwrap();
    let p = write_cache(d.path(), OLD_AT, NOW - 10);
    let store = MemoryStore::default();
    let e = run_print(&p, &cfg(&dead_base()), &store, NOW, REFRESH_BUDGET).unwrap_err();
    assert_eq!(e, PrintError::NotLoggedIn);
    assert_no_token_material(&e);
}

#[test]
fn keychain_unavailable_fails_closed() {
    let d = tempfile::tempdir().unwrap();
    let p = write_cache(d.path(), OLD_AT, NOW - 10);
    let store = MemoryStore::with(OLD_RT);
    store.unavailable.store(true, Ordering::SeqCst);
    let e = run_print(&p, &cfg(&dead_base()), &store, NOW, REFRESH_BUDGET).unwrap_err();
    assert_eq!(e, PrintError::KeychainUnavailable);
    assert_no_token_material(&e);
}

#[test]
fn invalid_grant_fails_closed_and_deletes_the_entry() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let p = write_cache(d.path(), OLD_AT, NOW - 10);
    let store = MemoryStore::with(OLD_RT);
    let server = idp(
        400,
        r#"{"error":"invalid_grant","error_description":"synthetic-old-refresh-token is bad"}"#
            .into(),
    );
    let e = run_print(&p, &cfg(&server.base), &store, NOW, REFRESH_BUDGET).unwrap_err();
    assert_eq!(e, PrintError::RefreshRejected);
    assert_no_token_material(&e);
    assert_eq!(store.peek(), None, "dead refresh token removed");
    let c: CachedToken = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
    assert_eq!(c.access_token, OLD_AT, "cache untouched");
    server.join();
}

#[test]
fn other_token_errors_fail_closed_and_keep_the_entry() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    for (status, body) in [
        (500, "oops".to_string()),
        (400, r#"{"error":"invalid_client"}"#.to_string()),
        (200, r#"{"access_token":"x"}"#.to_string()),
        (200, "not json".to_string()),
    ] {
        let d = tempfile::tempdir().unwrap();
        let p = write_cache(d.path(), OLD_AT, NOW - 10);
        let store = MemoryStore::with(OLD_RT);
        let server = idp(status, body.clone());
        let e = run_print(&p, &cfg(&server.base), &store, NOW, REFRESH_BUDGET).unwrap_err();
        assert!(
            matches!(e, PrintError::RefreshFailed(_)),
            "{status} {body}: {e:?}"
        );
        assert_no_token_material(&e);
        assert_eq!(store.peek().as_deref(), Some(OLD_RT));
        server.join();
    }
}

#[test]
fn network_error_fails_closed_and_keeps_the_entry() {
    let d = tempfile::tempdir().unwrap();
    let p = write_cache(d.path(), OLD_AT, NOW - 10);
    let store = MemoryStore::with(OLD_RT);
    let e = run_print(&p, &cfg(&dead_base()), &store, NOW, REFRESH_BUDGET).unwrap_err();
    assert!(matches!(e, PrintError::RefreshFailed(_)), "{e:?}");
    assert_no_token_material(&e);
    assert_eq!(store.peek().as_deref(), Some(OLD_RT));
}

#[test]
fn discovery_failure_fails_closed() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let p = write_cache(d.path(), OLD_AT, NOW - 10);
    let store = MemoryStore::with(OLD_RT);
    // Discovery without S256: refuse to use it for refresh too.
    let server = MockServer::start(1, |_, _, base| {
        (
            200,
            "application/json",
            discovery_doc(&format!("{base}{ISSUER_PATH}"), base, Some(&["plain"])),
        )
    });
    let e = run_print(&p, &cfg(&server.base), &store, NOW, REFRESH_BUDGET).unwrap_err();
    assert!(matches!(e, PrintError::RefreshFailed(_)), "{e:?}");
    assert_eq!(
        server.join().len(),
        1,
        "no token request after failed discovery"
    );
    assert_eq!(store.peek().as_deref(), Some(OLD_RT));
}

#[test]
fn slow_server_times_out_within_budget() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let p = write_cache(d.path(), OLD_AT, NOW - 10);
    let store = MemoryStore::with(OLD_RT);
    let server = MockServer::start(1, |_, _, _| {
        std::thread::sleep(Duration::from_secs(3));
        (500, "text/plain", String::new())
    });
    let start = Instant::now();
    let e = run_print(&p, &cfg(&server.base), &store, NOW, Duration::from_secs(1)).unwrap_err();
    assert!(
        start.elapsed() < Duration::from_millis(2500),
        "{:?}",
        start.elapsed()
    );
    assert!(matches!(e, PrintError::RefreshFailed(_)), "{e:?}");
    assert_eq!(store.peek().as_deref(), Some(OLD_RT));
    server.join();
}

#[test]
fn keychain_write_failure_fails_closed_and_prints_nothing() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let p = write_cache(d.path(), OLD_AT, NOW - 10);
    let store = MemoryStore::with(OLD_RT);
    store.fail_set.store(true, Ordering::SeqCst);
    let server = idp(200, refreshed(true));
    let e = run_print(&p, &cfg(&server.base), &store, NOW, REFRESH_BUDGET).unwrap_err();
    assert_eq!(e, PrintError::KeychainUnavailable);
    assert_no_token_material(&e);
    let raw = fs::read_to_string(&p).unwrap();
    assert!(
        !raw.contains(NEW_AT),
        "no new access token cached without its refresh token"
    );
    server.join();
}

#[cfg(unix)]
#[test]
fn loose_or_odd_cache_is_refused_without_refreshing() {
    let d = tempfile::tempdir().unwrap();
    let p = write_cache(d.path(), OLD_AT, NOW + 3600);
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    let store = MemoryStore::with(OLD_RT);
    let e = run_print(&p, &cfg(&dead_base()), &store, NOW, REFRESH_BUDGET).unwrap_err();
    assert_eq!(e, PrintError::BadPermissions(0o644));
    assert_eq!(store.peek().as_deref(), Some(OLD_RT));

    let link = d.path().join("link.json");
    std::os::unix::fs::symlink(&p, &link).unwrap();
    let e = run_print(&link, &cfg(&dead_base()), &store, NOW, REFRESH_BUDGET).unwrap_err();
    assert_eq!(e, PrintError::NotRegularFile);
}

#[test]
fn concurrent_prints_refresh_once() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    // Two Goose sessions at expiry must not both spend a rotating refresh
    // token: the second waits on the lock, then finds the fresh cache.
    let d = tempfile::tempdir().unwrap();
    let p = write_cache(d.path(), OLD_AT, NOW - 10);
    let store = Arc::new(MemoryStore::with(OLD_RT));
    let server = idp(200, refreshed(true));
    let config = cfg(&server.base);
    let handles: Vec<_> = (0..2)
        .map(|_| {
            let (p, store, config) = (p.clone(), store.clone(), config.clone());
            std::thread::spawn(move || run_print(&p, &config, store.as_ref(), NOW, REFRESH_BUDGET))
        })
        .collect();
    for h in handles {
        assert_eq!(h.join().unwrap().unwrap(), NEW_AT);
    }
    assert_eq!(server.join().len(), 2, "one discovery + one refresh");
    assert_eq!(store.peek().as_deref(), Some(NEW_RT));
}

#[test]
fn refresh_grant_sends_only_refresh_token_and_client_id() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let server = idp(200, refreshed(true));
    // Spend the discovery slot so the next request is the token call.
    let _ =
        fi_auth::oidc::fetch_discovery(&http_client().unwrap(), &cfg(&server.base).issuer).unwrap();
    let endpoint: url::Url = format!("{}/application/o/token/", server.base)
        .parse()
        .unwrap();
    let t = refresh_grant(
        &http_client().unwrap(),
        &endpoint,
        OLD_RT,
        CLIENT_ID,
        Duration::from_secs(5),
        NOW,
    )
    .unwrap();
    assert_eq!(t.cached.access_token, NEW_AT);
    assert_eq!(t.refresh_token.as_deref(), Some(NEW_RT));
    let reqs = server.join();
    assert!(!reqs[1].body.contains("client_secret"));
    assert!(!reqs[1].body.contains("code_verifier"));
}

#[test]
fn refresh_grant_maps_invalid_grant_to_rejected() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let server = MockServer::start(1, |_, _, _| {
        (
            400,
            "application/json",
            r#"{"error":"invalid_grant"}"#.into(),
        )
    });
    let endpoint: url::Url = format!("{}/token/", server.base).parse().unwrap();
    let e = refresh_grant(
        &http_client().unwrap(),
        &endpoint,
        OLD_RT,
        CLIENT_ID,
        Duration::from_secs(5),
        NOW,
    )
    .unwrap_err();
    assert_eq!(e, RefreshError::Rejected);
    server.join();
}

#[test]
fn store_trait_object_is_usable() {
    let s: Box<dyn SecretStore> = Box::new(MemoryStore::default());
    assert_eq!(s.get().unwrap(), None);
    s.set("x").unwrap();
    assert_eq!(s.get().unwrap().as_deref(), Some("x"));
    s.delete().unwrap();
    s.delete().unwrap();
    assert_eq!(s.get().unwrap(), None);
}
