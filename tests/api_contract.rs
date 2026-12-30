//! Direct checks of the cache path, scope, and keychain-probe API.
#![cfg(unix)]
mod common;

use common::{discovery_doc, MockServer};
use fi_auth::cache::{check_cache_path, default_cache_path, CachePathError, PREFLIGHT_CACHE_EXIT};
use fi_auth::callback::Limits;
use fi_auth::config::OidcConfig;
use fi_auth::login::run_login;
use fi_auth::messages::REFRESH_TOKEN_MAY_BE_LIVE;
use fi_auth::oidc::authorize_scope;
use fi_auth::store::{
    keychain_account, login_store_from, MemoryStore, SecretStore, StoreError, KEYCHAIN_SERVICE,
    PROBE_ACCOUNT, PROBE_VALUE,
};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const LINE: &str = "fi-auth: a refresh token may still be live at the issuer; it was not stored";

#[test]
fn relative_or_empty_fi_auth_cache_is_an_error_and_xdg_relative_is_ignored() {
    #[cfg(windows)]
    let (xdg_abs, home_abs) = (r"C:\c", r"C:\h");
    #[cfg(not(windows))]
    let (xdg_abs, home_abs) = ("/c", "/h");

    let rel = default_cache_path(|k| match k {
        "FI_AUTH_CACHE" => Some("rel.json".into()),
        "XDG_CACHE_HOME" => Some(xdg_abs.into()),
        "HOME" => Some(home_abs.into()),
        _ => None,
    });
    let empty = default_cache_path(|k| match k {
        "FI_AUTH_CACHE" => Some(String::new()),
        "XDG_CACHE_HOME" => Some(xdg_abs.into()),
        "HOME" => Some(home_abs.into()),
        _ => None,
    });
    let xdg_relative = default_cache_path(|k| match k {
        "XDG_CACHE_HOME" => Some("rel".into()),
        "HOME" => Some(home_abs.into()),
        _ => None,
    });
    for (label, got) in [("relative", rel), ("empty", empty)] {
        let err = match got {
            Err(err @ CachePathError::NotAbsolute) => err,
            other => panic!("{label} FI_AUTH_CACHE returned {other:?}"),
        };
        let text = err.to_string();
        assert!(
            text.contains("FI_AUTH_CACHE"),
            "{label} error did not name the variable: {text}"
        );
    }
    assert_eq!(
        xdg_relative.unwrap(),
        std::path::PathBuf::from(home_abs)
            .join(".cache")
            .join("fi-auth")
            .join("token.json"),
        "a relative XDG_CACHE_HOME must still be ignored"
    );
}

#[test]
fn shared_stderr_line_and_preflight_cache_exit_code() {
    assert_eq!(REFRESH_TOKEN_MAY_BE_LIVE, LINE);
    assert_eq!(PREFLIGHT_CACHE_EXIT, 5);
}

#[test]
fn authorize_scope_keeps_offline_access_when_a_refresh_token_can_be_stored() {
    assert_eq!(
        authorize_scope("openid offline_access", true),
        "openid offline_access"
    );
    assert_eq!(authorize_scope("openid", true), "openid offline_access");
    assert_eq!(authorize_scope("", true), "openid offline_access");
    assert_eq!(
        authorize_scope("profile email", true),
        "openid offline_access profile email"
    );
    assert_eq!(
        authorize_scope("offline_access openid profile", true),
        "openid offline_access profile"
    );
    assert_eq!(
        authorize_scope("openid offline_access tenant_id offline_access", true),
        "openid offline_access tenant_id"
    );
}

#[test]
fn authorize_scope_strips_offline_access_when_a_refresh_token_cannot_be_stored() {
    assert_eq!(authorize_scope("openid offline_access", false), "openid");
    assert_eq!(authorize_scope("openid", false), "openid");
    assert_eq!(authorize_scope("", false), "openid");
    assert_eq!(
        authorize_scope("profile email", false),
        "openid profile email"
    );
    assert_eq!(
        authorize_scope("offline_access openid profile", false),
        "openid profile"
    );
    assert_eq!(
        authorize_scope("openid offline_access tenant_id", false),
        "openid tenant_id"
    );
    assert_eq!(
        authorize_scope("offline_access offline_access", false),
        "openid"
    );
}

#[test]
fn probe_account_is_fixed_and_memory_store_reuses_unavailable() {
    assert_eq!(PROBE_ACCOUNT, "fi-auth-probe");
    assert_eq!(PROBE_VALUE, "fi-auth-probe");
    assert_ne!(
        PROBE_ACCOUNT,
        keychain_account(
            "https://ai.fieldsintelligence.com/application/o/fi-auth/",
            "fi-auth"
        )
    );
    assert!(!PROBE_ACCOUNT.contains('@'));
    let store = MemoryStore::with("synthetic-refresh-token");
    assert!(store.can_persist_refresh());
    assert_eq!(store.peek().as_deref(), Some("synthetic-refresh-token"));
    store.unavailable.store(true, Ordering::SeqCst);
    assert!(!store.can_persist_refresh());
    assert_eq!(
        store.peek().as_deref(),
        Some("synthetic-refresh-token"),
        "probe cleared the stored secret"
    );
}

#[test]
fn keyring_open_failure_yields_a_store_that_cannot_persist() {
    let store = login_store_from(Err(StoreError::Unavailable("no DBus session bus".into())));
    assert!(!store.can_persist_refresh());
    assert!(store.set("synthetic-refresh-token").is_err());
    assert!(store.get().is_err());
}

#[test]
fn cache_check_needs_no_store_or_client() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("new").join("token.json");
    check_cache_path(&path).unwrap();
    assert!(path.parent().unwrap().is_dir());
    assert!(!path.exists());

    let existing = dir.path().join("token.json");
    std::fs::write(&existing, b"leave-me").unwrap();
    check_cache_path(&existing).unwrap();
    assert_eq!(std::fs::read(&existing).unwrap(), b"leave-me");

    let as_dir = dir.path().join("dir-cache");
    std::fs::create_dir(&as_dir).unwrap();
    let err = check_cache_path(&as_dir).unwrap_err();
    assert!(err.contains("directory"), "{err}");
    assert!(err.starts_with("fi-auth: "), "{err}");
}

#[test]
fn store_probe_runs_before_discovery() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let server = MockServer::start(1, |method, target, base| {
        assert_eq!(method, "GET");
        assert!(target.contains("openid-configuration"), "{target}");
        (
            500,
            "text/plain",
            discovery_doc(&format!("{base}/o/"), base, Some(&["S256"])),
        )
    });
    let requests = server.requests.clone();
    let seen = AtomicBool::new(false);
    struct Probe {
        requests: Arc<Mutex<Vec<common::Recorded>>>,
        seen: AtomicBool,
    }
    impl SecretStore for Probe {
        fn get(&self) -> Result<Option<String>, StoreError> {
            panic!("login read the store");
        }
        fn set(&self, _: &str) -> Result<(), StoreError> {
            panic!("login wrote the store");
        }
        fn delete(&self) -> Result<(), StoreError> {
            panic!("login deleted the store");
        }
        fn can_persist_refresh(&self) -> bool {
            assert!(
                self.requests.lock().unwrap().is_empty(),
                "store probe ran after a request was issued"
            );
            self.seen.store(true, Ordering::SeqCst);
            false
        }
    }
    let store = Probe { requests, seen };
    let cfg = OidcConfig {
        issuer: format!("{}/application/o/fields/", server.base),
        client_id: "synthetic-client".into(),
        scope: "openid offline_access".into(),
        password_change_url: None,
        mfa_register_url: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let redirect = format!("http://{}/callback", listener.local_addr().unwrap());
    let result = run_login(
        &cfg,
        &dir.path().join("t.json"),
        &store,
        listener,
        &redirect,
        Limits {
            login_timeout: Duration::from_secs(5),
            ..Limits::production()
        },
        |_| panic!("browser opened after discovery failed"),
        &common::PublicResolver,
        &common::NoConnector,
        &mut Vec::new(),
    );
    assert!(store.seen.load(Ordering::SeqCst), "probe was not called");
    assert!(result.is_err());
    let reqs = server.join();
    assert_eq!(reqs.len(), 1, "{reqs:?}");
}

#[test]
fn bad_cache_path_does_not_probe_the_store() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let seen = AtomicBool::new(false);
    struct PanicStore<'a>(&'a AtomicBool);
    impl SecretStore for PanicStore<'_> {
        fn get(&self) -> Result<Option<String>, StoreError> {
            panic!("get");
        }
        fn set(&self, _: &str) -> Result<(), StoreError> {
            panic!("set");
        }
        fn delete(&self) -> Result<(), StoreError> {
            panic!("delete");
        }
        fn can_persist_refresh(&self) -> bool {
            self.0.store(true, Ordering::SeqCst);
            panic!("probe ran before the cache path was rejected");
        }
    }
    let server = MockServer::start_idle(|_, _, _| (500, "text/plain", String::new()));
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("not-a-file");
    std::fs::create_dir(&cache).unwrap();
    let cfg = OidcConfig {
        issuer: format!("{}/application/o/fields/", server.base),
        client_id: "synthetic-client".into(),
        scope: "openid".into(),
        password_change_url: None,
        mfa_register_url: None,
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let redirect = format!("http://{}/callback", listener.local_addr().unwrap());
    let result = run_login(
        &cfg,
        &cache,
        &PanicStore(&seen),
        listener,
        &redirect,
        Limits {
            login_timeout: Duration::from_secs(5),
            ..Limits::production()
        },
        |_| panic!("browser opened"),
        &common::PublicResolver,
        &common::NoConnector,
        &mut Vec::new(),
    );
    let reqs = server.finish();
    assert!(result.is_err(), "{result:?}");
    assert!(!seen.load(Ordering::SeqCst), "store was probed");
    assert!(reqs.is_empty(), "{reqs:?}");
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[test]
fn real_keyring_probe_does_not_touch_the_client_account() {
    if std::env::var("FIELDS_REAL_KEYRING").as_deref() != Ok("1") {
        println!("fi-auth: skipping real keyring probe test; FIELDS_REAL_KEYRING is not 1");
        return;
    }
    use fi_auth::store::KeyringStore;
    const ISSUER: &str = "https://fi-auth-ci.invalid/probe-account/";
    const CLIENT_ID: &str = "fi-auth-ci-probe-client";
    const DUMMY: &str = "dummy-refresh-token-not-a-credential";

    let store = KeyringStore::new(ISSUER, CLIENT_ID).expect("open Secret Service entry");
    let _cleanup = RemoveDummy(&store);
    let _probe = RemoveProbe;
    store.delete().expect("clear leftover dummy");
    store.set(DUMMY).expect("store dummy");
    assert!(
        store.can_persist_refresh(),
        "unlocked keyring probe returned false"
    );
    assert_eq!(
        store.get().expect("read client account").as_deref(),
        Some(DUMMY),
        "probe replaced the client account"
    );
    let probe = keyring::Entry::new(KEYCHAIN_SERVICE, PROBE_ACCOUNT).expect("probe entry");
    match probe.get_password() {
        Err(keyring::Error::NoEntry) => {}
        other => panic!("probe account should have been deleted, got {other:?}"),
    }
    store.delete().expect("delete dummy");
}

struct RemoveDummy<'a>(&'a fi_auth::store::KeyringStore);

impl Drop for RemoveDummy<'_> {
    fn drop(&mut self) {
        let _ = self.0.delete();
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
struct RemoveProbe;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
impl Drop for RemoveProbe {
    fn drop(&mut self) {
        if let Ok(entry) = keyring::Entry::new(KEYCHAIN_SERVICE, PROBE_ACCOUNT) {
            let _ = entry.delete_credential();
        }
    }
}
