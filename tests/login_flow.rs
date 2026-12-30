//! End-to-end login against local mocks. Synthetic values only.
#![cfg(unix)]
mod common;

use common::{browse, browse_fresh, discovery_doc, BrowserRun, MockServer, Recorded};
use fi_auth::callback::{CallbackError, Limits};
use fi_auth::config::OidcConfig;
use fi_auth::login::{login_command, login_command_with, run_login, run_login_with, BrowserOpener};
use fi_auth::pkce::challenge_s256;
use fi_auth::store::MemoryStore;
use std::net::{IpAddr, Ipv4Addr, TcpListener};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Mutex;
use std::thread::JoinHandle;
use std::time::Duration;

const RT: &str = "synthetic-rt";

fn idp(token_body: &'static str) -> MockServer {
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
        ("POST", "/application/o/token/") => (200, "application/json", token_body.into()),
        _ => (404, "text/plain", String::new()),
    })
}

const WITH_RT: &str = r#"{"access_token":"synthetic-at","token_type":"Bearer","expires_in":3600,"refresh_token":"synthetic-rt","id_token":"synthetic.id"}"#;
const WITHOUT_RT: &str =
    r#"{"access_token":"synthetic-at","token_type":"Bearer","expires_in":3600}"#;

struct Run {
    outcome: fi_auth::login::LoginOutcome,
    authorize: url::Url,
    requests: Vec<Recorded>,
    redirect: String,
}

fn login(server: MockServer, cache: &Path, store: &MemoryStore) -> Run {
    login_with_scope(server, cache, store, "openid offline_access", false)
}

fn host_ip(url: &url::Url) -> IpAddr {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => IpAddr::V4(ip),
        Some(url::Host::Ipv6(ip)) => IpAddr::V6(ip),
        _ => panic!("{url} is not an address"),
    }
}

fn login_limits(login_timeout: Duration) -> Limits {
    Limits {
        login_timeout,
        ..Limits::production()
    }
}

fn callback_listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0")
        .unwrap_or_else(|e| panic!("callback listener failed to bind 127.0.0.1: {e}"))
}

fn login_with_scope(
    server: MockServer,
    cache: &Path,
    store: &MemoryStore,
    scope: &str,
    fresh: bool,
) -> Run {
    let cfg = OidcConfig {
        issuer: format!("{}/application/o/fields/", server.base),
        client_id: "synthetic-client".into(),
        scope: scope.to_string(),
        password_change_url: None,
        mfa_register_url: None,
    };
    let listener = callback_listener();
    let redirect = format!("http://{}/callback", listener.local_addr().unwrap());
    let mut browser = None;
    let resolver = common::PublicResolver;
    let connector = common::NoConnector;
    let outcome = run_login_with(
        &cfg,
        cache,
        store,
        listener,
        &redirect,
        login_limits(Duration::from_secs(20)),
        |start| {
            // login shows only a loopback start link, never the authorize URL.
            assert_eq!(host_ip(start), IpAddr::V4(Ipv4Addr::LOCALHOST));
            assert_eq!(start.path(), "/start");
            let csrf: Vec<_> = start
                .query_pairs()
                .filter(|(key, _)| key == "csrf")
                .map(|(_, value)| value.into_owned())
                .collect();
            assert_eq!(csrf.len(), 1, "{}", start);
            assert!(!csrf[0].is_empty());
            browser = Some(browse(start.clone(), |state| {
                format!("code=synthetic-code&state={state}")
            }));
        },
        &resolver,
        &connector,
        &mut Vec::new(),
        fresh,
    )
    .unwrap();
    let seen = browser.unwrap().join().unwrap();
    assert!(seen.callback_response.starts_with("HTTP/1.1 200"));
    let authorize = seen.authorize;
    Run {
        outcome,
        authorize,
        requests: server.join(),
        redirect,
    }
}

fn form_get(r: &Recorded, k: &str) -> Option<String> {
    r.form().into_iter().find(|(n, _)| n == k).map(|(_, v)| v)
}

#[test]
fn login_saves_access_token_and_id_token_to_file_and_refresh_token_only_to_keychain() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("fi-auth").join("token.json");
    let store = MemoryStore::default();
    let run = login(idp(WITH_RT), &cache, &store);
    assert!(run.outcome.refresh_saved);
    assert_eq!(store.peek().as_deref(), Some(RT));

    let raw = std::fs::read_to_string(&cache).unwrap();
    assert!(!raw.contains(RT), "no refresh token in the file");
    assert!(raw.contains("synthetic.id"), "id token stored for logout");
    assert!(!raw.contains("synthetic-code"));
    let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["access_token"], "synthetic-at");
    assert_eq!(v["expires_at"].as_u64(), Some(run.outcome.expires_at));
    #[cfg(unix)]
    assert_eq!(
        std::fs::metadata(&cache).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let token_req = &run.requests[1];
    assert_eq!(
        form_get(token_req, "code").as_deref(),
        Some("synthetic-code")
    );
    assert_eq!(
        form_get(token_req, "redirect_uri"),
        Some(run.redirect.clone())
    );
    assert_eq!(form_get(token_req, "client_secret"), None);
}

/// The challenge sent in the browser URL is S256 of the verifier sent to the
/// token endpoint, so a code redeemed without that verifier is useless.
#[test]
fn login_challenge_is_s256_of_the_verifier_sent() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let store = MemoryStore::default();
    let run = login(idp(WITH_RT), &dir.path().join("t.json"), &store);
    let q: Vec<(String, String)> = run.authorize.query_pairs().into_owned().collect();
    let get = |k: &str| q.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    assert_eq!(get("code_challenge_method").as_deref(), Some("S256"));
    assert_eq!(get("scope").as_deref(), Some("openid offline_access"));
    let verifier = form_get(&run.requests[1], "code_verifier").unwrap();
    assert!(fi_auth::pkce::is_valid_verifier(&verifier));
    assert_eq!(get("code_challenge"), Some(challenge_s256(&verifier)));
}

/// The gateway rejects an access token with no `tenant_id` claim. With no
/// env var and no config file, `run_login` must ask for that scope.
/// The loader closure ignores the process environment, so a leftover
/// `FIELDS_OIDC_SCOPE` cannot leak into this test or out of it.
#[test]
fn default_login_authorize_request_sends_tenant_id() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let loaded = fi_auth::config::load(|_| None, None).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let store = MemoryStore::default();
    let run = login_with_scope(
        idp(WITH_RT),
        &dir.path().join("t.json"),
        &store,
        &loaded.scope,
        false,
    );
    let scopes: Vec<String> = run
        .authorize
        .query_pairs()
        .filter(|(k, _)| k == "scope")
        .map(|(_, v)| v.into_owned())
        .collect();
    assert_eq!(scopes.len(), 1, "one scope parameter: {scopes:?}");
    let parts: Vec<&str> = scopes[0].split_whitespace().collect();
    assert!(
        parts.contains(&"tenant_id"),
        "default authorize scope was {:?}",
        scopes[0]
    );
    assert_eq!(scopes[0], "openid offline_access tenant_id");
}

#[test]
fn login_without_refresh_token_clears_a_stale_entry() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let store = MemoryStore::with("synthetic-stale-rt");
    let run = login(idp(WITHOUT_RT), &dir.path().join("t.json"), &store);
    assert!(!run.outcome.refresh_saved);
    assert_eq!(store.peek(), None);
}

/// A refresh token that cannot be stored must not be kept, and the access
/// token cache must not be written.
#[test]
fn login_with_keychain_down_does_not_keep_an_issued_refresh_token() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let server = idp(WITH_RT);
    let cfg = OidcConfig {
        issuer: format!("{}/application/o/fields/", server.base),
        client_id: "synthetic-client".into(),
        scope: "openid offline_access".into(),
        password_change_url: None,
        mfa_register_url: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("t.json");
    let store = MemoryStore::default();
    store.unavailable.store(true, Ordering::SeqCst);
    let listener = callback_listener();
    let redirect = format!("http://{}/callback", listener.local_addr().unwrap());
    let mut browser = None;
    let resolver = common::PublicResolver;
    let connector = common::NoConnector;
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
        &resolver,
        &connector,
        &mut Vec::new(),
    );
    browser.unwrap().join().unwrap();
    assert!(
        result.is_err(),
        "login kept going after a refresh token was not stored: {result:?}"
    );
    assert_eq!(
        result.unwrap_err(),
        "fi-auth: a refresh token may still be live at the issuer; it was not stored"
    );
    assert!(
        !cache.exists(),
        "cache file does not exist when the refresh token was not stored"
    );
    assert_eq!(store.peek(), None);
    server.join();
}

#[test]
fn login_with_forged_state_writes_nothing() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let server = MockServer::start(1, |_, _, base| {
        (
            200,
            "application/json",
            discovery_doc(&format!("{base}/o/f/"), base, Some(&["S256"])),
        )
    });
    let cfg = OidcConfig {
        issuer: format!("{}/o/f/", server.base),
        client_id: "synthetic-client".into(),
        scope: "openid".into(),
        password_change_url: None,
        mfa_register_url: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("token.json");
    let store = MemoryStore::default();
    let limits = common::fast_login_limits();
    let listener = callback_listener();
    let redirect = format!("http://{}/callback", listener.local_addr().unwrap());
    let mut browser = None;
    let resolver = common::PublicResolver;
    let connector = common::NoConnector;
    let r = run_login(
        &cfg,
        &cache,
        &store,
        listener,
        &redirect,
        limits,
        |start| {
            browser = Some(browse(start.clone(), |_| "code=c&state=forged".into()));
        },
        &resolver,
        &connector,
        &mut Vec::new(),
    );
    browser.unwrap().join().unwrap();
    assert_eq!(r.unwrap_err(), CallbackError::Timeout.to_string());
    assert!(!cache.exists());
    assert_eq!(store.peek(), None);
    server.join();
}

#[test]
fn login_fails_closed_when_discovery_lacks_s256() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let server = MockServer::start(1, |_, _, base| {
        (
            200,
            "application/json",
            discovery_doc(&format!("{base}/o/f/"), base, Some(&["plain"])),
        )
    });
    let cfg = OidcConfig {
        issuer: format!("{}/o/f/", server.base),
        client_id: "synthetic-client".into(),
        scope: "openid".into(),
        password_change_url: None,
        mfa_register_url: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("token.json");
    let store = MemoryStore::default();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut shown = false;
    let resolver = common::PublicResolver;
    let connector = common::NoConnector;
    let r = run_login(
        &cfg,
        &cache,
        &store,
        listener,
        "http://127.0.0.1:1/callback",
        login_limits(Duration::from_secs(5)),
        |_| shown = true,
        &resolver,
        &connector,
        &mut Vec::new(),
    );
    assert!(r.is_err());
    assert!(!shown, "no authorize URL without S256");
    assert!(!cache.exists());
    server.join();
}

/// Records URLs passed to [`BrowserOpener::open`] and, when asked, drives the
/// loopback flow the way a browser would. Never spawns `open` or `xdg-open`.
struct RecordingOpener {
    urls: Mutex<Vec<String>>,
    fail: bool,
    browser: Mutex<Option<JoinHandle<BrowserRun>>>,
}

impl RecordingOpener {
    fn new(fail: bool) -> Self {
        Self {
            urls: Mutex::new(Vec::new()),
            fail,
            browser: Mutex::new(None),
        }
    }
}

impl BrowserOpener for RecordingOpener {
    fn open(&self, url: &str) -> Result<(), String> {
        self.urls.lock().unwrap().push(url.to_string());
        let start: url::Url = url.parse().map_err(|_| "bad url".to_string())?;
        let handle = browse(start, |state| format!("code=synthetic-code&state={state}"));
        *self.browser.lock().unwrap() = Some(handle);
        if self.fail {
            Err("browser unavailable".into())
        } else {
            Ok(())
        }
    }
}

fn opener_urls(opener: &RecordingOpener) -> Vec<String> {
    opener.urls.lock().unwrap().clone()
}

/// `login` opens the loopback `/start` URL (not the IdP authorize URL, so
/// the state and PKCE challenge stay out of the opener's argv). When the
/// opener succeeds, that link is not printed.
#[test]
fn login_opens_the_start_url_once_and_does_not_print_it() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("t.json");
    let server = idp(WITH_RT);
    let cfg = OidcConfig {
        issuer: format!("{}/application/o/fields/", server.base),
        client_id: "synthetic-client".into(),
        scope: "openid offline_access".into(),
        password_change_url: None,
        mfa_register_url: None,
    };
    let store = MemoryStore::default();
    let listener = callback_listener();
    let start = format!("http://{}/start", listener.local_addr().unwrap());
    let redirect = format!("http://{}/callback", listener.local_addr().unwrap());
    let opener = RecordingOpener::new(false);
    let mut err = Vec::new();
    let resolver = common::PublicResolver;
    let connector = common::NoConnector;
    let ok = login_command(
        &cfg,
        &cache,
        &store,
        listener,
        &redirect,
        login_limits(Duration::from_secs(5)),
        &opener,
        &mut err,
        &resolver,
        &connector,
    );
    let stderr = String::from_utf8(err).unwrap();
    let urls = opener_urls(&opener);
    assert_eq!(urls.len(), 1, "opener invoked once; stderr:\n{stderr}");
    let opened: url::Url = urls[0].parse().unwrap();
    assert!(opened.as_str().starts_with(&start), "{}", opened);
    assert_eq!(opened.path(), "/start");
    assert!(opened.query().unwrap_or("").starts_with("csrf="));
    assert_eq!(host_ip(&opened), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert!(
        !opened.as_str().contains("code_challenge"),
        "opener gets /start, not the authorize URL"
    );
    assert!(
        !stderr.contains(&start),
        "link is not printed when the browser opens:\n{stderr}"
    );
    assert!(
        stderr.contains("Opening your browser to sign in..."),
        "{stderr}"
    );
    assert!(!stderr.contains("code_challenge"), "{stderr}");
    assert!(!stderr.contains("synthetic"), "{stderr}");
    assert!(ok, "{stderr}");
    opener
        .browser
        .lock()
        .unwrap()
        .take()
        .unwrap()
        .join()
        .unwrap();
    server.join();
}

#[test]
fn login_prints_the_start_url_when_the_opener_fails_and_still_completes() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("t.json");
    let server = idp(WITH_RT);
    let cfg = OidcConfig {
        issuer: format!("{}/application/o/fields/", server.base),
        client_id: "synthetic-client".into(),
        scope: "openid offline_access".into(),
        password_change_url: None,
        mfa_register_url: None,
    };
    let store = MemoryStore::default();
    let listener = callback_listener();
    let start = format!("http://{}/start", listener.local_addr().unwrap());
    let redirect = format!("http://{}/callback", listener.local_addr().unwrap());
    let opener = RecordingOpener::new(true);
    let mut err = Vec::new();
    let resolver = common::PublicResolver;
    let connector = common::NoConnector;
    let ok = login_command(
        &cfg,
        &cache,
        &store,
        listener,
        &redirect,
        login_limits(Duration::from_secs(5)),
        &opener,
        &mut err,
        &resolver,
        &connector,
    );
    let stderr = String::from_utf8(err).unwrap();
    let urls = opener_urls(&opener);
    assert_eq!(urls.len(), 1, "opener invoked once; stderr:\n{stderr}");
    assert!(urls[0].starts_with(&start), "{}", urls[0]);
    assert!(urls[0].contains("csrf="), "{}", urls[0]);
    assert!(
        stderr.contains(&start),
        "fallback prints the link:\n{stderr}"
    );
    assert!(
        !stderr.contains("Opening your browser to sign in..."),
        "{stderr}"
    );
    assert!(!stderr.contains("code_challenge"), "{stderr}");
    assert!(!stderr.contains("synthetic-at"), "{stderr}");
    assert!(!stderr.contains("synthetic-rt"), "{stderr}");
    assert!(!stderr.contains("synthetic-code"), "{stderr}");
    assert!(ok, "{stderr}");
    let raw = std::fs::read_to_string(&cache).unwrap();
    assert!(raw.contains("synthetic-at"));
    assert!(!raw.contains("synthetic-rt"));
    opener
        .browser
        .lock()
        .unwrap()
        .take()
        .unwrap()
        .join()
        .unwrap();
    server.join();
}

fn prompt_values(url: &url::Url) -> Vec<String> {
    url.query_pairs()
        .filter(|(key, _)| key == "prompt")
        .map(|(_, value)| value.into_owned())
        .collect()
}

fn token_posts(requests: &[Recorded]) -> Vec<&Recorded> {
    requests
        .iter()
        .filter(|r| r.method == "POST" && r.target == "/application/o/token/")
        .collect()
}

fn run_fresh_login(
    cache: &Path,
    store: &MemoryStore,
    probe_query: impl FnOnce(&str) -> String + Send + 'static,
    final_code: &'static str,
) -> (
    fi_auth::login::LoginOutcome,
    BrowserRun,
    Vec<Recorded>,
    String,
) {
    let server = idp(WITH_RT);
    let cfg = OidcConfig {
        issuer: format!("{}/application/o/fields/", server.base),
        client_id: "synthetic-client".into(),
        scope: "openid offline_access".into(),
        password_change_url: None,
        mfa_register_url: None,
    };
    let listener = callback_listener();
    let redirect = format!("http://{}/callback", listener.local_addr().unwrap());
    let mut browser = None;
    let outcome = run_login_with(
        &cfg,
        cache,
        store,
        listener,
        &redirect,
        login_limits(Duration::from_secs(20)),
        |start| {
            browser = Some(browse_fresh(start.clone(), probe_query, move |state| {
                format!("code={final_code}&state={state}")
            }));
        },
        &common::PublicResolver,
        &common::NoConnector,
        &mut Vec::new(),
        true,
    )
    .unwrap();
    let seen = browser.unwrap().join().unwrap();
    (outcome, seen, server.join(), redirect)
}

/// `login --fresh` probes with `prompt=none`. A login without the flag
/// does not send `prompt`.
#[test]
fn login_fresh_probe_login_required_redirects_without_prompt() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("fresh-logged-out.json");
    let store = MemoryStore::default();
    let (outcome, seen, requests, _) = run_fresh_login(
        &cache,
        &store,
        |state| format!("error=login_required&state={state}"),
        "final-code-logged-out",
    );
    assert!(outcome.refresh_saved);
    let probe = seen.probe_authorize.expect("probe authorize URL");
    assert_eq!(prompt_values(&probe), vec!["none".to_string()]);
    assert!(
        seen.probe_callback_response
            .as_deref()
            .unwrap()
            .starts_with("HTTP/1.1 302"),
        "{:?}",
        seen.probe_callback_response
    );
    assert!(
        prompt_values(&seen.authorize).is_empty(),
        "final hop must omit prompt: {}",
        seen.authorize
    );
    assert!(!seen.authorize.as_str().contains("prompt=login"));
    assert!(!seen.authorize.as_str().contains("prompt=none"));
    let posts = token_posts(&requests);
    assert_eq!(posts.len(), 1, "token endpoint calls: {}", posts.len());
    assert_eq!(
        form_get(posts[0], "code").as_deref(),
        Some("final-code-logged-out")
    );
    let raw = std::fs::read_to_string(&cache).unwrap();
    assert!(raw.contains("synthetic-at"));
    assert_eq!(store.peek().as_deref(), Some(RT));

    let plain = login(
        idp(WITH_RT),
        &dir.path().join("plain.json"),
        &MemoryStore::default(),
    );
    assert!(
        prompt_values(&plain.authorize).is_empty(),
        "prompt without --fresh: {}",
        plain.authorize
    );
}

#[test]
fn login_fresh_probe_code_is_discarded_and_final_hop_uses_prompt_login() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("fresh-live-session.json");
    let store = MemoryStore::default();
    let (outcome, seen, requests, _) = run_fresh_login(
        &cache,
        &store,
        |state| format!("code=probe-code-must-not-exchange&state={state}"),
        "final-code-live-session",
    );
    assert!(outcome.refresh_saved);
    let probe = seen.probe_authorize.expect("probe authorize URL");
    assert_eq!(prompt_values(&probe), vec!["none".to_string()]);
    assert_eq!(prompt_values(&seen.authorize), vec!["login".to_string()]);
    let posts = token_posts(&requests);
    assert_eq!(posts.len(), 1, "token endpoint calls: {}", posts.len());
    assert_eq!(
        form_get(posts[0], "code").as_deref(),
        Some("final-code-live-session")
    );
    assert_ne!(
        form_get(posts[0], "code").as_deref(),
        Some("probe-code-must-not-exchange")
    );
    for req in &requests {
        assert!(
            !req.body.contains("probe-code-must-not-exchange"),
            "probe code was sent to the token endpoint: {}",
            req.body
        );
    }
    let raw = std::fs::read_to_string(&cache).unwrap();
    assert!(raw.contains("synthetic-at"));
    assert_eq!(store.peek().as_deref(), Some(RT));
}

#[test]
fn login_fresh_mismatched_probe_state_fails_closed() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let server = MockServer::start(1, |_, _, base| {
        (
            200,
            "application/json",
            discovery_doc(&format!("{base}/o/f/"), base, Some(&["S256"])),
        )
    });
    let cfg = OidcConfig {
        issuer: format!("{}/o/f/", server.base),
        client_id: "synthetic-client".into(),
        scope: "openid".into(),
        password_change_url: None,
        mfa_register_url: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("token.json");
    let store = MemoryStore::default();
    let listener = callback_listener();
    let redirect = format!("http://{}/callback", listener.local_addr().unwrap());
    let mut browser = None;
    let result = run_login_with(
        &cfg,
        &cache,
        &store,
        listener,
        &redirect,
        common::fast_login_limits(),
        |start| {
            browser = Some(browse(start.clone(), |_| {
                "error=login_required&state=forged".into()
            }));
        },
        &common::PublicResolver,
        &common::NoConnector,
        &mut Vec::new(),
        true,
    );
    let seen = browser.unwrap().join().unwrap();
    assert!(
        seen.callback_response.starts_with("HTTP/1.1 400")
            || seen
                .probe_callback_response
                .as_deref()
                .is_some_and(|r| r.starts_with("HTTP/1.1 400")),
        "probe CSRF was not rejected: {}",
        seen.callback_response
    );
    assert_eq!(result.unwrap_err(), CallbackError::Timeout.to_string());
    assert!(!cache.exists());
    assert_eq!(store.peek(), None);
    server.join();
}

/// The command wrapper `main` calls must pass the `--fresh` flag through.
#[test]
fn login_fresh_command_wrapper_uses_the_probe() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let server = idp(WITH_RT);
    let cfg = OidcConfig {
        issuer: format!("{}/application/o/fields/", server.base),
        client_id: "synthetic-client".into(),
        scope: "openid offline_access".into(),
        password_change_url: None,
        mfa_register_url: None,
    };
    let listener = callback_listener();
    let redirect = format!("http://{}/callback", listener.local_addr().unwrap());
    let opener = RecordingOpener::new(false);
    let mut err = Vec::new();
    let ok = login_command_with(
        &cfg,
        &dir.path().join("cmd.json"),
        &MemoryStore::default(),
        listener,
        &redirect,
        login_limits(Duration::from_secs(20)),
        &opener,
        &mut err,
        &common::PublicResolver,
        &common::NoConnector,
        true,
    );
    let stderr = String::from_utf8(err).unwrap();
    assert!(ok, "{stderr}");
    let seen = opener
        .browser
        .lock()
        .unwrap()
        .take()
        .unwrap()
        .join()
        .unwrap();
    let probe = seen.probe_authorize.expect("probe authorize URL");
    assert_eq!(prompt_values(&probe), vec!["none".to_string()]);
    assert_eq!(prompt_values(&seen.authorize), vec!["login".to_string()]);
    server.join();
}
