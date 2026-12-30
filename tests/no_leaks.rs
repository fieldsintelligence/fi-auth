//! fi-auth never prints or logs the authorization
//! code, the callback URL with its query, the PKCE verifier, the state, or
//! any token (except an access token on `print` stdout). When the browser
//! opens, `login` does not print the loopback link; the callback page
//! echoes nothing.
//! Synthetic values only; the IdP is a local mock.
#![cfg(unix)]
mod common;

use common::{browse, discovery_doc, BrowserRun, MockServer, Recorded};
use fi_auth::callback::{CallbackParams, Limits};
use fi_auth::config::OidcConfig;
use fi_auth::login::{login_command, BrowserOpener};
use fi_auth::store::MemoryStore;
use std::net::TcpListener;
use std::sync::Mutex;
use std::thread::JoinHandle;
use std::time::Duration;

const CODE: &str = "synthetic-auth-code-5f2a";
const AT: &str = "synthetic-access-token-77c1";
const RT: &str = "synthetic-refresh-token-9d0e";
const ID: &str = "synthetic.id.token";

struct Outcome {
    ok: bool,
    stderr: String,
    browser: Option<BrowserRun>,
    requests: Vec<Recorded>,
}

/// Runs the same login entry point `main` uses, with stderr captured.
/// `requests`: how many IdP calls the mock serves (1 = discovery only).
fn login_limits(login_timeout: Duration) -> Limits {
    Limits {
        login_timeout,
        ..Limits::production()
    }
}

fn run(
    token_status: u16,
    token_body: String,
    query: fn(&str) -> String,
    s256: bool,
    requests: usize,
) -> Outcome {
    run_for(
        token_status,
        token_body,
        query,
        s256,
        requests,
        login_limits(Duration::from_secs(20)),
    )
}

fn run_for(
    token_status: u16,
    token_body: String,
    query: fn(&str) -> String,
    s256: bool,
    requests: usize,
    limits: Limits,
) -> Outcome {
    let server = MockServer::start(requests, move |method, target, base| {
        match (method, target) {
            ("GET", "/application/o/fi-auth/.well-known/openid-configuration") => (
                200,
                "application/json",
                discovery_doc(
                    &format!("{base}/application/o/fi-auth/"),
                    base,
                    Some(if s256 { &["S256"] } else { &["plain"] }),
                ),
            ),
            ("POST", "/application/o/token/") => {
                (token_status, "application/json", token_body.clone())
            }
            _ => (404, "text/plain", String::new()),
        }
    });
    let cfg = OidcConfig {
        issuer: format!("{}/application/o/fi-auth/", server.base),
        client_id: "synthetic-client".into(),
        scope: "openid offline_access".into(),
        password_change_url: None,
        mfa_register_url: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let store = MemoryStore::default();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let redirect = format!("http://{}/callback", listener.local_addr().unwrap());

    // The opener receives the loopback /start URL, including its CSRF token,
    // and drives the mock browser. Login does not print that link.
    let opener = DrivingOpener::new(query);
    let mut stderr = Vec::new();
    let resolver = common::PublicResolver;
    let connector = common::NoConnector;
    let ok = login_command(
        &cfg,
        &dir.path().join("token.json"),
        &store,
        listener,
        &redirect,
        limits,
        &opener,
        &mut stderr,
        &resolver,
        &connector,
    );
    let browser = opener.join();
    Outcome {
        ok,
        stderr: String::from_utf8(stderr).unwrap(),
        browser,
        requests: server.join(),
    }
}

fn tokens_body() -> String {
    serde_json::json!({
        "access_token": AT, "token_type": "Bearer", "expires_in": 3600,
        "refresh_token": RT, "id_token": ID
    })
    .to_string()
}

fn secrets(o: &Outcome) -> Vec<String> {
    let mut v = vec![
        "code=".to_string(),
        "state=".to_string(),
        "code_verifier".to_string(),
        CODE.to_string(),
        AT.to_string(),
        RT.to_string(),
        ID.to_string(),
    ];
    if let Some(b) = &o.browser {
        let state = b
            .authorize
            .query_pairs()
            .find(|(k, _)| k == "state")
            .unwrap()
            .1
            .into_owned();
        v.push(state);
    }
    if let Some(token_req) = o.requests.get(1) {
        let verifier = token_req
            .form()
            .into_iter()
            .find(|(k, _)| k == "code_verifier")
            .unwrap()
            .1;
        v.push(verifier);
    }
    v
}

fn assert_clean(o: &Outcome) {
    for s in secrets(o) {
        assert!(!o.stderr.contains(&s), "stderr leaked {s:?}:\n{}", o.stderr);
        if let Some(b) = &o.browser {
            assert!(
                !b.callback_response.contains(&s),
                "callback page leaked {s:?}:\n{}",
                b.callback_response
            );
        }
    }
    // Not the authorize URL, and not the code or verifier.
    assert!(!o.stderr.contains("code_challenge"));
    assert!(!o.stderr.contains("/callback?"));
}

type QueryFn = fn(&str) -> String;

struct DrivingOpener {
    query: Mutex<Option<QueryFn>>,
    browser: Mutex<Option<JoinHandle<BrowserRun>>>,
}

impl DrivingOpener {
    fn new(query: QueryFn) -> Self {
        Self {
            query: Mutex::new(Some(query)),
            browser: Mutex::new(None),
        }
    }

    fn join(self) -> Option<BrowserRun> {
        self.browser
            .into_inner()
            .unwrap()
            .map(|handle| handle.join().unwrap())
    }
}

impl BrowserOpener for DrivingOpener {
    fn open(&self, url: &str) -> Result<(), String> {
        let query = self
            .query
            .lock()
            .unwrap()
            .take()
            .expect("login opened the browser twice");
        let start: url::Url = url.parse().map_err(|e: url::ParseError| e.to_string())?;
        *self.browser.lock().unwrap() = Some(browse(start, query));
        Ok(())
    }
}

fn good_query(state: &str) -> String {
    format!("code={CODE}&state={state}")
}

#[test]
fn successful_login_leaks_nothing() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let o = run(200, tokens_body(), good_query, true, 2);
    assert!(o.ok, "{}", o.stderr);
    assert!(
        o.stderr.contains("Opening your browser to sign in..."),
        "{}",
        o.stderr
    );
    assert!(
        !o.stderr.contains("/start"),
        "link is not printed when the browser opens:\n{}",
        o.stderr
    );
    assert_clean(&o);
}

#[test]
fn token_error_leaks_nothing() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let body =
        format!(r#"{{"error":"invalid_grant","error_description":"code {CODE} already used"}}"#);
    let o = run(400, body, good_query, true, 2);
    assert!(!o.ok);
    assert_clean(&o);
}

#[test]
fn forged_state_leaks_nothing() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    fn forged(_: &str) -> String {
        format!("code={CODE}&state=synthetic-forged-state")
    }
    let limits = common::fast_login_limits();
    let o = run_for(200, tokens_body(), forged, true, 1, limits);
    assert!(!o.ok);
    assert!(
        o.stderr
            .contains(&fi_auth::callback::CallbackError::Timeout.to_string()),
        "{}",
        o.stderr
    );
    assert_clean(&o);
    assert!(!o.stderr.contains("synthetic-forged-state"));
    assert!(
        o.browser
            .as_ref()
            .is_some_and(|b| !b.callback_response.contains(CODE)),
        "forged callback delivered a code"
    );
}

#[test]
fn idp_error_param_leaks_nothing() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    fn denied(state: &str) -> String {
        format!("error=access_denied&error_description=synthetic&state={state}")
    }
    let o = run(200, tokens_body(), denied, true, 1);
    assert!(!o.ok);
    assert!(o.stderr.contains("access_denied"));
    assert_clean(&o);
}

#[test]
fn discovery_failure_leaks_nothing() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let o = run(200, tokens_body(), good_query, false, 1);
    assert!(!o.ok);
    assert_clean(&o);
}

#[test]
fn callback_params_debug_is_redacted() {
    let p = CallbackParams {
        code: Some(CODE.into()),
        state: Some("synthetic-state".into()),
        error: None,
    };
    let d = format!("{p:?}");
    assert!(!d.contains(CODE));
    assert!(!d.contains("synthetic-state"));
}

#[test]
fn login_without_refresh_token_warns_and_leaks_nothing() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let body = serde_json::json!({
        "access_token": AT, "token_type": "Bearer", "expires_in": 3600
    })
    .to_string();
    let o = run(200, body, good_query, true, 2);
    assert!(o.ok, "{}", o.stderr);
    let lower = o.stderr.to_lowercase();
    assert!(
        lower.contains("refresh"),
        "warns that refresh is unavailable"
    );
    assert!(lower.contains("warning"), "{}", o.stderr);
    assert_clean(&o);
}
