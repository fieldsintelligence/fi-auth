//! Native crate tests for login and the loopback callback. Synthetic fixtures, loopback only.
#![cfg(unix)]
mod common;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use common::{browse, discovery_doc, NoConnector, PublicResolver};
use fi_auth::callback::{Limits, LoginServer};
use fi_auth::config::OidcConfig;
use fi_auth::login::run_login;
use fi_auth::store::MemoryStore;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

fn jwt(payload: &str) -> String {
    let head = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
    let body = URL_SAFE_NO_PAD.encode(payload.as_bytes());
    format!("{head}.{body}.sig")
}

#[test]
fn code_exchange_refuses_foreign_azp_and_stores_nothing() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let foreign = jwt(r#"{"azp":"other","sid":"synthetic-sid"}"#);
    let body = serde_json::json!({
        "access_token": foreign,
        "token_type": "Bearer",
        "expires_in": 3600,
        "refresh_token": "synthetic-rt"
    })
    .to_string();
    let server = common::MockServer::start(2, move |method, target, base| match (method, target) {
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
    });
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("token.json");
    let store = MemoryStore::default();
    let cfg = OidcConfig {
        issuer: format!("{}/application/o/fields/", server.base),
        client_id: "synthetic-client".into(),
        scope: "openid offline_access".into(),
        password_change_url: None,
        mfa_register_url: None,
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let redirect = format!("http://{}/callback", listener.local_addr().unwrap());
    let mut err = Vec::new();
    let ok = run_login(
        &cfg,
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
            });
        },
        &PublicResolver,
        &NoConnector,
        &mut err,
    );
    let stderr = String::from_utf8_lossy(&err);
    assert!(ok.is_err(), "foreign azp was stored: {ok:?} {stderr}");
    assert!(store.peek().is_none(), "keychain is not empty");
    assert!(!cache.exists(), "cache was written");
    assert!(
        !stderr.contains(&foreign),
        "token leaked to stderr: {stderr}"
    );
    assert!(!stderr.contains("synthetic-rt"), "{stderr}");
}

fn exchange(addr: std::net::SocketAddr, req: &str) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(2))).ok();
    s.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn login_server() -> (LoginServer, std::net::SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let authorize: url::Url = "https://idp.example/authorize/?state=st".parse().unwrap();
    let issuer: url::Url = "https://idp.example/application/o/fields/".parse().unwrap();
    let limits = Limits {
        login_timeout: Duration::from_secs(5),
        ..Limits::production()
    };
    let server =
        LoginServer::start_with_limits(listener, &authorize, &issuer, "st", limits).unwrap();
    (server, addr)
}

#[test]
fn post_start_without_origin_is_403() {
    let (server, addr) = login_server();
    let csrf = server.launch_csrf().to_string();
    let body = format!("csrf={csrf}");
    let resp = exchange(
        addr,
        &format!(
            "POST /start HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    );
    assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
    assert!(!resp.contains("302") && !resp.to_lowercase().contains("location: https://idp"));
}

#[test]
fn wrong_csrf_serves_no_form_or_redirect() {
    let (server, addr) = login_server();
    let csrf = server.launch_csrf().to_string();
    let mut flipped = csrf.clone();
    let b = flipped.as_bytes()[0];
    flipped.replace_range(0..1, if b == b'A' { "B" } else { "A" });
    let port = addr.port();
    for (label, token) in [("one char", flipped), ("shorter", "x".into())] {
        for method in ["POST", "GET"] {
            let body = format!("csrf={token}");
            let req = if method == "POST" {
                format!(
                    "POST /start HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            } else {
                format!(
                    "GET /start?csrf={token} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
                )
            };
            let resp = exchange(addr, &req);
            assert!(resp.starts_with("HTTP/1.1 403"), "{label} {method}: {resp}");
            assert!(!resp.contains("<form"), "{label} {method}");
            assert!(
                !resp.to_lowercase().contains("location:"),
                "{label} {method}"
            );
        }
    }
}

#[test]
fn launch_csrf_is_single_use_and_callback_still_works() {
    let (mut server, addr) = login_server();
    let csrf = server.launch_csrf().to_string();
    let port = addr.port();
    let body = format!("csrf={csrf}");
    let first = exchange(
        addr,
        &format!(
            "POST /start HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    );
    assert!(first.starts_with("HTTP/1.1 302"), "{first}");
    let second = exchange(
        addr,
        &format!(
            "POST /start HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    );
    assert!(second.starts_with("HTTP/1.1 403"), "{second}");
    let get = exchange(
        addr,
        &format!("GET /start?csrf={csrf} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    );
    assert!(get.starts_with("HTTP/1.1 403"), "{get}");
    let cb = exchange(
        addr,
        "GET /callback?code=synthetic-code&state=st HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );
    assert!(cb.starts_with("HTTP/1.1 200"), "{cb}");
    assert_eq!(server.wait().unwrap(), "synthetic-code");
}

#[test]
fn start_js_sends_nosniff() {
    let (_server, addr) = login_server();
    let resp = exchange(
        addr,
        &format!("GET /start.js HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    );
    let lower = resp.to_lowercase();
    assert!(lower.contains("x-content-type-options: nosniff"), "{resp}");
    assert!(
        lower.contains("content-type: application/javascript"),
        "{resp}"
    );
    assert!(lower.contains("cache-control: no-store"), "{resp}");
}

#[test]
fn split_writes_under_the_cap_answer_and_one_past_the_cap_is_silent() {
    let (server, addr) = login_server();
    let csrf = server.launch_csrf().to_string();
    let cookie = "a".repeat(5400);
    let port = addr.port();
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).ok();
    let head = format!("POST /start HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://127.0.0.1:{port}\r\nReferer: http://127.0.0.1:{port}/start\r\nCookie: c={cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\n");
    let body = format!("csrf={csrf}");
    let rest = format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(head.as_bytes()).unwrap();
    thread::sleep(Duration::from_millis(30));
    s.write_all(rest.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    assert!(
        out.starts_with("HTTP/1.1 302"),
        "split write got no full response: {out}"
    );

    let (server, addr) = login_server();
    let _csrf = server.launch_csrf().to_string();
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_millis(500))).ok();
    let huge = "H".repeat(Limits::HEADER_BYTES + 1);
    let _ = s.write_all(format!("GET /start?{huge} HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes());
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    assert!(
        out.is_empty(),
        "header block of HEADER_BYTES+1 must be a silent drop, got {} bytes",
        out.len()
    );
}
