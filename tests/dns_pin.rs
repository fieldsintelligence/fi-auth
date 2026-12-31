//! Pin HTTP connections to the addresses the DNS guard checked.
//!
//! Local listeners only. The guard resolver is a fake: first lookup is the
//! approved fake-IP address, later lookups are loopback. Synthetic values.
mod common;

use fi_auth::config::OidcConfig;
use fi_auth::preflight::{Connector, Resolver};
use fi_auth::print::{run_print_with, REFRESH_BUDGET};
use fi_auth::store::MemoryStore;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const NOW: u64 = 2_000_000_000;
const OLD_AT: &str = "synthetic-old-access-token";
const OLD_RT: &str = "synthetic-old-refresh-token";
const NEW_AT: &str = "synthetic-new-access-token";
const CLIENT_ID: &str = "synthetic-client";
const ISSUER_PATH: &str = "/application/o/fi-auth/";
/// Fake-IP DNS range. The guard treats it as public, and a local listener
/// can bind it, so tests never leave the machine.
const APPROVED: &str = "198.18.128.7";
const REBOUND: &str = "127.0.0.1";
const TOKEN_HOST: &str = "token.example.invalid";

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn ensure_approved_bind() -> bool {
    common::fake_ip_dns_ready()
}

/// First lookup of each host is the approved address. Every later lookup
/// is loopback, the way a rebinding resolver would answer the HTTP client.
struct RebindResolver {
    calls: Mutex<HashMap<String, usize>>,
}

impl RebindResolver {
    fn new() -> Self {
        Self {
            calls: Mutex::new(HashMap::new()),
        }
    }

    fn count(&self, host: &str) -> usize {
        self.calls.lock().unwrap().get(host).copied().unwrap_or(0)
    }
}

impl Resolver for RebindResolver {
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        let mut calls = self.calls.lock().unwrap();
        let key = host.trim_end_matches('.').to_ascii_lowercase();
        let n = calls.entry(key).or_insert(0);
        *n += 1;
        if *n == 1 {
            Ok(vec![ip(APPROVED)])
        } else {
            Ok(vec![ip(REBOUND)])
        }
    }
}

struct NoConnector;

impl Connector for NoConnector {
    fn connect(&self, addr: SocketAddr, _: Duration) -> bool {
        panic!("address guard probed {addr}");
    }
}

fn write_expired_cache(dir: &std::path::Path) -> std::path::PathBuf {
    let path = dir.join("token.json");
    std::fs::write(
        &path,
        serde_json::json!({"access_token": OLD_AT, "expires_at": NOW - 10}).to_string(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

fn cfg(issuer: &str) -> OidcConfig {
    OidcConfig {
        issuer: issuer.into(),
        client_id: CLIENT_ID.into(),
        scope: "openid offline_access".into(),
        password_change_url: None,
        mfa_register_url: None,
    }
}

type Handler = dyn Fn(&str, &str) -> (u16, String) + Send + Sync;

/// Records accepted TCP peers. Optionally speaks one HTTP response.
struct Tap {
    hits: Arc<Mutex<usize>>,
    stop: Arc<AtomicBool>,
    handles: Vec<JoinHandle<()>>,
}

impl Tap {
    fn http(
        bind: SocketAddr,
        handler: impl Fn(&str, &str) -> (u16, String) + Send + Sync + 'static,
    ) -> Self {
        Self::start(bind, Some(Arc::new(handler)))
    }

    fn record_only(bind: SocketAddr) -> Self {
        Self::start(bind, None)
    }

    fn start(bind: SocketAddr, handler: Option<Arc<Handler>>) -> Self {
        let listener = TcpListener::bind(bind).unwrap_or_else(|e| panic!("bind {bind}: {e}"));
        listener.set_nonblocking(true).unwrap();
        let hits = Arc::new(Mutex::new(0usize));
        let stop = Arc::new(AtomicBool::new(false));
        let hits_t = hits.clone();
        let stop_t = stop.clone();
        let handle = thread::spawn(move || {
            while !stop_t.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        *hits_t.lock().unwrap() += 1;
                        if let Some(handler) = handler.as_ref() {
                            serve_http(stream, handler.as_ref());
                        } else {
                            let _ = stream.shutdown(Shutdown::Both);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            hits,
            stop,
            handles: vec![handle],
        }
    }

    fn hits(&self) -> usize {
        *self.hits.lock().unwrap()
    }
}

impl Drop for Tap {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}

fn serve_http(mut stream: TcpStream, handler: &dyn Fn(&str, &str) -> (u16, String)) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return;
    }
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let mut len = 0usize;
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h).unwrap_or(0) == 0 {
            break;
        }
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = vec![0u8; len];
    let _ = reader.read_exact(&mut body);
    let (status, resp) = handler(&method, &target);
    let reason = if status == 200 { "OK" } else { "Error" };
    let out = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp}",
        resp.len()
    );
    let _ = stream.write_all(out.as_bytes());
}

fn discovery_body(issuer: &str, token_endpoint: &str) -> String {
    serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}authorize/"),
        "token_endpoint": token_endpoint,
        "code_challenge_methods_supported": ["S256"],
    })
    .to_string()
}

fn token_body() -> String {
    serde_json::json!({
        "access_token": NEW_AT,
        "token_type": "Bearer",
        "expires_in": 3600,
        "refresh_token": "synthetic-new-refresh-token",
        "id_token": "synthetic.id.token"
    })
    .to_string()
}

fn bind_rebound(port: u16) -> Vec<Tap> {
    let mut taps = vec![Tap::record_only(SocketAddr::new(ip(REBOUND), port))];
    if let Ok(listener) = TcpListener::bind(SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port)))
    {
        drop(listener);
        taps.push(Tap::record_only(SocketAddr::from((
            std::net::Ipv6Addr::LOCALHOST,
            port,
        ))));
    }
    taps
}

fn rebound_hits(taps: &[Tap]) -> usize {
    taps.iter().map(Tap::hits).sum()
}

/// A refresh whose token endpoint is on a different host from the issuer.
/// Both hosts are guarded. A resolver that rebinds after the guard lookup
/// must not steer either connection to loopback.
#[test]
fn separate_token_host_is_guarded_and_pinned_against_rebinding() {
    if !ensure_approved_bind() {
        return;
    }

    let issuer_approved = {
        let l = TcpListener::bind(SocketAddr::new(ip(APPROVED), 0)).unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        port
    };
    let token_approved = {
        let l = TcpListener::bind(SocketAddr::new(ip(APPROVED), 0)).unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        port
    };

    let issuer = format!("http://localhost:{issuer_approved}{ISSUER_PATH}");
    let token_endpoint = format!("https://{TOKEN_HOST}:{token_approved}/application/o/token/");
    let issuer_for_http = issuer.clone();
    let token_for_http = token_endpoint.clone();

    let issuer_ok = Tap::http(
        SocketAddr::new(ip(APPROVED), issuer_approved),
        move |method, target| {
            if method == "GET" && target.contains("openid-configuration") {
                (200, discovery_body(&issuer_for_http, &token_for_http))
            } else {
                (404, String::new())
            }
        },
    );
    // HTTPS: record the TCP connect. TLS will not complete against this tap.
    let token_ok = Tap::record_only(SocketAddr::new(ip(APPROVED), token_approved));
    let issuer_rebound = bind_rebound(issuer_approved);
    let token_rebound = bind_rebound(token_approved);

    let dir = tempfile::tempdir().unwrap();
    let cache = write_expired_cache(dir.path());
    let store = MemoryStore::with(OLD_RT);
    let resolver = RebindResolver::new();
    let mut diag = Vec::new();
    let result = run_print_with(
        &cache,
        &cfg(&issuer),
        &store,
        NOW,
        REFRESH_BUDGET,
        &resolver,
        &NoConnector,
        &mut diag,
    );

    let issuer_private = rebound_hits(&issuer_rebound);
    let token_private = rebound_hits(&token_rebound);
    assert_eq!(
        issuer_private, 0,
        "issuer connection followed a rebound loopback address"
    );
    assert_eq!(
        token_private, 0,
        "token connection followed a rebound loopback address"
    );
    assert!(
        issuer_ok.hits() >= 1,
        "issuer was not reached at the guard-approved address; refresh={result:?} stderr={}",
        String::from_utf8_lossy(&diag)
    );
    assert!(
        token_ok.hits() >= 1,
        "token host was not reached at the guard-approved address; refresh={result:?} stderr={}",
        String::from_utf8_lossy(&diag)
    );
    assert!(
        resolver.count("localhost") >= 1,
        "issuer host was not guarded"
    );
    assert!(
        resolver.count(TOKEN_HOST) >= 1,
        "token host was not guarded"
    );
}

/// Issuer `https://host./...`: a trailing DNS dot must pin and compare as
/// the same host. A resolver that answers public then private must not
/// steer the refresh onto the private address.
#[test]
fn trailing_dot_issuer_is_pinned_against_rebinding() {
    if !ensure_approved_bind() {
        return;
    }

    let port = {
        let l = TcpListener::bind(SocketAddr::new(ip(APPROVED), 0)).unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        port
    };
    // Trailing-dot issuer; discovery names the same host without the dot.
    // Same-host check strips the dot, so a pin stored as `localhost.` would
    // miss the token URL and re-resolve.
    let issuer = format!("http://localhost.:{port}{ISSUER_PATH}");
    let token_endpoint = format!("http://localhost:{port}/application/o/token/");
    let issuer_for_http = issuer.clone();
    let token_for_http = token_endpoint.clone();
    let approved = Tap::http(
        SocketAddr::new(ip(APPROVED), port),
        move |method, target| {
            if method == "GET" && target.contains("openid-configuration") {
                (200, discovery_body(&issuer_for_http, &token_for_http))
            } else if method == "POST" && target.contains("/token") {
                (200, token_body())
            } else {
                (404, String::new())
            }
        },
    );
    let rebound = bind_rebound(port);

    let dir = tempfile::tempdir().unwrap();
    let cache = write_expired_cache(dir.path());
    let store = MemoryStore::with(OLD_RT);
    let resolver = RebindResolver::new();
    let mut diag = Vec::new();
    let result = run_print_with(
        &cache,
        &cfg(&issuer),
        &store,
        NOW,
        REFRESH_BUDGET,
        &resolver,
        &NoConnector,
        &mut diag,
    );

    assert_eq!(
        rebound_hits(&rebound),
        0,
        "trailing-dot issuer followed a rebound loopback address"
    );
    assert!(
        approved.hits() >= 1,
        "trailing-dot issuer did not use the guard-approved address; refresh={result:?} stderr={}",
        String::from_utf8_lossy(&diag)
    );
}

/// `host` and `host.` are the same pin. The HTTP client must dial the
/// guard-approved address for the bare name, not a later loopback answer.
#[test]
fn bare_host_is_pinned_against_rebinding() {
    if !ensure_approved_bind() {
        return;
    }

    let port = {
        let l = TcpListener::bind(SocketAddr::new(ip(APPROVED), 0)).unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        port
    };
    let issuer = format!("http://localhost:{port}{ISSUER_PATH}");
    let token_endpoint = format!("http://localhost:{port}/application/o/token/");
    let issuer_for_http = issuer.clone();
    let token_for_http = token_endpoint.clone();
    let approved = Tap::http(
        SocketAddr::new(ip(APPROVED), port),
        move |method, target| {
            if method == "GET" && target.contains("openid-configuration") {
                (200, discovery_body(&issuer_for_http, &token_for_http))
            } else if method == "POST" && target.contains("/token") {
                (200, token_body())
            } else {
                (404, String::new())
            }
        },
    );
    let rebound = bind_rebound(port);

    let dir = tempfile::tempdir().unwrap();
    let cache = write_expired_cache(dir.path());
    let store = MemoryStore::with(OLD_RT);
    let resolver = RebindResolver::new();
    let mut diag = Vec::new();
    let result = run_print_with(
        &cache,
        &cfg(&issuer),
        &store,
        NOW,
        REFRESH_BUDGET,
        &resolver,
        &NoConnector,
        &mut diag,
    );

    assert_eq!(
        rebound_hits(&rebound),
        0,
        "bare host followed a rebound loopback address"
    );
    assert!(
        approved.hits() >= 1,
        "bare host did not use the guard-approved address; refresh={result:?} stderr={}",
        String::from_utf8_lossy(&diag)
    );
}

/// Two trailing dots must fail closed before any HTTP dial. A pin stored
/// under a twice-normalized key would miss, and the client would fall
/// back to system DNS.
#[test]
fn two_trailing_dots_are_rejected_and_never_dial() {
    if !ensure_approved_bind() {
        return;
    }

    let port = {
        let l = TcpListener::bind(SocketAddr::new(ip(APPROVED), 0)).unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        port
    };
    // HTTPS so the loopback http rule cannot reject this name for a
    // different reason. TLS will not complete; the check is that nothing
    // is dialed.
    let issuer = format!("https://localhost..:{port}{ISSUER_PATH}");
    let approved = Tap::http(SocketAddr::new(ip(APPROVED), port), |_method, _target| {
        (404, String::new())
    });
    let rebound = bind_rebound(port);

    let dir = tempfile::tempdir().unwrap();
    let cache = write_expired_cache(dir.path());
    let store = MemoryStore::with(OLD_RT);
    let resolver = RebindResolver::new();
    let mut diag = Vec::new();
    let result = run_print_with(
        &cache,
        &cfg(&issuer),
        &store,
        NOW,
        REFRESH_BUDGET,
        &resolver,
        &NoConnector,
        &mut diag,
    );

    assert!(
        result.is_err(),
        "localhost.. must fail closed; refresh={result:?} stderr={}",
        String::from_utf8_lossy(&diag)
    );
    let stderr = String::from_utf8_lossy(&diag);
    assert!(
        stderr.contains("more than one trailing dot")
            || format!("{result:?}").contains("more than one trailing dot"),
        "rejection must name the trailing-dot rule; refresh={result:?} stderr={stderr}"
    );
    assert_eq!(
        approved.hits(),
        0,
        "localhost.. must not dial the approved address"
    );
    assert_eq!(
        rebound_hits(&rebound),
        0,
        "localhost.. must not fall back to system DNS"
    );
}

/// Three trailing dots are the same class of name as two: reject, do not
/// resolve, do not dial.
#[test]
fn three_trailing_dots_are_rejected_and_never_dial() {
    if !ensure_approved_bind() {
        return;
    }

    let port = {
        let l = TcpListener::bind(SocketAddr::new(ip(APPROVED), 0)).unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        port
    };
    let issuer = format!("https://localhost...:{port}{ISSUER_PATH}");
    let approved = Tap::http(SocketAddr::new(ip(APPROVED), port), |_method, _target| {
        (404, String::new())
    });
    let rebound = bind_rebound(port);

    let dir = tempfile::tempdir().unwrap();
    let cache = write_expired_cache(dir.path());
    let store = MemoryStore::with(OLD_RT);
    let resolver = RebindResolver::new();
    let mut diag = Vec::new();
    let result = run_print_with(
        &cache,
        &cfg(&issuer),
        &store,
        NOW,
        REFRESH_BUDGET,
        &resolver,
        &NoConnector,
        &mut diag,
    );

    assert!(
        result.is_err(),
        "localhost... must fail closed; refresh={result:?} stderr={}",
        String::from_utf8_lossy(&diag)
    );
    let stderr = String::from_utf8_lossy(&diag);
    assert!(
        stderr.contains("more than one trailing dot")
            || format!("{result:?}").contains("more than one trailing dot"),
        "rejection must name the trailing-dot rule; refresh={result:?} stderr={stderr}"
    );
    assert_eq!(approved.hits(), 0, "localhost... must not dial");
    assert_eq!(
        rebound_hits(&rebound),
        0,
        "localhost... must not fall back to system DNS"
    );
}

/// Same-host refresh: the HTTP client must use the address the guard
/// checked, not a later loopback answer.
#[test]
fn rebinding_resolver_cannot_redirect_refresh_to_loopback() {
    if !ensure_approved_bind() {
        return;
    }

    let port = {
        let l = TcpListener::bind(SocketAddr::new(ip(APPROVED), 0)).unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        port
    };
    let issuer = format!("http://localhost:{port}{ISSUER_PATH}");
    let token_endpoint = format!("http://localhost:{port}/application/o/token/");
    let issuer_for_http = issuer.clone();
    let token_for_http = token_endpoint.clone();
    let approved = Tap::http(
        SocketAddr::new(ip(APPROVED), port),
        move |method, target| {
            if method == "GET" && target.contains("openid-configuration") {
                (200, discovery_body(&issuer_for_http, &token_for_http))
            } else if method == "POST" && target.contains("/token") {
                (200, token_body())
            } else {
                (404, String::new())
            }
        },
    );
    let rebound = bind_rebound(port);

    let dir = tempfile::tempdir().unwrap();
    let cache = write_expired_cache(dir.path());
    let store = MemoryStore::with(OLD_RT);
    let resolver = RebindResolver::new();
    let mut diag = Vec::new();
    let result = run_print_with(
        &cache,
        &cfg(&issuer),
        &store,
        NOW,
        REFRESH_BUDGET,
        &resolver,
        &NoConnector,
        &mut diag,
    );

    assert_eq!(
        rebound_hits(&rebound),
        0,
        "refresh followed a rebound loopback address"
    );
    assert!(
        approved.hits() >= 1,
        "refresh did not use the guard-approved address; refresh={result:?} stderr={}",
        String::from_utf8_lossy(&diag)
    );
}
