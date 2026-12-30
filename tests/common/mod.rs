//! A tiny one-thread HTTP mock for tests. Synthetic values only.
#![allow(dead_code)]

use fi_auth::preflight::{Connector, Resolver};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::ToSocketAddrs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// Fake-IP DNS address the guard treats as public. Tests bind mocks here
/// so a pinned HTTP client can reach them without leaving the machine.
pub const FAKE_IP_DNS: &str = "198.18.128.7";

/// Whether pinned-network tests can bind [`FAKE_IP_DNS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinnedNetwork {
    Ready,
    Skip,
    Panic,
}

/// Decide skip versus panic from bind success and `CI`.
///
/// `CI` unset or empty skips. Any non-empty `CI` panics so coverage cannot
/// disappear in CI.
pub fn pinned_network_decision(can_bind: bool, ci: Option<&str>) -> PinnedNetwork {
    if can_bind {
        return PinnedNetwork::Ready;
    }
    match ci {
        Some(value) if !value.is_empty() => PinnedNetwork::Panic,
        _ => PinnedNetwork::Skip,
    }
}

fn can_bind_fake_ip() -> bool {
    let addr = SocketAddr::new(FAKE_IP_DNS.parse().unwrap(), 0);
    TcpListener::bind(addr).is_ok()
}

/// True when pinned-network tests can run.
///
/// Locally, a missing `198.18.128.7` prints one line and returns false so
/// the test can return early. In CI, a missing address panics.
pub fn fake_ip_dns_ready() -> bool {
    match pinned_network_decision(can_bind_fake_ip(), std::env::var("CI").ok().as_deref()) {
        PinnedNetwork::Ready => true,
        PinnedNetwork::Skip => {
            static NOTE: std::sync::Once = std::sync::Once::new();
            NOTE.call_once(|| {
                eprintln!(
                    "pinned-network tests skipped: assign 198.18.128.7 on loopback to enable them (Linux: sudo ip addr add 198.18.128.7/32 dev lo; macOS: sudo ifconfig lo0 alias 198.18.128.7; Windows: netsh interface ipv4 add address \"Loopback Pseudo-Interface 1\" 198.18.128.7 255.255.255.255)"
                );
            });
            false
        }
        PinnedNetwork::Panic => {
            panic!("cannot bind {FAKE_IP_DNS}: assign that fake-IP DNS address on loopback");
        }
    }
}

/// Bind the fake-IP DNS address, or panic with the setup the tests need.
pub fn ensure_fake_ip_dns() {
    if fake_ip_dns_ready() {
        return;
    }
    panic!("cannot bind {FAKE_IP_DNS}: assign that fake-IP DNS address on loopback");
}

fn bind_fake_ip(port: u16) -> TcpListener {
    ensure_fake_ip_dns();
    let addr = SocketAddr::new(FAKE_IP_DNS.parse().unwrap(), port);
    TcpListener::bind(addr).unwrap_or_else(|e| panic!("failed to bind {addr}: {e}"))
}

fn set_nonblocking(listener: &TcpListener) {
    listener
        .set_nonblocking(true)
        .unwrap_or_else(|e| panic!("mock listen failed: {e}"));
}

fn accept_ready(listeners: &[&TcpListener]) -> Option<TcpStream> {
    for listener in listeners {
        match listener.accept() {
            Ok((stream, _)) => {
                stream
                    .set_nonblocking(false)
                    .unwrap_or_else(|e| panic!("mock stream failed: {e}"));
                return Some(stream);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => {}
        }
    }
    None
}

/// Binds port 0 on the first address `localhost` resolves to.
pub fn bind_first_localhost() -> TcpListener {
    let first = ("localhost", 0u16)
        .to_socket_addrs()
        .unwrap_or_else(|e| panic!("localhost did not resolve: {e}"))
        .next()
        .unwrap_or_else(|| panic!("localhost resolved to no addresses"));
    TcpListener::bind(first)
        .unwrap_or_else(|e| panic!("failed to bind {first}, the first address for localhost: {e}"))
}

#[derive(Debug, Clone)]
pub struct Recorded {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl Recorded {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn form(&self) -> Vec<(String, String)> {
        url::form_urlencoded::parse(self.body.as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect()
    }
}

pub struct MockServer {
    pub base: String,
    pub addr: SocketAddr,
    pub requests: Arc<Mutex<Vec<Recorded>>>,
    handle: Option<JoinHandle<()>>,
    /// Set by [`MockServer::finish`]. The counted server ignores it.
    shutdown: Arc<AtomicBool>,
    /// When true, the accept loop ends once `shutdown` is set.
    idle: bool,
}

impl MockServer {
    /// Serves `count` requests; `route(method, target, base)` returns
    /// `(status, content_type, body)`.
    pub fn start<F>(count: usize, route: F) -> Self
    where
        F: Fn(&str, &str, &str) -> (u16, &'static str, String) + Send + 'static,
    {
        let listener = bind_first_localhost();
        let addr = listener.local_addr().unwrap_or_else(|e| {
            panic!("mock has no local address after binding the first localhost address: {e}")
        });
        let fake = bind_fake_ip(addr.port());
        set_nonblocking(&listener);
        set_nonblocking(&fake);
        // A name, so preflight asks the injected resolver. An address in the
        // URL is classified directly and would reject this loopback socket.
        let base = format!("http://localhost:{}", addr.port());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = requests.clone();
        let base_for_thread = base.clone();
        let handle = std::thread::spawn(move || {
            let mut served = 0usize;
            while served < count {
                let Some(stream) = accept_ready(&[&listener, &fake]) else {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                };
                let req = read_request(&stream);
                let (status, ctype, body) = route(&req.method, &req.target, &base_for_thread);
                recorded.lock().unwrap().push(req);
                write_response(stream, status, ctype, &body);
                served += 1;
            }
        });
        MockServer {
            base,
            addr,
            requests,
            handle: Some(handle),
            shutdown: Arc::new(AtomicBool::new(false)),
            idle: false,
        }
    }

    /// Serves until [`MockServer::finish`]. Used when a test expects zero
    /// requests and must not block in `accept`.
    pub fn start_idle<F>(route: F) -> Self
    where
        F: Fn(&str, &str, &str) -> (u16, &'static str, String) + Send + 'static,
    {
        let listener = bind_first_localhost();
        let addr = listener.local_addr().unwrap_or_else(|e| {
            panic!("mock has no local address after binding the first localhost address: {e}")
        });
        let fake = bind_fake_ip(addr.port());
        set_nonblocking(&listener);
        set_nonblocking(&fake);
        let base = format!("http://localhost:{}", addr.port());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = requests.clone();
        let shutdown = Arc::new(AtomicBool::new(false));
        let stop = shutdown.clone();
        let base_for_thread = base.clone();
        let handle = std::thread::spawn(move || loop {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            if let Some(stream) = accept_ready(&[&listener, &fake]) {
                let req = read_request(&stream);
                let (status, ctype, body) = route(&req.method, &req.target, &base_for_thread);
                recorded.lock().unwrap().push(req);
                write_response(stream, status, ctype, &body);
            } else {
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        MockServer {
            base,
            addr,
            requests,
            handle: Some(handle),
            shutdown,
            idle: true,
        }
    }

    pub fn join(mut self) -> Vec<Recorded> {
        if let Some(h) = self.handle.take() {
            h.join().unwrap();
        }
        self.requests.lock().unwrap().clone()
    }

    /// Stops an idle server and returns every request it saw.
    pub fn finish(mut self) -> Vec<Recorded> {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            h.join().unwrap();
        }
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        if self.idle {
            self.shutdown.store(true, Ordering::SeqCst);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }
}

fn read_request(stream: &TcpStream) -> Recorded {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default().to_string();
    let mut headers = Vec::new();
    let mut len = 0usize;
    loop {
        let mut h = String::new();
        reader.read_line(&mut h).unwrap();
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            let (k, v) = (k.trim().to_string(), v.trim().to_string());
            if k.eq_ignore_ascii_case("content-length") {
                len = v.parse().unwrap();
            }
            headers.push((k, v));
        }
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).unwrap();
    Recorded {
        method,
        target,
        headers,
        body: String::from_utf8(body).unwrap(),
    }
}

fn write_response(mut stream: TcpStream, status: u16, ctype: &str, body: &str) {
    let reason = if status == 200 { "OK" } else { "Error" };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
}

/// A discovery document whose endpoints are deliberately NOT under the
/// issuer path, the way Authentik shares them across applications.
pub fn discovery_doc(issuer: &str, base: &str, methods: Option<&[&str]>) -> String {
    let mut doc = serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{base}/application/o/authorize/"),
        "token_endpoint": format!("{base}/application/o/token/"),
        "response_types_supported": ["code"],
    });
    if let Some(m) = methods {
        doc["code_challenge_methods_supported"] = serde_json::json!(m);
    }
    doc.to_string()
}

/// What a simulated browser saw during a login.
pub struct BrowserRun {
    pub authorize: url::Url,
    pub start_response: String,
    pub callback_response: String,
    /// Probe-hop authorize URL for `login --fresh`. Absent for plain login.
    pub probe_authorize: Option<url::Url>,
    /// Probe-hop callback response for `login --fresh`.
    pub probe_callback_response: Option<String>,
}

fn raw_exchange(addr: SocketAddr, request: &str) -> String {
    let mut s = TcpStream::connect(addr)
        .unwrap_or_else(|e| panic!("browser failed to connect to {addr}: {e}"));
    write!(s, "{request}").unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

fn raw_get(addr: SocketAddr, target: &str) -> String {
    raw_exchange(
        addr,
        &format!("GET {target} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
}

/// Socket the browser dials for the callback listener: `127.0.0.1` and the
/// port from the loopback `/start` URL. The mock IdP stays on its own socket.
fn dial(start: &url::Url) -> SocketAddr {
    let port = start
        .port()
        .unwrap_or_else(|| panic!("{start} has no port"));
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

const FAST_LOGIN_TIMEOUT: Duration = Duration::from_millis(800);

/// Short login wait. Forged-state tests fail closed on this, not on the
/// production 300s wait.
pub fn fast_login_limits() -> fi_auth::callback::Limits {
    use fi_auth::callback::Limits;
    Limits {
        header_bytes: Limits::HEADER_BYTES,
        drain_time: Limits::DRAIN_TIME,
        read_timeout: Limits::READ_TIMEOUT,
        max_connections: Limits::MAX_CONNECTIONS,
        login_timeout: FAST_LOGIN_TIMEOUT,
    }
}

fn location_of(response: &str) -> String {
    response
        .lines()
        .find_map(|l| l.strip_prefix("Location: "))
        .unwrap_or_else(|| panic!("response has no Location header:\n{response}"))
        .trim()
        .to_string()
}

fn state_of(authorize: &url::Url) -> String {
    authorize
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap_or_else(|| panic!("{authorize} has no state"))
        .1
        .into_owned()
}

/// Acts as the browser: GETs the `/start?csrf=` URL `login` printed, submits
/// the form that page serves, follows the redirect only far enough to read
/// the authorize URL (the mock IdP "signs in" instantly), then hits
/// `/callback` with `make_query(state)`.
///
/// `login --fresh` answers the probe callback with a second 302. This helper
/// follows that hop and calls `make_query` again with the final state.
///
/// The raw client dials the callback listener on `127.0.0.1`.
pub fn browse<F>(start: url::Url, mut make_query: F) -> JoinHandle<BrowserRun>
where
    F: FnMut(&str) -> String + Send + 'static,
{
    std::thread::spawn(move || {
        let addr = dial(&start);
        let target = match start.query() {
            Some(query) => format!("{}?{query}", start.path()),
            None => start.path().to_string(),
        };
        let page = raw_get(addr, &target);
        assert!(
            page.starts_with("HTTP/1.1 200"),
            "GET {target} did not serve the sign-in form:\n{page}"
        );
        let csrf = start
            .query_pairs()
            .find(|(key, _)| key == "csrf")
            .map(|(_, value)| value.into_owned())
            .unwrap_or_default();
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("csrf", &csrf)
            .finish();
        let origin = format!("http://127.0.0.1:{}", addr.port());
        let start_response = raw_exchange(
            addr,
            &format!(
                "POST /start HTTP/1.1\r\nHost: {addr}\r\nOrigin: {origin}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        );
        assert!(
            start_response.starts_with("HTTP/1.1 302"),
            "{start_response}"
        );
        let first_authorize: url::Url = location_of(&start_response).parse().unwrap();
        let first_state = state_of(&first_authorize);
        let first_callback = raw_get(addr, &format!("/callback?{}", make_query(&first_state)));
        if first_callback.starts_with("HTTP/1.1 302") {
            let authorize: url::Url = location_of(&first_callback).parse().unwrap();
            let state = state_of(&authorize);
            let callback_response = raw_get(addr, &format!("/callback?{}", make_query(&state)));
            BrowserRun {
                authorize,
                start_response,
                callback_response,
                probe_authorize: Some(first_authorize),
                probe_callback_response: Some(first_callback),
            }
        } else {
            BrowserRun {
                authorize: first_authorize,
                start_response,
                callback_response: first_callback,
                probe_authorize: None,
                probe_callback_response: None,
            }
        }
    })
}

/// What a simulated browser saw during a login-first self-service flow.
pub struct SelfServiceRun {
    pub probe_authorize: url::Url,
    pub probe_callback_response: String,
    /// Present when the probe returned `login_required`.
    pub login_authorize: Option<url::Url>,
    /// Present when the probe returned `login_required`.
    pub login_callback_response: Option<String>,
    /// Final `Location` after the discarded code, when the flow redirected.
    pub target_location: Option<String>,
}

fn start_form(addr: SocketAddr, start: &url::Url) -> String {
    let target = match start.query() {
        Some(query) => format!("{}?{query}", start.path()),
        None => start.path().to_string(),
    };
    let page = raw_get(addr, &target);
    assert!(
        page.starts_with("HTTP/1.1 200"),
        "GET {target} did not serve the sign-in form:\n{page}"
    );
    let csrf = start
        .query_pairs()
        .find(|(key, _)| key == "csrf")
        .map(|(_, value)| value.into_owned())
        .unwrap_or_default();
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf", &csrf)
        .finish();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let start_response = raw_exchange(
        addr,
        &format!(
            "POST /start HTTP/1.1\r\nHost: {addr}\r\nOrigin: {origin}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    );
    assert!(
        start_response.starts_with("HTTP/1.1 302"),
        "{start_response}"
    );
    start_response
}

/// Login-first self-service browser. `probe_query` is the first callback.
/// When that response is a 302 to an authorize URL (has `state`), `login_query`
/// is the second callback. A 302 to a self-service page ends the flow.
pub fn browse_self_service<P, F>(
    start: url::Url,
    probe_query: P,
    login_query: F,
) -> JoinHandle<SelfServiceRun>
where
    P: FnOnce(&str) -> String + Send + 'static,
    F: FnOnce(&str) -> String + Send + 'static,
{
    std::thread::spawn(move || {
        let addr = dial(&start);
        let start_response = start_form(addr, &start);
        let probe_authorize: url::Url = location_of(&start_response).parse().unwrap();
        let probe_state = state_of(&probe_authorize);
        let probe_callback = raw_get(addr, &format!("/callback?{}", probe_query(&probe_state)));
        if !probe_callback.starts_with("HTTP/1.1 302") {
            return SelfServiceRun {
                probe_authorize,
                probe_callback_response: probe_callback,
                login_authorize: None,
                login_callback_response: None,
                target_location: None,
            };
        }
        let next: url::Url = location_of(&probe_callback).parse().unwrap();
        if next.query_pairs().any(|(k, _)| k == "state") {
            let login_state = state_of(&next);
            let login_callback = raw_get(addr, &format!("/callback?{}", login_query(&login_state)));
            let target_location = if login_callback.starts_with("HTTP/1.1 302") {
                Some(location_of(&login_callback))
            } else {
                None
            };
            SelfServiceRun {
                probe_authorize,
                probe_callback_response: probe_callback,
                login_authorize: Some(next),
                login_callback_response: Some(login_callback),
                target_location,
            }
        } else {
            SelfServiceRun {
                probe_authorize,
                probe_callback_response: probe_callback,
                login_authorize: None,
                login_callback_response: None,
                target_location: Some(next.as_str().to_string()),
            }
        }
    })
}

/// Two-hop `login --fresh` browser. `probe_query` is the first callback.
/// When that response is 302, `final_query` is the second callback.
pub fn browse_fresh<P, F>(start: url::Url, probe_query: P, final_query: F) -> JoinHandle<BrowserRun>
where
    P: FnOnce(&str) -> String + Send + 'static,
    F: FnOnce(&str) -> String + Send + 'static,
{
    std::thread::spawn(move || {
        let addr = dial(&start);
        let target = match start.query() {
            Some(query) => format!("{}?{query}", start.path()),
            None => start.path().to_string(),
        };
        let page = raw_get(addr, &target);
        assert!(
            page.starts_with("HTTP/1.1 200"),
            "GET {target} did not serve the sign-in form:\n{page}"
        );
        let csrf = start
            .query_pairs()
            .find(|(key, _)| key == "csrf")
            .map(|(_, value)| value.into_owned())
            .unwrap_or_default();
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("csrf", &csrf)
            .finish();
        let origin = format!("http://127.0.0.1:{}", addr.port());
        let start_response = raw_exchange(
            addr,
            &format!(
                "POST /start HTTP/1.1\r\nHost: {addr}\r\nOrigin: {origin}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        );
        assert!(
            start_response.starts_with("HTTP/1.1 302"),
            "{start_response}"
        );
        let probe_authorize: url::Url = location_of(&start_response).parse().unwrap();
        let probe_state = state_of(&probe_authorize);
        let probe_callback = raw_get(addr, &format!("/callback?{}", probe_query(&probe_state)));
        assert!(
            probe_callback.starts_with("HTTP/1.1 302"),
            "probe callback was not a 302:\n{probe_callback}"
        );
        let authorize: url::Url = location_of(&probe_callback).parse().unwrap();
        let state = state_of(&authorize);
        let callback_response = raw_get(addr, &format!("/callback?{}", final_query(&state)));
        BrowserRun {
            authorize,
            start_response,
            callback_response,
            probe_authorize: Some(probe_authorize),
            probe_callback_response: Some(probe_callback),
        }
    })
}

/// Resolver double for login tests whose IdP is a loopback mock.
///
/// A loopback host is reported as the fake-IP DNS address so the real
/// classifier does not reject the mock, and a pinned client can still reach
/// the local listener. Any other literal is returned as itself, so a
/// discovered private host still fails. Not used by the binary.
pub struct PublicResolver;

impl Resolver for PublicResolver {
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        if let Ok(addr) = host.parse::<IpAddr>() {
            if !addr.is_loopback() {
                return Ok(vec![addr]);
            }
        }
        Ok(vec![FAKE_IP_DNS.parse().unwrap()])
    }
}

/// Connector double. Login tests that only resolve to a public address must
/// not probe. A call here means the policy tried to connect.
pub struct NoConnector;

impl Connector for NoConnector {
    fn connect(&self, addr: SocketAddr, _: Duration) -> bool {
        panic!("preflight probed {addr} during a loopback mock login");
    }
}
