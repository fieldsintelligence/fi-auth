//! A tiny one-thread HTTP mock for tests. Synthetic values only.
#![allow(dead_code)]

use fi_token::preflight::{Connector, Resolver};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::ToSocketAddrs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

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
        // A name, so preflight asks the injected resolver. An address in the
        // URL is classified directly and would reject this loopback socket.
        let base = format!("http://localhost:{}", addr.port());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = requests.clone();
        let base_for_thread = base.clone();
        let handle = std::thread::spawn(move || {
            for _ in 0..count {
                let Ok((stream, _)) = listener.accept() else {
                    return;
                };
                let req = read_request(&stream);
                let (status, ctype, body) = route(&req.method, &req.target, &base_for_thread);
                recorded.lock().unwrap().push(req);
                write_response(stream, status, ctype, &body);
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
        listener
            .set_nonblocking(true)
            .unwrap_or_else(|e| panic!("mock listen failed: {e}"));
        let addr = listener.local_addr().unwrap_or_else(|e| {
            panic!("mock has no local address after binding the first localhost address: {e}")
        });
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
            match listener.accept() {
                Ok((stream, _)) => {
                    let req = read_request(&stream);
                    let (status, ctype, body) = route(&req.method, &req.target, &base_for_thread);
                    recorded.lock().unwrap().push(req);
                    write_response(stream, status, ctype, &body);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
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
pub fn fast_login_limits() -> fi_token::callback::Limits {
    use fi_token::callback::Limits;
    Limits {
        header_bytes: Limits::HEADER_BYTES,
        drain_time: Limits::DRAIN_TIME,
        read_timeout: Limits::READ_TIMEOUT,
        max_connections: Limits::MAX_CONNECTIONS,
        login_timeout: FAST_LOGIN_TIMEOUT,
    }
}

/// Acts as the browser: GETs the `/start?csrf=` URL `login` printed, submits
/// the form that page serves, follows the redirect only far enough to read
/// the authorize URL (the mock IdP "signs in" instantly), then hits
/// `/callback` with `make_query(state)`.
///
/// The raw client dials the callback listener on `127.0.0.1`.
pub fn browse<F>(start: url::Url, make_query: F) -> JoinHandle<BrowserRun>
where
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
        let location = start_response
            .lines()
            .find_map(|l| l.strip_prefix("Location: "))
            .unwrap()
            .trim()
            .to_string();
        let authorize: url::Url = location.parse().unwrap();
        let state = authorize
            .query_pairs()
            .find(|(k, _)| k == "state")
            .unwrap()
            .1
            .into_owned();
        let callback_response = raw_get(addr, &format!("/callback?{}", make_query(&state)));
        BrowserRun {
            authorize,
            start_response,
            callback_response,
        }
    })
}

/// Resolver double for login tests whose IdP is a loopback mock.
///
/// A loopback host is reported as a public address so the real classifier
/// does not reject the mock. Any other literal is returned as itself, so a
/// discovered private host still fails. Not used by the binary.
pub struct PublicResolver;

impl Resolver for PublicResolver {
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        if let Ok(addr) = host.parse::<IpAddr>() {
            if !addr.is_loopback() {
                return Ok(vec![addr]);
            }
        }
        Ok(vec!["209.97.151.153".parse().unwrap()])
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
