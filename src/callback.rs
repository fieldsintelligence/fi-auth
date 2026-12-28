//! The loopback redirect listener and callback query parsing.

use crate::pkce::constant_time_eq;
use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// The only path the listener answers.
pub const CALLBACK_PATH: &str = "/callback";
/// Loopback path a browser opens with GET. A valid launch csrf serves a
/// form that POSTs back here; that POST redirects to the authorize URL, so
/// `login` never prints the state or the PKCE challenge.
pub const START_PATH: &str = "/start";
const START_JS_PATH: &str = "/start.js";
const START_JS: &str = "document.forms[0].submit();\n";

const EXPIRED_LINK_BODY: &str = "This sign-in link has expired. Run fi-auth --login again.\n";
const SIGNED_IN_BODY: &str = "Signed in. You can close this window and return to the terminal.\n";
const BAD_REQUEST_BODY: &str = "Bad request.\n";
const SIGN_IN_FAILED_BODY: &str = "Sign-in failed. See the terminal.\n";
const NOT_FOUND_BODY: &str = "Not found.\n";

/// Bounds for one login listener. Production uses [`Limits::production`];
/// tests pass a shorter copy so they do not wait on the real timeouts.
#[doc(hidden)]
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Request line plus headers. A read that reaches this with no blank
    /// line is closed with no response. The post-response drain stops at
    /// the same number of bytes.
    pub header_bytes: usize,
    /// How long a handler keeps reading after it has written the response.
    pub drain_time: Duration,
    /// How long one connection may sit before the request headers arrive.
    pub read_timeout: Duration,
    /// Accepted connections handled at once. Further sockets are closed.
    pub max_connections: usize,
    /// How long a login waits for a matching callback before failing closed.
    pub login_timeout: Duration,
}

impl Limits {
    pub const HEADER_BYTES: usize = 8 * 1024;
    pub const DRAIN_TIME: Duration = Duration::from_secs(1);
    /// Covers a sign-in page that sits idle past the old 5s read.
    pub const READ_TIMEOUT: Duration = Duration::from_secs(20);
    pub const MAX_CONNECTIONS: usize = 8;
    pub const LOGIN_TIMEOUT: Duration = Duration::from_secs(300);

    pub const fn production() -> Self {
        Self {
            header_bytes: Self::HEADER_BYTES,
            drain_time: Self::DRAIN_TIME,
            read_timeout: Self::READ_TIMEOUT,
            max_connections: Self::MAX_CONNECTIONS,
            login_timeout: Self::LOGIN_TIMEOUT,
        }
    }
}

/// Query parameters from the redirect.
#[derive(Default, PartialEq, Eq)]
pub struct CallbackParams {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CallbackError {
    /// Request was not `GET /callback?...`.
    WrongPath,
    /// A parameter appeared twice, or the request could not be read.
    Malformed,
    /// The authorization server sent `error=...`.
    Authorization(String),
    /// `state` missing or not the one this login generated.
    StateMismatch,
    /// No `code` in an otherwise valid callback.
    MissingCode,
    /// No callback arrived in time.
    Timeout,
    Io(String),
}

impl fmt::Display for CallbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongPath => write!(f, "request was not for {CALLBACK_PATH}"),
            Self::Malformed => write!(f, "malformed callback request"),
            Self::Authorization(e) => write!(f, "authorization server returned error: {e}"),
            Self::StateMismatch => {
                write!(f, "state parameter missing or mismatched; login aborted")
            }
            Self::MissingCode => write!(f, "callback had no authorization code"),
            Self::Timeout => write!(f, "timed out waiting for the browser callback"),
            Self::Io(e) => write!(f, "callback listener error: {e}"),
        }
    }
}

impl std::error::Error for CallbackError {}

/// Keeps only short, visible-ASCII text from the server (for error codes).
fn sanitize(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_graphic())
        .take(64)
        .collect()
}

/// Parses an HTTP request-target such as `/callback?code=..&state=..`.
pub fn parse_callback(target: &str) -> Result<CallbackParams, CallbackError> {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path != CALLBACK_PATH {
        return Err(CallbackError::WrongPath);
    }
    let mut params = CallbackParams::default();
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        let slot = match k.as_ref() {
            "code" => &mut params.code,
            "state" => &mut params.state,
            "error" => &mut params.error,
            _ => continue,
        };
        if slot.is_some() {
            return Err(CallbackError::Malformed);
        }
        *slot = Some(v.into_owned());
    }
    Ok(params)
}

/// Checks state first, then `error`, then returns the code.
///
/// A missing or wrong state is not a completed login, even when the query
/// also carries `error`. An `error` with the matching state is a denial
/// from the authorization server.
pub fn validate_callback(
    params: CallbackParams,
    expected_state: &str,
) -> Result<String, CallbackError> {
    match params.state.as_deref() {
        Some(state) if constant_time_eq(state, expected_state) => {}
        _ => return Err(CallbackError::StateMismatch),
    }
    if let Some(e) = params.error {
        return Err(CallbackError::Authorization(sanitize(&e)));
    }
    match params.code {
        Some(c) if !c.is_empty() => Ok(c),
        _ => Err(CallbackError::MissingCode),
    }
}

impl fmt::Debug for CallbackParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redact = |v: &Option<String>| v.as_ref().map(|_| "<redacted>");
        f.debug_struct("CallbackParams")
            .field("code", &redact(&self.code))
            .field("state", &redact(&self.state))
            .field("error", &self.error)
            .finish()
    }
}

/// Loopback listener for one login. `GET /start` with the launch csrf
/// serves the sign-in form. `POST /start` with that csrf redirects to the
/// authorize URL until the login wait finishes (callback or timeout).
/// After the wait times out, `/start` is 410 Gone until this value is
/// dropped. A matching `/callback` stops the listener and frees the port.
pub struct LoginServer {
    expired: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    rx: std::sync::mpsc::Receiver<Result<String, CallbackError>>,
    handle: Option<JoinHandle<()>>,
    limits: Limits,
    csrf: String,
}

impl LoginServer {
    pub fn start(
        listener: TcpListener,
        authorize: &url::Url,
        issuer: &url::Url,
        expected_state: &str,
    ) -> Result<Self, CallbackError> {
        Self::start_with_limits(
            listener,
            authorize,
            issuer,
            expected_state,
            Limits::production(),
        )
    }

    #[doc(hidden)]
    pub fn start_with_limits(
        listener: TcpListener,
        authorize: &url::Url,
        issuer: &url::Url,
        expected_state: &str,
        limits: Limits,
    ) -> Result<Self, CallbackError> {
        ensure_loopback(&listener)?;
        let csp = sign_in_csp(issuer)?;
        listener
            .set_nonblocking(true)
            .map_err(|e| CallbackError::Io(e.to_string()))?;
        let port = listener
            .local_addr()
            .map_err(|e| CallbackError::Io(e.to_string()))?
            .port();
        let csrf = crate::pkce::generate_state().map_err(CallbackError::Io)?;
        let expired = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let shared = Arc::new(Shared {
            authorize: Mutex::new(authorize.clone()),
            expected_state: Mutex::new(expected_state.to_string()),
            csrf: csrf.clone(),
            csp,
            loopback_origin: format!("http://127.0.0.1:{port}"),
            expired: Arc::clone(&expired),
            stop: Arc::clone(&stop),
            delivered: Arc::new(AtomicBool::new(false)),
            launch_used: AtomicBool::new(false),
            tx,
            inflight: Arc::new(AtomicUsize::new(0)),
            limits,
            fresh: None,
            self_service: None,
        });
        let handle = std::thread::spawn(move || serve_start(listener, shared));
        Ok(Self {
            expired,
            stop,
            rx,
            handle: Some(handle),
            limits,
            csrf,
        })
    }

    /// Two-hop `login --fresh` listener. `/start` redirects to the
    /// `prompt=none` probe. The probe callback then redirects in the same
    /// tab to the final authorize URL.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn start_fresh_with_limits(
        listener: TcpListener,
        probe_authorize: &url::Url,
        issuer: &url::Url,
        probe_state: &str,
        final_state: &str,
        final_plain: &url::Url,
        final_prompt_login: &url::Url,
        limits: Limits,
    ) -> Result<Self, CallbackError> {
        ensure_loopback(&listener)?;
        let csp = sign_in_csp(issuer)?;
        listener
            .set_nonblocking(true)
            .map_err(|e| CallbackError::Io(e.to_string()))?;
        let port = listener
            .local_addr()
            .map_err(|e| CallbackError::Io(e.to_string()))?
            .port();
        let csrf = crate::pkce::generate_state().map_err(CallbackError::Io)?;
        let expired = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let shared = Arc::new(Shared {
            authorize: Mutex::new(probe_authorize.clone()),
            expected_state: Mutex::new(probe_state.to_string()),
            csrf: csrf.clone(),
            csp,
            loopback_origin: format!("http://127.0.0.1:{port}"),
            expired: Arc::clone(&expired),
            stop: Arc::clone(&stop),
            delivered: Arc::new(AtomicBool::new(false)),
            launch_used: AtomicBool::new(false),
            tx,
            inflight: Arc::new(AtomicUsize::new(0)),
            limits,
            fresh: Some(FreshHop {
                probe_state: probe_state.to_string(),
                final_state: final_state.to_string(),
                final_plain: final_plain.clone(),
                final_prompt_login: final_prompt_login.clone(),
                probe_done: AtomicBool::new(false),
            }),
            self_service: None,
        });
        let handle = std::thread::spawn(move || serve_start(listener, shared));
        Ok(Self {
            expired,
            stop,
            rx,
            handle: Some(handle),
            limits,
            csrf,
        })
    }

    /// Login-first listener for `--password` and `--mfa-register`.
    /// `/start` redirects to the `prompt=none` probe. A matching probe
    /// `code` is discarded and the callback redirects to `target`. A
    /// matching `login_required` continues to a plain authorize URL; the
    /// later login `code` is discarded and that callback also redirects
    /// to `target`. No code is delivered for a token exchange.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn start_self_service_with_limits(
        listener: TcpListener,
        probe_authorize: &url::Url,
        issuer: &url::Url,
        probe_state: &str,
        login_state: &str,
        login_authorize: &url::Url,
        target: &url::Url,
        limits: Limits,
    ) -> Result<Self, CallbackError> {
        ensure_loopback(&listener)?;
        let csp = sign_in_csp(issuer)?;
        listener
            .set_nonblocking(true)
            .map_err(|e| CallbackError::Io(e.to_string()))?;
        let port = listener
            .local_addr()
            .map_err(|e| CallbackError::Io(e.to_string()))?
            .port();
        let csrf = crate::pkce::generate_state().map_err(CallbackError::Io)?;
        let expired = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let shared = Arc::new(Shared {
            authorize: Mutex::new(probe_authorize.clone()),
            expected_state: Mutex::new(probe_state.to_string()),
            csrf: csrf.clone(),
            csp,
            loopback_origin: format!("http://127.0.0.1:{port}"),
            expired: Arc::clone(&expired),
            stop: Arc::clone(&stop),
            delivered: Arc::new(AtomicBool::new(false)),
            launch_used: AtomicBool::new(false),
            tx,
            inflight: Arc::new(AtomicUsize::new(0)),
            limits,
            fresh: None,
            self_service: Some(SelfServiceHop {
                probe_state: probe_state.to_string(),
                login_state: login_state.to_string(),
                login_authorize: login_authorize.clone(),
                target: target.clone(),
                probe_done: AtomicBool::new(false),
            }),
        });
        let handle = std::thread::spawn(move || serve_start(listener, shared));
        Ok(Self {
            expired,
            stop,
            rx,
            handle: Some(handle),
            limits,
            csrf,
        })
    }

    /// Per-launch token a browser must POST to `/start`.
    pub fn launch_csrf(&self) -> &str {
        &self.csrf
    }

    pub fn wait(&mut self) -> Result<String, CallbackError> {
        let result = match self.rx.recv_timeout(self.limits.login_timeout) {
            Ok(result) => result,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(CallbackError::Timeout),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                Err(CallbackError::Io("login listener stopped".into()))
            }
        };
        self.expired.store(true, Ordering::Release);
        result
    }
}

fn ensure_loopback(listener: &TcpListener) -> Result<(), CallbackError> {
    let ip = listener
        .local_addr()
        .map_err(|e| CallbackError::Io(e.to_string()))?
        .ip();
    let allowed = match ip {
        IpAddr::V4(ip) => ip == Ipv4Addr::LOCALHOST,
        IpAddr::V6(_) => false,
    };
    if allowed {
        Ok(())
    } else {
        Err(CallbackError::Io(
            "callback listener must bind 127.0.0.1".into(),
        ))
    }
}

struct FreshHop {
    probe_state: String,
    final_state: String,
    final_plain: url::Url,
    final_prompt_login: url::Url,
    probe_done: AtomicBool,
}

struct SelfServiceHop {
    probe_state: String,
    login_state: String,
    login_authorize: url::Url,
    target: url::Url,
    probe_done: AtomicBool,
}

struct Shared {
    authorize: Mutex<url::Url>,
    expected_state: Mutex<String>,
    csrf: String,
    csp: String,
    loopback_origin: String,
    expired: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    delivered: Arc<AtomicBool>,
    launch_used: AtomicBool,
    tx: Sender<Result<String, CallbackError>>,
    inflight: Arc<AtomicUsize>,
    limits: Limits,
    fresh: Option<FreshHop>,
    self_service: Option<SelfServiceHop>,
}

fn lock_url(mutex: &Mutex<url::Url>) -> url::Url {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

fn lock_string(mutex: &Mutex<String>) -> String {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

fn serve_start(listener: TcpListener, shared: Arc<Shared>) {
    let mut workers = Vec::new();
    loop {
        if shared.stop.load(Ordering::Acquire) {
            break;
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                reap(&mut workers);
                if !acquire_slot(&shared.inflight, shared.limits.max_connections) {
                    finish_silent(&mut stream, shared.limits.header_bytes);
                    continue;
                }
                let task = Arc::clone(&shared);
                match std::thread::Builder::new().spawn(move || serve_connection(stream, task)) {
                    Ok(handle) => workers.push(handle),
                    Err(_) => {
                        shared.inflight.fetch_sub(1, Ordering::AcqRel);
                    }
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                stop_listener(&shared, CallbackError::Io(e.to_string()));
                break;
            }
        }
    }
    drop(listener);
    for handle in workers {
        let _ = handle.join();
    }
}

fn reap(workers: &mut Vec<JoinHandle<()>>) {
    let mut i = 0;
    while i < workers.len() {
        if workers[i].is_finished() {
            let _ = workers.swap_remove(i).join();
        } else {
            i += 1;
        }
    }
}

fn acquire_slot(inflight: &AtomicUsize, max: usize) -> bool {
    inflight
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            if n >= max {
                None
            } else {
                Some(n + 1)
            }
        })
        .is_ok()
}

struct Slot {
    inflight: Arc<AtomicUsize>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.inflight.fetch_sub(1, Ordering::AcqRel);
    }
}

enum Response {
    Redirect(String),
    Status {
        status: &'static str,
        body: &'static str,
    },
    Page {
        body: String,
        csp: String,
    },
    Script,
}

enum ReadRequest {
    Target(Incoming),
    Bad,
    Silent,
}

struct Incoming {
    method: String,
    target: String,
    origin: Option<String>,
    body: Vec<u8>,
}

/// Owns the socket for one accepted connection: read headers, route, write,
/// half-close, then drain.
fn serve_connection(mut stream: TcpStream, shared: Arc<Shared>) {
    let _slot = Slot {
        inflight: Arc::clone(&shared.inflight),
    };
    let _ = stream.set_nodelay(true);
    let response = match read_request(&stream, &shared) {
        ReadRequest::Target(incoming) => route(&incoming, &shared),
        ReadRequest::Bad => status("400 Bad Request", BAD_REQUEST_BODY),
        ReadRequest::Silent => {
            finish_silent(&mut stream, shared.limits.header_bytes);
            return;
        }
    };
    let bytes = response_bytes(&response);
    if stream
        .write_all(&bytes)
        .and_then(|_| stream.flush())
        .is_err()
    {
        return;
    }
    let _ = stream.shutdown(Shutdown::Write);
    drain(&stream, &shared.limits);
}

/// A close that still has unread input is a TCP reset. The over-limit
/// request is supposed to vanish, and a reset is visible to the browser.
fn finish_silent(stream: &mut TcpStream, cap: usize) {
    if stream.set_nonblocking(true).is_ok() {
        let mut tmp = [0u8; 1024];
        let mut taken = 0;
        while taken < cap {
            let want = (cap - taken).min(tmp.len());
            match stream.read(&mut tmp[..want]) {
                Ok(0) => break,
                Ok(n) => taken += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
    }
    let _ = stream.shutdown(Shutdown::Write);
}

fn read_request(mut stream: &TcpStream, shared: &Shared) -> ReadRequest {
    if stream.set_nonblocking(true).is_err() {
        return ReadRequest::Silent;
    }
    let deadline = Instant::now() + shared.limits.read_timeout;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        if shared.stop.load(Ordering::Acquire) {
            return ReadRequest::Silent;
        }
        if let Some(end) = header_end(&buf) {
            return finish_request(buf, end, stream, shared);
        }
        if buf.len() >= shared.limits.header_bytes {
            return ReadRequest::Silent;
        }
        if Instant::now() >= deadline {
            return if buf.is_empty() {
                ReadRequest::Silent
            } else {
                ReadRequest::Bad
            };
        }
        let room = shared.limits.header_bytes - buf.len();
        let want = room.min(tmp.len());
        match stream.read(&mut tmp[..want]) {
            Ok(0) => {
                return if buf.is_empty() {
                    ReadRequest::Silent
                } else {
                    ReadRequest::Bad
                };
            }
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return ReadRequest::Bad,
        }
    }
}

fn header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

struct Head {
    method: String,
    target: String,
    origin: Option<String>,
    content_length: usize,
}

fn parse_head(buf: &[u8]) -> Result<Head, ()> {
    let headers = std::str::from_utf8(buf).map_err(|_| ())?;
    let mut lines = headers.lines();
    let line = lines.next().ok_or(())?;
    let mut parts = line.split_whitespace();
    let method = parts.next().ok_or(())?.to_string();
    let target = parts
        .next()
        .filter(|t| !t.is_empty())
        .ok_or(())?
        .to_string();
    if method != "GET" && method != "POST" {
        return Err(());
    }
    let mut origin = None;
    let mut content_length = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("origin") {
            origin = Some(value.trim().to_string());
        } else if name.eq_ignore_ascii_case("content-length") {
            content_length = value.trim().parse().map_err(|_| ())?;
        }
    }
    Ok(Head {
        method,
        target,
        origin,
        content_length,
    })
}

fn finish_request(
    mut buf: Vec<u8>,
    end: usize,
    mut stream: &TcpStream,
    shared: &Shared,
) -> ReadRequest {
    let head = match parse_head(&buf[..end]) {
        Ok(head) => head,
        Err(()) => return ReadRequest::Bad,
    };
    if head.content_length > shared.limits.header_bytes {
        return ReadRequest::Silent;
    }
    let deadline = Instant::now() + shared.limits.read_timeout;
    let mut tmp = [0u8; 1024];
    while buf.len() < end + head.content_length {
        if shared.stop.load(Ordering::Acquire) {
            return ReadRequest::Silent;
        }
        if Instant::now() >= deadline {
            return ReadRequest::Bad;
        }
        let room = shared.limits.header_bytes.saturating_sub(buf.len());
        if room == 0 {
            return ReadRequest::Silent;
        }
        let want = room.min(tmp.len());
        match stream.read(&mut tmp[..want]) {
            Ok(0) => return ReadRequest::Bad,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return ReadRequest::Bad,
        }
    }
    let body = buf[end..end + head.content_length].to_vec();
    ReadRequest::Target(Incoming {
        method: head.method,
        target: head.target,
        origin: head.origin,
        body,
    })
}

fn route(req: &Incoming, shared: &Shared) -> Response {
    let path = req.target.split('?').next().unwrap_or(req.target.as_str());
    if path == START_JS_PATH {
        return if req.method == "GET" {
            Response::Script
        } else {
            status("404 Not Found", NOT_FOUND_BODY)
        };
    }
    if shared.expired.load(Ordering::Acquire) {
        if path == START_PATH {
            return status("410 Gone", EXPIRED_LINK_BODY);
        }
        return status("404 Not Found", NOT_FOUND_BODY);
    }
    if path == START_PATH {
        return route_start(req, shared);
    }
    if req.method != "GET" {
        return status("400 Bad Request", BAD_REQUEST_BODY);
    }
    match parse_callback(&req.target) {
        Err(CallbackError::WrongPath) => status("404 Not Found", NOT_FOUND_BODY),
        Err(CallbackError::Malformed) => status("400 Bad Request", SIGN_IN_FAILED_BODY),
        Err(err) => terminal(shared, err),
        Ok(params) => route_callback(params, shared),
    }
}

fn route_callback(params: CallbackParams, shared: &Shared) -> Response {
    if let Some(fresh) = &shared.fresh {
        if !fresh.probe_done.load(Ordering::Acquire) {
            return route_probe(params, shared, fresh);
        }
    }
    if let Some(hop) = &shared.self_service {
        if !hop.probe_done.load(Ordering::Acquire) {
            return route_self_service_probe(params, shared, hop);
        }
        return route_self_service_login(params, shared, hop);
    }
    let expected = lock_string(&shared.expected_state);
    match validate_callback(params, &expected) {
        Ok(code) => win(shared, code),
        Err(CallbackError::StateMismatch) => status("400 Bad Request", SIGN_IN_FAILED_BODY),
        Err(err) => terminal(shared, err),
    }
}

/// Probe hop for `login --fresh`. A matching `login_required` continues to
/// a plain authorize URL. A matching authorization code is discarded and
/// continues to authorize with `prompt=login`. Any other probe error fails
/// closed. A mismatched probe state is rejected without completing login.
fn route_probe(params: CallbackParams, shared: &Shared, fresh: &FreshHop) -> Response {
    match params.state.as_deref() {
        Some(state) if constant_time_eq(state, &fresh.probe_state) => {}
        _ => return status("400 Bad Request", SIGN_IN_FAILED_BODY),
    }
    if let Some(error) = params.error.as_deref() {
        if error == "login_required" {
            return finish_probe(shared, fresh, &fresh.final_plain);
        }
        return terminal(
            shared,
            CallbackError::Authorization(
                error
                    .chars()
                    .filter(|c| c.is_ascii_graphic())
                    .take(64)
                    .collect(),
            ),
        );
    }
    match params.code.as_deref() {
        Some(code) if !code.is_empty() => {
            // Discard the probe code: it is never exchanged or stored.
            finish_probe(shared, fresh, &fresh.final_prompt_login)
        }
        _ => terminal(shared, CallbackError::MissingCode),
    }
}

fn finish_probe(shared: &Shared, fresh: &FreshHop, next: &url::Url) -> Response {
    if fresh
        .probe_done
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return status("400 Bad Request", SIGN_IN_FAILED_BODY);
    }
    *shared
        .authorize
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = next.clone();
    *shared
        .expected_state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = fresh.final_state.clone();
    Response::Redirect(next.as_str().to_string())
}

/// Probe hop for `--password` and `--mfa-register`. A matching
/// `login_required` continues to a plain authorize URL. A matching
/// authorization code is discarded and the callback redirects to the
/// self-service target. Any other probe error fails closed. A mismatched
/// probe state is rejected without redirecting to the target.
fn route_self_service_probe(
    params: CallbackParams,
    shared: &Shared,
    hop: &SelfServiceHop,
) -> Response {
    match params.state.as_deref() {
        Some(state) if constant_time_eq(state, &hop.probe_state) => {}
        _ => return status("400 Bad Request", SIGN_IN_FAILED_BODY),
    }
    if let Some(error) = params.error.as_deref() {
        if error == "login_required" {
            return finish_self_service_probe(shared, hop);
        }
        return terminal(
            shared,
            CallbackError::Authorization(
                error
                    .chars()
                    .filter(|c| c.is_ascii_graphic())
                    .take(64)
                    .collect(),
            ),
        );
    }
    match params.code.as_deref() {
        Some(code) if !code.is_empty() => {
            // Discard the probe code: it is never exchanged or stored.
            complete_self_service(shared, hop)
        }
        _ => terminal(shared, CallbackError::MissingCode),
    }
}

fn finish_self_service_probe(shared: &Shared, hop: &SelfServiceHop) -> Response {
    if hop
        .probe_done
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return status("400 Bad Request", SIGN_IN_FAILED_BODY);
    }
    *shared
        .authorize
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = hop.login_authorize.clone();
    *shared
        .expected_state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = hop.login_state.clone();
    Response::Redirect(hop.login_authorize.as_str().to_string())
}

/// Post-login hop for `--password` and `--mfa-register`. A matching
/// authorization code is discarded and the callback redirects to the
/// self-service target. Invalid state never redirects to the target.
fn route_self_service_login(
    params: CallbackParams,
    shared: &Shared,
    hop: &SelfServiceHop,
) -> Response {
    match validate_callback(params, &hop.login_state) {
        Ok(_code) => {
            // Discard the login code: it is never exchanged or stored.
            complete_self_service(shared, hop)
        }
        Err(CallbackError::StateMismatch) => status("400 Bad Request", SIGN_IN_FAILED_BODY),
        Err(err) => terminal(shared, err),
    }
}

fn complete_self_service(shared: &Shared, hop: &SelfServiceHop) -> Response {
    if shared
        .delivered
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return status("404 Not Found", NOT_FOUND_BODY);
    }
    shared.expired.store(true, Ordering::Release);
    let _ = shared.tx.send(Ok(String::new()));
    shared.stop.store(true, Ordering::Release);
    Response::Redirect(hop.target.as_str().to_string())
}

fn route_start(req: &Incoming, shared: &Shared) -> Response {
    if req.method == "POST" {
        match &req.origin {
            Some(origin) if origin == &shared.loopback_origin => {}
            _ => return status("403 Forbidden", BAD_REQUEST_BODY),
        }
    } else if let Some(origin) = &req.origin {
        if origin != &shared.loopback_origin {
            return status("403 Forbidden", BAD_REQUEST_BODY);
        }
    }
    if shared.launch_used.load(Ordering::Acquire) {
        return status("403 Forbidden", BAD_REQUEST_BODY);
    }
    let csrf_ok = presented_csrf(req).is_some_and(|csrf| constant_time_eq(&csrf, &shared.csrf));
    if req.method == "POST" && csrf_ok {
        shared.launch_used.store(true, Ordering::Release);
        return Response::Redirect(lock_url(&shared.authorize).as_str().to_string());
    }
    if req.method == "GET" && csrf_ok {
        return Response::Page {
            body: start_page(&shared.csrf),
            csp: shared.csp.clone(),
        };
    }
    status("403 Forbidden", BAD_REQUEST_BODY)
}

fn sign_in_csp(issuer: &url::Url) -> Result<String, CallbackError> {
    let origin = issuer_origin(issuer)?;
    Ok(format!(
        "default-src 'none'; script-src 'self'; form-action 'self' {origin}; base-uri 'none'; frame-ancestors 'none'"
    ))
}

fn issuer_origin(issuer: &url::Url) -> Result<String, CallbackError> {
    let host = match issuer.host() {
        Some(url::Host::Domain(host)) => host.to_string(),
        Some(url::Host::Ipv4(ip)) => ip.to_string(),
        Some(url::Host::Ipv6(ip)) => format!("[{ip}]"),
        None => return Err(CallbackError::Io("issuer URL has no host".into())),
    };
    let scheme = issuer.scheme();
    Ok(match issuer.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    })
}

fn start_page(csrf: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\"><title>Sign in</title></head>\n<body>\n<form method=\"post\" action=\"/start\">\n<input type=\"hidden\" name=\"csrf\" value=\"{}\">\n<noscript><button type=\"submit\">Continue</button></noscript>\n</form>\n<script src=\"/start.js\"></script>\n</body>\n</html>\n",
        html_escape(csrf)
    )
}

fn html_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

fn presented_csrf(req: &Incoming) -> Option<String> {
    let query = req
        .target
        .split_once('?')
        .map(|(_, query)| query)
        .unwrap_or("");
    csrf_in(query.as_bytes()).or_else(|| csrf_in(&req.body))
}

fn csrf_in(bytes: &[u8]) -> Option<String> {
    url::form_urlencoded::parse(bytes).find_map(|(key, value)| {
        if key == "csrf" {
            Some(value.into_owned())
        } else {
            None
        }
    })
}

fn win(shared: &Shared, code: String) -> Response {
    if shared
        .delivered
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return status("404 Not Found", NOT_FOUND_BODY);
    }
    shared.expired.store(true, Ordering::Release);
    let _ = shared.tx.send(Ok(code));
    shared.stop.store(true, Ordering::Release);
    status("200 OK", SIGNED_IN_BODY)
}

fn terminal(shared: &Shared, err: CallbackError) -> Response {
    if shared
        .delivered
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        shared.expired.store(true, Ordering::Release);
        let _ = shared.tx.send(Err(err));
    }
    status("400 Bad Request", SIGN_IN_FAILED_BODY)
}

fn stop_listener(shared: &Shared, err: CallbackError) {
    shared.stop.store(true, Ordering::Release);
    if shared
        .delivered
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        shared.expired.store(true, Ordering::Release);
        let _ = shared.tx.send(Err(err));
    }
}

fn status(status: &'static str, body: &'static str) -> Response {
    Response::Status { status, body }
}

fn response_bytes(response: &Response) -> Vec<u8> {
    match response {
        Response::Redirect(location) => format!(
            "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n"
        )
        .into_bytes(),
        Response::Status { status, body } => plain_response(status, body),
        Response::Page { body, csp } => format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Security-Policy: {csp}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: same-origin\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes(),
        Response::Script => format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n{START_JS}",
            START_JS.len()
        )
        .into_bytes(),
    }
}

fn plain_response(status: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn drain(mut stream: &TcpStream, limits: &Limits) {
    let deadline = Instant::now() + limits.drain_time;
    let mut drained = 0usize;
    let mut tmp = [0u8; 1024];
    while drained < limits.header_bytes && Instant::now() < deadline {
        match stream.read(&mut tmp) {
            Ok(0) => return,
            Ok(n) => drained += n,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

impl Drop for LoginServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}
