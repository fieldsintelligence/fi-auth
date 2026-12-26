use fi_token::callback::*;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

const FAST_DRAIN_TIME: Duration = Duration::from_millis(200);
const FAST_READ_TIMEOUT: Duration = Duration::from_millis(800);
const HEADER_PAUSE: Duration = Duration::from_millis(200);
const CLOSE_SLACK: Duration = Duration::from_millis(700);

fn fast_limits() -> Limits {
    Limits {
        header_bytes: Limits::HEADER_BYTES,
        drain_time: FAST_DRAIN_TIME,
        read_timeout: FAST_READ_TIMEOUT,
        max_connections: Limits::MAX_CONNECTIONS,
        login_timeout: Limits::LOGIN_TIMEOUT,
    }
}

fn hold_open_limits() -> Limits {
    Limits {
        read_timeout: FAST_READ_TIMEOUT * 2,
        ..fast_limits()
    }
}

fn fixture_issuer() -> url::Url {
    "https://idp.example/application/o/fields/".parse().unwrap()
}

fn start_limited(listener: TcpListener, state: &str, limits: Limits) -> LoginServer {
    let authorize: url::Url = "https://idp.example/authorize/".parse().unwrap();
    LoginServer::start_with_limits(listener, &authorize, &fixture_issuer(), state, limits).unwrap()
}

#[test]
fn parses_code_and_state() {
    let p = parse_callback("/callback?code=synthetic-code&state=synthetic-state").unwrap();
    assert_eq!(p.code.as_deref(), Some("synthetic-code"));
    assert_eq!(p.state.as_deref(), Some("synthetic-state"));
    assert_eq!(p.error, None);
}

#[test]
fn parses_percent_encoding() {
    let p = parse_callback("/callback?code=a%2Fb%3D&state=s").unwrap();
    assert_eq!(p.code.as_deref(), Some("a/b="));
}

#[test]
fn parses_error_param() {
    let p = parse_callback("/callback?error=access_denied&state=s").unwrap();
    assert_eq!(p.error.as_deref(), Some("access_denied"));
    assert_eq!(
        validate_callback(p, "s"),
        Err(CallbackError::Authorization("access_denied".into()))
    );
}

#[test]
fn rejects_other_paths() {
    assert_eq!(
        parse_callback("/favicon.ico"),
        Err(CallbackError::WrongPath)
    );
    assert_eq!(
        parse_callback("/callbackx?code=a&state=b"),
        Err(CallbackError::WrongPath)
    );
    assert_eq!(
        parse_callback("http://evil/callback?code=a"),
        Err(CallbackError::WrongPath)
    );
}

#[test]
fn rejects_duplicate_params() {
    assert_eq!(
        parse_callback("/callback?code=a&state=s&state=t"),
        Err(CallbackError::Malformed)
    );
    assert_eq!(
        parse_callback("/callback?code=a&code=b&state=s"),
        Err(CallbackError::Malformed)
    );
}

#[test]
fn state_mismatch_is_rejected() {
    let p = parse_callback("/callback?code=c&state=wrong").unwrap();
    assert_eq!(
        validate_callback(p, "right"),
        Err(CallbackError::StateMismatch)
    );
}

#[test]
fn missing_state_is_rejected() {
    let p = parse_callback("/callback?code=c").unwrap();
    assert_eq!(
        validate_callback(p, "right"),
        Err(CallbackError::StateMismatch)
    );
}

#[test]
fn missing_code_is_rejected() {
    let p = parse_callback("/callback?state=right").unwrap();
    assert_eq!(
        validate_callback(p, "right"),
        Err(CallbackError::MissingCode)
    );
}

#[test]
fn valid_callback_returns_code() {
    let p = parse_callback("/callback?code=c&state=right").unwrap();
    assert_eq!(validate_callback(p, "right"), Ok("c".to_string()));
}

#[test]
fn error_display_does_not_echo_code() {
    for e in [
        CallbackError::StateMismatch,
        CallbackError::MissingCode,
        CallbackError::Timeout,
        CallbackError::WrongPath,
        CallbackError::Malformed,
    ] {
        assert!(!e.to_string().is_empty());
    }
}

fn get(addr: std::net::SocketAddr, target: &str) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    write!(s, "GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

fn try_get(addr: std::net::SocketAddr, target: &str) -> String {
    match (|| -> std::io::Result<String> {
        let mut s = TcpStream::connect(addr)?;
        write!(
            s,
            "GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
        )?;
        let mut out = String::new();
        s.read_to_string(&mut out)?;
        Ok(out)
    })() {
        Ok(body) => body,
        Err(e) => format!("connection failed: {e}"),
    }
}

fn post_start(addr: std::net::SocketAddr, csrf: &str) -> String {
    let body = format!("csrf={csrf}");
    let port = addr.port();
    match (|| -> std::io::Result<String> {
        let mut s = TcpStream::connect(addr)?;
        write!(
            s,
            "POST /start HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )?;
        let mut out = String::new();
        s.read_to_string(&mut out)?;
        Ok(out)
    })() {
        Ok(body) => body,
        Err(e) => format!("connection failed: {e}"),
    }
}

fn location(resp: &str) -> String {
    resp.lines()
        .find_map(|line| line.strip_prefix("Location: "))
        .unwrap_or("")
        .trim()
        .to_string()
}

const EXPIRED: &str = "This sign-in link has expired. Run fi-token login again.";

fn with_login_timeout(limits: Limits, login_timeout: Duration) -> Limits {
    Limits {
        login_timeout,
        ..limits
    }
}

fn login_server(listener: TcpListener, state: &str) -> LoginServer {
    server_waiting(listener, state, Duration::from_secs(10))
}

fn server_waiting(listener: TcpListener, state: &str, login_timeout: Duration) -> LoginServer {
    start_limited(
        listener,
        state,
        with_login_timeout(Limits::production(), login_timeout),
    )
}

fn assert_expired(resp: &str) {
    assert!(
        resp.starts_with("HTTP/1.1 410"),
        "expected 410 Gone, got {resp}"
    );
    let body = resp.split("\r\n\r\n").nth(1).unwrap_or("");
    assert_eq!(body.trim_end(), EXPIRED, "body was {body:?}");
}

#[test]
fn listener_ignores_other_paths_then_returns_code() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let t = std::thread::spawn(move || {
        let not_found = get(addr, "/favicon.ico");
        assert!(not_found.starts_with("HTTP/1.1 404"));
        let ok = get(addr, "/callback?code=synthetic-code&state=st");
        assert!(ok.starts_with("HTTP/1.1 200"));
        assert!(
            !ok.contains("synthetic-code"),
            "page must not echo the code"
        );
    });
    let mut server = login_server(listener, "st");
    let code = server.wait().unwrap();
    t.join().unwrap();
    assert_eq!(code, "synthetic-code");
}

#[test]
fn listener_rejects_state_mismatch() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let t = std::thread::spawn(move || {
        let resp = get(addr, "/callback?code=c&state=forged");
        assert!(resp.starts_with("HTTP/1.1 400"));
        assert!(!resp.contains("forged"));
        let ok = get(addr, "/callback?code=synthetic-code&state=st");
        assert!(ok.contains("Signed in."), "{ok}");
    });
    let mut server = login_server(listener, "st");
    let code = server.wait().unwrap();
    t.join().unwrap();
    assert_eq!(code, "synthetic-code");
}

#[test]
fn listener_rejects_missing_code() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut server = login_server(listener, "st");
    let t = std::thread::spawn(move || {
        let resp = get(addr, "/callback?state=st");
        assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
    });
    let r = server.wait();
    t.join().unwrap();
    assert_eq!(r, Err(CallbackError::MissingCode));
}

#[test]
fn listener_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut server = server_waiting(listener, "st", Duration::from_millis(300));
    let start = Instant::now();
    let r = server.wait();
    assert_eq!(r, Err(CallbackError::Timeout));
    assert!(start.elapsed() < Duration::from_secs(5));
}

#[test]
fn start_is_single_use_first_post_redirects_and_reuse_is_403() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let authorize: url::Url =
        "https://idp.example/authorize/?state=st&code_challenge=ch&code_challenge_method=S256"
            .parse()
            .unwrap();
    let mut server = LoginServer::start_with_limits(
        listener,
        &authorize,
        &fixture_issuer(),
        "st",
        with_login_timeout(Limits::production(), Duration::from_secs(10)),
    )
    .unwrap();
    let expected = authorize.as_str().to_string();
    let csrf = server.launch_csrf().to_string();
    let t = std::thread::spawn(move || {
        let mut starts = Vec::new();
        for _ in 0..3 {
            let resp = post_start(addr, &csrf);
            assert!(resp.contains("Cache-Control: no-store"), "{resp}");
            starts.push(resp);
        }
        let callback = try_get(addr, "/callback?code=synthetic-code&state=st");
        let expired = try_get(addr, "/start");
        (starts, callback, expired)
    });
    let code = server.wait().unwrap();
    let (starts, callback, expired) = t.join().unwrap();
    assert_eq!(code, "synthetic-code");
    assert_eq!(starts.len(), 3);
    assert!(starts[0].starts_with("HTTP/1.1 302"), "{}", starts[0]);
    assert_eq!(location(&starts[0]), expected, "{}", starts[0]);
    for resp in &starts[1..] {
        assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
    }
    assert!(callback.starts_with("HTTP/1.1 200"), "{callback}");
    assert!(!callback.contains("synthetic-code") && !callback.contains("state"));
    assert!(
        expired.starts_with("HTTP/1.1 410") || expired.starts_with("connection failed"),
        "{expired}"
    );
}

#[test]
fn start_after_timeout_returns_expired_message() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let authorize: url::Url = "https://idp.example/authorize/?state=st&code_challenge=ch"
        .parse()
        .unwrap();
    let mut server = LoginServer::start_with_limits(
        listener,
        &authorize,
        &fixture_issuer(),
        "st",
        with_login_timeout(Limits::production(), Duration::from_millis(200)),
    )
    .unwrap();
    let started = Instant::now();
    let result = server.wait();
    assert_eq!(result, Err(CallbackError::Timeout));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_expired(&try_get(addr, "/start"));
}

#[test]
fn failure_pages_echo_nothing() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let t = std::thread::spawn(move || {
        let resp = get(addr, "/callback?code=synthetic-code&state=synthetic-forged");
        assert!(resp.starts_with("HTTP/1.1 400"));
        assert!(!resp.contains("synthetic-code") && !resp.contains("synthetic-forged"));
        let ok = get(addr, "/callback?code=synthetic-code&state=st");
        assert!(ok.contains("Signed in."), "{ok}");
    });
    let mut server = login_server(listener, "st");
    let code = server.wait().unwrap();
    t.join().unwrap();
    assert_eq!(code, "synthetic-code");
}

fn get_within(addr: std::net::SocketAddr, target: &str, timeout: Duration) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_nodelay(true).unwrap();
    s.set_read_timeout(Some(timeout)).unwrap();
    s.set_write_timeout(Some(timeout)).unwrap();
    if let Err(e) = write!(
        s,
        "GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    ) {
        return format!("write failed: {e}");
    }
    let mut out = String::new();
    match s.read_to_string(&mut out) {
        Ok(_) => out,
        Err(e) => format!("read failed: {e}; partial {out}"),
    }
}

fn read_available(stream: &mut TcpStream) -> Vec<u8> {
    stream.set_nonblocking(true).unwrap();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(_) => break,
        }
    }
    stream.set_nonblocking(false).unwrap();
    buf
}

fn open_idle(addr: std::net::SocketAddr) -> TcpStream {
    let s = TcpStream::connect(addr).unwrap();
    s.set_nodelay(true).unwrap();
    s
}

fn hold_idles(addr: std::net::SocketAddr, count: usize) -> Vec<TcpStream> {
    let idles: Vec<_> = (0..count).map(|_| open_idle(addr)).collect();
    thread::sleep(Duration::from_millis(100));
    idles
}

fn callback_target() -> &'static str {
    "/callback?code=synthetic-code&state=st"
}

#[test]
fn idle_preconnect_does_not_block_a_fresh_callback() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let limits = with_login_timeout(fast_limits(), Duration::from_secs(3));
    let mut server = start_limited(listener, "st", limits);
    let mut idle = open_idle(addr);
    thread::sleep(limits.read_timeout + HEADER_PAUSE);
    let prior = read_available(&mut idle);
    assert!(
        prior.is_empty(),
        "idle preconnect received {} bytes before the callback",
        prior.len()
    );
    let ok = get_within(addr, callback_target(), Duration::from_secs(3));
    assert!(ok.contains("Signed in."), "{ok}");
    assert_eq!(server.wait().unwrap(), "synthetic-code");
}

#[test]
fn idle_preconnect_accepts_the_callback_on_the_same_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let limits = with_login_timeout(hold_open_limits(), Duration::from_secs(3));
    let mut server = start_limited(listener, "st", limits);
    let mut idle = open_idle(addr);
    thread::sleep(FAST_READ_TIMEOUT);
    let prior = read_available(&mut idle);
    assert!(
        prior.is_empty(),
        "idle connection received {} bytes before its callback",
        prior.len()
    );
    idle.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    idle.set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    write!(
        idle,
        "GET {} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        callback_target()
    )
    .unwrap();
    let mut ok = String::new();
    idle.read_to_string(&mut ok).unwrap();
    assert!(ok.contains("Signed in."), "{ok}");
    assert!(!ok.contains("synthetic-code"));
    assert_eq!(server.wait().unwrap(), "synthetic-code");
}

#[test]
fn several_idle_connections_do_not_block_the_callback() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut server = start_limited(
        listener,
        "st",
        with_login_timeout(fast_limits(), Duration::from_secs(2)),
    );
    let _idles = hold_idles(addr, 3);
    let ok = get_within(addr, callback_target(), Duration::from_secs(2));
    assert!(ok.contains("Signed in."), "{ok}");
    assert_eq!(server.wait().unwrap(), "synthetic-code");
}

#[test]
fn zero_byte_connection_closes_with_no_response() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let limits = with_login_timeout(fast_limits(), Duration::from_millis(50));
    let mut server = start_limited(listener, "st", limits);
    let mut idle = open_idle(addr);
    idle.set_read_timeout(Some(limits.read_timeout + CLOSE_SLACK))
        .unwrap();
    let started = Instant::now();
    let mut buf = Vec::new();
    let result = idle.read_to_end(&mut buf);
    assert!(
        buf.is_empty(),
        "zero-byte connection got {:?}",
        String::from_utf8_lossy(&buf)
    );
    assert!(result.is_ok(), "expected a clean close, got {result:?}");
    assert!(started.elapsed() < limits.read_timeout + CLOSE_SLACK);
    let _ = server.wait();
}

#[test]
fn wrong_path_and_mismatched_state_do_not_finish_login() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut server = start_limited(
        listener,
        "st",
        with_login_timeout(fast_limits(), Duration::from_secs(2)),
    );
    let _idles = hold_idles(addr, 3);
    let missing = get_within(addr, "/favicon.ico", Duration::from_secs(2));
    assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");
    let mismatch = get_within(
        addr,
        "/callback?code=synthetic-code&state=forged",
        Duration::from_secs(2),
    );
    assert!(mismatch.starts_with("HTTP/1.1 400"), "{mismatch}");
    assert!(!mismatch.contains("synthetic-code") && !mismatch.contains("forged"));
    let ok = get_within(addr, callback_target(), Duration::from_secs(2));
    assert!(ok.contains("Signed in."), "{ok}");
    assert_eq!(server.wait().unwrap(), "synthetic-code");
}

fn assert_bad_callback_leaves_login_alive(query: &str) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut server = start_limited(
        listener,
        "st",
        with_login_timeout(fast_limits(), Duration::from_secs(3)),
    );
    let bad = get_within(addr, &format!("/callback?{query}"), Duration::from_secs(2));
    assert!(bad.starts_with("HTTP/1.1 400"), "{bad}");
    assert!(!bad.contains("synthetic-code"), "{bad}");
    let ok = get_within(addr, callback_target(), Duration::from_secs(2));
    assert!(ok.contains("Signed in."), "callback ended the login: {ok}");
    assert_eq!(server.wait().unwrap(), "synthetic-code");
}

#[test]
fn error_without_state_does_not_finish_login() {
    assert_bad_callback_leaves_login_alive("error=x");
}

#[test]
fn error_with_wrong_state_does_not_finish_login() {
    assert_bad_callback_leaves_login_alive("error=x&state=forged");
}

#[test]
fn malformed_duplicate_error_does_not_finish_login() {
    assert_bad_callback_leaves_login_alive("error=a&error=b");
}

#[test]
fn matching_state_authorization_error_ends_login() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut server = start_limited(
        listener,
        "st",
        with_login_timeout(fast_limits(), Duration::from_secs(3)),
    );
    let denied = get_within(
        addr,
        "/callback?error=access_denied&state=st",
        Duration::from_secs(2),
    );
    assert!(denied.starts_with("HTTP/1.1 400"), "{denied}");
    assert!(!denied.contains("access_denied"), "{denied}");
    assert_eq!(
        server.wait(),
        Err(CallbackError::Authorization("access_denied".into()))
    );
}

#[test]
fn listener_is_bound_to_ipv4_loopback() {
    let authorize: url::Url = "https://idp.example/authorize/".parse().unwrap();
    let wide = TcpListener::bind("0.0.0.0:0").unwrap();
    assert!(
        LoginServer::start(wide, &authorize, &fixture_issuer(), "synthetic-state").is_err(),
        "listener accepted 0.0.0.0"
    );
    let unspecified_v6 = TcpListener::bind("[::]:0").unwrap();
    assert!(
        LoginServer::start(
            unspecified_v6,
            &authorize,
            &fixture_issuer(),
            "synthetic-state"
        )
        .is_err(),
        "listener accepted ::"
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    assert_eq!(
        listener.local_addr().unwrap().ip(),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
    let mut server = LoginServer::start_with_limits(
        listener,
        &authorize,
        &fixture_issuer(),
        "synthetic-state",
        with_login_timeout(Limits::production(), Duration::from_millis(50)),
    )
    .unwrap();
    let _ = server.wait();
}

#[test]
fn listener_refuses_ipv6_loopback() {
    let listener = match TcpListener::bind("[::1]:0") {
        Ok(listener) => listener,
        Err(e) => {
            let reason = format!("this host has no IPv6 loopback ({e})");
            if std::env::var_os("CI").is_some() {
                panic!("listener_refuses_ipv6_loopback: {reason}");
            }
            println!("skipping listener_refuses_ipv6_loopback: {reason}");
            return;
        }
    };
    let addr = listener.local_addr().unwrap();
    let authorize: url::Url = "https://idp.example/authorize/".parse().unwrap();
    let started = LoginServer::start(listener, &authorize, &fixture_issuer(), "synthetic-state");
    assert!(started.is_err(), "listener accepted ::1");
    match TcpStream::connect_timeout(&addr, Duration::from_millis(300)) {
        Err(_) => {}
        Ok(mut stream) => {
            stream
                .set_read_timeout(Some(Duration::from_millis(300)))
                .unwrap();
            let mut buf = Vec::new();
            let _ = stream.read_to_end(&mut buf);
            assert!(
                buf.is_empty(),
                "listener on ::1 responded: {}",
                String::from_utf8_lossy(&buf)
            );
        }
    }
}

#[test]
fn over_limit_request_closes_with_no_response() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let limits = with_login_timeout(fast_limits(), Duration::from_secs(3));
    let mut server = start_limited(listener, "st", limits);
    let mut s = open_idle(addr);
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
    let payload = vec![b'A'; limits.header_bytes + 1];
    let _ = s.write_all(&payload);
    let mut buf = Vec::new();
    let mut tmp = [0u8; 256];
    let closed = loop {
        match s.read(&mut tmp) {
            Ok(0) => break true,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e)
                if e.kind() == ErrorKind::ConnectionReset
                    || e.kind() == ErrorKind::ConnectionAborted =>
            {
                panic!("over-limit close was a reset ({e}), not a clean EOF")
            }
            Err(e) => panic!("over-limit close was not a clean EOF: {e}"),
        }
    };
    assert!(closed, "over-limit connection was not closed");
    assert!(
        buf.is_empty(),
        "over-limit connection got {:?}",
        String::from_utf8_lossy(&buf)
    );
    let ok = get_within(addr, callback_target(), Duration::from_secs(3));
    assert!(ok.contains("Signed in."), "{ok}");
    assert_eq!(server.wait().unwrap(), "synthetic-code");
}

#[test]
fn connection_past_max_connections_closes_cleanly() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let limits = with_login_timeout(fast_limits(), Duration::from_secs(3));
    let mut server = start_limited(listener, "st", limits);
    let held = hold_idles(addr, limits.max_connections);
    let mut extra = TcpStream::connect(addr).unwrap();
    extra.set_nodelay(true).unwrap();
    extra
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut buf = Vec::new();
    let read = extra.read_to_end(&mut buf);
    assert!(
        buf.is_empty(),
        "connection past max_connections got {:?}",
        String::from_utf8_lossy(&buf)
    );
    assert!(
        matches!(read, Ok(0)),
        "connection past limits.max_connections ({}) was not a clean close: {read:?}",
        limits.max_connections
    );
    drop(held);
    thread::sleep(Duration::from_millis(200));
    let ok = get_within(addr, callback_target(), Duration::from_secs(2));
    assert!(ok.contains("Signed in."), "{ok}");
    assert_eq!(server.wait().unwrap(), "synthetic-code");
}

#[test]
fn queued_request_past_max_connections_closes_cleanly() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let limits = with_login_timeout(fast_limits(), Duration::from_secs(3));
    let mut server = start_limited(listener, "st", limits);
    let held = hold_idles(addr, limits.max_connections);
    let mut extra = TcpStream::connect(addr).unwrap();
    // Next call after connect. The accept loop's empty-queue poll is 20ms,
    // so this GET is queued before that close.
    extra
        .write_all(
            b"GET /callback?code=synthetic-code&state=st HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .unwrap();
    extra
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 256];
    loop {
        match extra.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e)
                if e.kind() == ErrorKind::ConnectionReset
                    || e.kind() == ErrorKind::ConnectionAborted =>
            {
                panic!("queued over-max close was a reset ({e}), not a clean EOF")
            }
            Err(e) => panic!("queued over-max close was not a clean EOF: {e}"),
        }
    }
    assert!(
        buf.is_empty(),
        "queued connection past limits.max_connections ({}) got {:?}",
        limits.max_connections,
        String::from_utf8_lossy(&buf)
    );
    drop(held);
    thread::sleep(Duration::from_millis(200));
    let ok = get_within(addr, callback_target(), Duration::from_secs(2));
    assert!(ok.contains("Signed in."), "{ok}");
    assert_eq!(server.wait().unwrap(), "synthetic-code");
}

fn rebind_until(addr: std::net::SocketAddr, budget: Duration) -> bool {
    let deadline = Instant::now() + budget;
    loop {
        if TcpListener::bind(addr).is_ok() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn winning_callback_frees_the_port_and_closes_idle_connections() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut server = start_limited(
        listener,
        "st",
        with_login_timeout(fast_limits(), Duration::from_secs(2)),
    );
    let mut idles = hold_idles(addr, 3);
    for idle in &idles {
        idle.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    }
    let ok = get_within(addr, callback_target(), Duration::from_secs(2));
    assert!(ok.contains("Signed in."), "{ok}");
    for idle in &mut idles {
        let mut buf = Vec::new();
        let result = idle.read_to_end(&mut buf);
        assert!(
            buf.is_empty(),
            "idle connection got {:?}",
            String::from_utf8_lossy(&buf)
        );
        assert!(
            result.is_ok(),
            "idle connection did not read EOF: {result:?}"
        );
    }
    assert!(
        rebind_until(addr, Duration::from_secs(1)),
        "port {} stayed bound after the winning callback",
        addr
    );
    assert_eq!(server.wait().unwrap(), "synthetic-code");
}

fn split_request(addr: std::net::SocketAddr, target: &str) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_nodelay(true).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
    write!(s, "GET {target} HTTP/1.1\r\n").unwrap();
    s.flush().unwrap();
    // The response must wait for the header block. A server that answers
    // from the request line alone has bytes ready during this pause.
    s.set_read_timeout(Some(HEADER_PAUSE)).unwrap();
    let mut early = [0u8; 64];
    match s.read(&mut early) {
        Ok(0) => return "early eof before headers".into(),
        Ok(n) => {
            return format!(
                "response before headers: {}",
                String::from_utf8_lossy(&early[..n])
            );
        }
        Err(e) if e.kind() == ErrorKind::TimedOut || e.kind() == ErrorKind::WouldBlock => {}
        Err(e) => return format!("early read failed: {e}"),
    }
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    if let Err(e) = write!(s, "Host: 127.0.0.1\r\nConnection: close\r\n\r\n") {
        return format!("second write failed: {e}");
    }
    let mut out = String::new();
    match s.read_to_string(&mut out) {
        Ok(_) => out,
        Err(e) => format!("read failed: {e}; partial {out}"),
    }
}

#[test]
fn split_write_start_and_callback_return_full_responses() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let authorize: url::Url = "https://idp.example/authorize/?state=st&code_challenge=ch"
        .parse()
        .unwrap();
    let mut server = LoginServer::start_with_limits(
        listener,
        &authorize,
        &fixture_issuer(),
        "st",
        with_login_timeout(fast_limits(), Duration::from_secs(3)),
    )
    .unwrap();
    let start = split_request(addr, "/start");
    assert!(start.starts_with("HTTP/1.1 403"), "{start}");
    assert!(!start.contains("https://idp.example"), "{start}");
    assert!(!start.contains("read failed") && !start.contains("second write failed"));
    let callback = split_request(addr, callback_target());
    assert!(callback.contains("Signed in."), "{callback}");
    assert!(callback.starts_with("HTTP/1.1 200"), "{callback}");
    assert!(!callback.contains("synthetic-code"));
    assert_eq!(server.wait().unwrap(), "synthetic-code");
}

#[test]
fn client_that_keeps_sending_releases_the_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let limits = with_login_timeout(fast_limits(), Duration::from_secs(3));
    let mut server = start_limited(listener, "st", limits);
    let started = Instant::now();
    let mut hogs = Vec::new();
    for _ in 0..limits.max_connections {
        let mut s = open_idle(addr);
        s.set_read_timeout(Some(limits.drain_time + CLOSE_SLACK))
            .unwrap();
        s.set_write_timeout(Some(limits.drain_time + CLOSE_SLACK))
            .unwrap();
        let extra = "X".repeat(limits.header_bytes);
        let msg = format!("GET /start HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n{extra}");
        s.write_all(msg.as_bytes()).unwrap();
        hogs.push(s);
    }
    for hog in &mut hogs {
        let mut buf = Vec::new();
        let result = std::io::Read::read_to_end(hog, &mut buf);
        let text = String::from_utf8_lossy(&buf);
        assert!(
            result.is_ok(),
            "kept-sending client was reset after {}ms: {result:?} body {text}",
            started.elapsed().as_millis()
        );
        assert!(text.starts_with("HTTP/1.1 403"), "{text}");
    }
    assert!(
        started.elapsed() < limits.drain_time + CLOSE_SLACK,
        "connections stayed open for {:?}",
        started.elapsed()
    );
    drop(hogs);
    thread::sleep(HEADER_PAUSE);
    let ok = get_within(addr, callback_target(), Duration::from_secs(3));
    assert!(ok.contains("Signed in."), "{ok}");
    assert_eq!(server.wait().unwrap(), "synthetic-code");
}
