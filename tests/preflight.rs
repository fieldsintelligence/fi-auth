//! Address class, the pure verdict, and the one preflight function.
//!
//! Fakes only: no DNS and no TCP in these tests. Synthetic addresses.
#![cfg(unix)]
mod common;

use fi_token::callback::Limits;
use fi_token::config::OidcConfig;
use fi_token::login::{login_command, run_login, BrowserOpener};
use fi_token::preflight::{
    classify, run, verdict, AddressClass, Connector, Resolver, SystemResolver, Verdict,
};
use fi_token::store::MemoryStore;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::time::Duration;

const HOST: &str = "ai.fieldsintelligence.com";
const URL: &str = "https://ai.fieldsintelligence.com/v1";

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn fail_line(host: &str, addr: &str) -> String {
    format!(
        "fi-token: {host} resolves to {addr}, which is a private or mesh address. \
         Fields sign-in and inference use the public internet. \
         Check /etc/hosts and any VPN or Tailscale DNS settings."
    )
}

fn warn_line(host: &str, addr: &str) -> String {
    format!(
        "fi-token: warning: {host} resolves to {addr} \
         (Fields mesh split DNS or an /etc/hosts entry). \
         Customers always use the public address; this path works only on the Fields mesh."
    )
}

#[test]
fn classify_each_class_and_mapped_forms() {
    let cases: &[(&str, AddressClass)] = &[
        ("209.97.151.153", AddressClass::Public),
        ("2606:4700::1111", AddressClass::Public),
        ("100.63.255.255", AddressClass::Public),
        ("100.128.0.0", AddressClass::Public),
        ("172.15.255.255", AddressClass::Public),
        ("172.32.0.1", AddressClass::Public),
        ("11.0.0.1", AddressClass::Public),
        ("::ffff:209.97.151.153", AddressClass::Public),
        ("100.64.0.0", AddressClass::Mesh),
        ("100.64.0.1", AddressClass::Mesh),
        ("100.127.255.255", AddressClass::Mesh),
        ("100.100.1.2", AddressClass::Mesh),
        ("::ffff:100.64.0.1", AddressClass::Mesh),
        ("fd7a:115c:a1e0::", AddressClass::Mesh),
        ("fd7a:115c:a1e0::1", AddressClass::Mesh),
        ("fd7a:115c:a1e0:ffff::1", AddressClass::Mesh),
        ("10.0.0.1", AddressClass::Rfc1918),
        ("10.255.255.255", AddressClass::Rfc1918),
        ("172.16.0.1", AddressClass::Rfc1918),
        ("172.31.255.255", AddressClass::Rfc1918),
        ("192.168.1.1", AddressClass::Rfc1918),
        ("::ffff:10.0.0.1", AddressClass::Rfc1918),
        ("127.0.0.1", AddressClass::Loopback),
        ("127.255.255.254", AddressClass::Loopback),
        ("::1", AddressClass::Loopback),
        ("::ffff:127.0.0.1", AddressClass::Loopback),
        ("169.254.0.1", AddressClass::LinkLocal),
        ("169.254.255.254", AddressClass::LinkLocal),
        ("fe80::1", AddressClass::LinkLocal),
        ("febf::1", AddressClass::LinkLocal),
        ("::ffff:169.254.1.1", AddressClass::LinkLocal),
        ("0.0.0.0", AddressClass::Unspecified),
        ("::", AddressClass::Unspecified),
        ("::ffff:0.0.0.0", AddressClass::Unspecified),
        ("fc00::1", AddressClass::Ula),
        ("fd00::1", AddressClass::Ula),
        ("fd12:3456:789a::1", AddressClass::Ula),
        // Just outside the Tailscale /48, still ULA.
        ("fd7a:115c:a1e1::1", AddressClass::Ula),
        ("fd7a:115c:a1df::1", AddressClass::Ula),
    ];
    for (addr, class) in cases {
        assert_eq!(classify(ip(addr)), *class, "{addr}");
    }
}

/// One address per hard-fail range.
///
/// The IPv4 and IPv6 rows are the IANA Special-Purpose Address Registries
/// where Global is not True. `100.64.0.0/10` is in that IPv4 registry and is
/// not listed here: the mesh carve-out is checked first. `::ffff:0:0/96` is
/// in the IPv6 registry and is not a blanket class: the embedded IPv4 is.
/// `64:ff9b::/96` is Global=True there and is also judged by its embedded
/// IPv4. Multicast and deprecated site-local are not in those registries;
/// they are still not globally routable.
#[test]
fn iana_special_purpose_ranges_hard_fail() {
    let hard: &[(&str, AddressClass)] = &[
        // IPv4 Special-Purpose Address Registry.
        ("0.1.2.3", AddressClass::NonGlobal),
        ("0.0.0.0", AddressClass::Unspecified),
        ("10.0.0.1", AddressClass::Rfc1918),
        ("127.0.0.1", AddressClass::Loopback),
        ("169.254.0.1", AddressClass::LinkLocal),
        ("172.16.0.1", AddressClass::Rfc1918),
        ("192.0.0.20", AddressClass::NonGlobal),
        ("192.0.0.1", AddressClass::NonGlobal),
        ("192.0.0.8", AddressClass::NonGlobal),
        ("192.0.0.170", AddressClass::NonGlobal),
        ("192.0.0.171", AddressClass::NonGlobal),
        ("192.0.2.1", AddressClass::NonGlobal),
        ("192.88.99.1", AddressClass::NonGlobal),
        ("192.88.99.2", AddressClass::NonGlobal),
        ("192.168.1.1", AddressClass::Rfc1918),
        ("198.18.0.1", AddressClass::NonGlobal),
        ("198.51.100.1", AddressClass::NonGlobal),
        ("203.0.113.1", AddressClass::NonGlobal),
        ("240.0.0.1", AddressClass::NonGlobal),
        ("255.255.255.255", AddressClass::NonGlobal),
        // IPv4 multicast (not the special-purpose registry).
        ("224.0.0.1", AddressClass::NonGlobal),
        // IPv6 Special-Purpose Address Registry.
        ("::1", AddressClass::Loopback),
        ("::", AddressClass::Unspecified),
        ("64:ff9b:1::209.97.151.153", AddressClass::NonGlobal),
        ("100::1", AddressClass::NonGlobal),
        ("100:0:0:1::1", AddressClass::NonGlobal),
        ("2001:5::1", AddressClass::NonGlobal),
        ("2001::1", AddressClass::NonGlobal),
        ("2001:2::1", AddressClass::NonGlobal),
        ("2001:10::1", AddressClass::NonGlobal),
        ("2001:db8::1", AddressClass::NonGlobal),
        // 6to4 of a public IPv4. Global is N/A, so the prefix hard-fails.
        ("2002:d161:9799::", AddressClass::NonGlobal),
        ("3fff::1", AddressClass::NonGlobal),
        ("5f00::1", AddressClass::NonGlobal),
        ("fd00::1", AddressClass::Ula),
        ("fe80::1", AddressClass::LinkLocal),
        // Deprecated site-local and IPv6 multicast.
        ("fec0::1", AddressClass::NonGlobal),
        ("ff02::1", AddressClass::NonGlobal),
    ];
    for (addr, class) in hard {
        assert_eq!(classify(ip(addr)), *class, "{addr}");
    }

    // IPv4-mapped and well-known NAT64 follow the embedded IPv4. `::` and
    // `::1` are covered above and stay unspecified and loopback.
    let embedded: &[(&str, AddressClass)] = &[
        ("::ffff:0.0.0.0", AddressClass::Unspecified),
        ("::ffff:0.1.2.3", AddressClass::NonGlobal),
        ("::ffff:192.0.2.1", AddressClass::NonGlobal),
        ("::ffff:209.97.151.153", AddressClass::Public),
        ("64:ff9b::209.97.151.153", AddressClass::Public),
        ("64:ff9b::10.0.0.1", AddressClass::Rfc1918),
        ("64:ff9b::100.64.0.1", AddressClass::Mesh),
        ("64:ff9b::192.0.2.1", AddressClass::NonGlobal),
        // Local-use NAT64 does not follow the embedded address.
        ("64:ff9b:1::10.0.0.1", AddressClass::NonGlobal),
        ("64:ff9b:1::100.64.0.1", AddressClass::NonGlobal),
    ];
    for (addr, class) in embedded {
        assert_eq!(classify(ip(addr)), *class, "{addr}");
    }

    // Global=True in the registries, including longer prefixes inside a
    // hard-fail parent. A shorter hard-fail prefix must not win.
    let global: &[&str] = &[
        "192.0.0.9",
        "192.0.0.10",
        "192.31.196.1",
        "192.52.193.1",
        "192.175.48.1",
        "2001:1::1",
        "2001:1::2",
        "2001:1::3",
        "2001:3::1",
        "2001:4:112::1",
        "2001:20::1",
        "2001:30::1",
        "2620:4f:8000::1",
    ];
    for addr in global {
        assert_eq!(classify(ip(addr)), AddressClass::Public, "{addr}");
    }
}

/// IPv6 is public only inside `2000::/3` (IANA IPv6 Address Space, global
/// unicast). Anything else that the special-purpose table does not name is
/// non-global. Deprecated `::a.b.c.d` (RFC 4291 §2.5.5.1) is that case.
#[test]
fn ipv6_public_only_inside_global_unicast() {
    assert_eq!(classify(ip("2606:4700::1111")), AddressClass::Public);
    for addr in [
        "1::1",
        "4000::1",
        "8000::1",
        "::209.97.151.153",
        "::192.168.0.1",
        "::100.64.0.1",
    ] {
        assert_eq!(classify(ip(addr)), AddressClass::NonGlobal, "{addr}");
    }
}

/// `100.64.0.0/10` and `fd7a:115c:a1e0::/48` are inside special-purpose
/// ranges (Shared Address Space, and ULA). The carve-out is applied first.
#[test]
fn mesh_carve_out_wins_over_the_special_purpose_registry() {
    assert_eq!(classify(ip("100.64.0.1")), AddressClass::Mesh);
    assert_eq!(classify(ip("::ffff:100.64.0.1")), AddressClass::Mesh);
    assert_eq!(classify(ip("fd7a:115c:a1e0::1")), AddressClass::Mesh);
    assert_eq!(classify(ip("fd00::1")), AddressClass::Ula);
    assert_eq!(classify(ip("64:ff9b::100.64.0.1")), AddressClass::Mesh);
    assert_eq!(
        classify(ip("64:ff9b:1::100.64.0.1")),
        AddressClass::NonGlobal
    );
}

#[test]
fn verdict_is_pure_and_ignores_reachability_unless_the_answer_is_mesh() {
    let host = HOST;
    let public = ip("209.97.151.153");
    let mesh = ip("100.64.0.1");
    let ts = ip("fd7a:115c:a1e0::1");
    let rfc = ip("10.1.2.3");
    let loopback = ip("127.0.0.1");
    let link = ip("169.254.1.1");
    let unspec = ip("0.0.0.0");
    let ula = ip("fd00::1");
    let nonglobal = ip("192.0.2.1");

    assert_eq!(
        verdict(&[AddressClass::Public], false, host, public),
        Verdict::Ok
    );
    assert_eq!(
        verdict(&[AddressClass::Public], true, host, public),
        Verdict::Ok,
        "a public answer never warns, even if reachable is set"
    );

    assert_eq!(
        verdict(&[AddressClass::Mesh], true, host, mesh),
        Verdict::Warn(warn_line(host, "100.64.0.1"))
    );
    assert_eq!(
        verdict(&[AddressClass::Mesh], false, host, mesh),
        Verdict::Fail(fail_line(host, "100.64.0.1"))
    );
    assert_eq!(
        verdict(&[AddressClass::Mesh], true, host, ts),
        Verdict::Warn(warn_line(host, "fd7a:115c:a1e0::1"))
    );
    assert_eq!(
        verdict(&[AddressClass::Mesh], false, host, ts),
        Verdict::Fail(fail_line(host, "fd7a:115c:a1e0::1"))
    );

    for (class, addr, text) in [
        (AddressClass::Rfc1918, rfc, "10.1.2.3"),
        (AddressClass::Loopback, loopback, "127.0.0.1"),
        (AddressClass::LinkLocal, link, "169.254.1.1"),
        (AddressClass::Unspecified, unspec, "0.0.0.0"),
        (AddressClass::Ula, ula, "fd00::1"),
        (AddressClass::NonGlobal, nonglobal, "192.0.2.1"),
    ] {
        assert_eq!(
            verdict(&[class], true, host, addr),
            Verdict::Fail(fail_line(host, text)),
            "{class:?} is a hard fail even when reachable is true"
        );
    }

    assert_eq!(
        verdict(
            &[AddressClass::Public, AddressClass::Rfc1918],
            true,
            host,
            rfc
        ),
        Verdict::Fail(fail_line(host, "10.1.2.3")),
        "any private address fails the whole answer"
    );
    assert_eq!(
        verdict(
            &[AddressClass::Public, AddressClass::NonGlobal],
            true,
            host,
            nonglobal
        ),
        Verdict::Fail(fail_line(host, "192.0.2.1")),
        "any non-global address fails the whole answer"
    );
    assert_eq!(
        verdict(&[AddressClass::Mesh, AddressClass::Ula], true, host, ula),
        Verdict::Fail(fail_line(host, "fd00::1")),
        "ULA beside mesh is still a hard fail"
    );

    // Public + mesh is mesh: warn only when the mesh address connected.
    assert_eq!(
        verdict(
            &[AddressClass::Public, AddressClass::Mesh],
            true,
            host,
            mesh
        ),
        Verdict::Warn(warn_line(host, "100.64.0.1"))
    );
    assert_eq!(
        verdict(
            &[AddressClass::Public, AddressClass::Mesh],
            false,
            host,
            mesh
        ),
        Verdict::Fail(fail_line(host, "100.64.0.1"))
    );
}

struct FakeResolver {
    addrs: Vec<IpAddr>,
    calls: Mutex<Vec<String>>,
}

impl Resolver for FakeResolver {
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        self.calls.lock().unwrap().push(host.to_string());
        Ok(self.addrs.clone())
    }
}

struct FakeConnector {
    up: Vec<IpAddr>,
    calls: Mutex<Vec<(SocketAddr, Duration)>>,
}

impl Connector for FakeConnector {
    fn connect(&self, addr: SocketAddr, timeout: Duration) -> bool {
        self.calls.lock().unwrap().push((addr, timeout));
        self.up.contains(&addr.ip())
    }
}

struct Outcome {
    result: Result<(), String>,
    stderr: String,
    connects: Vec<(SocketAddr, Duration)>,
    looked_up: Vec<String>,
}

fn drive(url: &str, addrs: &[&str], up: &[&str]) -> Outcome {
    let resolver = FakeResolver {
        addrs: addrs.iter().copied().map(ip).collect(),
        calls: Mutex::new(Vec::new()),
    };
    let connector = FakeConnector {
        up: up.iter().copied().map(ip).collect(),
        calls: Mutex::new(Vec::new()),
    };
    let mut err = Vec::new();
    let result = run(&[url], &resolver, &connector, &mut err);
    let connects = connector.calls.lock().unwrap().clone();
    let looked_up = resolver.calls.lock().unwrap().clone();
    Outcome {
        result,
        stderr: String::from_utf8(err).unwrap(),
        connects,
        looked_up,
    }
}

fn assert_no_connect(o: &Outcome) {
    assert!(
        o.connects.is_empty(),
        "hard-private and public answers must not open a socket: {:?}",
        o.connects
    );
}

fn assert_probed(o: &Outcome, addr: &str, port: u16) {
    assert_eq!(
        o.connects.len(),
        1,
        "expected one mesh probe, got {:?}",
        o.connects
    );
    assert_eq!(o.connects[0].0, SocketAddr::new(ip(addr), port));
    assert_eq!(o.connects[0].1, Duration::from_secs(3));
}

#[test]
fn public_v4_and_v6_pass_silently() {
    for addr in ["209.97.151.153", "2606:4700::1111"] {
        let o = drive(URL, &[addr], &[addr]);
        assert_eq!(o.result, Ok(()), "{addr}");
        assert_eq!(o.stderr, "");
        assert_no_connect(&o);
        assert_eq!(o.looked_up, [HOST]);
    }
}

#[test]
fn mesh_reachable_warns_and_continues() {
    let o = drive(URL, &["100.64.0.1"], &["100.64.0.1"]);
    assert_eq!(o.result, Ok(()));
    assert_eq!(o.stderr, format!("{}\n", warn_line(HOST, "100.64.0.1")));
    assert_probed(&o, "100.64.0.1", 443);
}

#[test]
fn mesh_unreachable_fails() {
    let o = drive(URL, &["100.64.0.1"], &[]);
    assert_eq!(o.result, Err(fail_line(HOST, "100.64.0.1")));
    assert_eq!(o.stderr, "");
    assert_probed(&o, "100.64.0.1", 443);
}

#[test]
fn tailscale_v6_reachable_warns() {
    let addr = "fd7a:115c:a1e0::1";
    let o = drive(URL, &[addr], &[addr]);
    assert_eq!(o.result, Ok(()));
    assert_eq!(o.stderr, format!("{}\n", warn_line(HOST, addr)));
    assert_probed(&o, addr, 443);
}

#[test]
fn tailscale_v6_unreachable_fails() {
    let addr = "fd7a:115c:a1e0::1";
    let o = drive(URL, &[addr], &[]);
    assert_eq!(o.result, Err(fail_line(HOST, addr)));
    assert_eq!(o.stderr, "");
    assert_probed(&o, addr, 443);
}

#[test]
fn rfc1918_fails_without_connecting() {
    let o = drive(URL, &["10.1.2.3"], &["10.1.2.3"]);
    assert_eq!(o.result, Err(fail_line(HOST, "10.1.2.3")));
    assert_no_connect(&o);
}

#[test]
fn loopback_fails_without_connecting() {
    let o = drive(URL, &["127.0.0.1"], &["127.0.0.1"]);
    assert_eq!(o.result, Err(fail_line(HOST, "127.0.0.1")));
    assert_no_connect(&o);
}

#[test]
fn link_local_fails_without_connecting() {
    let o = drive(URL, &["169.254.1.1"], &[]);
    assert_eq!(o.result, Err(fail_line(HOST, "169.254.1.1")));
    assert_no_connect(&o);
    let o = drive(URL, &["fe80::1"], &[]);
    assert_eq!(o.result, Err(fail_line(HOST, "fe80::1")));
    assert_no_connect(&o);
}

#[test]
fn unspecified_fails_without_connecting() {
    let o = drive(URL, &["0.0.0.0"], &[]);
    assert_eq!(o.result, Err(fail_line(HOST, "0.0.0.0")));
    assert_no_connect(&o);
    let o = drive(URL, &["::"], &[]);
    assert_eq!(o.result, Err(fail_line(HOST, "::")));
    assert_no_connect(&o);
}

#[test]
fn other_ula_fails_without_connecting() {
    let o = drive(URL, &["fd00::1"], &["fd00::1"]);
    assert_eq!(o.result, Err(fail_line(HOST, "fd00::1")));
    assert_no_connect(&o);
}

#[test]
fn ipv4_mapped_mesh_is_probed() {
    let addr = "::ffff:100.64.0.1";
    let o = drive(URL, &[addr], &[addr]);
    assert_eq!(o.result, Ok(()));
    assert_eq!(o.stderr, format!("{}\n", warn_line(HOST, addr)));
    assert_probed(&o, addr, 443);
    let down = drive(URL, &[addr], &[]);
    assert_eq!(down.result, Err(fail_line(HOST, addr)));
    assert_probed(&down, addr, 443);
}

#[test]
fn ipv4_mapped_private_fails_without_connecting() {
    let o = drive(URL, &["::ffff:10.0.0.1"], &["::ffff:10.0.0.1"]);
    assert_eq!(o.result, Err(fail_line(HOST, "::ffff:10.0.0.1")));
    assert_no_connect(&o);
}

#[test]
fn public_plus_private_fails_without_connecting() {
    let o = drive(URL, &["209.97.151.153", "10.0.0.1"], &["209.97.151.153"]);
    assert_eq!(o.result, Err(fail_line(HOST, "10.0.0.1")));
    assert_eq!(o.stderr, "");
    assert_no_connect(&o);
}

#[test]
fn nonglobal_fails_without_connecting() {
    for addr in [
        "0.1.2.3",
        "192.0.2.1",
        "255.255.255.255",
        "224.0.0.1",
        "198.18.0.1",
        "64:ff9b:1::1",
        "2001:db8::1",
        "fec0::1",
        "ff02::1",
    ] {
        let o = drive(URL, &[addr], &[addr]);
        assert_eq!(o.result, Err(fail_line(HOST, addr)), "{addr}");
        assert_no_connect(&o);
    }
}

#[test]
fn public_plus_nonglobal_fails_without_connecting() {
    let o = drive(URL, &["209.97.151.153", "192.0.2.1"], &["209.97.151.153"]);
    assert_eq!(o.result, Err(fail_line(HOST, "192.0.2.1")));
    assert_no_connect(&o);
}

#[test]
fn nat64_of_mesh_is_probed() {
    let addr = "64:ff9b::6440:1";
    let o = drive(URL, &[addr], &[addr]);
    assert_eq!(o.result, Ok(()));
    assert_eq!(o.stderr, format!("{}\n", warn_line(HOST, addr)));
    assert_probed(&o, addr, 443);
}

/// Public + mesh is treated as mesh. The public address is not a fallback:
/// the mesh address is probed, a successful probe warns, and a failed probe
/// fails the check.
#[test]
fn public_plus_mesh_reachable_warns_and_probes_only_the_mesh_address() {
    let o = drive(
        URL,
        &["209.97.151.153", "100.64.0.1"],
        &["209.97.151.153", "100.64.0.1"],
    );
    assert_eq!(o.result, Ok(()));
    assert_eq!(o.stderr, format!("{}\n", warn_line(HOST, "100.64.0.1")));
    assert_probed(&o, "100.64.0.1", 443);
}

#[test]
fn public_plus_mesh_unreachable_fails() {
    let o = drive(URL, &["209.97.151.153", "fd7a:115c:a1e0::1"], &[]);
    assert_eq!(o.result, Err(fail_line(HOST, "fd7a:115c:a1e0::1")));
    assert_probed(&o, "fd7a:115c:a1e0::1", 443);
}

#[test]
fn mesh_beside_ula_fails_without_connecting() {
    let o = drive(URL, &["100.64.0.1", "fd00::1"], &["100.64.0.1"]);
    assert_eq!(o.result, Err(fail_line(HOST, "fd00::1")));
    assert_no_connect(&o);
}

#[test]
fn mesh_probe_uses_the_url_port_and_stops_at_the_first_success() {
    let url = "https://ai.fieldsintelligence.com:9443/application/o/fi-token/";
    let resolver = FakeResolver {
        addrs: vec![ip("100.64.0.1"), ip("100.64.0.2")],
        calls: Mutex::new(Vec::new()),
    };
    let connector = FakeConnector {
        up: vec![ip("100.64.0.2")],
        calls: Mutex::new(Vec::new()),
    };
    let mut err = Vec::new();
    let result = run(&[url], &resolver, &connector, &mut err);
    assert_eq!(result, Ok(()));
    let stderr = String::from_utf8(err).unwrap();
    assert_eq!(stderr, format!("{}\n", warn_line(HOST, "100.64.0.2")));
    let calls = connector.calls.lock().unwrap().clone();
    assert_eq!(
        calls,
        vec![
            (
                SocketAddr::new(ip("100.64.0.1"), 9443),
                Duration::from_secs(3)
            ),
            (
                SocketAddr::new(ip("100.64.0.2"), 9443),
                Duration::from_secs(3)
            ),
        ]
    );
}

#[test]
fn resolver_failure_fails_before_any_connect() {
    struct Down;
    impl Resolver for Down {
        fn resolve(&self, _: &str) -> Result<Vec<IpAddr>, String> {
            Err("synthetic dns failure".into())
        }
    }
    let connector = FakeConnector {
        up: Vec::new(),
        calls: Mutex::new(Vec::new()),
    };
    let mut err = Vec::new();
    let result = run(&[URL], &Down, &connector, &mut err);
    assert_eq!(
        result,
        Err(format!(
            "fi-token: cannot resolve {HOST}: synthetic dns failure"
        ))
    );
    assert!(connector.calls.lock().unwrap().is_empty());
}

#[test]
fn system_resolver_returns_ip_literals() {
    let v4 = SystemResolver
        .resolve("209.97.151.153")
        .expect("literal v4");
    assert_eq!(v4, vec![ip("209.97.151.153")]);
    let v6 = SystemResolver.resolve("::1").expect("literal v6");
    assert_eq!(v6, vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]);
}

struct Quiet;

impl BrowserOpener for Quiet {
    fn open(&self, _: &str) -> Result<(), String> {
        Ok(())
    }
}

#[test]
fn login_stops_before_discovery_and_the_browser_when_the_issuer_is_private() {
    let resolver = FakeResolver {
        addrs: vec![ip("10.1.2.3")],
        calls: Mutex::new(Vec::new()),
    };
    let connector = FakeConnector {
        up: vec![ip("10.1.2.3")],
        calls: Mutex::new(Vec::new()),
    };
    let cfg = OidcConfig {
        issuer: format!("https://{HOST}/application/o/fi-token/"),
        client_id: "synthetic-client".into(),
        scope: "openid".into(),
        password_change_url: None,
        mfa_register_url: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let store = MemoryStore::default();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut opened = false;
    let err = run_login(
        &cfg,
        &dir.path().join("token.json"),
        &store,
        listener,
        "http://127.0.0.1:9/callback",
        Limits {
            login_timeout: Duration::from_secs(5),
            ..Limits::production()
        },
        |_| opened = true,
        &resolver,
        &connector,
        &mut Vec::new(),
    );
    assert_eq!(err, Err(fail_line(HOST, "10.1.2.3")));
    assert!(!opened, "browser must not open");
    assert_no_connect(&Outcome {
        result: Ok(()),
        stderr: String::new(),
        connects: connector.calls.lock().unwrap().clone(),
        looked_up: Vec::new(),
    });
    assert!(!dir.path().join("token.json").exists());
}

#[test]
fn login_command_prints_one_preflight_line() {
    let resolver = FakeResolver {
        addrs: vec![ip("fd00::1")],
        calls: Mutex::new(Vec::new()),
    };
    let connector = FakeConnector {
        up: Vec::new(),
        calls: Mutex::new(Vec::new()),
    };
    let cfg = OidcConfig {
        issuer: format!("https://{HOST}/application/o/fi-token/"),
        client_id: "synthetic-client".into(),
        scope: "openid".into(),
        password_change_url: None,
        mfa_register_url: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let store = MemoryStore::default();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut err = Vec::new();
    let ok = login_command(
        &cfg,
        &dir.path().join("token.json"),
        &store,
        listener,
        "http://127.0.0.1:9/callback",
        Limits {
            login_timeout: Duration::from_secs(5),
            ..Limits::production()
        },
        &Quiet,
        &mut err,
        &resolver,
        &connector,
    );
    let stderr = String::from_utf8(err).unwrap();
    assert!(!ok);
    assert_eq!(stderr, format!("{}\n", fail_line(HOST, "fd00::1")));
    assert!(!stderr.contains("login failed"));
    assert!(connector.calls.lock().unwrap().is_empty());
}

#[test]
fn login_preflights_a_different_token_host_after_discovery() {
    let server = common::MockServer::start(1, |method, target, base| {
        let issuer = format!("{base}/application/o/fields/");
        let body = serde_json::json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{base}/application/o/authorize/"),
            "token_endpoint": "https://10.9.8.7/application/o/token/",
            "code_challenge_methods_supported": ["S256"],
        })
        .to_string();
        match (method, target) {
            ("GET", t) if t.contains("openid-configuration") => (200, "application/json", body),
            _ => (404, "text/plain", String::new()),
        }
    });
    let issuer = format!("{}/application/o/fields/", server.base);
    let resolver = HostResolver {
        loopback_as: ip("209.97.151.153"),
        calls: Mutex::new(Vec::new()),
    };
    let connector = FakeConnector {
        up: Vec::new(),
        calls: Mutex::new(Vec::new()),
    };
    let cfg = OidcConfig {
        issuer,
        client_id: "synthetic-client".into(),
        scope: "openid".into(),
        password_change_url: None,
        mfa_register_url: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let store = MemoryStore::default();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut opened = false;
    let err = run_login(
        &cfg,
        &dir.path().join("token.json"),
        &store,
        listener,
        "http://127.0.0.1:9/callback",
        Limits {
            login_timeout: Duration::from_secs(5),
            ..Limits::production()
        },
        |_| opened = true,
        &resolver,
        &connector,
        &mut Vec::new(),
    );
    assert_eq!(err, Err(fail_line("10.9.8.7", "10.9.8.7")));
    assert!(!opened);
    assert!(connector.calls.lock().unwrap().is_empty());
    let looked_up = resolver.calls.lock().unwrap().clone();
    assert!(
        looked_up.iter().any(|h| h == "localhost"),
        "issuer name was not preflighted: {looked_up:?}"
    );
    assert!(
        !looked_up.iter().any(|h| h == "10.9.8.7"),
        "an address literal is classified, not resolved: {looked_up:?}"
    );
    server.join();
}

/// Loopback literals (the mock IdP) are reported as the public test address.
/// Every other host is parsed as an address when it is one, otherwise the
/// public test address. This is the lib-test double, not a second rule.
struct HostResolver {
    loopback_as: IpAddr,
    calls: Mutex<Vec<String>>,
}

impl Resolver for HostResolver {
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        self.calls.lock().unwrap().push(host.to_string());
        if let Ok(addr) = host.parse::<IpAddr>() {
            if addr.is_loopback() {
                return Ok(vec![self.loopback_as]);
            }
            return Ok(vec![addr]);
        }
        Ok(vec![self.loopback_as])
    }
}

#[test]
fn bin_preflight_rejects_a_loopback_literal() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_fi-token"))
        .args(["preflight", "http://127.0.0.1:9/application/o/test/"])
        .env_clear()
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let err = String::from_utf8(out.stderr).unwrap();
    assert_eq!(err, format!("{}\n", fail_line("127.0.0.1", "127.0.0.1")));
}

#[test]
fn bin_preflight_rejects_rfc1918_without_a_token() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_fi-token"))
        .args(["preflight", "https://192.168.1.1/v1"])
        .env_clear()
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let err = String::from_utf8(out.stderr).unwrap();
    assert_eq!(
        err,
        format!("{}\n", fail_line("192.168.1.1", "192.168.1.1"))
    );
    assert!(!err.to_lowercase().contains("bearer"));
}

#[test]
fn bin_preflight_accepts_a_public_literal() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_fi-token"))
        .args(["preflight", "https://209.97.151.153/v1"])
        .env_clear()
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty());
    assert!(out.stderr.is_empty());
}

#[test]
fn bin_preflight_without_urls_uses_the_configured_issuer() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_fi-token"))
        .arg("preflight")
        .env_clear()
        .env(
            "FIELDS_OIDC_ISSUER",
            "http://127.0.0.1:9/application/o/test/",
        )
        .env("FIELDS_OIDC_CLIENT_ID", "synthetic-client")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let err = String::from_utf8(out.stderr).unwrap();
    assert_eq!(err, format!("{}\n", fail_line("127.0.0.1", "127.0.0.1")));
}

/// Parses a bare address and rejects anything else, including a bracketed
/// literal. No sockets.
struct ParsingResolver {
    calls: Mutex<Vec<String>>,
}

impl Resolver for ParsingResolver {
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        self.calls.lock().unwrap().push(host.to_string());
        host.parse::<IpAddr>()
            .map(|addr| vec![addr])
            .map_err(|e| e.to_string())
    }
}

fn run_url(url: &str, up: &[&str]) -> Outcome {
    let resolver = ParsingResolver {
        calls: Mutex::new(Vec::new()),
    };
    let connector = FakeConnector {
        up: up.iter().copied().map(ip).collect(),
        calls: Mutex::new(Vec::new()),
    };
    let mut err = Vec::new();
    let result = run(&[url], &resolver, &connector, &mut err);
    let connects = connector.calls.lock().unwrap().clone();
    let looked_up = resolver.calls.lock().unwrap().clone();
    Outcome {
        result,
        stderr: String::from_utf8(err).unwrap(),
        connects,
        looked_up,
    }
}

fn preflight_bin(url: &str) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_fi-token"))
        .args(["preflight", url])
        .env_clear()
        .output()
        .unwrap()
}

/// An address written in the URL is classified. It is not a DNS name, and
/// it is not exempt from the check.
#[test]
fn ipv6_literal_urls_use_the_address_itself() {
    let public = run_url("https://[2606:4700::1111]/v1", &[]);
    assert_eq!(public.result, Ok(()));
    assert_eq!(public.stderr, "");
    assert_no_connect(&public);
    assert!(
        public.looked_up.is_empty(),
        "a literal must not be resolved: {:?}",
        public.looked_up
    );

    let mapped = run_url("https://[::ffff:10.0.0.1]/v1", &["::ffff:10.0.0.1"]);
    assert_eq!(
        mapped.result,
        Err(fail_line("::ffff:10.0.0.1", "::ffff:10.0.0.1"))
    );
    assert_eq!(mapped.stderr, "");
    assert_no_connect(&mapped);
    assert!(mapped.looked_up.is_empty(), "{:?}", mapped.looked_up);

    let ula = run_url("https://[fd00::1]/v1", &["fd00::1"]);
    assert_eq!(ula.result, Err(fail_line("fd00::1", "fd00::1")));
    assert_eq!(ula.stderr, "");
    assert_no_connect(&ula);
    assert!(ula.looked_up.is_empty(), "{:?}", ula.looked_up);

    let mesh_url = "https://[fd7a:115c:a1e0::1]/v1";
    let mesh = "fd7a:115c:a1e0::1";
    let up = run_url(mesh_url, &[mesh]);
    assert_eq!(up.result, Ok(()));
    assert_eq!(up.stderr, format!("{}\n", warn_line(mesh, mesh)));
    assert_probed(&up, mesh, 443);
    assert!(up.looked_up.is_empty(), "{:?}", up.looked_up);

    let down = run_url(mesh_url, &[]);
    assert_eq!(down.result, Err(fail_line(mesh, mesh)));
    assert_eq!(down.stderr, "");
    assert_probed(&down, mesh, 443);
    assert!(down.looked_up.is_empty(), "{:?}", down.looked_up);
}

#[test]
fn ipv4_literal_urls_keep_private_and_mesh_behavior() {
    let private = run_url("https://10.0.0.1/v1", &["10.0.0.1"]);
    assert_eq!(private.result, Err(fail_line("10.0.0.1", "10.0.0.1")));
    assert_eq!(private.stderr, "");
    assert_no_connect(&private);

    let mesh = run_url("https://100.64.0.1/v1", &["100.64.0.1"]);
    assert_eq!(mesh.result, Ok(()));
    assert_eq!(
        mesh.stderr,
        format!("{}\n", warn_line("100.64.0.1", "100.64.0.1"))
    );
    assert_probed(&mesh, "100.64.0.1", 443);

    let down = run_url("https://100.64.0.1/v1", &[]);
    assert_eq!(down.result, Err(fail_line("100.64.0.1", "100.64.0.1")));
    assert_eq!(down.stderr, "");
    assert_probed(&down, "100.64.0.1", 443);
}

#[test]
fn bin_preflight_accepts_a_public_ipv6_literal() {
    let out = preflight_bin("https://[2606:4700::1111]/v1");
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(
        !err.contains("cannot resolve"),
        "public ipv6 literal must not fail dns: {err}"
    );
    assert!(out.status.success(), "{err}");
    assert!(out.stdout.is_empty());
    assert!(err.is_empty(), "a public literal prints nothing, got {err}");
}

#[test]
fn bin_preflight_rejects_nonpublic_ipv6_literals() {
    for (url, host) in [
        ("https://[::ffff:10.0.0.1]/v1", "::ffff:10.0.0.1"),
        ("https://[fd00::1]/v1", "fd00::1"),
    ] {
        let out = preflight_bin(url);
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(!out.status.success(), "{url}");
        assert!(out.stdout.is_empty(), "{url}");
        assert_eq!(err, format!("{}\n", fail_line(host, host)), "{url}");
    }
}

#[test]
fn bin_preflight_rejects_an_ipv4_rfc1918_literal() {
    let out = preflight_bin("https://10.0.0.1/v1");
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert_eq!(err, format!("{}\n", fail_line("10.0.0.1", "10.0.0.1")));
}

#[test]
fn goose_install_calls_preflight_and_does_not_reimplement_the_rule() {
    let src = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/goose.rs"));
    let shared = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/install.rs"));
    assert!(
        src.contains("run_install_preflight") || src.contains("preflight::run"),
        "install goose must run preflight::run"
    );
    assert!(
        shared.contains("preflight::run"),
        "shared install helpers must run preflight::run"
    );
    assert!(!src.contains("100.64"), "{src}");
    assert!(!src.contains("fd7a"), "{src}");
    assert!(!src.contains("fc00::"), "{src}");
    assert!(!shared.contains("100.64"), "{shared}");
    assert!(!shared.contains("fd7a"), "{shared}");
    assert!(!shared.contains("fc00::"), "{shared}");
}

#[test]
fn grok_build_install_calls_preflight_and_does_not_reimplement_the_rule() {
    let src = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/grok_build.rs"));
    let shared = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/install.rs"));
    assert!(
        src.contains("run_install_preflight") || src.contains("preflight::run"),
        "install grok must run preflight::run"
    );
    assert!(
        shared.contains("preflight::run"),
        "shared install helpers must run preflight::run"
    );
    assert!(!src.contains("100.64"), "{src}");
    assert!(!src.contains("fd7a"), "{src}");
    assert!(!src.contains("fc00::"), "{src}");
}
