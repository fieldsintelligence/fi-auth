//! Refuse a Fields client path that is not on the public internet.
//!
//! [`classify`] and [`verdict`] are pure. [`run`] is the only function that
//! applies them: `--login`, `--token` refresh, and `--logout` go through it.
//! `--install goose` and `--install grok` do not resolve or check a host.

use crate::config::check_url_scheme;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;
use url::Url;

/// How long a mesh TCP probe may take.
pub const MESH_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// What an address means for a Fields client, which is never on the mesh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressClass {
    Public,
    /// `100.64.0.0/10`, or Tailscale's `fd7a:115c:a1e0::/48`.
    Mesh,
    Rfc1918,
    Loopback,
    LinkLocal,
    Unspecified,
    /// IPv6 unique local `fc00::/7`, except the Tailscale range above.
    Ula,
    /// Not globally routable, and not one of the named classes above.
    ///
    /// Every other IANA special-purpose range whose Global bit is not True,
    /// plus IPv4 multicast, IPv6 multicast, and deprecated site-local
    /// `fec0::/10`.
    NonGlobal,
}

/// The policy decision for one resolved answer.
///
/// `Warn` and `Fail` carry the single stderr line. `Ok` prints nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Ok,
    Warn(String),
    Fail(String),
}

/// Turns a hostname (or an address literal) into the addresses to classify.
///
/// Production is [`SystemResolver`]. Tests pass a fake and open no sockets.
pub trait Resolver {
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String>;
}

/// TCP connect used only for mesh addresses. `false` is failure or timeout.
pub trait Connector {
    fn connect(&self, addr: SocketAddr, timeout: Duration) -> bool;
}

/// The process resolver (`ToSocketAddrs`).
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        let mut ips = Vec::new();
        for sa in (host, 0u16).to_socket_addrs().map_err(|e| e.to_string())? {
            let ip = sa.ip();
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        if ips.is_empty() {
            return Err("no addresses".into());
        }
        Ok(ips)
    }
}

/// `TcpStream::connect_timeout`.
pub struct SystemConnector;

impl Connector for SystemConnector {
    fn connect(&self, addr: SocketAddr, timeout: Duration) -> bool {
        TcpStream::connect_timeout(&addr, timeout).is_ok()
    }
}

/// Class of one address.
///
/// Mesh is decided before the special-purpose tables. IPv4-mapped
/// (`::ffff:a.b.c.d`) and well-known NAT64 (`64:ff9b::/96`) use the embedded
/// IPv4 class. `::` and `::1` stay unspecified and loopback. Any other IPv6
/// address is public only inside global unicast `2000::/3`.
pub fn classify(addr: IpAddr) -> AddressClass {
    match addr {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn classify_v4(ip: Ipv4Addr) -> AddressClass {
    // Shared Address Space is in the IPv4 special-purpose registry with
    // Global=False. It is mesh, so it is not in the table below.
    if is_cgnat(ip) {
        return AddressClass::Mesh;
    }
    special_v4(ip).unwrap_or(AddressClass::Public)
}

/// `100.64.0.0/10`.
fn is_cgnat(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (o[1] & 0xc0) == 0x40
}

fn classify_v6(ip: Ipv6Addr) -> AddressClass {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return classify_v4(v4);
    }
    // Inside Unique-Local (`fc00::/7`), which the table hard-fails.
    if is_tailscale_mesh(ip) {
        return AddressClass::Mesh;
    }
    // Global=True in the IPv6 registry. Fields still uses the embedded IPv4,
    // so a private or mesh IPv4 does not become public by NAT64 translation.
    if is_well_known_nat64(ip) {
        return classify_v4(embedded_nat64(ip));
    }
    if let Some(class) = special_v6(ip) {
        return class;
    }
    // IANA IPv6 Address Space: only 2000::/3 is global unicast.
    if is_global_unicast(ip) {
        AddressClass::Public
    } else {
        AddressClass::NonGlobal
    }
}

/// `2000::/3`.
fn is_global_unicast(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xe000) == 0x2000
}

/// `fd7a:115c:a1e0::/48`.
fn is_tailscale_mesh(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0
}

/// `64:ff9b::/96` (RFC 6052). Not `64:ff9b:1::/48`.
fn is_well_known_nat64(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0
}

fn embedded_nat64(ip: Ipv6Addr) -> Ipv4Addr {
    let o = ip.octets();
    Ipv4Addr::new(o[12], o[13], o[14], o[15])
}

// Special-purpose table, longest prefix first.
//
// Built from the IANA Special-Purpose Address Registries, not from
// `IpAddr::is_global` (that method is not stable):
// https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml
// https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml
// https://www.iana.org/assignments/ipv6-address-space/ipv6-address-space.xhtml
//
// A row is public only when that registry says Global=True, except
// `198.18.0.0/15`, which is allowed for fake-IP DNS. Global=False,
// Global=N/A, and a blank Global (deprecated allocations) hard-fail.
// `100.64.0.0/10` and `fd7a:115c:a1e0::/48` are carved out before this
// table. `::ffff:0:0/96` is classified as its embedded IPv4, and
// `64:ff9b::/96` is too, so neither prefix is a row here. IPv6 that misses
// this table is public only inside `2000::/3` (global unicast in the IPv6
// Address Space registry).
//
// IPv4 multicast `224.0.0.0/4`, IPv6 multicast `ff00::/8`, and deprecated
// site-local `fec0::/10` (RFC 3879) are not in those registries. They are
// not globally routable, so they are rows too.
struct V4Range {
    prefix: u8,
    network: Ipv4Addr,
    class: AddressClass,
}

struct V6Range {
    prefix: u8,
    network: Ipv6Addr,
    class: AddressClass,
}

const fn v4(prefix: u8, octets: [u8; 4], class: AddressClass) -> V4Range {
    V4Range {
        prefix,
        network: Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]),
        class,
    }
}

const fn v6(prefix: u8, segments: [u16; 8], class: AddressClass) -> V6Range {
    V6Range {
        prefix,
        network: Ipv6Addr::new(
            segments[0],
            segments[1],
            segments[2],
            segments[3],
            segments[4],
            segments[5],
            segments[6],
            segments[7],
        ),
        class,
    }
}

const IPV4_SPECIAL: &[V4Range] = &[
    // /32
    v4(32, [0, 0, 0, 0], AddressClass::Unspecified), // This host on this network
    v4(32, [192, 0, 0, 8], AddressClass::NonGlobal), // IPv4 dummy address
    v4(32, [192, 0, 0, 9], AddressClass::Public),    // PCP anycast, Global=True
    v4(32, [192, 0, 0, 10], AddressClass::Public),   // TURN anycast, Global=True
    v4(32, [192, 0, 0, 170], AddressClass::NonGlobal), // NAT64/DNS64 discovery
    v4(32, [192, 0, 0, 171], AddressClass::NonGlobal),
    v4(32, [192, 88, 99, 2], AddressClass::NonGlobal), // 6a44-relay anycast
    v4(32, [255, 255, 255, 255], AddressClass::NonGlobal), // Limited broadcast
    // /29 inside 192.0.0.0/24
    v4(29, [192, 0, 0, 0], AddressClass::NonGlobal), // IPv4 service continuity
    // /24
    v4(24, [192, 0, 0, 0], AddressClass::NonGlobal), // IETF protocol assignments
    v4(24, [192, 0, 2, 0], AddressClass::NonGlobal), // TEST-NET-1
    v4(24, [192, 31, 196, 0], AddressClass::Public), // AS112-v4, Global=True
    v4(24, [192, 52, 193, 0], AddressClass::Public), // AMT, Global=True
    v4(24, [192, 88, 99, 0], AddressClass::NonGlobal), // Deprecated 6to4 anycast
    v4(24, [192, 175, 48, 0], AddressClass::Public), // AS112 direct delegation
    v4(24, [198, 51, 100, 0], AddressClass::NonGlobal), // TEST-NET-2
    v4(24, [203, 0, 113, 0], AddressClass::NonGlobal), // TEST-NET-3
    // /16
    v4(16, [169, 254, 0, 0], AddressClass::LinkLocal),
    v4(16, [192, 168, 0, 0], AddressClass::Rfc1918),
    // /15. RFC 2544 benchmarking. Fake-IP DNS proxies hand out this range,
    // so it is allowed with no warning. TLS verification still checks the host.
    v4(15, [198, 18, 0, 0], AddressClass::Public),
    // /12
    v4(12, [172, 16, 0, 0], AddressClass::Rfc1918),
    // /8. 100.64.0.0/10 is mesh and is not a row.
    v4(8, [0, 0, 0, 0], AddressClass::NonGlobal), // "This network"
    v4(8, [10, 0, 0, 0], AddressClass::Rfc1918),
    v4(8, [127, 0, 0, 0], AddressClass::Loopback),
    // /4. 224/4 is multicast and is not in the special-purpose registry.
    v4(4, [224, 0, 0, 0], AddressClass::NonGlobal),
    v4(4, [240, 0, 0, 0], AddressClass::NonGlobal), // Reserved
];

const IPV6_SPECIAL: &[V6Range] = &[
    // /128
    v6(128, [0, 0, 0, 0, 0, 0, 0, 1], AddressClass::Loopback),
    v6(128, [0, 0, 0, 0, 0, 0, 0, 0], AddressClass::Unspecified),
    v6(128, [0x2001, 1, 0, 0, 0, 0, 0, 1], AddressClass::Public), // PCP anycast
    v6(128, [0x2001, 1, 0, 0, 0, 0, 0, 2], AddressClass::Public), // TURN anycast
    v6(128, [0x2001, 1, 0, 0, 0, 0, 0, 3], AddressClass::Public), // DNS-SD anycast
    // /64
    v6(64, [0x100, 0, 0, 0, 0, 0, 0, 0], AddressClass::NonGlobal), // Discard-only
    v6(64, [0x100, 0, 0, 1, 0, 0, 0, 0], AddressClass::NonGlobal), // Dummy prefix
    // /48. fd7a:115c:a1e0::/48 is mesh and is not a row.
    v6(
        48,
        [0x64, 0xff9b, 1, 0, 0, 0, 0, 0],
        AddressClass::NonGlobal,
    ), // Local-use NAT64
    v6(48, [0x2001, 2, 0, 0, 0, 0, 0, 0], AddressClass::NonGlobal), // Benchmarking
    v6(48, [0x2001, 4, 0x112, 0, 0, 0, 0, 0], AddressClass::Public), // AS112-v6
    v6(
        48,
        [0x2620, 0x4f, 0x8000, 0, 0, 0, 0, 0],
        AddressClass::Public,
    ), // AS112 direct delegation
    // /32
    v6(32, [0x2001, 0, 0, 0, 0, 0, 0, 0], AddressClass::NonGlobal), // TEREDO, Global=N/A
    v6(32, [0x2001, 3, 0, 0, 0, 0, 0, 0], AddressClass::Public),    // AMT, Global=True
    v6(
        32,
        [0x2001, 0xdb8, 0, 0, 0, 0, 0, 0],
        AddressClass::NonGlobal,
    ), // Documentation
    // /28, inside 2001::/23 except where a longer row above wins
    v6(
        28,
        [0x2001, 0x10, 0, 0, 0, 0, 0, 0],
        AddressClass::NonGlobal,
    ), // Deprecated ORCHID
    v6(28, [0x2001, 0x20, 0, 0, 0, 0, 0, 0], AddressClass::Public), // ORCHIDv2, Global=True
    v6(28, [0x2001, 0x30, 0, 0, 0, 0, 0, 0], AddressClass::Public), // DETs, Global=True
    // /23
    v6(23, [0x2001, 0, 0, 0, 0, 0, 0, 0], AddressClass::NonGlobal), // IETF protocol assignments
    // /20
    v6(20, [0x3fff, 0, 0, 0, 0, 0, 0, 0], AddressClass::NonGlobal), // Documentation
    // /16
    v6(16, [0x2002, 0, 0, 0, 0, 0, 0, 0], AddressClass::NonGlobal), // 6to4, Global=N/A
    v6(16, [0x5f00, 0, 0, 0, 0, 0, 0, 0], AddressClass::NonGlobal), // SRv6 SIDs
    // /10. fec0::/10 is deprecated site-local, not a current registry row.
    v6(10, [0xfe80, 0, 0, 0, 0, 0, 0, 0], AddressClass::LinkLocal),
    v6(10, [0xfec0, 0, 0, 0, 0, 0, 0, 0], AddressClass::NonGlobal),
    // /8 multicast, not in the special-purpose registry.
    v6(8, [0xff00, 0, 0, 0, 0, 0, 0, 0], AddressClass::NonGlobal),
    // /7. The Tailscale /48 inside this block is mesh, checked earlier.
    v6(7, [0xfc00, 0, 0, 0, 0, 0, 0, 0], AddressClass::Ula),
];

fn special_v4(ip: Ipv4Addr) -> Option<AddressClass> {
    debug_assert!(prefixes_desc(IPV4_SPECIAL.iter().map(|range| range.prefix)));
    IPV4_SPECIAL
        .iter()
        .find(|range| ipv4_in(ip, range.network, range.prefix))
        .map(|range| range.class)
}

fn special_v6(ip: Ipv6Addr) -> Option<AddressClass> {
    debug_assert!(prefixes_desc(IPV6_SPECIAL.iter().map(|range| range.prefix)));
    IPV6_SPECIAL
        .iter()
        .find(|range| ipv6_in(ip, range.network, range.prefix))
        .map(|range| range.class)
}

fn prefixes_desc(prefixes: impl Iterator<Item = u8>) -> bool {
    let mut prev = u8::MAX;
    for prefix in prefixes {
        if prefix > prev {
            return false;
        }
        prev = prefix;
    }
    true
}

fn ipv4_in(ip: Ipv4Addr, network: Ipv4Addr, prefix: u8) -> bool {
    let mask = u32::MAX << (32 - u32::from(prefix));
    (u32::from(ip) & mask) == (u32::from(network) & mask)
}

fn ipv6_in(ip: Ipv6Addr, network: Ipv6Addr, prefix: u8) -> bool {
    let mask = u128::MAX << (128 - u32::from(prefix));
    (u128::from(ip) & mask) == (u128::from(network) & mask)
}

/// Anything other than public or mesh. [`verdict`] stays one hard bucket.
fn is_hard(class: AddressClass) -> bool {
    !matches!(class, AddressClass::Public | AddressClass::Mesh)
}

fn fail_line(host: &str, addr: IpAddr) -> String {
    format!(
        "fi-auth: {host} resolves to {addr}, which is a private or mesh address. \
         Fields sign-in and inference use the public internet. \
         Check /etc/hosts and any VPN or Tailscale DNS settings."
    )
}

fn warn_line(host: &str, addr: IpAddr) -> String {
    format!(
        "fi-auth: warning: {host} resolves to {addr} \
         (Fields mesh split DNS or an /etc/hosts entry). \
         Customers always use the public address; this path works only on the Fields mesh."
    )
}

/// Pure policy.
///
/// Any class other than public or mesh fails the whole answer. `reachable`
/// is ignored then.
///
/// An answer that is only public passes. `reachable` is ignored then too.
///
/// An answer that is mesh, or public mixed with mesh and nothing harder, is
/// mesh: warn when `reachable` is true, fail when it is false. A public
/// address in that mix is not a fallback. The caller probed the mesh
/// address and passes that address as `addr` for the line.
pub fn verdict(classes: &[AddressClass], reachable: bool, host: &str, addr: IpAddr) -> Verdict {
    if classes.iter().copied().any(is_hard) {
        return Verdict::Fail(fail_line(host, addr));
    }
    if classes.contains(&AddressClass::Mesh) {
        return if reachable {
            Verdict::Warn(warn_line(host, addr))
        } else {
            Verdict::Fail(fail_line(host, addr))
        };
    }
    Verdict::Ok
}

struct Target {
    host: String,
    host_key: String,
    port: u16,
    /// Set when the URL names an address. DNS is not used.
    literal: Option<IpAddr>,
}

/// Lowercase a DNS name and strip one trailing dot so `host.` and `host`
/// pin and compare as the same host.
///
/// Two or more trailing dots are refused. Stripping only one would leave
/// `host.` as the pin key, and a later lookup of `host..` would miss it.
pub fn normalize_host(name: &str) -> Result<String, String> {
    let lower = name.to_ascii_lowercase();
    let stripped = lower.strip_suffix('.').unwrap_or(lower.as_str());
    if stripped.ends_with('.') {
        return Err(format!("fi-auth: {name} has more than one trailing dot"));
    }
    Ok(stripped.to_string())
}

/// Host used to decide whether two URLs are the same place, lowercase and
/// without a trailing DNS dot.
pub fn host_key(raw: &str) -> Result<String, String> {
    Ok(parse_target(raw)?.host_key)
}

fn parse_target(raw: &str) -> Result<Target, String> {
    let url: Url = raw
        .parse()
        .map_err(|e| format!("fi-auth: not a URL: {e}"))?;
    check_url_scheme(&url).map_err(|e| format!("fi-auth: {e}"))?;
    // Explicit port, otherwise 443. Not the scheme default (http would be 80).
    let port = url.port().unwrap_or(443);
    match url.host() {
        Some(url::Host::Domain(name)) if !name.is_empty() => {
            let host = normalize_host(name)?;
            let host_key = host.clone();
            Ok(Target {
                host,
                host_key,
                port,
                literal: None,
            })
        }
        Some(url::Host::Ipv4(addr)) => Ok(literal_target(IpAddr::V4(addr), port)),
        Some(url::Host::Ipv6(addr)) => Ok(literal_target(IpAddr::V6(addr), port)),
        _ => Err(format!("fi-auth: {raw} has no host")),
    }
}

fn literal_target(addr: IpAddr, port: u16) -> Target {
    let host = addr.to_string();
    Target {
        host: host.clone(),
        host_key: host,
        port,
        literal: Some(addr),
    }
}

fn apply(v: Verdict, err: &mut dyn Write) -> Result<(), String> {
    match v {
        Verdict::Ok => Ok(()),
        Verdict::Warn(line) => {
            let _ = writeln!(err, "{line}");
            Ok(())
        }
        Verdict::Fail(line) => Err(line),
    }
}

fn deciding_addr(addrs: &[IpAddr], classes: &[AddressClass]) -> IpAddr {
    addrs
        .iter()
        .zip(classes)
        .find(|(_, class)| is_hard(**class))
        .or_else(|| {
            addrs
                .iter()
                .zip(classes)
                .find(|(_, class)| **class == AddressClass::Mesh)
        })
        .map(|(addr, _)| *addr)
        .unwrap_or(addrs[0])
}

fn check_one(
    target: &Target,
    resolver: &dyn Resolver,
    connector: &dyn Connector,
    err: &mut dyn Write,
) -> Result<HostPin, String> {
    // A literal is still classified. Only the DNS lookup is skipped.
    let addrs = match target.literal {
        Some(addr) => vec![addr],
        None => resolver
            .resolve(&target.host)
            .map_err(|e| format!("fi-auth: cannot resolve {}: {e}", target.host))?,
    };
    if addrs.is_empty() {
        return Err(format!(
            "fi-auth: cannot resolve {}: no addresses",
            target.host
        ));
    }
    let classes: Vec<AddressClass> = addrs.iter().copied().map(classify).collect();
    // Hard-private wins over mesh and public, and must not open a socket.
    if classes.iter().copied().any(is_hard) {
        let addr = deciding_addr(&addrs, &classes);
        apply(verdict(&classes, false, &target.host, addr), err)?;
        return Err(fail_line(&target.host, addr));
    }
    let mesh: Vec<IpAddr> = addrs
        .iter()
        .zip(&classes)
        .filter(|(_, class)| **class == AddressClass::Mesh)
        .map(|(addr, _)| *addr)
        .collect();
    let mut reachable = false;
    let mut shown = mesh.first().copied();
    for addr in &mesh {
        if connector.connect(SocketAddr::new(*addr, target.port), MESH_PROBE_TIMEOUT) {
            reachable = true;
            shown = Some(*addr);
            break;
        }
    }
    let addr = shown.unwrap_or(addrs[0]);
    apply(verdict(&classes, reachable, &target.host, addr), err)?;
    Ok(pin_for(target, &addrs))
}

/// Addresses the guard checked and approved for one host.
///
/// The HTTP client pins this host to `addrs` and does not resolve it again.
/// `host` is empty for an address literal: the URL already names the address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPin {
    pub host: String,
    pub addrs: Vec<SocketAddr>,
}

fn pin_for(target: &Target, addrs: &[IpAddr]) -> HostPin {
    let host = if target.literal.is_some() {
        String::new()
    } else {
        target.host.clone()
    };
    HostPin {
        host,
        addrs: addrs
            .iter()
            .copied()
            .map(|ip| SocketAddr::new(ip, target.port))
            .collect(),
    }
}

/// Resolve each URL's host, classify every address, and apply [`verdict`].
///
/// `Host::Ipv4` and `Host::Ipv6` skip DNS and are classified as that
/// address. A name still goes through [`Resolver`]. Duplicate hosts in
/// `urls` are checked once. A mesh answer is probed on that URL's port
/// (443 if the URL does not name one) with [`MESH_PROBE_TIMEOUT`]. The
/// first mesh address that accepts a connection
/// is enough; if none do, the check fails. Hard-private addresses are not
/// probed.
///
/// On success, returns the checked addresses for each name so the HTTP
/// client can pin that host and skip a second lookup.
pub fn run(
    urls: &[&str],
    resolver: &dyn Resolver,
    connector: &dyn Connector,
    err: &mut dyn Write,
) -> Result<Vec<HostPin>, String> {
    let mut seen = Vec::new();
    let mut pins = Vec::new();
    for raw in urls {
        let target = parse_target(raw)?;
        if seen.iter().any(|key| key == &target.host_key) {
            continue;
        }
        seen.push(target.host_key.clone());
        pins.push(check_one(&target, resolver, connector, err)?);
    }
    Ok(pins)
}
