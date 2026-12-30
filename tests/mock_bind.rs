//! The login mock must listen on the address a client tries first.
mod common;

use common::{bind_first_localhost, pinned_network_decision, MockServer, PinnedNetwork};

#[test]
fn mock_binds_the_first_localhost_address() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let first = bind_first_localhost();
    let first_addr = first
        .local_addr()
        .expect("first localhost bind has no address");
    drop(first);
    let server = MockServer::start(0, |_, _, _| (200, "text/plain", String::new()));
    assert_eq!(
        server.addr.ip(),
        first_addr.ip(),
        "mock bound {} but the first address for localhost is {}",
        server.addr,
        first_addr.ip()
    );
    assert_eq!(server.addr.is_ipv6(), first_addr.is_ipv6());
    let advertised = url::Url::parse(&server.base).unwrap();
    assert_eq!(advertised.host_str(), Some("localhost"));
    assert_eq!(advertised.port(), Some(server.addr.port()));
    server.join();
}

#[test]
fn missing_fake_ip_skips_locally_and_panics_in_ci() {
    assert_eq!(pinned_network_decision(true, None), PinnedNetwork::Ready);
    assert_eq!(pinned_network_decision(false, None), PinnedNetwork::Skip);
    assert_eq!(
        pinned_network_decision(false, Some("")),
        PinnedNetwork::Skip
    );
    assert_eq!(
        pinned_network_decision(false, Some("true")),
        PinnedNetwork::Panic
    );
    assert_eq!(
        pinned_network_decision(true, Some("true")),
        PinnedNetwork::Ready
    );
}
