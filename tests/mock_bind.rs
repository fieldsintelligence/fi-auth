//! The login mock must listen on the address a client tries first.
mod common;

use common::{bind_first_localhost, MockServer};

#[test]
fn mock_binds_the_first_localhost_address() {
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
