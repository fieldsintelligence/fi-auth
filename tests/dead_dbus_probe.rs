//! When the session bus is dead, Secret Service cannot persist a refresh
//! token. The kernel keyring may still be available as a fallback.
//!
//! The address is set on a child process. `set_var` in this process would
//! race with the test harness.
#![cfg(target_os = "linux")]

use fi_auth::store::{linux_kernel_keyring_reachable, KeyringStore, SecretStore};
use std::process::Command;

const TEST_NAME: &str = "real_keychain_probe_when_the_session_bus_is_dead";

#[test]
fn real_keychain_probe_when_the_session_bus_is_dead() {
    if std::env::var_os("FI_AUTH_DEAD_DBUS_CHILD").is_some() {
        let store = KeyringStore::new("https://synthetic.invalid/dead-dbus/", "synthetic-client")
            .expect("constructing the keyring entry does not open the bus");
        if linux_kernel_keyring_reachable() {
            assert!(
                store.can_persist_refresh(),
                "kernel keyring fallback probe returned false with a dead session bus"
            );
        } else {
            assert!(
                !store.can_persist_refresh(),
                "probe returned true with a dead session bus and no kernel keyring"
            );
        }
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("no-such-bus");
    let exe = std::env::current_exe().expect("test executable");
    let out = Command::new(exe)
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path={}", sock.display()),
        )
        .env("FI_AUTH_DEAD_DBUS_CHILD", "1")
        .args(["--exact", TEST_NAME, "--test-threads=1", "--nocapture"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains(TEST_NAME),
        "child did not run the probe:\n{combined}"
    );
    assert!(
        out.status.success(),
        "dead session bus probe did not match kernel keyring availability\n{combined}"
    );
}
