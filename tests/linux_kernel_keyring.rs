//! Linux kernel keyring fallback: cross-process persistence and backend
//! probing. Skips when this environment blocks `keyctl` syscalls.
#![cfg(target_os = "linux")]

use fi_auth::store::{
    linux_kernel_keyring_reachable, KernelKeyringStore, KeyringStore, SecretStore,
};
use std::process::Command;

const ISSUER: &str = "https://fi-auth-ci.invalid/kernel-keyring/";
const CLIENT_ID: &str = "fi-auth-ci-kernel-client";
const FALLBACK_ISSUER: &str = "https://fi-auth-ci.invalid/kernel-fallback/";
const FALLBACK_CLIENT_ID: &str = "fi-auth-ci-kernel-fallback-client";
/// Obviously fake. Not a refresh token, not a credential.
const DUMMY: &str = "dummy-kernel-refresh-not-a-credential";
const CHILD_ENV: &str = "FI_AUTH_KERNEL_PERSIST_CHILD";
const WRITE_TEST: &str = "kernel_child_writes_dummy";
const READ_TEST: &str = "kernel_child_reads_dummy";
const DELETE_TEST: &str = "kernel_child_deletes_dummy";
const GONE_TEST: &str = "kernel_child_sees_dummy_gone";

fn kernel_store() -> KernelKeyringStore {
    KernelKeyringStore::new(ISSUER, CLIENT_ID).expect("open kernel keyring entry")
}

fn skip_if_kernel_blocked() -> bool {
    if linux_kernel_keyring_reachable() {
        return false;
    }
    println!("fi-auth: skipping kernel keyring test; keyctl syscalls are blocked");
    true
}

fn run_child(test_name: &str, role: &str) {
    let exe = std::env::current_exe().expect("test executable");
    let out = Command::new(exe)
        .env(CHILD_ENV, role)
        .args(["--exact", test_name, "--test-threads=1", "--nocapture"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains(test_name),
        "child did not run {test_name}:\n{combined}"
    );
    assert!(out.status.success(), "child {role} failed:\n{combined}");
    assert!(
        !combined.contains(DUMMY),
        "child printed the dummy secret:\n{combined}"
    );
}

#[test]
fn kernel_child_writes_dummy() {
    if std::env::var(CHILD_ENV).as_deref() != Ok("write") {
        return;
    }
    kernel_store()
        .set(DUMMY)
        .expect("store dummy in the kernel keyring");
}

#[test]
fn kernel_child_reads_dummy() {
    if std::env::var(CHILD_ENV).as_deref() != Ok("read") {
        return;
    }
    assert_eq!(
        kernel_store().get().expect("read dummy").as_deref(),
        Some(DUMMY),
        "later process did not see the kernel keyring entry"
    );
}

#[test]
fn kernel_child_deletes_dummy() {
    if std::env::var(CHILD_ENV).as_deref() != Ok("delete") {
        return;
    }
    kernel_store().delete().expect("delete dummy");
}

#[test]
fn kernel_child_sees_dummy_gone() {
    if std::env::var(CHILD_ENV).as_deref() != Ok("gone") {
        return;
    }
    assert_eq!(
        kernel_store().get().expect("read after delete"),
        None,
        "dummy remained after delete"
    );
}

#[test]
fn kernel_keyring_persists_across_cli_processes() {
    if std::env::var_os(CHILD_ENV).is_some() {
        return;
    }
    if skip_if_kernel_blocked() {
        return;
    }

    let store = kernel_store();
    let _ = store.delete();

    run_child(WRITE_TEST, "write");

    if let Ok(keys) = std::fs::read_to_string("/proc/keys") {
        let description = format!(
            "keyring-rs:{CLIENT_ID}@{ISSUER}@{}",
            fi_auth::store::KEYCHAIN_SERVICE
        );
        assert!(
            keys.contains(&description),
            "kernel keyring description missing from /proc/keys"
        );
        assert!(
            !keys.contains(DUMMY),
            "/proc/keys must not show the secret payload"
        );
        // keyring 3.6.3 linux-native stores the key on the session keyring
        // and links it to the user persistent keyring so a later process in
        // the same user session can find it.
        assert!(
            keys.contains("_ses") || keys.contains("_uid_ses") || keys.contains("_uid."),
            "expected a session or user keyring in /proc/keys:\n{keys}"
        );
    }

    run_child(READ_TEST, "read");
    run_child(DELETE_TEST, "delete");
    run_child(GONE_TEST, "gone");
    println!("fi-auth: kernel keyring persisted across processes");
}

#[test]
fn dead_secret_service_falls_back_to_kernel_keyring_when_reachable() {
    if std::env::var_os("FI_AUTH_KERNEL_FALLBACK_CHILD").is_some() {
        let store =
            KeyringStore::new(FALLBACK_ISSUER, FALLBACK_CLIENT_ID).expect("construct store");
        if linux_kernel_keyring_reachable() {
            assert!(
                store.can_persist_refresh(),
                "kernel keyring fallback probe returned false"
            );
            store.delete().expect("clear leftover dummy");
            store.set(DUMMY).expect("store dummy via kernel fallback");
            assert_eq!(store.get().expect("read dummy").as_deref(), Some(DUMMY));
            store.delete().expect("delete dummy");
            assert_eq!(store.get().expect("read after delete"), None);
        } else {
            assert!(
                !store.can_persist_refresh(),
                "probe returned true with neither Secret Service nor kernel keyring"
            );
            assert!(store.delete().unwrap_err().is_no_backend());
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
        .env("FI_AUTH_KERNEL_FALLBACK_CHILD", "1")
        .args([
            "--exact",
            "dead_secret_service_falls_back_to_kernel_keyring_when_reachable",
            "--test-threads=1",
            "--nocapture",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains("dead_secret_service_falls_back_to_kernel_keyring_when_reachable"),
        "child did not run the fallback probe:\n{combined}"
    );
    assert!(
        out.status.success(),
        "kernel fallback probe failed\n{combined}"
    );
    assert!(
        !combined.contains(DUMMY),
        "fallback probe printed the dummy secret:\n{combined}"
    );
}
