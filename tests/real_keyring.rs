//! Real Secret Service round-trip through `KeyringStore`.
//!
//! Every other test uses `MemoryStore`. This one is skipped unless
//! `FIELDS_REAL_KEYRING=1`, and then it must store, read, and delete a dummy
//! value in the OS keychain. CI sets the variable inside an unlocked login
//! keyring and fails if the success line below is missing.

use fi_token::store::{KeyringStore, SecretStore};

/// Test-only issuer and client. The keychain account is `{client_id}@{issuer}`,
/// which cannot collide with a real `fi-token` entry.
const ISSUER: &str = "https://fi-token-ci.invalid/real-keyring/";
const CLIENT_ID: &str = "fi-token-ci-dummy-client";
/// Obviously fake. Not a refresh token, not a credential.
const DUMMY: &str = "dummy-refresh-token-not-a-credential";

/// Removes the test entry when the test ends, including after a panic.
struct RemoveDummy<'a>(&'a KeyringStore);

impl Drop for RemoveDummy<'_> {
    fn drop(&mut self) {
        let _ = self.0.delete();
    }
}

#[test]
fn real_keyring_stores_reads_and_deletes_a_dummy_refresh_token() {
    if std::env::var("FIELDS_REAL_KEYRING").as_deref() != Ok("1") {
        println!("fi-token: skipping real keyring test; FIELDS_REAL_KEYRING is not 1");
        return;
    }

    let store = KeyringStore::new(ISSUER, CLIENT_ID).expect("open Secret Service entry");
    let _cleanup = RemoveDummy(&store);
    store.delete().expect("clear leftover dummy");

    store
        .set(DUMMY)
        .expect("store dummy refresh token in the real keychain");
    assert_eq!(
        store.get().expect("read dummy back").as_deref(),
        Some(DUMMY),
        "KeyringStore did not return the dummy it just stored"
    );

    store.delete().expect("delete dummy from the real keychain");
    assert_eq!(
        store.get().expect("read after delete"),
        None,
        "dummy refresh token still present after delete"
    );
    println!("fi-token: real keyring round-trip stored, read, and deleted");
}
