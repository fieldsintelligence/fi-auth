//! Real OS keychain round-trip through `KeyringStore`.
//!
//! Every other test uses `MemoryStore`. This one is skipped unless
//! `FIELDS_REAL_KEYRING=1`, and then it must store, read, overwrite, and
//! delete dummy values (including realistic ~2 KB and >2,560-byte tokens) in
//! the OS keychain. CI sets the variable inside an unlocked keyring and fails
//! if the success line below is missing.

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

    let store = KeyringStore::new(ISSUER, CLIENT_ID).expect("open OS keychain entry");
    let _cleanup = RemoveDummy(&store);
    store.delete().expect("clear leftover dummy");

    // 1. Normal token
    store
        .set(DUMMY)
        .expect("store dummy refresh token in the real keychain");
    assert_eq!(
        store.get().expect("read dummy back").as_deref(),
        Some(DUMMY),
        "KeyringStore did not return the dummy it just stored"
    );

    // 2. Realistic ~2 KB OIDC refresh JWT
    let token_2k = format!("eyJhbGciOiJSUzI1NiJ9.{}", "a".repeat(2000));
    store
        .set(&token_2k)
        .expect("store ~2 KB dummy refresh token in the real keychain");
    assert_eq!(
        store.get().expect("read ~2 KB dummy back").as_deref(),
        Some(token_2k.as_str()),
        "KeyringStore did not return the ~2 KB dummy it just stored"
    );

    // 3. >2,560-byte token (exceeds Windows CRED_MAX_CREDENTIAL_BLOB_SIZE)
    let token_4k = format!("eyJhbGciOiJSUzI1NiJ9.{}", "b".repeat(4096));
    store
        .set(&token_4k)
        .expect("store 4 KB dummy refresh token in the real keychain");
    assert_eq!(
        store.get().expect("read 4 KB dummy back").as_deref(),
        Some(token_4k.as_str()),
        "KeyringStore did not return the 4 KB dummy it just stored"
    );

    // 4. Overwrite longer token with shorter token (must clean stale chunks)
    store
        .set(DUMMY)
        .expect("overwrite 4 KB dummy with short dummy");
    assert_eq!(
        store
            .get()
            .expect("read overwritten short dummy")
            .as_deref(),
        Some(DUMMY),
        "KeyringStore did not return the overwritten short dummy"
    );

    // 5. Delete and verify absent
    store.delete().expect("delete dummy from the real keychain");
    assert_eq!(
        store.get().expect("read after delete"),
        None,
        "dummy refresh token still present after delete"
    );
    println!("fi-token: real keyring round-trip stored, read, and deleted");
}
