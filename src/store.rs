//! Where the refresh token lives: the OS keychain, behind a small trait so
//! tests can use an in-memory fake. The refresh token never goes to a file,
//! an env var, stdout, stderr or a log.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

/// Keychain service name for the refresh token.
pub const KEYCHAIN_SERVICE: &str = "com.fieldsintelligence.fi-token";
/// Keychain account used only to probe whether a secret can be stored.
///
/// Distinct from [`keychain_account`]: it contains no `@`, so it cannot
/// equal `{client_id}@{issuer}`.
pub const PROBE_ACCOUNT: &str = "fi-token-probe";
/// Non-token value written by the probe. Not a credential.
pub const PROBE_VALUE: &str = "fi-token-probe";

#[derive(Debug, PartialEq, Eq)]
pub enum StoreError {
    /// No keychain, locked keychain, no Secret Service, or any other failure.
    Unavailable(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(why) => write!(f, "keychain unavailable: {why}"),
        }
    }
}

impl std::error::Error for StoreError {}

/// One secret slot.
pub trait SecretStore {
    /// `Ok(None)` if there is no entry.
    fn get(&self) -> Result<Option<String>, StoreError>;
    fn set(&self, secret: &str) -> Result<(), StoreError>;
    /// Succeeds if there was no entry.
    fn delete(&self) -> Result<(), StoreError>;
    /// Whether a refresh token can be stored.
    ///
    /// Must not read or write the account [`keychain_account`] names.
    fn can_persist_refresh(&self) -> bool;
}

/// Keychain account: one entry per client ID and issuer.
pub fn keychain_account(issuer: &str, client_id: &str) -> String {
    format!("{client_id}@{issuer}")
}

/// The OS keychain: macOS Keychain, Linux Secret Service, or Windows
/// Credential Manager.
pub struct KeyringStore {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    entry: keyring::Entry,
    #[cfg(target_os = "windows")]
    account: String,
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn unavailable(e: keyring::Error) -> StoreError {
    // keyring errors describe the platform failure, never the secret.
    StoreError::Unavailable(e.to_string())
}

impl KeyringStore {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub fn new(issuer: &str, client_id: &str) -> Result<Self, StoreError> {
        let entry = keyring::Entry::new(KEYCHAIN_SERVICE, &keychain_account(issuer, client_id))
            .map_err(unavailable)?;
        Ok(Self { entry })
    }

    #[cfg(target_os = "windows")]
    pub fn new(issuer: &str, client_id: &str) -> Result<Self, StoreError> {
        let account = keychain_account(issuer, client_id);
        let _ = keyring::Entry::new(KEYCHAIN_SERVICE, &account).map_err(unavailable)?;
        Ok(Self { account })
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    pub fn new(_issuer: &str, _client_id: &str) -> Result<Self, StoreError> {
        Err(StoreError::Unavailable(
            "only macOS Keychain, Linux Secret Service, and Windows Credential Manager are supported"
                .into(),
        ))
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl SecretStore for KeyringStore {
    fn get(&self) -> Result<Option<String>, StoreError> {
        match self.entry.get_password() {
            Ok(s) => Ok(Some(s)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(unavailable(e)),
        }
    }
    fn set(&self, secret: &str) -> Result<(), StoreError> {
        self.entry.set_password(secret).map_err(unavailable)
    }
    fn delete(&self) -> Result<(), StoreError> {
        match self.entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(unavailable(e)),
        }
    }
    fn can_persist_refresh(&self) -> bool {
        probe_keyring()
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn probe_keyring() -> bool {
    let Ok(entry) = keyring::Entry::new(KEYCHAIN_SERVICE, PROBE_ACCOUNT) else {
        return false;
    };
    let wrote = entry.set_password(PROBE_VALUE).is_ok();
    let matched = wrote && entry.get_password().ok().as_deref() == Some(PROBE_VALUE);
    let removed = match entry.delete_credential() {
        Ok(()) => true,
        Err(keyring::Error::NoEntry) => !wrote,
        Err(_) => false,
    };
    wrote && matched && removed
}

#[cfg(target_os = "windows")]
struct WindowsKeyringBackend;

#[cfg(target_os = "windows")]
impl RawSecretBackend for WindowsKeyringBackend {
    fn get_raw(&self, account: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let entry = keyring::Entry::new(KEYCHAIN_SERVICE, account).map_err(unavailable)?;
        match entry.get_secret() {
            Ok(bytes) => Ok(Some(bytes)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(unavailable(e)),
        }
    }

    fn set_raw(&self, account: &str, bytes: &[u8]) -> Result<(), StoreError> {
        let entry = keyring::Entry::new(KEYCHAIN_SERVICE, account).map_err(unavailable)?;
        entry.set_secret(bytes).map_err(unavailable)
    }

    fn delete_raw(&self, account: &str) -> Result<bool, StoreError> {
        let entry = keyring::Entry::new(KEYCHAIN_SERVICE, account).map_err(unavailable)?;
        match entry.delete_credential() {
            Ok(()) => Ok(true),
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(e) => Err(unavailable(e)),
        }
    }
}

#[cfg(target_os = "windows")]
impl SecretStore for KeyringStore {
    fn get(&self) -> Result<Option<String>, StoreError> {
        get_chunked(&WindowsKeyringBackend, &self.account)
    }
    fn set(&self, secret: &str) -> Result<(), StoreError> {
        set_chunked(&WindowsKeyringBackend, &self.account, secret)
    }
    fn delete(&self) -> Result<(), StoreError> {
        delete_chunked(&WindowsKeyringBackend, &self.account)
    }
    fn can_persist_refresh(&self) -> bool {
        probe_keyring_windows()
    }
}

#[cfg(target_os = "windows")]
fn probe_keyring_windows() -> bool {
    let Ok(entry) = keyring::Entry::new(KEYCHAIN_SERVICE, PROBE_ACCOUNT) else {
        return false;
    };
    let wrote = entry.set_secret(PROBE_VALUE.as_bytes()).is_ok();
    let matched = wrote && entry.get_secret().ok().as_deref() == Some(PROBE_VALUE.as_bytes());
    let removed = match entry.delete_credential() {
        Ok(()) => true,
        Err(keyring::Error::NoEntry) => !wrote,
        Err(_) => false,
    };
    wrote && matched && removed
}

/// Maximum raw-byte size of a single Windows Credential Manager entry.
///
/// Windows Credential Manager enforces `CRED_MAX_CREDENTIAL_BLOB_SIZE`
/// (2,560 bytes). Storing raw UTF-8 bytes via `set_secret` and splitting
/// payloads larger than 2,048 bytes across deterministic chunk entries
/// avoids truncation on long OIDC refresh JWTs.
#[cfg(any(target_os = "windows", test))]
const WINDOWS_MAX_CHUNK_BYTES: usize = 2048;

#[cfg(any(target_os = "windows", test))]
const CHUNK_MANIFEST_PREFIX: &[u8] = b"fi-token:chunked:v1:";

#[cfg(any(target_os = "windows", test))]
const MAX_CHUNKS: usize = 1024;

#[cfg(any(target_os = "windows", test))]
trait RawSecretBackend {
    fn get_raw(&self, account: &str) -> Result<Option<Vec<u8>>, StoreError>;
    fn set_raw(&self, account: &str, bytes: &[u8]) -> Result<(), StoreError>;
    /// Returns `Ok(true)` if an entry existed and was deleted, `Ok(false)` if absent.
    fn delete_raw(&self, account: &str) -> Result<bool, StoreError>;
}

#[cfg(any(target_os = "windows", test))]
fn chunk_account(account: &str, index: usize) -> String {
    format!("{account}#chunk:{index}")
}

#[cfg(any(target_os = "windows", test))]
fn parse_chunk_manifest(bytes: &[u8]) -> Option<usize> {
    let rest = bytes.strip_prefix(CHUNK_MANIFEST_PREFIX)?;
    let text = std::str::from_utf8(rest).ok()?;
    let count: usize = text.parse().ok()?;
    (1..=MAX_CHUNKS).contains(&count).then_some(count)
}

#[cfg(any(target_os = "windows", test))]
fn cleanup_chunks_from(
    backend: &impl RawSecretBackend,
    account: &str,
    start: usize,
    known_end: usize,
) -> Result<(), StoreError> {
    for i in start..known_end {
        let _ = backend.delete_raw(&chunk_account(account, i))?;
    }
    let mut i = known_end.max(start);
    while i < MAX_CHUNKS {
        if !backend.delete_raw(&chunk_account(account, i))? {
            break;
        }
        i += 1;
    }
    Ok(())
}

#[cfg(any(target_os = "windows", test))]
fn get_chunked(
    backend: &impl RawSecretBackend,
    account: &str,
) -> Result<Option<String>, StoreError> {
    let Some(primary) = backend.get_raw(account)? else {
        return Ok(None);
    };
    if primary.starts_with(CHUNK_MANIFEST_PREFIX) {
        let count = parse_chunk_manifest(&primary)
            .ok_or_else(|| StoreError::Unavailable("malformed chunked keychain entry".into()))?;
        let mut out = Vec::new();
        for i in 0..count {
            let chunk = backend
                .get_raw(&chunk_account(account, i))?
                .ok_or_else(|| {
                    StoreError::Unavailable("incomplete chunked keychain entry".into())
                })?;
            out.extend_from_slice(&chunk);
        }
        return String::from_utf8(out)
            .map(Some)
            .map_err(|_| StoreError::Unavailable("keychain entry is not valid UTF-8".into()));
    }
    String::from_utf8(primary)
        .map(Some)
        .map_err(|_| StoreError::Unavailable("keychain entry is not valid UTF-8".into()))
}

#[cfg(any(target_os = "windows", test))]
fn set_chunked(
    backend: &impl RawSecretBackend,
    account: &str,
    secret: &str,
) -> Result<(), StoreError> {
    let old_count = backend
        .get_raw(account)
        .ok()
        .flatten()
        .and_then(|b| parse_chunk_manifest(&b))
        .unwrap_or(0);
    let bytes = secret.as_bytes();
    if bytes.len() <= WINDOWS_MAX_CHUNK_BYTES && !bytes.starts_with(CHUNK_MANIFEST_PREFIX) {
        backend.set_raw(account, bytes)?;
        cleanup_chunks_from(backend, account, 0, old_count)?;
        return Ok(());
    }
    let chunks: Vec<&[u8]> = bytes.chunks(WINDOWS_MAX_CHUNK_BYTES).collect();
    if chunks.len() > MAX_CHUNKS {
        return Err(StoreError::Unavailable(
            "refresh token exceeds maximum supported keychain size".into(),
        ));
    }
    for (i, chunk) in chunks.iter().enumerate() {
        backend.set_raw(&chunk_account(account, i), chunk)?;
    }
    let manifest = format!("fi-token:chunked:v1:{}", chunks.len());
    backend.set_raw(account, manifest.as_bytes())?;
    cleanup_chunks_from(backend, account, chunks.len(), old_count)?;
    Ok(())
}

#[cfg(any(target_os = "windows", test))]
fn delete_chunked(backend: &impl RawSecretBackend, account: &str) -> Result<(), StoreError> {
    let old_count = backend
        .get_raw(account)
        .ok()
        .flatten()
        .and_then(|b| parse_chunk_manifest(&b))
        .unwrap_or(0);
    let _ = backend.delete_raw(account)?;
    cleanup_chunks_from(backend, account, 0, old_count)?;
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
impl SecretStore for KeyringStore {
    fn get(&self) -> Result<Option<String>, StoreError> {
        Err(StoreError::Unavailable("unsupported platform".into()))
    }
    fn set(&self, _secret: &str) -> Result<(), StoreError> {
        Err(StoreError::Unavailable("unsupported platform".into()))
    }
    fn delete(&self) -> Result<(), StoreError> {
        Err(StoreError::Unavailable("unsupported platform".into()))
    }
    fn can_persist_refresh(&self) -> bool {
        false
    }
}

/// Store used when the keychain cannot be opened. Login continues; the
/// probe is false, so `offline_access` is not requested.
struct UnavailableStore;

impl SecretStore for UnavailableStore {
    fn get(&self) -> Result<Option<String>, StoreError> {
        Err(StoreError::Unavailable("keychain unavailable".into()))
    }
    fn set(&self, _secret: &str) -> Result<(), StoreError> {
        Err(StoreError::Unavailable("keychain unavailable".into()))
    }
    fn delete(&self) -> Result<(), StoreError> {
        Err(StoreError::Unavailable("keychain unavailable".into()))
    }
    fn can_persist_refresh(&self) -> bool {
        false
    }
}

/// Login's store: the keychain entry, or a store whose probe returns false
/// when the keychain cannot be opened. That failure must not abort login.
#[doc(hidden)]
pub fn login_store_from(opened: Result<KeyringStore, StoreError>) -> Box<dyn SecretStore> {
    match opened {
        Ok(store) => Box::new(store),
        Err(_) => Box::new(UnavailableStore),
    }
}

/// Opens the login keychain entry, or a store whose probe returns false.
pub fn open_login_store(issuer: &str, client_id: &str) -> Box<dyn SecretStore> {
    login_store_from(KeyringStore::new(issuer, client_id))
}

/// In-memory fake for tests. Switches make it fail like a missing or
/// locked keychain.
#[derive(Default)]
#[doc(hidden)]
pub struct MemoryStore {
    inner: Mutex<Option<String>>,
    /// Every call fails.
    pub unavailable: AtomicBool,
    /// Only `set` fails.
    pub fail_set: AtomicBool,
}

impl MemoryStore {
    pub fn with(secret: &str) -> Self {
        let s = Self::default();
        *s.inner.lock().unwrap() = Some(secret.to_string());
        s
    }

    /// Reads the slot without going through the trait (for assertions).
    pub fn peek(&self) -> Option<String> {
        self.inner.lock().unwrap().clone()
    }

    fn check(&self) -> Result<(), StoreError> {
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(StoreError::Unavailable("fake store is unavailable".into()));
        }
        Ok(())
    }
}

impl SecretStore for MemoryStore {
    fn get(&self) -> Result<Option<String>, StoreError> {
        self.check()?;
        Ok(self.peek())
    }
    fn set(&self, secret: &str) -> Result<(), StoreError> {
        self.check()?;
        if self.fail_set.load(Ordering::SeqCst) {
            return Err(StoreError::Unavailable(
                "fake store refused the write".into(),
            ));
        }
        *self.inner.lock().unwrap() = Some(secret.to_string());
        Ok(())
    }
    fn delete(&self) -> Result<(), StoreError> {
        self.check()?;
        *self.inner.lock().unwrap() = None;
        Ok(())
    }
    fn can_persist_refresh(&self) -> bool {
        self.check().is_ok()
    }
}

#[cfg(test)]
mod chunk_tests {
    use super::*;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct FakeRawBackend {
        entries: Mutex<BTreeMap<String, Vec<u8>>>,
    }

    impl FakeRawBackend {
        fn keys(&self) -> Vec<String> {
            self.entries.lock().unwrap().keys().cloned().collect()
        }
    }

    impl RawSecretBackend for FakeRawBackend {
        fn get_raw(&self, account: &str) -> Result<Option<Vec<u8>>, StoreError> {
            Ok(self.entries.lock().unwrap().get(account).cloned())
        }

        fn set_raw(&self, account: &str, bytes: &[u8]) -> Result<(), StoreError> {
            assert!(
                bytes.len() <= WINDOWS_MAX_CHUNK_BYTES,
                "single blob {} exceeds chunk cap {}",
                bytes.len(),
                WINDOWS_MAX_CHUNK_BYTES
            );
            self.entries
                .lock()
                .unwrap()
                .insert(account.to_string(), bytes.to_vec());
            Ok(())
        }

        fn delete_raw(&self, account: &str) -> Result<bool, StoreError> {
            Ok(self.entries.lock().unwrap().remove(account).is_some())
        }
    }

    #[test]
    fn small_and_boundary_tokens_use_single_entry() {
        let backend = FakeRawBackend::default();
        let account = "fi-token@https://idp.example/";

        set_chunked(&backend, account, "short-token").unwrap();
        assert_eq!(backend.keys(), vec![account.to_string()]);
        assert_eq!(
            get_chunked(&backend, account).unwrap().as_deref(),
            Some("short-token")
        );

        let exact = "a".repeat(WINDOWS_MAX_CHUNK_BYTES);
        set_chunked(&backend, account, &exact).unwrap();
        assert_eq!(backend.keys(), vec![account.to_string()]);
        assert_eq!(
            get_chunked(&backend, account).unwrap().as_deref(),
            Some(exact.as_str())
        );
    }

    #[test]
    fn large_tokens_chunk_round_trip_and_clean_up_on_overwrite_and_delete() {
        let backend = FakeRawBackend::default();
        let account = "fi-token@https://idp.example/";

        let long_4k = "x".repeat(4096) + "-tail";
        set_chunked(&backend, account, &long_4k).unwrap();
        assert_eq!(backend.keys().len(), 4); // primary manifest + 3 chunks
        assert_eq!(
            get_chunked(&backend, account).unwrap().as_deref(),
            Some(long_4k.as_str())
        );

        // Overwrite with a 2-chunk token: chunk #2 must be removed.
        let med_2500 = "y".repeat(2500);
        set_chunked(&backend, account, &med_2500).unwrap();
        assert_eq!(backend.keys().len(), 3); // primary manifest + 2 chunks
        assert_eq!(
            get_chunked(&backend, account).unwrap().as_deref(),
            Some(med_2500.as_str())
        );

        // Overwrite with a single-entry token: all chunks must be removed.
        set_chunked(&backend, account, "small-again").unwrap();
        assert_eq!(backend.keys(), vec![account.to_string()]);
        assert_eq!(
            get_chunked(&backend, account).unwrap().as_deref(),
            Some("small-again")
        );

        // Store large again, add an orphan chunk, and verify delete removes everything.
        set_chunked(&backend, account, &long_4k).unwrap();
        backend
            .set_raw(&chunk_account(account, 3), b"orphan")
            .unwrap();
        delete_chunked(&backend, account).unwrap();
        assert!(
            backend.keys().is_empty(),
            "leftover keys: {:?}",
            backend.keys()
        );
        assert_eq!(get_chunked(&backend, account).unwrap(), None);
    }

    #[test]
    fn secret_matching_manifest_prefix_round_trips_via_chunking() {
        let backend = FakeRawBackend::default();
        let account = "fi-token@https://idp.example/";
        let tricky = "fi-token:chunked:v1:99";

        set_chunked(&backend, account, tricky).unwrap();
        assert_eq!(backend.keys().len(), 2); // primary manifest + 1 chunk
        assert_eq!(
            get_chunked(&backend, account).unwrap().as_deref(),
            Some(tricky)
        );
    }

    #[test]
    fn missing_chunk_fails_closed() {
        let backend = FakeRawBackend::default();
        let account = "fi-token@https://idp.example/";
        let big = "z".repeat(WINDOWS_MAX_CHUNK_BYTES + 10);

        set_chunked(&backend, account, &big).unwrap();
        backend.delete_raw(&chunk_account(account, 1)).unwrap();
        assert!(matches!(
            get_chunked(&backend, account),
            Err(StoreError::Unavailable(_))
        ));
    }
}
