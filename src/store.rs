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

/// The OS keychain: macOS Keychain or the Linux Secret Service.
pub struct KeyringStore {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    entry: keyring::Entry,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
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

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    pub fn new(_issuer: &str, _client_id: &str) -> Result<Self, StoreError> {
        Err(StoreError::Unavailable(
            "only macOS Keychain and Linux Secret Service are supported".into(),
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

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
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
