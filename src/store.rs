//! Where the refresh token lives: the OS keychain, behind a small trait so
//! tests can use an in-memory fake. The refresh token never goes to a file,
//! an env var, stdout, stderr or a log.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

/// Keychain service name for the refresh token.
pub const KEYCHAIN_SERVICE: &str = "com.fieldsintelligence.fi-auth";
/// Keychain account used only to probe whether a secret can be stored.
///
/// Distinct from [`keychain_account`]: it contains no `@`, so it cannot
/// equal `{client_id}@{issuer}`.
pub const PROBE_ACCOUNT: &str = "fi-auth-probe";
/// Non-token value written by the probe. Not a credential.
pub const PROBE_VALUE: &str = "fi-auth-probe";

#[derive(Debug, PartialEq, Eq)]
pub enum StoreError {
    /// No keychain, locked keychain, no Secret Service, or any other failure.
    Unavailable(String),
    /// This host has no reachable token-store backend at all.
    NoBackend,
}

impl StoreError {
    /// True when no token-store backend exists on this host.
    pub fn is_no_backend(&self) -> bool {
        matches!(self, Self::NoBackend)
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(why) => write!(f, "keychain unavailable: {why}"),
            Self::NoBackend => write!(f, "no token store backend is available"),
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

/// The OS keychain: macOS Keychain, Linux Secret Service with a kernel
/// keyring fallback, or Windows Credential Manager.
pub struct KeyringStore {
    #[cfg(target_os = "macos")]
    entry: keyring::Entry,
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    account: String,
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn unavailable(e: keyring::Error) -> StoreError {
    // keyring errors describe the platform failure, never the secret.
    StoreError::Unavailable(e.to_string())
}

impl KeyringStore {
    #[cfg(target_os = "macos")]
    pub fn new(issuer: &str, client_id: &str) -> Result<Self, StoreError> {
        let entry = keyring::Entry::new(KEYCHAIN_SERVICE, &keychain_account(issuer, client_id))
            .map_err(unavailable)?;
        Ok(Self { entry })
    }

    #[cfg(target_os = "linux")]
    pub fn new(issuer: &str, client_id: &str) -> Result<Self, StoreError> {
        Ok(Self {
            account: keychain_account(issuer, client_id),
        })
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
            "only macOS Keychain, Linux Secret Service or kernel keyring, and Windows Credential Manager are supported"
                .into(),
        ))
    }
}

#[cfg(target_os = "macos")]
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

#[cfg(target_os = "macos")]
fn probe_keyring() -> bool {
    let Ok(entry) = keyring::Entry::new(KEYCHAIN_SERVICE, PROBE_ACCOUNT) else {
        return false;
    };
    probe_entry(&entry)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn probe_entry(entry: &keyring::Entry) -> bool {
    let wrote = entry.set_password(PROBE_VALUE).is_ok();
    let matched = wrote && entry.get_password().ok().as_deref() == Some(PROBE_VALUE);
    let removed = match entry.delete_credential() {
        Ok(()) => true,
        Err(keyring::Error::NoEntry) => !wrote,
        Err(_) => false,
    };
    wrote && matched && removed
}

/// Whether a Linux token-store backend can be reached.
#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BackendPresence {
    /// The backend answered a read.
    Usable,
    /// The backend exists but refused access (locked collection, prompt, …).
    Locked,
    /// The backend is not present on this host.
    Absent,
}

/// One Linux secret backend: Secret Service or the kernel keyring.
#[cfg(any(target_os = "linux", test))]
pub(crate) trait LinuxSecretBackend {
    fn presence(&self, account: &str) -> BackendPresence;
    fn get(&self, account: &str) -> Result<Option<String>, StoreError>;
    fn set(&self, account: &str, secret: &str) -> Result<(), StoreError>;
    fn delete(&self, account: &str) -> Result<(), StoreError>;
    fn probe(&self) -> bool;
}

/// Secret Service is primary. The kernel keyring is used only when Secret
/// Service is absent. A locked Secret Service stays fail-closed.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn linux_get(
    secret_service: &dyn LinuxSecretBackend,
    kernel: &dyn LinuxSecretBackend,
    account: &str,
) -> Result<Option<String>, StoreError> {
    match secret_service.presence(account) {
        BackendPresence::Usable => match secret_service.get(account)? {
            Some(secret) => Ok(Some(secret)),
            None => match kernel.presence(account) {
                BackendPresence::Usable => kernel.get(account),
                BackendPresence::Locked | BackendPresence::Absent => Ok(None),
            },
        },
        BackendPresence::Locked => secret_service.get(account),
        BackendPresence::Absent => match kernel.presence(account) {
            BackendPresence::Usable => kernel.get(account),
            BackendPresence::Locked => kernel.get(account),
            BackendPresence::Absent => Err(StoreError::NoBackend),
        },
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn linux_set(
    secret_service: &dyn LinuxSecretBackend,
    kernel: &dyn LinuxSecretBackend,
    account: &str,
    secret: &str,
) -> Result<(), StoreError> {
    match secret_service.presence(account) {
        BackendPresence::Usable => {
            secret_service.set(account, secret)?;
            if kernel.presence(account) != BackendPresence::Absent {
                let _ = kernel.delete(account);
            }
            Ok(())
        }
        BackendPresence::Locked => secret_service.set(account, secret),
        BackendPresence::Absent => match kernel.presence(account) {
            BackendPresence::Absent => Err(StoreError::NoBackend),
            BackendPresence::Usable | BackendPresence::Locked => kernel.set(account, secret),
        },
    }
}

/// Deletes from every reachable backend so a stale refresh token cannot
/// remain in Secret Service or the kernel keyring.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn linux_delete(
    secret_service: &dyn LinuxSecretBackend,
    kernel: &dyn LinuxSecretBackend,
    account: &str,
) -> Result<(), StoreError> {
    let ss = secret_service.presence(account);
    let kr = kernel.presence(account);
    if ss == BackendPresence::Absent && kr == BackendPresence::Absent {
        return Err(StoreError::NoBackend);
    }
    let mut first_err = None;
    if ss != BackendPresence::Absent {
        if let Err(e) = secret_service.delete(account) {
            first_err = Some(e);
        }
    }
    if kr != BackendPresence::Absent {
        if let Err(e) = kernel.delete(account) {
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn linux_can_persist(
    secret_service: &dyn LinuxSecretBackend,
    kernel: &dyn LinuxSecretBackend,
) -> bool {
    if secret_service.probe() {
        return true;
    }
    secret_service.presence(PROBE_ACCOUNT) == BackendPresence::Absent && kernel.probe()
}

#[cfg(target_os = "linux")]
struct SecretServiceBackend;

#[cfg(target_os = "linux")]
struct KernelKeyringBackend;

/// Classify a Secret Service or kernel-keyring error.
///
/// `keyring` 3.6.3 maps Secret Service `NoResult`, `Locked`, and `Prompt`
/// onto `NoStorageAccess`. `NoResult` means there is no default collection,
/// so Secret Service is absent and the kernel keyring may be used. A locked
/// collection, a dismissed prompt, and any other `NoStorageAccess` stay
/// fail-closed.
#[cfg(any(
    target_os = "linux",
    all(test, any(target_os = "macos", target_os = "windows"))
))]
fn classify_keyring_error(err: &keyring::Error) -> BackendPresence {
    match err {
        keyring::Error::NoEntry => BackendPresence::Usable,
        keyring::Error::NoStorageAccess(inner) => {
            if secret_service_backend_absent(inner.as_ref()) {
                BackendPresence::Absent
            } else {
                BackendPresence::Locked
            }
        }
        _ => BackendPresence::Absent,
    }
}

/// True when Secret Service cannot store secrets because it has no default
/// collection, or because `org.freedesktop.secrets` is not provided.
#[cfg(any(
    target_os = "linux",
    all(test, any(target_os = "macos", target_os = "windows"))
))]
fn secret_service_backend_absent(err: &dyn std::error::Error) -> bool {
    let mut current = Some(err);
    while let Some(e) = current {
        if secret_service_absent_message(&e.to_string()) {
            return true;
        }
        current = std::error::Error::source(e);
    }
    false
}

#[cfg(any(
    target_os = "linux",
    all(test, any(target_os = "macos", target_os = "windows"))
))]
fn secret_service_absent_message(message: &str) -> bool {
    let msg = message.to_ascii_lowercase();
    // dbus-secret-service::Error::NoResult Display.
    if msg.contains("secret service: no result found") {
        return true;
    }
    // D-Bus name org.freedesktop.secrets is missing or not activatable.
    let names_secrets = msg.contains("org.freedesktop.secrets");
    let not_provided = msg.contains("serviceunknown")
        || msg.contains("was not provided")
        || msg.contains("not provided by any")
        || msg.contains("service not provided")
        || msg.contains("name is not activatable");
    names_secrets && not_provided
}

#[cfg(target_os = "linux")]
fn entry_get(entry: &keyring::Entry) -> Result<Option<String>, StoreError> {
    match entry.get_password() {
        Ok(s) => Ok(Some(s)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(unavailable(e)),
    }
}

#[cfg(target_os = "linux")]
fn entry_delete(entry: &keyring::Entry) -> Result<(), StoreError> {
    match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(unavailable(e)),
    }
}

#[cfg(target_os = "linux")]
fn secret_service_entry(account: &str) -> Result<keyring::Entry, StoreError> {
    keyring::Entry::new(KEYCHAIN_SERVICE, account).map_err(unavailable)
}

#[cfg(target_os = "linux")]
fn kernel_entry(account: &str) -> Result<keyring::Entry, StoreError> {
    let credential =
        keyring::keyutils::KeyutilsCredential::new_with_target(None, KEYCHAIN_SERVICE, account)
            .map_err(unavailable)?;
    Ok(keyring::Entry::new_with_credential(Box::new(credential)))
}

#[cfg(target_os = "linux")]
impl LinuxSecretBackend for SecretServiceBackend {
    fn presence(&self, account: &str) -> BackendPresence {
        let Ok(entry) = secret_service_entry(account) else {
            return BackendPresence::Absent;
        };
        match entry.get_password() {
            Ok(_) => BackendPresence::Usable,
            Err(e) => classify_keyring_error(&e),
        }
    }
    fn get(&self, account: &str) -> Result<Option<String>, StoreError> {
        entry_get(&secret_service_entry(account)?)
    }
    fn set(&self, account: &str, secret: &str) -> Result<(), StoreError> {
        secret_service_entry(account)?
            .set_password(secret)
            .map_err(unavailable)
    }
    fn delete(&self, account: &str) -> Result<(), StoreError> {
        entry_delete(&secret_service_entry(account)?)
    }
    fn probe(&self) -> bool {
        secret_service_entry(PROBE_ACCOUNT)
            .ok()
            .is_some_and(|entry| probe_entry(&entry))
    }
}

#[cfg(target_os = "linux")]
impl LinuxSecretBackend for KernelKeyringBackend {
    fn presence(&self, account: &str) -> BackendPresence {
        let Ok(entry) = kernel_entry(account) else {
            return BackendPresence::Absent;
        };
        match entry.get_password() {
            Ok(_) | Err(keyring::Error::NoEntry) => BackendPresence::Usable,
            Err(e) => classify_keyring_error(&e),
        }
    }
    fn get(&self, account: &str) -> Result<Option<String>, StoreError> {
        entry_get(&kernel_entry(account)?)
    }
    fn set(&self, account: &str, secret: &str) -> Result<(), StoreError> {
        kernel_entry(account)?
            .set_password(secret)
            .map_err(unavailable)
    }
    fn delete(&self, account: &str) -> Result<(), StoreError> {
        entry_delete(&kernel_entry(account)?)
    }
    fn probe(&self) -> bool {
        kernel_entry(PROBE_ACCOUNT)
            .ok()
            .is_some_and(|entry| probe_entry(&entry))
    }
}

/// True when this process can open the Linux kernel keyring.
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub fn linux_kernel_keyring_reachable() -> bool {
    KernelKeyringBackend.presence(PROBE_ACCOUNT) != BackendPresence::Absent
}

/// Kernel-keyring-only store used by persistence tests.
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub struct KernelKeyringStore {
    account: String,
}

#[cfg(target_os = "linux")]
impl KernelKeyringStore {
    pub fn new(issuer: &str, client_id: &str) -> Result<Self, StoreError> {
        if !linux_kernel_keyring_reachable() {
            return Err(StoreError::Unavailable(
                "Linux kernel keyring is not reachable".into(),
            ));
        }
        Ok(Self {
            account: keychain_account(issuer, client_id),
        })
    }
}

#[cfg(target_os = "linux")]
impl SecretStore for KernelKeyringStore {
    fn get(&self) -> Result<Option<String>, StoreError> {
        KernelKeyringBackend.get(&self.account)
    }
    fn set(&self, secret: &str) -> Result<(), StoreError> {
        KernelKeyringBackend.set(&self.account, secret)
    }
    fn delete(&self) -> Result<(), StoreError> {
        KernelKeyringBackend.delete(&self.account)
    }
    fn can_persist_refresh(&self) -> bool {
        KernelKeyringBackend.probe()
    }
}

#[cfg(target_os = "linux")]
impl SecretStore for KeyringStore {
    fn get(&self) -> Result<Option<String>, StoreError> {
        linux_get(&SecretServiceBackend, &KernelKeyringBackend, &self.account)
    }
    fn set(&self, secret: &str) -> Result<(), StoreError> {
        linux_set(
            &SecretServiceBackend,
            &KernelKeyringBackend,
            &self.account,
            secret,
        )
    }
    fn delete(&self) -> Result<(), StoreError> {
        linux_delete(&SecretServiceBackend, &KernelKeyringBackend, &self.account)
    }
    fn can_persist_refresh(&self) -> bool {
        linux_can_persist(&SecretServiceBackend, &KernelKeyringBackend)
    }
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
const CHUNK_MANIFEST_PREFIX: &[u8] = b"fi-auth:chunked:v1:";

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
    let manifest = format!("fi-auth:chunked:v1:{}", chunks.len());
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
    /// No token-store backend exists on this host.
    pub no_backend: AtomicBool,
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
        if self.no_backend.load(Ordering::SeqCst) {
            return Err(StoreError::NoBackend);
        }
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
        let account = "fi-auth@https://idp.example/";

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
        let account = "fi-auth@https://idp.example/";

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
        let account = "fi-auth@https://idp.example/";
        let tricky = "fi-auth:chunked:v1:99";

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
        let account = "fi-auth@https://idp.example/";
        let big = "z".repeat(WINDOWS_MAX_CHUNK_BYTES + 10);

        set_chunked(&backend, account, &big).unwrap();
        backend.delete_raw(&chunk_account(account, 1)).unwrap();
        assert!(matches!(
            get_chunked(&backend, account),
            Err(StoreError::Unavailable(_))
        ));
    }
}

#[cfg(test)]
mod linux_backend_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct FakeBackend {
        presence: BackendPresence,
        value: Mutex<Option<String>>,
        probe_ok: bool,
        fail_delete: AtomicBool,
        sets: AtomicUsize,
        deletes: AtomicUsize,
    }

    impl FakeBackend {
        fn new(presence: BackendPresence, value: Option<&str>, probe_ok: bool) -> Self {
            Self {
                presence,
                value: Mutex::new(value.map(str::to_string)),
                probe_ok,
                fail_delete: AtomicBool::new(false),
                sets: AtomicUsize::new(0),
                deletes: AtomicUsize::new(0),
            }
        }

        fn peek(&self) -> Option<String> {
            self.value.lock().unwrap().clone()
        }
    }

    impl LinuxSecretBackend for FakeBackend {
        fn presence(&self, _account: &str) -> BackendPresence {
            self.presence
        }
        fn get(&self, _account: &str) -> Result<Option<String>, StoreError> {
            match self.presence {
                BackendPresence::Absent => Err(StoreError::Unavailable("backend absent".into())),
                BackendPresence::Locked => Err(StoreError::Unavailable("backend locked".into())),
                BackendPresence::Usable => Ok(self.peek()),
            }
        }
        fn set(&self, _account: &str, secret: &str) -> Result<(), StoreError> {
            match self.presence {
                BackendPresence::Usable => {
                    self.sets.fetch_add(1, Ordering::SeqCst);
                    *self.value.lock().unwrap() = Some(secret.to_string());
                    Ok(())
                }
                BackendPresence::Locked => Err(StoreError::Unavailable("backend locked".into())),
                BackendPresence::Absent => Err(StoreError::Unavailable("backend absent".into())),
            }
        }
        fn delete(&self, _account: &str) -> Result<(), StoreError> {
            self.deletes.fetch_add(1, Ordering::SeqCst);
            if self.fail_delete.load(Ordering::SeqCst) {
                return Err(StoreError::Unavailable("delete failed".into()));
            }
            match self.presence {
                BackendPresence::Absent => Err(StoreError::Unavailable("backend absent".into())),
                BackendPresence::Locked => Err(StoreError::Unavailable("backend locked".into())),
                BackendPresence::Usable => {
                    *self.value.lock().unwrap() = None;
                    Ok(())
                }
            }
        }
        fn probe(&self) -> bool {
            self.probe_ok && self.presence == BackendPresence::Usable
        }
    }

    const ACCOUNT: &str = "fi-auth@https://idp.example/";

    #[test]
    fn secret_service_is_primary_when_usable() {
        let ss = FakeBackend::new(BackendPresence::Usable, None, true);
        let kernel = FakeBackend::new(BackendPresence::Usable, None, true);
        linux_set(&ss, &kernel, ACCOUNT, "ss-token").unwrap();
        assert_eq!(ss.peek().as_deref(), Some("ss-token"));
        assert_eq!(kernel.peek(), None);
        assert_eq!(ss.sets.load(Ordering::SeqCst), 1);
        assert_eq!(kernel.sets.load(Ordering::SeqCst), 0);
        assert_eq!(
            linux_get(&ss, &kernel, ACCOUNT).unwrap().as_deref(),
            Some("ss-token")
        );
        assert!(linux_can_persist(&ss, &kernel));
    }

    #[test]
    fn kernel_keyring_is_used_when_secret_service_is_absent() {
        let ss = FakeBackend::new(BackendPresence::Absent, None, false);
        let kernel = FakeBackend::new(BackendPresence::Usable, None, true);
        linux_set(&ss, &kernel, ACCOUNT, "kernel-token").unwrap();
        assert_eq!(ss.peek(), None);
        assert_eq!(kernel.peek().as_deref(), Some("kernel-token"));
        assert_eq!(
            linux_get(&ss, &kernel, ACCOUNT).unwrap().as_deref(),
            Some("kernel-token")
        );
        assert!(linux_can_persist(&ss, &kernel));
    }

    #[test]
    fn no_backend_when_neither_store_is_reachable() {
        let ss = FakeBackend::new(BackendPresence::Absent, None, false);
        let kernel = FakeBackend::new(BackendPresence::Absent, None, false);
        assert_eq!(linux_get(&ss, &kernel, ACCOUNT), Err(StoreError::NoBackend));
        assert_eq!(
            linux_set(&ss, &kernel, ACCOUNT, "unused"),
            Err(StoreError::NoBackend)
        );
        assert_eq!(
            linux_delete(&ss, &kernel, ACCOUNT),
            Err(StoreError::NoBackend)
        );
        assert!(!linux_can_persist(&ss, &kernel));
    }

    #[test]
    fn locked_secret_service_does_not_fall_back_to_kernel() {
        let ss = FakeBackend::new(BackendPresence::Locked, Some("locked-token"), false);
        let kernel = FakeBackend::new(BackendPresence::Usable, None, true);
        assert!(linux_set(&ss, &kernel, ACCOUNT, "new-token").is_err());
        assert_eq!(kernel.peek(), None);
        assert!(linux_get(&ss, &kernel, ACCOUNT).is_err());
        assert!(!linux_can_persist(&ss, &kernel));
    }

    #[test]
    fn get_reads_kernel_when_secret_service_has_no_entry() {
        let ss = FakeBackend::new(BackendPresence::Usable, None, true);
        let kernel = FakeBackend::new(BackendPresence::Usable, Some("kernel-token"), true);
        assert_eq!(
            linux_get(&ss, &kernel, ACCOUNT).unwrap().as_deref(),
            Some("kernel-token")
        );
    }

    #[test]
    fn get_prefers_secret_service_over_kernel() {
        let ss = FakeBackend::new(BackendPresence::Usable, Some("ss-token"), true);
        let kernel = FakeBackend::new(BackendPresence::Usable, Some("kernel-token"), true);
        assert_eq!(
            linux_get(&ss, &kernel, ACCOUNT).unwrap().as_deref(),
            Some("ss-token")
        );
    }

    #[test]
    fn set_on_secret_service_clears_a_stale_kernel_copy() {
        let ss = FakeBackend::new(BackendPresence::Usable, None, true);
        let kernel = FakeBackend::new(BackendPresence::Usable, Some("stale-kernel"), true);
        linux_set(&ss, &kernel, ACCOUNT, "ss-token").unwrap();
        assert_eq!(ss.peek().as_deref(), Some("ss-token"));
        assert_eq!(kernel.peek(), None);
        assert_eq!(kernel.deletes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn delete_cleans_both_reachable_backends() {
        let ss = FakeBackend::new(BackendPresence::Usable, Some("ss-token"), true);
        let kernel = FakeBackend::new(BackendPresence::Usable, Some("kernel-token"), true);
        linux_delete(&ss, &kernel, ACCOUNT).unwrap();
        assert_eq!(ss.peek(), None);
        assert_eq!(kernel.peek(), None);
        assert_eq!(ss.deletes.load(Ordering::SeqCst), 1);
        assert_eq!(kernel.deletes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn delete_still_clears_kernel_when_secret_service_delete_fails() {
        let ss = FakeBackend::new(BackendPresence::Usable, Some("ss-token"), true);
        ss.fail_delete.store(true, Ordering::SeqCst);
        let kernel = FakeBackend::new(BackendPresence::Usable, Some("kernel-token"), true);
        let err = linux_delete(&ss, &kernel, ACCOUNT).unwrap_err();
        assert!(matches!(err, StoreError::Unavailable(_)));
        assert_eq!(kernel.peek(), None);
        assert_eq!(kernel.deletes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn delete_cleans_kernel_when_secret_service_is_absent() {
        let ss = FakeBackend::new(BackendPresence::Absent, Some("ss-token"), false);
        let kernel = FakeBackend::new(BackendPresence::Usable, Some("kernel-token"), true);
        linux_delete(&ss, &kernel, ACCOUNT).unwrap();
        assert_eq!(ss.peek().as_deref(), Some("ss-token"));
        assert_eq!(kernel.peek(), None);
        assert_eq!(ss.deletes.load(Ordering::SeqCst), 0);
        assert_eq!(kernel.deletes.load(Ordering::SeqCst), 1);
    }

    /// Platform error whose Display matches a Secret Service or D-Bus message.
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[derive(Debug)]
    struct KeyringMessage(&'static str);

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    impl fmt::Display for KeyringMessage {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.0)
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    impl std::error::Error for KeyringMessage {}

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    fn no_storage_access(message: &'static str) -> keyring::Error {
        keyring::Error::NoStorageAccess(Box::new(KeyringMessage(message)))
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    fn backend_from_keyring_error(err: &keyring::Error, probe_ok: bool) -> FakeBackend {
        let presence = classify_keyring_error(err);
        FakeBackend::new(
            presence,
            None,
            probe_ok && presence == BackendPresence::Usable,
        )
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    struct PairStore<'a> {
        secret_service: &'a FakeBackend,
        kernel: &'a FakeBackend,
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    impl SecretStore for PairStore<'_> {
        fn get(&self) -> Result<Option<String>, StoreError> {
            linux_get(self.secret_service, self.kernel, ACCOUNT)
        }
        fn set(&self, secret: &str) -> Result<(), StoreError> {
            linux_set(self.secret_service, self.kernel, ACCOUNT, secret)
        }
        fn delete(&self) -> Result<(), StoreError> {
            linux_delete(self.secret_service, self.kernel, ACCOUNT)
        }
        fn can_persist_refresh(&self) -> bool {
            linux_can_persist(self.secret_service, self.kernel)
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    struct SilentOpener;

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    impl crate::login::BrowserOpener for SilentOpener {
        fn open(&self, _url: &str) -> Result<(), String> {
            Ok(())
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    struct UnusedResolver;

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    impl crate::preflight::Resolver for UnusedResolver {
        fn resolve(&self, _host: &str) -> Result<Vec<std::net::IpAddr>, String> {
            Err("resolver unused in local-only logout".into())
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    struct UnusedConnector;

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    impl crate::preflight::Connector for UnusedConnector {
        fn connect(&self, _addr: std::net::SocketAddr, _timeout: std::time::Duration) -> bool {
            false
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    fn local_only_logout(store: &dyn SecretStore) -> (bool, String) {
        let config = crate::config::OidcConfig {
            issuer: "https://idp.example/application/o/fi-auth/".into(),
            client_id: "fi-auth".into(),
            scope: "openid".into(),
            password_change_url: None,
            mfa_register_url: None,
        };
        let mut err = Vec::new();
        let ok = crate::logout::logout_command(
            &config,
            None,
            store,
            true,
            &SilentOpener,
            &UnusedResolver,
            &UnusedConnector,
            &mut err,
        );
        (ok, String::from_utf8(err).unwrap())
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn no_result_classifies_as_absent_and_falls_back_to_kernel() {
        let err = no_storage_access("Secret Service: no result found");
        assert_eq!(classify_keyring_error(&err), BackendPresence::Absent);

        let ss = backend_from_keyring_error(&err, false);
        let kernel = FakeBackend::new(BackendPresence::Usable, None, true);
        assert!(linux_can_persist(&ss, &kernel));
        linux_set(&ss, &kernel, ACCOUNT, "kernel-token").unwrap();
        assert_eq!(ss.peek(), None);
        assert_eq!(kernel.peek().as_deref(), Some("kernel-token"));
        assert_eq!(
            linux_get(&ss, &kernel, ACCOUNT).unwrap().as_deref(),
            Some("kernel-token")
        );
        linux_delete(&ss, &kernel, ACCOUNT).unwrap();
        assert_eq!(kernel.peek(), None);
        assert_eq!(ss.sets.load(Ordering::SeqCst), 0);
        assert_eq!(kernel.sets.load(Ordering::SeqCst), 1);
        assert_eq!(kernel.deletes.load(Ordering::SeqCst), 1);

        let ss = backend_from_keyring_error(&err, false);
        let kernel = FakeBackend::new(BackendPresence::Usable, Some("kernel-token"), true);
        let store = PairStore {
            secret_service: &ss,
            kernel: &kernel,
        };
        let (ok, stderr) = local_only_logout(&store);
        assert!(ok, "{stderr}");
        assert!(stderr.contains("fi-auth: logged out"), "{stderr}");
        assert!(!stderr.contains("logout incomplete"), "{stderr}");
        assert_eq!(kernel.peek(), None);
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn secrets_service_unknown_under_no_storage_access_is_absent() {
        let err = no_storage_access(
            "DBus error: org.freedesktop.DBus.Error.ServiceUnknown: The name org.freedesktop.secrets was not provided by any .service files",
        );
        assert_eq!(classify_keyring_error(&err), BackendPresence::Absent);
        let ss = backend_from_keyring_error(&err, false);
        let kernel = FakeBackend::new(BackendPresence::Usable, None, true);
        assert!(linux_can_persist(&ss, &kernel));
        linux_set(&ss, &kernel, ACCOUNT, "kernel-token").unwrap();
        assert_eq!(kernel.peek().as_deref(), Some("kernel-token"));
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    fn assert_locked_no_storage_stays_fail_closed(message: &'static str) {
        let err = no_storage_access(message);
        assert_eq!(classify_keyring_error(&err), BackendPresence::Locked);

        let ss = backend_from_keyring_error(&err, false);
        let kernel = FakeBackend::new(BackendPresence::Usable, None, true);
        assert!(!linux_can_persist(&ss, &kernel));
        assert!(linux_set(&ss, &kernel, ACCOUNT, "new-token").is_err());
        assert_eq!(kernel.peek(), None);
        assert_eq!(kernel.sets.load(Ordering::SeqCst), 0);
        assert!(linux_get(&ss, &kernel, ACCOUNT).is_err());
        assert!(linux_delete(&ss, &kernel, ACCOUNT).is_err());
        assert_eq!(kernel.deletes.load(Ordering::SeqCst), 1);

        let store = PairStore {
            secret_service: &ss,
            kernel: &kernel,
        };
        let (ok, stderr) = local_only_logout(&store);
        assert!(!ok, "{stderr}");
        assert!(stderr.contains("logout incomplete"), "{stderr}");
        assert!(stderr.contains("keychain"), "{stderr}");
        assert!(!stderr.contains("logged out"), "{stderr}");
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn locked_no_storage_access_stays_fail_closed() {
        assert_locked_no_storage_stays_fail_closed("Secret Service: object locked");
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn prompt_no_storage_access_stays_fail_closed() {
        assert_locked_no_storage_stays_fail_closed("Secret Service: unlock prompt was dismissed");
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn unknown_no_storage_access_stays_fail_closed() {
        assert_locked_no_storage_stays_fail_closed("platform refused access");
    }
}
