//! `fi-auth`: Fields Intelligence OIDC login and short-lived access-token
//! printing for Goose and the grok CLI.
//!
//! - `--token` (what Goose runs) prints the cached access token if it is
//!   present, well formed, private and unexpired; otherwise it tries one
//!   refresh with the refresh token from the OS keychain. Any failure prints
//!   nothing on stdout and exits non-zero (fail closed).
//! - `--login` (run by a person) does an OIDC authorization-code flow with
//!   PKCE S256 as a public client (no client secret). It opens the browser
//!   to a loopback `/start` link and prints that link only if the browser
//!   cannot be opened. The access token, its expiry, and the ID token (when
//!   the issuer sends one) go to a 0600 file; the refresh token only to the
//!   keychain, and only when that keychain can
//!   keep it (Secret Service, the Linux kernel keyring, macOS Keychain, or
//!   Windows Credential Manager). Otherwise `offline_access` is not requested. A refresh token
//!   that arrives anyway is dropped, the cache is not written, and login
//!   fails with [`messages::REFRESH_TOKEN_MAY_BE_LIVE`]. `--login --fresh`
//!   first probes the browser session with `prompt=none`, then finishes
//!   sign-in in the same tab.
//! - `--logout` revokes the refresh token at the issuer (RFC 7009), opens the
//!   provider's end-session URL in the browser, then deletes the local cache
//!   and the keychain entry. `--local-only` deletes only the local state.
//!   The cache file holds the access token, its expiry, and the ID token
//!   when the issuer sent one. The refresh token stays in the keychain.
//! - `--password` probes the browser session with `prompt=none`, signs in
//!   when the browser is logged out, then opens the identity provider's
//!   self-service password-change page. The CLI never prompts for, reads, or
//!   stores a password, and it never exchanges the probe or login code.
//!   After the change, run `--login --fresh` if the provider revoked the
//!   current session.
//! - `--mfa-register` uses the same login-first probe, then opens the
//!   identity provider's WebAuthn enrollment page so a YubiKey can be
//!   registered. The CLI never talks to the key. After enrollment, run
//!   `--login --fresh` to verify 2FA.
//! - Internal preflight checks that a host resolves to a public address, a
//!   `198.18.0.0/15` fake-IP DNS address, or a reachable Fields mesh address
//!   before `--login`, a `--token` refresh, or `--logout` uses it. A fresh
//!   `--token` cache hit does not resolve a host: Goose calls it on the hot
//!   path, and that path is a local file read. `--install goose` and
//!   `--install grok` do not resolve or check a host.
//! - `--install goose` writes the Fields Intelligence custom provider file
//!   into Goose's config directory, with `auth.command` set to this
//!   binary's absolute path.
//! - `--install grok` merges the Fields Intelligence models and auth
//!   provider into `~/.grok/config.toml` without clobbering the user's
//!   other grok-build settings.
//! - `--upgrade` updates this binary in place by running the official
//!   installer from the resolved release tag. It verifies the GitHub
//!   attestation for `SHA256SUMS.txt`, downloads the platform archive
//!   once, skips the reinstall when already on the latest release,
//!   refuses a downgrade unless `--allow-downgrade` is set, refuses cargo
//!   installs, and does not touch provider files or tokens.
//!   `--upgrade --force` reinstalls when the latest release is the same
//!   version or newer.

pub mod account;
pub mod attest;
pub mod cache;
pub mod callback;
pub mod config;
pub mod goose;
pub mod grok_build;
pub(crate) mod install;
pub mod login;
pub mod logout;
pub mod messages;
pub mod oidc;
pub mod pkce;
pub mod preflight;
pub mod print;
pub mod store;
pub mod upgrade;

/// Seconds a token must still have left before `--token` hands it out.
///
/// The provider JSON sets Goose's `refresh_interval` to the same value, so
/// a token Goose has cached is never past its expiry when it is sent.
pub const EXPIRY_MARGIN_SECS: u64 = 60;

/// Seconds since the Unix epoch.
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
