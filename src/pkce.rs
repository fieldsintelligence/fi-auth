//! PKCE (RFC 7636) verifier and S256 challenge, plus the OAuth `state`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};

/// Number of random octets behind a verifier (RFC 7636 section 4.1
/// recommends 32, which encodes to 43 characters).
pub const VERIFIER_OCTETS: usize = 32;

fn random_b64(octets: usize) -> Result<String, String> {
    let mut buf = vec![0u8; octets];
    getrandom::fill(&mut buf).map_err(|e| format!("OS random source failed: {e}"))?;
    Ok(URL_SAFE_NO_PAD.encode(&buf))
}

/// Encodes random octets as a code verifier (base64url, no padding).
#[doc(hidden)]
pub fn verifier_from_bytes(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// A fresh code verifier from the OS random source.
pub fn generate_verifier() -> Result<String, String> {
    random_b64(VERIFIER_OCTETS)
}

/// `BASE64URL(SHA256(ASCII(verifier)))`, the S256 code challenge.
pub fn challenge_s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// True if `v` is 43 to 128 characters of `[A-Za-z0-9-._~]`.
pub fn is_valid_verifier(v: &str) -> bool {
    (43..=128).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// A fresh random `state` value for one login (32 octets, base64url).
pub fn generate_state() -> Result<String, String> {
    random_b64(32)
}

/// Compares two strings without an early exit on the first difference.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
