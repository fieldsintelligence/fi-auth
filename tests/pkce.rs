use fi_token::pkce::*;

// RFC 7636 Appendix B.
const RFC_OCTETS: [u8; 32] = [
    116, 24, 223, 180, 151, 153, 224, 37, 79, 250, 96, 125, 216, 173, 187, 186, 22, 212, 37, 77,
    105, 214, 191, 240, 91, 88, 5, 88, 83, 132, 141, 121,
];
const RFC_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const RFC_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

#[test]
fn verifier_encoding_matches_rfc7636_appendix_b() {
    assert_eq!(verifier_from_bytes(&RFC_OCTETS), RFC_VERIFIER);
}

#[test]
fn s256_challenge_matches_rfc7636_appendix_b() {
    assert_eq!(challenge_s256(RFC_VERIFIER), RFC_CHALLENGE);
}

#[test]
fn generated_verifier_has_rfc_length_and_charset() {
    for _ in 0..50 {
        let v = generate_verifier().unwrap();
        assert_eq!(v.len(), 43, "32 octets encode to 43 chars");
        assert!(is_valid_verifier(&v));
        assert!(v
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-._~".contains(c)));
    }
}

#[test]
fn generated_verifiers_differ() {
    assert_ne!(generate_verifier().unwrap(), generate_verifier().unwrap());
}

#[test]
fn verifier_validation_rejects_bad_length_and_charset() {
    assert!(!is_valid_verifier(&"a".repeat(42)));
    assert!(is_valid_verifier(&"a".repeat(43)));
    assert!(is_valid_verifier(&"a".repeat(128)));
    assert!(!is_valid_verifier(&"a".repeat(129)));
    assert!(!is_valid_verifier(&format!("{}+", "a".repeat(43))));
    assert!(!is_valid_verifier(&format!("{}/", "a".repeat(43))));
    assert!(!is_valid_verifier(&format!("{}=", "a".repeat(43))));
}

#[test]
fn state_is_random_and_url_safe() {
    let a = generate_state().unwrap();
    let b = generate_state().unwrap();
    assert_ne!(a, b);
    assert!(a.len() >= 22);
    assert!(a
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
}

#[test]
fn constant_time_eq_works() {
    assert!(constant_time_eq("abc", "abc"));
    assert!(!constant_time_eq("abc", "abd"));
    assert!(!constant_time_eq("abc", "abcd"));
    assert!(!constant_time_eq("", "a"));
}
