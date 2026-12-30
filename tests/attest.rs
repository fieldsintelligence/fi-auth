//! Offline checks of GitHub artifact attestation verification.
//!
//! The fixture is a public ripgrep release archive and its Sigstore bundle.
//! fi-auth verification pins this repository's release workflow; the fixture
//! proves the same verifier accepts a matching workflow identity and rejects
//! a different tag.

use std::path::PathBuf;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/attest")
        .join(name)
}

#[test]
fn matching_workflow_identity_verifies_the_fixture_archive() {
    let artifact = std::fs::read(fixture("ripgrep-16.0.0-aarch64-apple-darwin.tar.gz")).unwrap();
    let bundle = std::fs::read_to_string(fixture("ripgrep.bundle.json")).unwrap();
    fi_auth::attest::verify_bundle(
        &artifact,
        &bundle,
        "BurntSushi/ripgrep",
        ".github/workflows/release.yml",
        "16.0.0",
    )
    .unwrap();
}

#[test]
fn attestation_for_a_different_tag_is_rejected() {
    let artifact = std::fs::read(fixture("ripgrep-16.0.0-aarch64-apple-darwin.tar.gz")).unwrap();
    let bundle = std::fs::read_to_string(fixture("ripgrep.bundle.json")).unwrap();
    let err = fi_auth::attest::verify_bundle(
        &artifact,
        &bundle,
        "BurntSushi/ripgrep",
        ".github/workflows/release.yml",
        "0.0.0",
    )
    .unwrap_err();
    assert!(!err.is_empty(), "{err}");
}

#[test]
fn tampered_archive_bytes_are_rejected() {
    let mut artifact =
        std::fs::read(fixture("ripgrep-16.0.0-aarch64-apple-darwin.tar.gz")).unwrap();
    artifact[0] ^= 0xff;
    let bundle = std::fs::read_to_string(fixture("ripgrep.bundle.json")).unwrap();
    let err = fi_auth::attest::verify_bundle(
        &artifact,
        &bundle,
        "BurntSushi/ripgrep",
        ".github/workflows/release.yml",
        "16.0.0",
    )
    .unwrap_err();
    assert!(!err.is_empty(), "{err}");
}
