//! Offline checks of GitHub artifact attestation verification.
//!
//! Fixtures are recorded API responses shaped like
//! `GET /repos/fieldsintelligence/fi-auth/attestations/sha256:<digest>`.
//! No network.

use std::path::PathBuf;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/attest")
        .join(name)
}

fn sums() -> Vec<u8> {
    let bytes = std::fs::read(fixture("SHA256SUMS.txt")).unwrap();
    assert!(
        !bytes.contains(&b'\r'),
        "SHA256SUMS.txt fixture must stay LF so its digest matches the recorded attestation"
    );
    bytes
}

fn api(name: &str) -> Vec<u8> {
    std::fs::read(fixture(name)).unwrap()
}

#[test]
fn matching_sums_attestation_is_accepted() {
    fi_auth::attest::verify_sums_attestation(&sums(), &api("success.json"), "v0.5.1").unwrap();
}

#[test]
fn matching_attestation_returns_the_provenance_commit() {
    let commit =
        fi_auth::attest::verify_sums_attestation(&sums(), &api("success.json"), "v0.5.1").unwrap();
    assert_eq!(commit, "4b522d46a254f9ce1992d77b581ad7f41a00c016");
}

#[test]
fn attestation_without_a_git_commit_is_rejected() {
    let mut api: serde_json::Value = serde_json::from_slice(&api("success.json")).unwrap();
    let payload_b64 = api["attestations"][0]["bundle"]["dsseEnvelope"]["payload"]
        .as_str()
        .unwrap()
        .to_string();
    let payload = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        payload_b64,
    )
    .unwrap();
    let mut statement: serde_json::Value = serde_json::from_slice(&payload).unwrap();
    statement["predicate"]["buildDefinition"]["resolvedDependencies"][0]["digest"]
        .as_object_mut()
        .unwrap()
        .remove("gitCommit");
    let rewritten = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        serde_json::to_vec(&statement).unwrap(),
    );
    api["attestations"][0]["bundle"]["dsseEnvelope"]["payload"] = rewritten.into();
    let err = fi_auth::attest::verify_sums_attestation(
        &sums(),
        &serde_json::to_vec(&api).unwrap(),
        "v0.5.1",
    )
    .unwrap_err();
    assert!(!err.is_empty(), "{err}");
}

#[test]
fn missing_attestation_is_rejected() {
    let err = fi_auth::attest::verify_sums_attestation(&sums(), &api("missing.json"), "v0.5.1")
        .unwrap_err();
    assert!(
        err.contains("missing") || err.contains("attestation"),
        "{err}"
    );
}

#[test]
fn attestation_for_the_wrong_repository_is_rejected() {
    let err = fi_auth::attest::verify_sums_attestation(&sums(), &api("wrong-repo.json"), "v0.5.1")
        .unwrap_err();
    assert!(!err.is_empty(), "{err}");
}

#[test]
fn attestation_for_the_wrong_workflow_is_rejected() {
    let err =
        fi_auth::attest::verify_sums_attestation(&sums(), &api("wrong-workflow.json"), "v0.5.1")
            .unwrap_err();
    assert!(!err.is_empty(), "{err}");
}

#[test]
fn attestation_for_the_wrong_ref_is_rejected() {
    let err = fi_auth::attest::verify_sums_attestation(&sums(), &api("wrong-ref.json"), "v0.5.1")
        .unwrap_err();
    assert!(!err.is_empty(), "{err}");
}

#[test]
fn attestation_with_the_wrong_subject_digest_is_rejected() {
    let err =
        fi_auth::attest::verify_sums_attestation(&sums(), &api("wrong-subject.json"), "v0.5.1")
            .unwrap_err();
    assert!(!err.is_empty(), "{err}");
}

#[test]
fn attestation_api_error_asks_to_rerun_the_pinned_installer() {
    let err = fi_auth::attest::verify_sums_attestation(&sums(), &api("api-error.json"), "v0.5.1")
        .unwrap_err();
    assert_tag_pinned_installer_hint(&err, "v0.5.1");
}

#[test]
fn attestation_mismatch_asks_to_rerun_the_tag_pinned_installer() {
    let err = fi_auth::attest::verify_sums_attestation(&sums(), &api("missing.json"), "v0.5.1")
        .unwrap_err();
    assert_tag_pinned_installer_hint(&err, "v0.5.1");
}

fn assert_tag_pinned_installer_hint(err: &str, tag: &str) {
    let script = if cfg!(windows) {
        "install.ps1"
    } else {
        "install.sh"
    };
    let pinned =
        format!("https://raw.githubusercontent.com/fieldsintelligence/fi-auth/{tag}/{script}");
    assert!(err.contains(&pinned), "{err}");
    assert!(
        !err.contains("fieldsintelligence.com/install"),
        "attestation failure must not point at the tools-page installer: {err}"
    );
    assert!(!err.contains("/main/"), "{err}");
}

#[test]
fn unparseable_attestation_response_is_rejected() {
    let err = fi_auth::attest::verify_sums_attestation(&sums(), b"not-json", "v0.5.1").unwrap_err();
    assert!(!err.is_empty(), "{err}");
}
