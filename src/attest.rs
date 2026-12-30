//! GitHub artifact attestation checks for `--upgrade` release downloads.
//!
//! Verification fetches the Sigstore bundle for a file digest from the public
//! GitHub attestations API and checks it in process. The `gh` CLI is not
//! required. The bundle must be an SLSA provenance v1 statement signed by
//! this repository's `release.yml` workflow at the resolved tag.

use serde_json::Value;
use sha2::{Digest, Sha256};
use sigstore_trust_root::TrustedRoot;
use sigstore_types::Bundle;
use sigstore_verify::{verify, VerificationPolicy};
use url::Url;

const REPO: &str = "fieldsintelligence/fi-auth";
const WORKFLOW: &str = ".github/workflows/release.yml";
const ISSUER: &str = "https://token.actions.githubusercontent.com";
const PREDICATE: &str = "https://slsa.dev/provenance/v1";
const TRUSTED_ROOT: &str = include_str!("../sigstore/sigstore-trusted-root.json");
const MAX_ATTESTATION_BYTES: u64 = 2 * 1024 * 1024;

/// Verify `artifact` against a Sigstore bundle for `repo`, `workflow`, and `tag`.
pub fn verify_bundle(
    artifact: &[u8],
    bundle_json: &str,
    repo: &str,
    workflow: &str,
    tag: &str,
) -> Result<(), String> {
    let root = TrustedRoot::from_json(TRUSTED_ROOT)
        .map_err(|e| format!("cannot load the Sigstore trusted root: {e}"))?;
    let bundle = Bundle::from_json(bundle_json.trim())
        .map_err(|e| format!("release attestation bundle is invalid: {e}"))?;
    let identity = format!("https://github.com/{repo}/{workflow}@refs/tags/{tag}");
    let policy = VerificationPolicy::new(identity, ISSUER);
    verify(artifact, &bundle, &policy, &root)
        .map_err(|e| format!("release attestation is missing or mismatched: {e}"))?;
    check_statement(artifact, bundle_json, repo, workflow, tag)
}

fn check_statement(
    artifact: &[u8],
    bundle_json: &str,
    repo: &str,
    workflow: &str,
    tag: &str,
) -> Result<(), String> {
    let bundle: Value = serde_json::from_str(bundle_json.trim())
        .map_err(|e| format!("release attestation bundle is invalid: {e}"))?;
    let payload_b64 = bundle
        .pointer("/dsseEnvelope/payload")
        .and_then(Value::as_str)
        .ok_or_else(|| "release attestation is missing or mismatched".to_string())?;
    let payload = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, payload_b64)
        .map_err(|_| "release attestation is missing or mismatched".to_string())?;
    let statement: Value = serde_json::from_slice(&payload)
        .map_err(|_| "release attestation is missing or mismatched".to_string())?;
    if statement.get("predicateType").and_then(Value::as_str) != Some(PREDICATE) {
        return Err("release attestation is missing or mismatched".into());
    }
    let digest = hex_sha256(artifact);
    let subjects = statement
        .get("subject")
        .and_then(Value::as_array)
        .ok_or_else(|| "release attestation is missing or mismatched".to_string())?;
    let matched = subjects.iter().any(|subject| {
        subject
            .pointer("/digest/sha256")
            .and_then(Value::as_str)
            .is_some_and(|value| value.eq_ignore_ascii_case(&digest))
    });
    if !matched {
        return Err("release attestation is missing or mismatched".into());
    }
    let workflow_claim =
        statement.pointer("/predicate/buildDefinition/externalParameters/workflow");
    if let Some(claim) = workflow_claim {
        let claim_repo = claim
            .get("repository")
            .and_then(Value::as_str)
            .unwrap_or("");
        let claim_path = claim.get("path").and_then(Value::as_str).unwrap_or("");
        let claim_ref = claim.get("ref").and_then(Value::as_str).unwrap_or("");
        if claim_repo != format!("https://github.com/{repo}")
            || claim_path != workflow
            || claim_ref != format!("refs/tags/{tag}")
        {
            return Err("release attestation is missing or mismatched".into());
        }
    }
    Ok(())
}

/// Download `SHA256SUMS.txt` and the platform archive for `tag` and verify both.
pub fn verify_release_downloads(tag: &str, archive_name: &str) -> Result<(), String> {
    let sums_url = release_asset_url(tag, "SHA256SUMS.txt");
    let archive_url = release_asset_url(tag, archive_name);
    let sums = crate::upgrade::download_allowed(&sums_url, 256 * 1024)?;
    let archive = crate::upgrade::download_allowed(&archive_url, 32 * 1024 * 1024)?;
    verify_downloaded_file(&sums, tag)?;
    verify_downloaded_file(&archive, tag)?;
    if !checksum_lists_archive(&sums, archive_name, &archive) {
        return Err(format!("checksum mismatch for {archive_name}"));
    }
    Ok(())
}

fn verify_downloaded_file(bytes: &[u8], tag: &str) -> Result<(), String> {
    let digest = hex_sha256(bytes);
    let bundle = fetch_bundle(&digest)?;
    verify_bundle(bytes, &bundle, REPO, WORKFLOW, tag)
}

fn fetch_bundle(digest_hex: &str) -> Result<String, String> {
    let api = format!(
        "https://api.github.com/repos/{REPO}/attestations/sha256:{digest_hex}?predicate_type=provenance"
    );
    let body = download_attestation_url(&api)?;
    let parsed: Value = serde_json::from_slice(&body)
        .map_err(|_| "release attestation is missing or mismatched".to_string())?;
    let attestations = parsed
        .get("attestations")
        .and_then(Value::as_array)
        .ok_or_else(|| "release attestation is missing or mismatched".to_string())?;
    let first = attestations
        .first()
        .ok_or_else(|| "release attestation is missing or mismatched".to_string())?;
    if let Some(bundle) = first.get("bundle").filter(|value| !value.is_null()) {
        return serde_json::to_string(bundle)
            .map_err(|_| "release attestation is missing or mismatched".to_string());
    }
    let bundle_url = first
        .get("bundle_url")
        .and_then(Value::as_str)
        .ok_or_else(|| "release attestation is missing or mismatched".to_string())?;
    let blob = download_attestation_url(bundle_url)?;
    let json = decode_bundle_blob(&blob)?;
    String::from_utf8(json).map_err(|_| "release attestation is missing or mismatched".to_string())
}

fn decode_bundle_blob(blob: &[u8]) -> Result<Vec<u8>, String> {
    if blob.first() == Some(&b'{') {
        return Ok(blob.to_vec());
    }
    snap::raw::Decoder::new()
        .decompress_vec(blob)
        .map_err(|_| "release attestation is missing or mismatched".to_string())
}

fn download_attestation_url(url: &str) -> Result<Vec<u8>, String> {
    crate::upgrade::download_checked(url, MAX_ATTESTATION_BYTES, allowed_attestation_url)
}

fn allowed_attestation_url(url: &str) -> Result<(), String> {
    let parsed = Url::parse(url).map_err(|_| format!("not a URL: {url}"))?;
    if parsed.scheme() != "https" {
        return Err(format!("refusing non-https URL {url}"));
    }
    let host = parsed.host_str().unwrap_or("");
    let api_ok = host == "api.github.com"
        && parsed
            .path()
            .starts_with("/repos/fieldsintelligence/fi-auth/attestations/");
    let blob_ok = host == "tmaproduction.blob.core.windows.net"
        && parsed.path().starts_with("/attestations/");
    if api_ok || blob_ok {
        Ok(())
    } else {
        Err(format!("refusing attestation URL {url}"))
    }
}

fn release_asset_url(tag: &str, name: &str) -> String {
    format!("https://github.com/{REPO}/releases/download/{tag}/{name}")
}

fn checksum_lists_archive(sums: &[u8], archive_name: &str, archive: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(sums) else {
        return false;
    };
    let digest = hex_sha256(archive);
    text.lines().any(|line| {
        let mut parts = line.split_whitespace();
        let Some(hash) = parts.next() else {
            return false;
        };
        let Some(name) = parts.next() else {
            return false;
        };
        hash.eq_ignore_ascii_case(&digest) && name.trim_start_matches('*') == archive_name
    })
}

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Platform release archive for this build.
pub fn platform_archive_name(tag: &str) -> Result<String, String> {
    let target = platform_target()?;
    let ext = if cfg!(windows) { "zip" } else { "tar.gz" };
    Ok(format!("fi-auth-{tag}-{target}.{ext}"))
}

fn platform_target() -> Result<&'static str, String> {
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Ok("aarch64-apple-darwin")
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        Ok("x86_64-apple-darwin")
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Ok("x86_64-unknown-linux-musl")
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        Ok("aarch64-unknown-linux-musl")
    } else if cfg!(all(target_os = "linux", target_arch = "arm")) {
        Ok("armv7-unknown-linux-musleabihf")
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        Ok("x86_64-pc-windows-msvc")
    } else {
        Err("fi-auth --upgrade supports Linux, macOS, and Windows only".into())
    }
}
