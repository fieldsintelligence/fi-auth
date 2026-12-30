//! GitHub artifact attestation checks for `--upgrade` release downloads.
//!
//! Trust is GitHub over TLS. Verification asks
//! `GET /repos/fieldsintelligence/fi-auth/attestations/sha256:<digest>`
//! whether `SHA256SUMS.txt` has an attestation whose SLSA provenance names
//! this repository, `.github/workflows/release.yml`, and `refs/tags/<tag>`,
//! and whose subject digest is the downloaded checksum file. The `gh` CLI
//! is not required. A missing attestation, a field mismatch, an API error,
//! or an unparseable response fails closed.

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use url::Url;

const REPO: &str = "fieldsintelligence/fi-auth";
const REPO_URL: &str = "https://github.com/fieldsintelligence/fi-auth";
const WORKFLOW: &str = ".github/workflows/release.yml";
const PREDICATE: &str = "https://slsa.dev/provenance/v1";
const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

/// Local copies of the attested checksum file and the platform archive.
pub struct ReleaseFiles {
    pub archive: PathBuf,
    pub sums: PathBuf,
    /// Commit SHA from the verified SLSA provenance.
    pub commit: String,
}

/// Verify a GitHub attestations API response for `sums` and release `tag`.
///
/// On success, returns the git commit SHA named by the SLSA provenance.
pub fn verify_sums_attestation(sums: &[u8], api_json: &[u8], tag: &str) -> Result<String, String> {
    let parsed: Value = serde_json::from_slice(api_json).map_err(|_| api_error_message(tag))?;
    let Some(attestations) = parsed.get("attestations").and_then(Value::as_array) else {
        return Err(api_error_message(tag));
    };
    if attestations.is_empty() {
        return Err(mismatch_message(tag));
    }
    let digest = hex_sha256(sums);
    let mut last_err = mismatch_message(tag);
    for attestation in attestations {
        match check_attestation(attestation, &digest, tag) {
            Ok(commit) => return Ok(commit),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

fn check_attestation(attestation: &Value, digest: &str, tag: &str) -> Result<String, String> {
    let bundle = attestation
        .get("bundle")
        .filter(|value| !value.is_null())
        .ok_or_else(|| mismatch_message(tag))?;
    let payload_type = bundle
        .pointer("/dsseEnvelope/payloadType")
        .and_then(Value::as_str)
        .unwrap_or("");
    if payload_type != PAYLOAD_TYPE {
        return Err(mismatch_message(tag));
    }
    let payload_b64 = bundle
        .pointer("/dsseEnvelope/payload")
        .and_then(Value::as_str)
        .ok_or_else(|| mismatch_message(tag))?;
    let payload = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, payload_b64)
        .map_err(|_| mismatch_message(tag))?;
    let statement: Value =
        serde_json::from_slice(&payload).map_err(|_| mismatch_message(tag))?;
    if statement.get("predicateType").and_then(Value::as_str) != Some(PREDICATE) {
        return Err(mismatch_message(tag));
    }
    let subjects = statement
        .get("subject")
        .and_then(Value::as_array)
        .ok_or_else(|| mismatch_message(tag))?;
    let matched = subjects.iter().any(|subject| {
        subject
            .pointer("/digest/sha256")
            .and_then(Value::as_str)
            .is_some_and(|value| value.eq_ignore_ascii_case(digest))
    });
    if !matched {
        return Err(mismatch_message(tag));
    }
    let want_ref = format!("refs/tags/{tag}");
    let workflow = statement
        .pointer("/predicate/buildDefinition/externalParameters/workflow")
        .ok_or_else(|| mismatch_message(tag))?;
    let claim_repo = workflow
        .get("repository")
        .and_then(Value::as_str)
        .unwrap_or("");
    let claim_path = workflow.get("path").and_then(Value::as_str).unwrap_or("");
    let claim_ref = workflow.get("ref").and_then(Value::as_str).unwrap_or("");
    if !repository_matches(claim_repo) || claim_path != WORKFLOW || claim_ref != want_ref {
        return Err(mismatch_message(tag));
    }
    if let Some(builder) = statement
        .pointer("/predicate/runDetails/builder/id")
        .and_then(Value::as_str)
    {
        let want = format!("{REPO_URL}/{WORKFLOW}@{want_ref}");
        if builder != want {
            return Err(mismatch_message(tag));
        }
    }
    let deps = statement
        .pointer("/predicate/buildDefinition/resolvedDependencies")
        .and_then(Value::as_array)
        .ok_or_else(|| mismatch_message(tag))?;
    let want = format!("git+{REPO_URL}@{want_ref}");
    let commit = deps.iter().find_map(|dep| {
        let uri = dep.get("uri").and_then(Value::as_str)?;
        if uri != want {
            return None;
        }
        dep.pointer("/digest/gitCommit")
            .and_then(Value::as_str)
            .map(str::to_string)
    });
    let Some(commit) = commit else {
        return Err(mismatch_message(tag));
    };
    if !valid_git_commit(&commit) {
        return Err(mismatch_message(tag));
    }
    Ok(commit.to_ascii_lowercase())
}

fn valid_git_commit(commit: &str) -> bool {
    commit.len() == 40 && commit.chars().all(|c| c.is_ascii_hexdigit())
}

fn repository_matches(claim: &str) -> bool {
    claim == REPO_URL || claim == REPO
}

/// Download `SHA256SUMS.txt` and the platform archive, attest the checksum
/// file, check the archive digest, and write both files into `dest_dir`.
pub fn verify_release_downloads(
    tag: &str,
    archive_name: &str,
    dest_dir: &Path,
) -> Result<ReleaseFiles, String> {
    let sums_url = release_asset_url(tag, "SHA256SUMS.txt");
    let archive_url = release_asset_url(tag, archive_name);
    let sums = crate::upgrade::download_allowed(&sums_url, crate::upgrade::MAX_SUMS_BYTES)?;
    let digest = hex_sha256(&sums);
    let api = format!("https://api.github.com/repos/{REPO}/attestations/sha256:{digest}");
    let body = fetch_attestation(&api, tag)?;
    let commit = verify_sums_attestation(&sums, &body, tag)?;
    let archive =
        crate::upgrade::download_allowed(&archive_url, crate::upgrade::MAX_ARCHIVE_BYTES)?;
    if !checksum_lists_archive(&sums, archive_name, &archive) {
        return Err(format!("checksum mismatch for {archive_name}"));
    }
    let sums_path = dest_dir.join("SHA256SUMS.txt");
    let archive_path = dest_dir.join(archive_name);
    std::fs::write(&sums_path, &sums)
        .map_err(|e| format!("cannot write {}: {e}", sums_path.display()))?;
    std::fs::write(&archive_path, &archive)
        .map_err(|e| format!("cannot write {}: {e}", archive_path.display()))?;
    Ok(ReleaseFiles {
        archive: archive_path,
        sums: sums_path,
        commit,
    })
}

fn fetch_attestation(url: &str, tag: &str) -> Result<Vec<u8>, String> {
    crate::upgrade::download_checked(
        url,
        crate::upgrade::MAX_ATTESTATION_BYTES,
        allowed_attestation_url,
    )
    .map_err(|_| api_error_message(tag))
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
            .starts_with("/repos/fieldsintelligence/fi-auth/attestations/sha256:");
    if api_ok {
        Ok(())
    } else {
        Err(format!("refusing attestation URL {url}"))
    }
}

fn mismatch_message(tag: &str) -> String {
    format!(
        "release attestation is missing or mismatched. {}",
        installer_rerun_hint(tag)
    )
}

fn api_error_message(tag: &str) -> String {
    format!(
        "could not verify the release attestation from the GitHub API. {}",
        installer_rerun_hint(tag)
    )
}

fn installer_rerun_hint(tag: &str) -> String {
    if cfg!(windows) {
        format!(
            "Rerun the tag-pinned installer: $env:FI_AUTH_VERSION = \"{tag}\"; irm https://raw.githubusercontent.com/fieldsintelligence/fi-auth/{tag}/install.ps1 | iex"
        )
    } else {
        format!(
            "Rerun the tag-pinned installer: FI_AUTH_VERSION={tag} sh -c \"$(curl -fsSL https://raw.githubusercontent.com/fieldsintelligence/fi-auth/{tag}/install.sh)\""
        )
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
