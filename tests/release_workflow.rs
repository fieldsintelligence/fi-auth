//! Release workflow shape of `.github/workflows/release.yml`, read as text,
//! and its agreement with `[package.metadata.binstall]` in Cargo.toml.
//! `.github/` is not part of the published crate, so this file is excluded
//! from the crate tarball.

use std::path::PathBuf;

const CHECKOUT: &str = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1";
const TARGETS: [&str; 6] = [
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl",
    "armv7-unknown-linux-musleabihf",
    "x86_64-pc-windows-msvc",
];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(rel: &str) -> String {
    let p = root().join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("cannot read {}: {e}", p.display()))
}

fn release() -> String {
    read(".github/workflows/release.yml")
}

fn indent(l: &str) -> usize {
    l.len() - l.trim_start().len()
}

fn significant(l: &str) -> bool {
    let t = l.trim();
    !t.is_empty() && !t.starts_with('#')
}

/// Lines of the block that starts at the line `head` at indentation `at`,
/// excluding that line, up to the next significant line at the same or
/// lower indentation.
fn block_after(text: &str, at: usize, head: &str) -> Vec<String> {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines
        .iter()
        .position(|l| indent(l) == at && l.trim() == head)
        .unwrap_or_else(|| panic!("PASS needs a `{head}` block at indent {at}"));
    let mut out = Vec::new();
    for l in &lines[start + 1..] {
        if significant(l) && indent(l) <= at {
            break;
        }
        out.push(l.to_string());
    }
    out
}

fn jobs(text: &str) -> Vec<(String, Vec<String>)> {
    let body = block_after(text, 0, "jobs:");
    let job_indent = body
        .iter()
        .find(|l| significant(l))
        .map(|l| indent(l))
        .expect("jobs");
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for l in &body {
        if significant(l) && indent(l) == job_indent {
            out.push((l.trim().trim_end_matches(':').to_string(), Vec::new()));
        } else if let Some(last) = out.last_mut() {
            last.1.push(l.clone());
        }
    }
    out
}

fn job<'a>(js: &'a [(String, Vec<String>)], id: &str) -> &'a [String] {
    &js.iter()
        .find(|(n, _)| n == id)
        .unwrap_or_else(|| panic!("PASS needs a job named `{id}`"))
        .1
}

fn sig(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter(|l| significant(l))
        .map(|l| l.trim().to_string())
        .collect()
}

fn uses(text: &str) -> Vec<String> {
    text.lines()
        .filter(|l| significant(l))
        .filter_map(|l| {
            let t = l.trim().trim_start_matches("- ");
            t.strip_prefix("uses:").map(|v| {
                v.split('#')
                    .next()
                    .unwrap()
                    .trim()
                    .trim_matches('"')
                    .to_string()
            })
        })
        .collect()
}

/// PASS: `on:` has `push` tags `v*` and `workflow_dispatch` with an
/// optional `tag` input, and no pull_request trigger.
#[test]
fn triggers_are_version_tags_and_manual_dispatch() {
    let wf = release();
    let on = block_after(&wf, 0, "on:").join("\n");
    assert!(
        on.contains("push:") && on.contains("tags:") && on.contains("'v*'"),
        "PASS needs push tags v*: {on}"
    );
    assert!(
        on.contains("workflow_dispatch:") && on.contains("tag:"),
        "PASS needs workflow_dispatch with a tag input: {on}"
    );
    assert!(
        on.contains("required: false"),
        "PASS needs the tag input to be optional"
    );
    assert!(
        !on.contains("pull_request"),
        "PASS needs no pull_request trigger on the release workflow"
    );
}

/// PASS: top-level `permissions:` is exactly `contents: read`.
#[test]
fn top_level_permissions_are_read_only() {
    let wf = release();
    let perms = sig(&block_after(&wf, 0, "permissions:"));
    assert_eq!(
        perms,
        vec!["contents: read".to_string()],
        "PASS needs top-level permissions: contents: read"
    );
}

/// PASS: `publish-release` may write release contents and attestations.
/// No other job gets a write permission.
#[test]
fn contents_write_is_scoped_to_publish_release() {
    let wf = release();
    let js = jobs(&wf);
    let publish_lines = job(&js, "publish-release");
    let job_perms = sig(&block_after(&publish_lines.join("\n"), 4, "permissions:"));
    assert_eq!(
        job_perms,
        vec![
            "contents: write".to_string(),
            "id-token: write".to_string(),
            "attestations: write".to_string(),
        ],
        "PASS needs publish-release permissions for the release and its attestations"
    );
    for (name, lines) in &js {
        if name == "publish-release" {
            continue;
        }
        assert!(
            !lines.iter().any(|l| l.contains("write")),
            "PASS needs no write permission in job {name}"
        );
    }
}

/// PASS: every `uses:` is pinned to a 40-hex SHA; checkout uses the same
/// SHA as ci.yml; only checkout, upload-artifact, and download-artifact are used.
#[test]
fn actions_are_pinned_and_limited_to_first_party() {
    let wf = release();
    let ci = read(".github/workflows/ci.yml");
    assert!(ci.contains(CHECKOUT), "PASS needs ci.yml to pin {CHECKOUT}");
    let all = uses(&wf);
    assert!(!all.is_empty(), "PASS needs uses: lines");
    for u in &all {
        let (action, sha) = u.rsplit_once('@').unwrap_or_else(|| panic!("unpinned {u}"));
        assert!(
            sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()),
            "PASS needs a full SHA pin: {u}"
        );
        assert!(
            matches!(
                action,
                "actions/checkout"
                    | "actions/upload-artifact"
                    | "actions/download-artifact"
                    | "actions/attest-build-provenance"
            ),
            "PASS needs only first-party artifact and checkout actions; found {action}"
        );
    }
    for u in all.iter().filter(|u| u.starts_with("actions/checkout@")) {
        assert_eq!(u, CHECKOUT, "PASS needs checkout pinned as in ci.yml");
    }
    assert!(all
        .iter()
        .any(|u| u.starts_with("actions/upload-artifact@")));
    assert!(all
        .iter()
        .any(|u| u.starts_with("actions/download-artifact@")));
    assert!(all.iter().any(|u| {
        u == "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8"
    }));
}

/// PASS: publish-release attests every archive and SHA256SUMS.txt.
#[test]
fn release_assets_are_attested() {
    let wf = release();
    let js = jobs(&wf);
    let publish = job(&js, "publish-release").join("\n");
    assert!(
        publish
            .contains("actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8"),
        "PASS needs actions/attest-build-provenance pinned to v4.2.2"
    );
    assert!(
        publish.contains("subject-path:"),
        "PASS needs an attestation subject-path"
    );
    assert!(
        publish.contains("SHA256SUMS.txt") && publish.contains("fi-auth-"),
        "PASS needs attestations for the archives and SHA256SUMS.txt"
    );
}

/// PASS: the build matrix names all six targets on the expected runners,
/// builds with --locked, checks out the resolved tag without credentials,
/// and verifies Linux musl binaries have no INTERP program header.
#[test]
fn build_matrix_covers_six_targets() {
    let wf = release();
    let js = jobs(&wf);
    let build = job(&js, "build").join("\n");
    for (target, os) in [
        ("aarch64-apple-darwin", "macos-15"),
        ("x86_64-apple-darwin", "macos-15"),
        ("x86_64-unknown-linux-musl", "ubuntu-24.04"),
        ("aarch64-unknown-linux-musl", "ubuntu-24.04-arm"),
        ("armv7-unknown-linux-musleabihf", "ubuntu-24.04"),
        ("x86_64-pc-windows-msvc", "windows-latest"),
    ] {
        let needle = format!("- target: {target}\n            os: {os}");
        assert!(
            build.contains(&needle),
            "PASS needs {target} on {os} in the build matrix"
        );
    }
    let listed = build
        .lines()
        .filter(|l| l.trim().starts_with("- target:"))
        .count();
    assert_eq!(
        listed,
        TARGETS.len(),
        "PASS needs exactly six matrix targets"
    );
    assert!(build.contains("cargo build --release --locked --target"));
    assert!(build.contains("rustup target add"));
    assert!(build.contains("persist-credentials: false"));
    assert!(build.contains("ref: ${{ needs.resolve-tag.outputs.tag }}"));
    assert!(
        !build.contains("linux-gnu"),
        "PASS needs Linux release targets to be musl, not gnu"
    );
    for needle in [
        "musl-tools",
        "musl-gcc",
        "target-feature=+crt-static",
        "readelf -l",
        "INTERP",
        "arm-unknown-linux-musleabihf-gcc",
        "ghcr.io/cross-rs/armv7-unknown-linux-musleabihf@sha256:56895ccdbc473efcc78a2ac984bcd57c9c4cd298a3d2f34b391b89b791daeb6e",
        "CFLAGS_aarch64_unknown_linux_musl",
        "-mno-outline-atomics",
        "CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER",
        "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER",
        "CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_LINKER",
    ] {
        assert!(
            build.contains(needle),
            "PASS needs Linux musl build setup {needle}"
        );
    }
    assert!(
        !build.contains("musl.cc"),
        "PASS needs the armv7 musl toolchain from ghcr.io, not musl.cc"
    );
    assert!(
        build.contains("docker pull") && build.contains("docker cp"),
        "PASS needs the armv7 toolchain extracted from the pinned ghcr.io image"
    );
    assert!(
        build.contains("docker cp \"$cid:/x-tools/arm-unknown-linux-musleabihf\" - | tar -C \"$HOME/musl-cross\" --delay-directory-restore --no-same-owner -xf -"),
        "PASS needs armv7 docker cp streamed through tar with delayed directory restore"
    );
    assert!(
        build.contains("chmod -R u+w \"$HOME/musl-cross/arm-unknown-linux-musleabihf\""),
        "PASS needs the extracted armv7 toolchain made writable for the non-root runner"
    );
    assert!(
        !build.contains("docker cp \"$cid:/x-tools/arm-unknown-linux-musleabihf\" \"$HOME/musl-cross/arm-unknown-linux-musleabihf\""),
        "PASS needs armv7 docker cp to avoid writing a 0555 directory as non-root"
    );
    assert!(
        build.contains("set -euo pipefail"),
        "PASS needs pipefail so a docker cp or tar failure fails the musl toolchain step"
    );
}

/// PASS: archives are named `fi-auth-${TAG}-<target>` (.tar.gz, .zip on
/// Windows) and hold the binary, LICENSE, and README.md at the root.
#[test]
fn archives_use_the_release_names_and_root_layout() {
    let wf = release();
    assert!(wf.contains("name=\"fi-auth-${TAG}-${TARGET}\""));
    assert!(wf.contains("\"out/$name.tar.gz\""));
    assert!(wf.contains("\"out/$name.zip\""));
    assert!(wf.contains("tar -C stage -czf \"out/$name.tar.gz\" fi-auth LICENSE README.md"));
    assert!(wf.contains("7z a -tzip \"../out/$name.zip\" fi-auth.exe LICENSE README.md"));
}

/// PASS: publish-release writes SHA256SUMS.txt and attaches assets with
/// `gh release`, creating the release only when it does not exist.
#[test]
fn publish_release_uploads_archives_and_checksums_with_gh() {
    let wf = release();
    let js = jobs(&wf);
    let publish = job(&js, "publish-release").join("\n");
    assert!(publish.contains("sha256sum fi-auth-\"$TAG\"-* > SHA256SUMS.txt"));
    assert!(publish.contains("gh release view \"$TAG\""));
    assert!(publish.contains("gh release upload \"$TAG\""));
    assert!(publish.contains("--clobber"));
    assert!(publish.contains("gh release create \"$TAG\""));
    assert!(publish.contains("--verify-tag"));
    assert!(publish.contains("SHA256SUMS.txt"));
    for t in TARGETS {
        assert!(
            publish.contains(&format!("fi-auth-${{TAG}}-{t}")),
            "PASS needs publish-release to expect the {t} archive"
        );
    }
}

/// PASS: `[package.metadata.binstall]` points at the release archives:
/// `{ repo }/releases/download/v{ version }/{ name }-v{ version }-{ target }`
/// with .tar.gz (tgz), .zip on Windows, and the binary at the archive root.
#[test]
fn binstall_metadata_matches_the_release_archives() {
    let toml = read("Cargo.toml");
    let start = toml
        .find("[package.metadata.binstall]")
        .expect("PASS needs [package.metadata.binstall]");
    let section = &toml[start..];
    for needle in [
        "pkg-url = \"{ repo }/releases/download/v{ version }/{ name }-v{ version }-{ target }.tar.gz\"",
        "pkg-fmt = \"tgz\"",
        "bin-dir = \"{ bin }{ binary-ext }\"",
        "[package.metadata.binstall.overrides.x86_64-pc-windows-msvc]",
        "pkg-url = \"{ repo }/releases/download/v{ version }/{ name }-v{ version }-{ target }.zip\"",
        "pkg-fmt = \"zip\"",
        "[package.metadata.binstall.overrides.x86_64-unknown-linux-gnu]",
        "x86_64-unknown-linux-musl.tar.gz",
        "[package.metadata.binstall.overrides.aarch64-unknown-linux-gnu]",
        "aarch64-unknown-linux-musl.tar.gz",
        "[package.metadata.binstall.overrides.armv7-unknown-linux-gnueabihf]",
        "armv7-unknown-linux-musleabihf.tar.gz",
    ] {
        assert!(
            section.contains(needle),
            "PASS needs binstall metadata {needle}"
        );
    }
    assert!(
        toml.contains("repository = \"https://github.com/fieldsintelligence/fi-auth\""),
        "PASS needs repository to point at the GitHub releases"
    );
    assert!(
        toml.contains("\"tests/release_workflow.rs\""),
        "PASS needs tests/release_workflow.rs excluded from the crate"
    );
}

/// PASS: `workflow_dispatch` has a boolean `publish_crate` input that
/// defaults to false, so a manual run never publishes to crates.io unless
/// the operator opts in.
#[test]
fn dispatch_publish_crate_defaults_to_false() {
    let wf = release();
    let on = block_after(&wf, 0, "on:").join("\n");
    let input = block_after(&on, 6, "publish_crate:").join("\n");
    assert!(
        input.contains("type: boolean"),
        "PASS needs publish_crate type: boolean: {input}"
    );
    assert!(
        input.contains("default: false"),
        "PASS needs publish_crate default: false: {input}"
    );
    assert!(
        input.contains("required: false"),
        "PASS needs publish_crate required: false: {input}"
    );
}

/// PASS: tags containing `-` are GitHub pre-releases and skip crates.io.
#[test]
fn hyphen_tags_skip_crates_io_and_are_prereleases() {
    let wf = release();
    let js = jobs(&wf);
    let publish = job(&js, "publish-crate");
    let gate = sig(publish)
        .into_iter()
        .find(|l| l.starts_with("if:"))
        .unwrap_or_default();
    assert!(
        gate.contains("contains(needs.resolve-tag.outputs.tag, '-')")
            || gate.contains("contains(needs.resolve-tag.outputs.tag, \"-\")"),
        "PASS needs publish-crate to skip tags containing '-': {gate}"
    );
    assert!(
        gate.contains('!') || gate.contains("!contains"),
        "PASS needs the hyphen check to skip publish: {gate}"
    );
    let release_job = job(&js, "publish-release").join("\n");
    assert!(
        release_job.contains("--prerelease"),
        "PASS needs hyphen tags to create a GitHub pre-release"
    );
}

/// PASS: `publish-crate` exists, needs `resolve-tag` and `publish-release`,
/// and is gated on a `v*` tag push or opt-in `inputs.publish_crate`.
#[test]
fn publish_crate_depends_on_release_and_is_gated() {
    let wf = release();
    let js = jobs(&wf);
    let publish = job(&js, "publish-crate");
    let body = publish.join("\n");
    let needs = sig(publish)
        .into_iter()
        .find(|l| l.starts_with("needs:"))
        .unwrap_or_default();
    assert!(
        needs.contains("resolve-tag") && needs.contains("publish-release"),
        "PASS needs publish-crate to need resolve-tag and publish-release, got {needs}"
    );
    let gate = sig(publish)
        .into_iter()
        .find(|l| l.starts_with("if:"))
        .unwrap_or_default();
    assert!(
        gate.contains("github.event_name == 'push'")
            && gate.contains("inputs.publish_crate == true"),
        "PASS needs publish-crate gated on push or inputs.publish_crate, got {gate}"
    );
    assert!(
        body.contains("runs-on: ubuntu-24.04"),
        "PASS needs publish-crate on ubuntu-24.04"
    );
    assert!(
        body.contains("timeout-minutes: 15"),
        "PASS needs publish-crate timeout-minutes: 15"
    );
    assert!(
        body.contains("ref: ${{ needs.resolve-tag.outputs.tag }}"),
        "PASS needs publish-crate to check out the resolved release tag"
    );
    assert!(
        body.contains("persist-credentials: false"),
        "PASS needs publish-crate checkout persist-credentials: false"
    );
}

/// PASS: `publish-crate` uses `secrets.CARGO_REGISTRY_TOKEN` and runs
/// `cargo publish --locked`.
#[test]
fn publish_crate_uses_registry_token_and_locked_publish() {
    let wf = release();
    let js = jobs(&wf);
    let publish = job(&js, "publish-crate").join("\n");
    assert!(
        publish.contains("secrets.CARGO_REGISTRY_TOKEN"),
        "PASS needs publish-crate to use secrets.CARGO_REGISTRY_TOKEN"
    );
    assert!(
        publish.contains("cargo publish --locked"),
        "PASS needs publish-crate to run cargo publish --locked"
    );
    assert!(
        publish.contains("CARGO_REGISTRY_TOKEN"),
        "PASS needs publish-crate to pass CARGO_REGISTRY_TOKEN"
    );
}

/// PASS: `publish-crate` permissions are exactly `contents: read`, not write.
#[test]
fn publish_crate_permissions_are_contents_read() {
    let wf = release();
    let js = jobs(&wf);
    let publish_lines = job(&js, "publish-crate");
    let job_perms = sig(&block_after(&publish_lines.join("\n"), 4, "permissions:"));
    assert_eq!(
        job_perms,
        vec!["contents: read".to_string()],
        "PASS needs publish-crate permissions: contents: read"
    );
    assert!(
        !publish_lines.iter().any(|l| l.contains("contents: write")),
        "PASS needs publish-crate not to request contents: write"
    );
}

/// PASS: README documents the CARGO_REGISTRY_TOKEN secret and that
/// release.yml publishes to crates.io after the GitHub Release succeeds.
#[test]
fn readme_documents_crates_io_publish() {
    let readme = read("README.md");
    for needle in ["CARGO_REGISTRY_TOKEN", "crates.io", "publish_crate", "v*"] {
        assert!(
            readme.contains(needle),
            "PASS needs README to mention {needle}"
        );
    }
}

/// PASS: README documents prebuilt downloads, checksum verification,
/// cargo binstall, and cargo install.
#[test]
fn readme_documents_binary_install() {
    let readme = read("README.md");
    for needle in [
        "SHA256SUMS.txt",
        "cargo binstall fi-auth",
        "cargo install fi-auth",
        "fi-auth-<tag>-<target>",
    ] {
        assert!(
            readme.contains(needle),
            "PASS needs README to mention {needle}"
        );
    }
    assert!(
        !readme.contains("does not ship them"),
        "PASS needs README not to say prebuilt binaries are not shipped"
    );
}
