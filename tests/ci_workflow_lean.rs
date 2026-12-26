//! Lean CI shape in `.github/workflows/`, read as text.
//! No network. Only this repository's workflow is read.
//!
//! Checks the workflow triggers, the required ci check, the commands CI
//! runs, and action pinning. `.github/` is not part of the published crate,
//! so this file is excluded from the crate tarball.
//!
//! The workflow is parsed by indentation (no YAML crate is added to a
//! sign-in crate's lock file for a test).

use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn workflow_files() -> Vec<PathBuf> {
    let dir = root().join(".github/workflows");
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut v: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            matches!(
                p.extension().and_then(|e| e.to_str()),
                Some("yml") | Some("yaml")
            )
        })
        .collect();
    v.sort();
    v
}

/// The one workflow's text. Panics with the pass condition otherwise.
fn the_workflow() -> String {
    let files = workflow_files();
    let names: Vec<String> = files
        .iter()
        .map(|p| {
            p.file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert!(
        names.iter().any(|n| n == "ci.yml"),
        "PASS needs .github/workflows/ci.yml; found {names:?}"
    );
    let extra: Vec<&String> = names
        .iter()
        .filter(|n| n.as_str() != "ci.yml" && n.as_str() != "release.yml")
        .collect();
    assert!(
        extra.is_empty(),
        "PASS needs only ci.yml and release.yml in .github/workflows/; unexpected {extra:?}"
    );
    std::fs::read_to_string(root().join(".github/workflows/ci.yml")).unwrap()
}

fn indent(l: &str) -> usize {
    l.len() - l.trim_start().len()
}

fn significant(l: &str) -> bool {
    let t = l.trim();
    !t.is_empty() && !t.starts_with('#')
}

/// Lines of the top-level block whose key is one of `keys` (e.g. `on:`).
fn top_block<'a>(text: &'a str, keys: &[&str]) -> Option<Vec<&'a str>> {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines
        .iter()
        .position(|l| indent(l) == 0 && keys.iter().any(|k| l.trim_end().starts_with(k)))?;
    let mut out = vec![lines[start]];
    for l in &lines[start + 1..] {
        if significant(l) && indent(l) == 0 {
            break;
        }
        out.push(l);
    }
    Some(out)
}

/// (job id, job lines) for each job under top-level `jobs:`.
fn jobs(text: &str) -> Vec<(String, Vec<String>)> {
    let Some(block) = top_block(text, &["jobs:"]) else {
        return Vec::new();
    };
    let body: Vec<&str> = block[1..].to_vec();
    let Some(job_indent) = body.iter().find(|l| significant(l)).map(|l| indent(l)) else {
        return Vec::new();
    };
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for l in body {
        if significant(l) && indent(l) == job_indent {
            let id = l.trim().trim_end_matches(':').trim_matches('"').to_string();
            out.push((id, Vec::new()));
        } else if let Some(last) = out.last_mut() {
            last.1.push(l.to_string());
        }
    }
    out
}

/// Value of a direct key of the job (one level below the job id).
fn job_key(lines: &[String], key: &str) -> Option<String> {
    let first = lines.iter().find(|l| significant(l))?;
    let ki = indent(first);
    lines
        .iter()
        .filter(|l| significant(l) && indent(l) == ki)
        .find_map(|l| {
            let t = l.trim();
            t.strip_prefix(key)
                .and_then(|r| r.strip_prefix(':'))
                .map(|v| v.trim().trim_matches('"').trim_matches('\'').to_string())
        })
}

/// GitHub check context of a job: its `name:` if set, else its id.
fn check_context(id: &str, lines: &[String]) -> String {
    job_key(lines, "name")
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| id.to_string())
}

/// PASS: `.github/workflows/` holds only `ci.yml` and `release.yml`, and `ci.yml` is present.
#[test]
fn only_ci_and_release_workflows() {
    let _ = the_workflow();
}

/// Triggers.
/// PASS: `on:` has `pull_request` to `main` with types opened, synchronize,
/// reopened, ready_for_review, and has `workflow_dispatch`.
#[test]
fn triggers_are_pull_request_to_main_and_workflow_dispatch() {
    let wf = the_workflow();
    let on = top_block(&wf, &["on:", "\"on\":", "'on':"])
        .expect("PASS needs a top-level on: block")
        .join("\n");
    assert!(
        on.contains("pull_request"),
        "PASS needs an on.pull_request trigger"
    );
    assert!(
        !on.contains("pull_request_target"),
        "PASS needs pull_request, not pull_request_target"
    );
    assert!(
        on.contains("workflow_dispatch"),
        "PASS needs an on.workflow_dispatch trigger"
    );
    assert!(
        on.contains("main"),
        "PASS needs pull_request branches to include main"
    );
    for ty in ["opened", "synchronize", "reopened", "ready_for_review"] {
        assert!(on.contains(ty), "PASS needs pull_request type {ty}");
    }
}

/// The required check `ci` must report on every
/// PR, docs-only included, so the trigger itself cannot be path-filtered;
/// path filtering, if any, lives inside the workflow (job level).
/// PASS: the `on:` block has no `paths:` and no `paths-ignore:`.
#[test]
fn trigger_is_path_unfiltered_so_ci_always_reports() {
    let wf = the_workflow();
    let on = top_block(&wf, &["on:", "\"on\":", "'on':"])
        .expect("PASS needs a top-level on: block")
        .join("\n");
    assert!(
        !on.contains("paths:") && !on.contains("paths-ignore:"),
        "PASS needs no trigger-level paths/paths-ignore, so `ci` reports on docs-only PRs"
    );
}

/// PASS: exactly one job has check context `ci`; its `if:` (if any) contains
/// `always()`; and if it `needs:` other jobs it inspects their `result` so it
/// fails when they fail.
#[test]
fn one_job_reports_the_required_ci_check() {
    let wf = the_workflow();
    let js = jobs(&wf);
    let ci: Vec<&(String, Vec<String>)> = js
        .iter()
        .filter(|(id, l)| check_context(id, l) == "ci")
        .collect();
    assert_eq!(
        ci.len(),
        1,
        "PASS needs exactly one job whose check context is `ci`; jobs: {:?}",
        js.iter()
            .map(|(id, l)| check_context(id, l))
            .collect::<Vec<_>>()
    );
    let (_, lines) = ci[0];
    if let Some(cond) = job_key(lines, "if") {
        assert!(
            cond.contains("always()"),
            "PASS needs the `ci` job to always run (if: contains always()), got if: {cond}"
        );
    }
    if job_key(lines, "needs").is_some() {
        assert!(
            lines.iter().any(|l| l.contains("result")),
            "PASS needs the `ci` aggregator to check needs.*.result so it fails when tests fail"
        );
    }
}

/// PASS: the workflow runs `cargo fmt … --check`, `cargo clippy --all-targets
/// --locked -- -D warnings`, and `cargo test --locked`.
#[test]
fn jobs_run_fmt_clippy_and_locked_tests() {
    let wf = the_workflow();
    assert!(
        wf.lines()
            .any(|l| l.contains("cargo fmt") && l.contains("--check")),
        "PASS needs `cargo fmt --check`"
    );
    assert!(
        wf.contains("cargo clippy --all-targets --locked -- -D warnings"),
        "PASS needs `cargo clippy --all-targets --locked -- -D warnings`"
    );
    assert!(
        wf.contains("cargo test --locked"),
        "PASS needs `cargo test --locked`"
    );
}

/// PASS: the test job runs against an unlocked Secret Service ported from
/// goose (gnome-keyring, dbus-x11, dbus-run-session, wait for
/// org.freedesktop.secrets, refuse a locked login collection,
/// FIELDS_REAL_KEYRING=1) and fails if the new real-keyring needle is missing.
#[test]
fn test_job_uses_real_secret_service_and_new_needle() {
    let wf = the_workflow();
    for want in [
        "gnome-keyring",
        "dbus-x11",
        "dbus-run-session",
        "org.freedesktop.secrets",
        "FIELDS_REAL_KEYRING",
    ] {
        assert!(wf.contains(want), "PASS needs `{want}` in the workflow");
    }
    assert!(
        wf.to_lowercase().contains("locked"),
        "PASS needs a refusal when the login collection is locked"
    );
    assert!(
        wf.contains("fi-token: real keyring round-trip stored, read, and deleted"),
        "PASS needs the needle `fi-token: real keyring round-trip stored, read, and deleted`"
    );
}

/// PASS: draft PRs skip the heavy jobs: a condition on
/// `github.event.pull_request.draft` is present.
#[test]
fn draft_prs_skip_heavy_jobs() {
    let wf = the_workflow();
    assert!(
        wf.contains("github.event.pull_request.draft"),
        "PASS needs a skip on github.event.pull_request.draft"
    );
}

/// PASS: every `uses:` is a local `./` action or `owner/repo[/path]@<40-hex SHA>`.
#[test]
fn actions_are_pinned_to_full_shas() {
    let wf = the_workflow();
    let mut bad = Vec::new();
    for l in wf.lines() {
        let t = l.trim().trim_start_matches("- ");
        let Some(v) = t.strip_prefix("uses:") else {
            continue;
        };
        let v = v
            .split('#')
            .next()
            .unwrap()
            .trim()
            .trim_matches('"')
            .trim_matches('\'');
        if v.starts_with("./") {
            continue;
        }
        let pinned = v
            .rsplit_once('@')
            .is_some_and(|(_, r)| r.len() == 40 && r.bytes().all(|b| b.is_ascii_hexdigit()));
        if !pinned {
            bad.push(v.to_string());
        }
    }
    assert!(
        bad.is_empty(),
        "PASS needs every action pinned to a full SHA; not pinned: {bad:?}"
    );
}

/// PASS: no full-build-proof job and no cache-seed workflow, in the
/// workflow or the repo.
#[test]
fn no_inherited_goose_ci() {
    let wf = the_workflow().to_lowercase();
    for banned in [
        "cache-seed",
        "cache_seed",
        "full-build-proof",
        "full_build_proof",
        "smoke_proof",
    ] {
        assert!(
            !wf.contains(banned),
            "PASS needs no `{banned}` in the workflow"
        );
    }
    for banned in [
        ".github/workflows/fields-cache-seed.yml",
        ".github/workflows/fields-ci.yml",
    ] {
        assert!(
            !root().join(banned).exists() && !root().join("scripts").join(banned).exists(),
            "PASS needs no {banned} in the repo"
        );
    }
}
