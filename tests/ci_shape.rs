//! CI shape of `.github/workflows/ci.yml`, read as text.
//! The workflow is parsed by indentation (no YAML crate is added).
//! Every test states its pass condition. `.github/` is not part of the
//! published crate, so this file is excluded from the crate tarball.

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

fn check_context(id: &str, lines: &[String]) -> String {
    job_key(lines, "name")
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| id.to_string())
}

fn job<'a>(js: &'a [(String, Vec<String>)], id: &str) -> &'a [String] {
    let found: Vec<_> = js.iter().filter(|(name, _)| name == id).collect();
    assert_eq!(
        found.len(),
        1,
        "PASS needs exactly one job named `{id}`; jobs: {:?}",
        js.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>()
    );
    &found[0].1
}

/// PASS: `.github/workflows/` holds only `ci.yml` and `release.yml`, and `ci.yml` is present.
#[test]
fn only_ci_and_release_workflows_and_ci_is_present() {
    let _ = the_workflow();
}

/// PASS: `on:` has `pull_request` to `main` with types opened, synchronize,
/// reopened, ready_for_review; has `push` to `main`; and has `workflow_dispatch`.
/// The trigger is path-unfiltered so the `ci` check reports on every event.
#[test]
fn triggers_include_push_and_pull_request_to_main() {
    let wf = the_workflow();
    let on = top_block(&wf, &["on:", "\"on\":", "'on':"])
        .expect("PASS needs a top-level on: block")
        .join("\n");
    assert!(on.contains("pull_request"), "PASS needs on.pull_request");
    assert!(
        !on.contains("pull_request_target"),
        "PASS needs pull_request, not pull_request_target"
    );
    assert!(
        on.contains("workflow_dispatch"),
        "PASS needs on.workflow_dispatch"
    );
    assert!(on.contains("push"), "PASS needs on.push to main");
    assert!(on.contains("main"), "PASS needs branches to include main");
    for ty in ["opened", "synchronize", "reopened", "ready_for_review"] {
        assert!(on.contains(ty), "PASS needs pull_request type {ty}");
    }
    assert!(
        !on.contains("paths:") && !on.contains("paths-ignore:"),
        "PASS needs no trigger-level paths/paths-ignore, so `ci` reports on docs-only changes"
    );
}

/// PASS: a job `changes` exists and has no job-level `if` (always runs, including on a draft).
#[test]
fn changes_job_always_runs() {
    let wf = the_workflow();
    let js = jobs(&wf);
    let lines = job(&js, "changes");
    assert!(
        job_key(lines, "if").is_none(),
        "PASS needs the changes job to have no job-level if; got {:?}",
        job_key(lines, "if")
    );
}

/// PASS: exactly one job has check context `ci`; its `if:` contains `always()`;
/// it needs `changes`; and it fails when changes is skipped, failed, or cancelled.
/// A skipped `check` is a pass only after changes succeeded.
#[test]
fn ci_aggregator_fails_when_changes_does_not_succeed() {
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
    let cond = job_key(lines, "if").unwrap_or_default();
    assert!(
        cond.contains("always()"),
        "PASS needs the `ci` job to always run (if: contains always()), got if: {cond}"
    );
    let needs = job_key(lines, "needs").unwrap_or_default();
    let needs_blob = if needs.is_empty() {
        lines.join("\n")
    } else {
        needs
    };
    assert!(
        needs_blob.contains("changes"),
        "PASS needs the `ci` aggregator to need `changes`"
    );
    let body = lines.join("\n");
    assert!(
        body.contains("CHANGES_RESULT") && body.contains("success"),
        "PASS needs the `ci` aggregator to inspect changes.result"
    );
    assert!(
        body.contains("!= success") || body.contains("!=success"),
        "PASS needs a skipped, failed, or cancelled changes job to fail `ci`"
    );
    // Must not treat a skipped check as a blanket pass (the old draft-only aggregator).
    assert!(
        !body.contains("success|skipped") || body.contains("CHANGES_RESULT"),
        "PASS must not treat a skipped check as success unless changes also succeeded"
    );
}

/// PASS: Linux jobs pin `runs-on: ubuntu-24.04` and `check-windows` runs on `windows-latest`.
#[test]
fn every_job_pins_its_expected_runner() {
    let wf = the_workflow();
    let js = jobs(&wf);
    let _ = job(&js, "check-windows");
    for (id, lines) in &js {
        let runs = job_key(lines, "runs-on").unwrap_or_default();
        if id == "check-windows" {
            assert_eq!(
                runs, "windows-latest",
                "PASS needs job `check-windows` to run on windows-latest, got {runs}"
            );
        } else {
            assert_eq!(
                runs, "ubuntu-24.04",
                "PASS needs Linux job `{id}` to pin ubuntu-24.04, got {runs}"
            );
        }
    }
}

/// PASS: `check-windows` skips drafts, runs clippy + locked tests + real
/// Credential Manager round-trip, and is required by the `ci` aggregator.
#[test]
fn windows_job_is_wired_into_ci() {
    let wf = the_workflow();
    let js = jobs(&wf);
    let win = job(&js, "check-windows");
    let cond = job_key(win, "if").unwrap_or_default();
    assert!(
        cond.contains("github.event.pull_request.draft"),
        "PASS needs check-windows to skip drafts, got if: {cond}"
    );
    let win_body = win.join("\n");
    for want in [
        "cargo clippy --all-targets --locked -- -D warnings",
        "cargo test --locked",
        "FIELDS_REAL_KEYRING",
        "fi-token: real keyring round-trip stored, read, and deleted",
    ] {
        assert!(
            win_body.contains(want),
            "PASS needs `{want}` in check-windows"
        );
    }
    let ci = job(&js, "ci");
    let ci_body = ci.join("\n");
    assert!(
        ci_body.contains("check-windows") && ci_body.contains("CHECK_WINDOWS_RESULT"),
        "PASS needs the ci aggregator to require check-windows"
    );
}

/// PASS: the workflow runs `cargo fmt --check`, clippy -D warnings, and
/// `cargo test --locked` against an unlocked Secret Service, and refuses a
/// green run when the real keyring needle is missing.
#[test]
fn jobs_run_fmt_clippy_locked_tests_and_real_keyring() {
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
    for want in [
        "gnome-keyring",
        "dbus-x11",
        "dbus-run-session",
        "org.freedesktop.secrets",
        "FIELDS_REAL_KEYRING",
        "fi-token: real keyring round-trip stored, read, and deleted",
    ] {
        assert!(wf.contains(want), "PASS needs `{want}` in the workflow");
    }
}

/// PASS: draft PRs skip the heavy `check` job; `changes` still runs.
#[test]
fn draft_prs_skip_the_check_job_only() {
    let wf = the_workflow();
    let js = jobs(&wf);
    let check = job(&js, "check");
    let cond = job_key(check, "if").unwrap_or_default();
    assert!(
        cond.contains("github.event.pull_request.draft"),
        "PASS needs the check job to skip drafts, got if: {cond}"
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
        let Some((_, sha)) = v.rsplit_once('@') else {
            bad.push(v.to_string());
            continue;
        };
        if sha.len() != 40 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
            bad.push(v.to_string());
        }
    }
    assert!(
        bad.is_empty(),
        "PASS needs every uses: pinned to a 40-hex SHA; bad: {bad:?}"
    );
}

/// PASS: concurrency cancels in-progress runs on pull_request only, never on push to main.
#[test]
fn concurrency_cancels_in_progress_on_pr_only() {
    let wf = the_workflow();
    let conc = top_block(&wf, &["concurrency:"])
        .expect("PASS needs a top-level concurrency: block")
        .join("\n");
    assert!(
        conc.contains("cancel-in-progress:") && conc.contains("pull_request"),
        "PASS needs cancel-in-progress gated on github.event_name == 'pull_request'"
    );
    assert!(
        !conc.lines().any(|l| {
            l.trim()
                .strip_prefix("cancel-in-progress:")
                .is_some_and(|v| v.trim() == "true")
        }),
        "PASS must not set cancel-in-progress: true unconditionally (main pushes must not cancel)"
    );
}

/// PASS: apt-get sets Acquire::Retries to tolerate Ubuntu archive flakes.
#[test]
fn apt_install_sets_retries() {
    let wf = the_workflow();
    assert!(
        wf.contains("Acquire::Retries"),
        "PASS needs apt Acquire::Retries configured before apt-get update/install"
    );
}
