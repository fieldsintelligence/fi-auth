//! Repository files, read as text. No network, no keychain.
//!
//! Checks the package and binary name, config and provider files, and the
//! paths the tests read.
//!
//! The old command name is assembled from pieces (`OLD_*` below) so this
//! file is not itself a hit for the old-name search.

use std::path::{Path, PathBuf};

/// Old command name, hyphen form.
const OLD_DASH: &str = concat!("fields", "-token");
/// Old Rust identifier / env form (matched case-insensitively).
const OLD_SNAKE: &str = concat!("fields", "_token");
/// Old goose crate path.
const OLD_PATH: &str = concat!("fields", "/token");

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(rel: &str) -> String {
    let p = root().join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("cannot read {}: {e}", p.display()))
}

fn count_ci(haystack: &str, needle: &str) -> usize {
    haystack
        .to_lowercase()
        .matches(&needle.to_lowercase())
        .count()
}

fn old_name_hits(text: &str) -> usize {
    count_ci(text, OLD_DASH) + count_ci(text, OLD_SNAKE) + count_ci(text, OLD_PATH)
}

/// Tracked files (`git ls-files --cached`), or a walk of the tree minus `.git` and
/// `target` when git is unavailable.
fn repo_files() -> Vec<String> {
    let out = std::process::Command::new("git")
        .args(["ls-files", "-z", "--cached"])
        .current_dir(root())
        .output();
    if let Ok(out) = out {
        if out.status.success() {
            return String::from_utf8_lossy(&out.stdout)
                .split('\0')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
        }
    }
    fn walk(base: &Path, dir: &Path, acc: &mut Vec<String>) {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            let name = e.file_name();
            if name == ".git" || name == "target" {
                continue;
            }
            if p.is_dir() {
                walk(base, &p, acc);
            } else {
                acc.push(p.strip_prefix(base).unwrap().to_string_lossy().into_owned());
            }
        }
    }
    let mut acc = Vec::new();
    walk(&root(), &root(), &mut acc);
    acc
}

fn excluded_from_old_name_search(rel: &str) -> bool {
    let leaf = rel.rsplit('/').next().unwrap_or(rel);
    leaf.to_ascii_uppercase().starts_with("CHANGELOG")
}

// ---------------------------------------------------------------- Names

/// PASS: Cargo.toml `[package].name` is `fi-auth` and the only `[[bin]]`
/// is named `fi-auth`.
#[test]
fn cargo_package_and_bin_are_named_fi_auth() {
    let toml = read("Cargo.toml");
    let mut section = String::new();
    let mut package_name = None;
    let mut bin_names = Vec::new();
    for line in toml.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            section = t.to_string();
            continue;
        }
        if let Some(v) = t.strip_prefix("name") {
            let v = v.trim_start();
            if let Some(v) = v.strip_prefix('=') {
                let v = v.trim().trim_matches('"').to_string();
                match section.as_str() {
                    "[package]" => package_name = Some(v),
                    "[[bin]]" => bin_names.push(v),
                    _ => {}
                }
            }
        }
    }
    assert_eq!(
        package_name.as_deref(),
        Some("fi-auth"),
        "PASS needs Cargo.toml [package] name = \"fi-auth\""
    );
    assert_eq!(
        bin_names,
        vec!["fi-auth".to_string()],
        "PASS needs exactly one [[bin]] named fi-auth"
    );
}

/// PASS: a case-insensitive search for the old command name (hyphen and
/// underscore forms) and the old crate path finds zero hits in file paths
/// or file contents, outside CHANGELOG*.
#[test]
fn no_old_name_anywhere_in_the_repo() {
    let mut hits = Vec::new();
    for rel in repo_files() {
        if excluded_from_old_name_search(&rel) {
            continue;
        }
        if old_name_hits(&rel) > 0 {
            hits.push(format!("{rel}: (path)"));
        }
        let Ok(text) = std::fs::read_to_string(root().join(&rel)) else {
            continue; // binary or unreadable
        };
        for (i, line) in text.lines().enumerate() {
            if old_name_hits(line) > 0 {
                hits.push(format!("{rel}:{}", i + 1));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "PASS needs 0 hits for the old name/path; found {}:\n{}",
        hits.len(),
        hits.iter().take(60).cloned().collect::<Vec<_>>().join("\n")
    );
}

/// Scoped to README.md only.
/// PASS: README.md has 0 case-insensitive hits for the old command name.
#[test]
fn readme_has_no_old_name() {
    let readme = read("README.md");
    assert_eq!(
        count_ci(&readme, OLD_DASH),
        0,
        "PASS needs 0 case-insensitive hits for the old command name in README.md"
    );
}

/// PASS: config.example.json issuer is
/// `https://ai.fieldsintelligence.com/application/o/fi-auth/` and client_id is `fi-auth`.
#[test]
fn config_example_uses_fi_auth_client_and_issuer() {
    let v: serde_json::Value = serde_json::from_str(&read("config.example.json")).unwrap();
    assert_eq!(
        v["client_id"], "fi-auth",
        "PASS needs config.example.json client_id = fi-auth"
    );
    assert_eq!(
        v["issuer"], "https://ai.fieldsintelligence.com/application/o/fi-auth/",
        "PASS needs config.example.json issuer = …/application/o/fi-auth/"
    );
}

/// PASS: provider JSON `auth.command` is `fi-auth`, and provider identity
/// (name `custom_fields_intelligence_gateway`, engine `openai`, first model `fields-core`)
/// is unchanged. `fields-aux` is listed second. `fields-sec` is listed third.
#[test]
fn provider_json_command_is_fi_auth_and_identity_is_kept() {
    let v: serde_json::Value = serde_json::from_str(&read(
        "integrations/goose/custom_fields_intelligence_gateway.json",
    ))
    .unwrap();
    assert_eq!(
        v["name"], "custom_fields_intelligence_gateway",
        "provider id"
    );
    assert_eq!(v["engine"], "openai", "engine");
    assert_eq!(v["models"][0]["name"], "fields-core", "first model");
    assert_eq!(
        v["models"][1]["name"], "fields-aux",
        "fields-aux is the second written model"
    );
    assert_eq!(
        v["models"][2]["name"], "fields-sec",
        "fields-sec is the third written model"
    );
    assert_eq!(
        v["models"].as_array().map(Vec::len),
        Some(3),
        "provider JSON lists fields-core, fields-aux, then fields-sec"
    );
    assert_eq!(
        v["auth"]["command"], "fi-auth",
        "PASS needs provider JSON auth.command = fi-auth"
    );
    assert_eq!(
        v["auth"]["args"],
        serde_json::json!(["--token"]),
        "auth.args stays [\"--token\"]"
    );
}

// ---------------------------------------------------------------- Paths

/// PASS: tests/provider_json.rs reads `integrations/goose/custom_fields_intelligence_gateway.json`
/// and no longer reads `../custom_fields_intelligence_gateway.json` above the manifest dir.
#[test]
fn provider_json_test_reads_integrations_goose() {
    let t = read("tests/provider_json.rs");
    assert!(
        !t.contains("\"/../custom_fields_intelligence_gateway.json\""),
        "PASS needs no \"/../custom_fields_intelligence_gateway.json\" in tests/provider_json.rs"
    );
    assert!(
        t.contains("integrations/goose/custom_fields_intelligence_gateway.json"),
        "PASS needs tests/provider_json.rs to read integrations/goose/custom_fields_intelligence_gateway.json"
    );
}

/// PASS: tests/preflight.rs still reads Goose install sources and no longer
/// includes a parent-of-repo `install.sh`.
#[test]
fn preflight_test_includes_goose_install() {
    let t = read("tests/preflight.rs");
    assert!(
        !t.contains("\"/../install.sh\""),
        "PASS needs no \"/../install.sh\" in tests/preflight.rs"
    );
    assert!(
        t.contains("src/goose.rs"),
        "PASS needs tests/preflight.rs to include src/goose.rs"
    );
    assert!(
        t.contains("login must keep the internal preflight")
            || t.contains("preflight::run")
            || t.contains("login_stops_before_discovery"),
        "PASS needs tests/preflight.rs to keep the login address guard"
    );
}

/// PASS: Goose install is native Rust. It embeds the provider JSON, does
/// not shell out to cargo/sed, and rewrites `auth.command`.
#[test]
fn goose_install_is_native_rust() {
    assert!(
        !root().join("integrations/goose/install.sh").exists(),
        "PASS needs integrations/goose/install.sh removed"
    );
    let t = read("src/goose.rs");
    assert!(
        t.contains("integrations/goose/custom_fields_intelligence_gateway.json"),
        "PASS needs src/goose.rs to embed the provider JSON"
    );
    assert!(
        t.contains("include_str!"),
        "PASS needs include_str! of the provider JSON"
    );
    assert!(
        t.contains("auth") && t.contains("command"),
        "PASS needs src/goose.rs to rewrite auth.command"
    );
    assert!(
        !t.contains("cargo build") && !t.contains("sed "),
        "PASS needs install goose not to shell out to cargo or sed"
    );
    assert!(
        !t.contains("other-client"),
        "PASS needs install goose not to name a foreign client id"
    );
}

/// Remaining `fi-token` mentions are only the stale-binary warning and
/// the tests that cover that warning.
#[test]
fn fi_token_remains_only_for_stale_binary_warning() {
    let allowed = [
        "src/install.rs",
        "tests/goose_install.rs",
        "tests/grok_build_install.rs",
        "tests/repository_files.rs",
    ];
    let mut hits = Vec::new();
    for rel in repo_files() {
        let Ok(text) = std::fs::read_to_string(root().join(&rel)) else {
            continue;
        };
        if !text.to_lowercase().contains("fi-token") && !text.to_lowercase().contains("fi_token") {
            continue;
        }
        if allowed.contains(&rel.as_str()) {
            continue;
        }
        hits.push(rel);
    }
    assert!(
        hits.is_empty(),
        "fi-token remains outside the stale-binary warning: {hits:?}"
    );
}
