//! --install grok: TOML merge, atomic write, preflight abort, CLI.
//!
//! Fakes only: no DNS, no TCP, no real personal data.
#![cfg(unix)]

use fi_auth::grok_build::{
    config_path, install, merge_config, parse_install_args, AUTH_PROVIDER, AUX_MODEL_ID,
    AUX_MODEL_NAME, BASE_URL, CONTEXT_WINDOW, MODEL_ID, MODEL_NAME, SEC_MODEL_ID, SEC_MODEL_NAME,
};
use fi_auth::preflight::{Connector, Resolver};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use toml_edit::DocumentMut;

const PUBLIC: &str = "209.97.151.153";
const PRIVATE: &str = "192.168.1.1";
#[cfg(windows)]
const BIN: &str = r"C:\Program Files\fi-auth\fi-auth.exe";
#[cfg(not(windows))]
const BIN: &str = "/opt/fi-auth/bin/fi-auth";

fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    move |k| map.get(k).cloned()
}

struct FixedResolver {
    addr: IpAddr,
}

impl FixedResolver {
    fn new(addr: &str) -> Self {
        Self {
            addr: addr.parse().unwrap(),
        }
    }
}

impl Resolver for FixedResolver {
    fn resolve(&self, _host: &str) -> Result<Vec<IpAddr>, String> {
        Ok(vec![self.addr])
    }
}

struct NoConnector;

impl Connector for NoConnector {
    fn connect(&self, addr: SocketAddr, _: Duration) -> bool {
        panic!("preflight probed {addr}");
    }
}

#[cfg(unix)]
fn mode_of(path: &Path) -> u32 {
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777
}

fn home_env(home: &Path) -> impl Fn(&str) -> Option<String> {
    env_of(&[("HOME", home.to_str().unwrap())])
}

fn dest_for(home: &Path) -> PathBuf {
    home.join(".grok").join("config.toml")
}

fn install_ok(home: &Path, bin: Option<&Path>, set_default: bool) -> (PathBuf, String) {
    let resolver = FixedResolver::new(PUBLIC);
    let mut diag = Vec::new();
    let mut out = Vec::new();
    let dest = install(
        home_env(home),
        bin,
        Path::new(BIN),
        set_default,
        &resolver,
        &NoConnector,
        &mut diag,
        &mut out,
    )
    .unwrap();
    (dest, String::from_utf8(out).unwrap())
}

fn parse_written(path: &Path) -> DocumentMut {
    std::fs::read_to_string(path).unwrap().parse().unwrap()
}

fn assert_fields_tables(doc: &DocumentMut, command: &str) {
    assert_eq!(
        doc["auth_provider"]["fields"]["command"].as_str(),
        Some(command)
    );
    let args = doc["auth_provider"]["fields"]["args"].as_array().unwrap();
    assert_eq!(args.len(), 1);
    assert_eq!(args.get(0).and_then(|v| v.as_str()), Some("--token"));
    assert_eq!(
        doc["model"]["fields-core"]["model"].as_str(),
        Some(MODEL_ID)
    );
    assert_eq!(
        doc["model"]["fields-core"]["base_url"].as_str(),
        Some(BASE_URL)
    );
    assert_eq!(
        doc["model"]["fields-core"]["name"].as_str(),
        Some(MODEL_NAME)
    );
    assert_eq!(
        doc["model"]["fields-core"]["auth_provider"].as_str(),
        Some(AUTH_PROVIDER)
    );
    assert_eq!(
        doc["model"]["fields-core"]["context_window"].as_integer(),
        Some(CONTEXT_WINDOW)
    );
    assert_eq!(
        doc["model"]["fields-aux"]["model"].as_str(),
        Some(AUX_MODEL_ID)
    );
    assert_eq!(
        doc["model"]["fields-aux"]["base_url"].as_str(),
        Some(BASE_URL)
    );
    assert_eq!(
        doc["model"]["fields-aux"]["name"].as_str(),
        Some(AUX_MODEL_NAME)
    );
    assert_eq!(
        doc["model"]["fields-aux"]["auth_provider"].as_str(),
        Some(AUTH_PROVIDER)
    );
    assert_eq!(
        doc["model"]["fields-aux"]["context_window"].as_integer(),
        Some(CONTEXT_WINDOW)
    );
    assert_eq!(
        doc["model"]["fields-sec"]["model"].as_str(),
        Some(SEC_MODEL_ID)
    );
    assert_eq!(
        doc["model"]["fields-sec"]["base_url"].as_str(),
        Some(BASE_URL)
    );
    assert_eq!(
        doc["model"]["fields-sec"]["name"].as_str(),
        Some(SEC_MODEL_NAME)
    );
    assert_eq!(
        doc["model"]["fields-sec"]["auth_provider"].as_str(),
        Some(AUTH_PROVIDER)
    );
    assert_eq!(
        doc["model"]["fields-sec"]["context_window"].as_integer(),
        Some(CONTEXT_WINDOW)
    );
}

#[test]
fn config_path_is_under_home_grok() {
    assert_eq!(
        config_path(env_of(&[("HOME", "/h")])).unwrap(),
        PathBuf::from("/h/.grok/config.toml")
    );
    assert!(config_path(env_of(&[])).is_err());
    assert!(config_path(env_of(&[("HOME", "rel")])).is_err());
}

#[test]
fn fresh_install_creates_config_mode_0600_with_default() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let (dest, out) = install_ok(&home, None, false);
    assert_eq!(dest, dest_for(&home));
    assert!(dest.is_file());
    #[cfg(unix)]
    assert_eq!(mode_of(&dest), 0o600);
    #[cfg(unix)]
    assert_eq!(mode_of(dest.parent().unwrap()), 0o700);
    let doc = parse_written(&dest);
    assert_fields_tables(&doc, BIN);
    assert_eq!(doc["models"]["default"].as_str(), Some(MODEL_ID));
    let body = std::fs::read_to_string(&dest).unwrap();
    let core_at = body.find("[model.fields-core]").expect("fields-core table");
    let aux_at = body.find("[model.fields-aux]").expect("fields-aux table");
    let sec_at = body.find("[model.fields-sec]").expect("fields-sec table");
    assert!(core_at < aux_at, "{body}");
    assert!(aux_at < sec_at, "{body}");
    assert!(out.contains("Next:"), "{out}");
    assert!(out.contains("  1. fi-auth --login"), "{out}");
    assert!(
        !out.contains(&format!("{BIN} --login")),
        "Next: must print fi-auth --login, not the full binary path: {out}"
    );
    assert!(out.contains("grok"), "{out}");
}

#[test]
fn bin_override_is_written_into_auth_provider_command() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let override_bin = Path::new("/custom/path/fi-auth");
    let (dest, out) = install_ok(&home, Some(override_bin), false);
    let doc = parse_written(&dest);
    assert_fields_tables(&doc, override_bin.to_str().unwrap());
    assert!(out.contains("  1. fi-auth --login"), "{out}");
    assert!(
        !out.contains(&format!("{} --login", override_bin.display())),
        "Next: must print fi-auth --login, not the --bin path: {out}"
    );
}

#[test]
fn merge_preserves_comments_unrelated_tables_and_existing_default() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let grok = home.join(".grok");
    std::fs::create_dir_all(&grok).unwrap();
    let dest = dest_for(&home);
    let existing = r#"# keep this header
[cli]
auto_update = true # inline

# another model
[model.other]
model = "other"
base_url = "https://example.invalid/v1"

[auth_provider.other]
command = "/usr/bin/other"
args = ["token"]

[models]
default = "other" # keep me
web_search = "other"

[ui]
max_thoughts_width = 120
"#;
    std::fs::write(&dest, existing).unwrap();
    let (_, out) = install_ok(&home, None, false);
    let body = std::fs::read_to_string(&dest).unwrap();
    assert!(body.contains("# keep this header"), "{body}");
    assert!(body.contains("# another model"), "{body}");
    assert!(body.contains("# keep me"), "{body}");
    assert!(body.contains("auto_update = true"), "{body}");
    let doc = parse_written(&dest);
    assert_fields_tables(&doc, BIN);
    assert_eq!(doc["models"]["default"].as_str(), Some("other"));
    assert_eq!(doc["models"]["web_search"].as_str(), Some("other"));
    assert_eq!(doc["model"]["other"]["model"].as_str(), Some("other"));
    assert_eq!(
        doc["auth_provider"]["other"]["command"].as_str(),
        Some("/usr/bin/other")
    );
    assert_eq!(doc["ui"]["max_thoughts_width"].as_integer(), Some(120));
    assert!(out.contains("--set-default"), "{out}");
    assert!(out.contains("fields-core"), "{out}");
    assert!(out.contains("grok"), "{out}");
    #[cfg(unix)]
    assert_eq!(mode_of(&dest), 0o600);
}

#[test]
fn set_default_overwrites_existing_default() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let grok = home.join(".grok");
    std::fs::create_dir_all(&grok).unwrap();
    let dest = dest_for(&home);
    std::fs::write(
        &dest,
        "[models]\ndefault = \"other\"\nweb_search = \"other\"\n",
    )
    .unwrap();
    install_ok(&home, None, true);
    let doc = parse_written(&dest);
    assert_eq!(doc["models"]["default"].as_str(), Some(MODEL_ID));
    assert_eq!(doc["models"]["web_search"].as_str(), Some("other"));
}

#[test]
fn rerunning_install_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let (dest, _) = install_ok(&home, None, false);
    let first = std::fs::read_to_string(&dest).unwrap();
    install_ok(&home, None, false);
    let second = std::fs::read_to_string(&dest).unwrap();
    assert_eq!(first, second);
    #[cfg(unix)]
    assert_eq!(mode_of(&dest), 0o600);
    let leftovers: Vec<_> = std::fs::read_dir(dest.parent().unwrap())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn invalid_existing_toml_fails_without_modifying_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let grok = home.join(".grok");
    std::fs::create_dir_all(&grok).unwrap();
    let dest = dest_for(&home);
    let invalid = "[[[not toml\n# keep me\n";
    std::fs::write(&dest, invalid).unwrap();
    let resolver = FixedResolver::new(PUBLIC);
    let mut diag = Vec::new();
    let mut out = Vec::new();
    let err = install(
        home_env(&home),
        None,
        Path::new(BIN),
        false,
        &resolver,
        &NoConnector,
        &mut diag,
        &mut out,
    )
    .unwrap_err();
    assert!(err.contains("invalid TOML"), "{err}");
    assert_eq!(std::fs::read_to_string(&dest).unwrap(), invalid);
    assert!(out.is_empty());
}

#[test]
fn preflight_failure_does_not_write_or_create_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let dest = dest_for(&home);
    let resolver = FixedResolver::new(PRIVATE);
    let mut diag = Vec::new();
    let mut out = Vec::new();
    let err = install(
        home_env(&home),
        None,
        Path::new(BIN),
        false,
        &resolver,
        &NoConnector,
        &mut diag,
        &mut out,
    )
    .unwrap_err();
    assert!(err.contains("private or mesh"), "{err}");
    assert!(!dest.exists(), "preflight failure wrote {}", dest.display());
    assert!(!home.join(".grok").exists());
    assert!(out.is_empty());
}

#[test]
fn preflight_failure_leaves_existing_file_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let grok = home.join(".grok");
    std::fs::create_dir_all(&grok).unwrap();
    let dest = dest_for(&home);
    let existing = "# keep\n[models]\ndefault = \"other\"\n";
    std::fs::write(&dest, existing).unwrap();
    let resolver = FixedResolver::new(PRIVATE);
    let mut diag = Vec::new();
    let mut out = Vec::new();
    let err = install(
        home_env(&home),
        None,
        Path::new(BIN),
        true,
        &resolver,
        &NoConnector,
        &mut diag,
        &mut out,
    )
    .unwrap_err();
    assert!(err.contains("private or mesh"), "{err}");
    assert_eq!(std::fs::read_to_string(&dest).unwrap(), existing);
}

#[test]
fn relative_bin_and_missing_or_relative_home_fail_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let resolver = FixedResolver::new(PUBLIC);
    let mut diag = Vec::new();
    let mut out = Vec::new();
    let rel = install(
        home_env(&home),
        Some(Path::new("relative/fi-auth")),
        Path::new(BIN),
        false,
        &resolver,
        &NoConnector,
        &mut diag,
        &mut out,
    )
    .unwrap_err();
    assert!(rel.contains("absolute"), "{rel}");
    assert!(!dest_for(&home).exists());

    let missing = install(
        env_of(&[]),
        None,
        Path::new(BIN),
        false,
        &resolver,
        &NoConnector,
        &mut diag,
        &mut out,
    )
    .unwrap_err();
    assert!(missing.contains("HOME"), "{missing}");

    let relative_home = install(
        env_of(&[("HOME", "not-absolute")]),
        None,
        Path::new(BIN),
        false,
        &resolver,
        &NoConnector,
        &mut diag,
        &mut out,
    )
    .unwrap_err();
    assert!(relative_home.contains("HOME"), "{relative_home}");
}

#[test]
fn merge_config_is_available_for_invalid_toml() {
    let err = merge_config(Some("nope = ["), Path::new(BIN), false).unwrap_err();
    assert!(err.contains("invalid TOML"), "{err}");
}

fn bin_cmd(args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fi-auth"));
    cmd.args(args).env_clear();
    cmd
}

#[test]
fn cli_grok_install_flags_are_documented() {
    let help = bin_cmd(&["--help"]).output().unwrap();
    assert!(help.status.success());
    let usage = String::from_utf8(help.stderr).unwrap();
    assert!(usage.contains("--install grok"), "{usage}");
    assert!(usage.contains("--bin PATH"), "{usage}");
    assert!(usage.contains("--set-default"), "{usage}");
    assert!(
        usage.contains(
            "usage: fi-auth [--token|--login|--logout|--password|--mfa-register|--install grok|goose]"
        ),
        "{usage}"
    );
    assert!(!usage.contains("grok-build"), "{usage}");
}

#[test]
fn cli_invalid_grok_flags_exit_2() {
    for args in [
        vec!["--install", "grok", "--bin"],
        vec!["--install", "grok", "--unknown"],
        vec!["--install", "grok", "--bin", "/abs/fi-auth", "extra"],
        vec!["--install", "grok", "-b", "/abs/fi-auth"],
        vec!["--install", "grok", "--set-default", "--set-default"],
        vec![
            "--install",
            "grok",
            "--bin",
            "/a/fi-auth",
            "--bin",
            "/b/fi-auth",
        ],
        vec!["--install", "grok", "--bin", ""],
        vec!["grok-build"],
        vec!["grok-build", "install"],
        vec!["unknown"],
        vec!["install"],
        vec!["install", "grok"],
        vec!["install", "unknown"],
        vec!["--install"],
        vec!["--install", "unknown"],
        vec!["--bin", "/abs/fi-auth"],
        vec!["--set-default"],
        vec!["--token", "--install", "grok"],
        vec!["--install", "grok", "login"],
        vec!["login", "--install", "grok"],
    ] {
        let out = bin_cmd(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(err.contains("usage: fi-auth"), "{args:?}: {err}");
    }
}

#[test]
fn cli_old_grok_install_points_to_install_grok() {
    for args in [
        vec!["grok"],
        vec!["grok", "install"],
        vec!["grok", "install", "--bin", "/abs/fi-auth"],
        vec!["grok", "uninstall"],
    ] {
        let out = bin_cmd(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(
            err.contains("use 'fi-auth --install grok' instead"),
            "{args:?}: {err}"
        );
    }
}

#[test]
fn cli_flag_order_is_accepted() {
    let dir = tempfile::tempdir().unwrap();
    for args in [
        vec!["--install", "grok"],
        vec!["--install", "grok", "--bin", "/abs/fi-auth"],
        vec!["--install", "grok", "--set-default"],
        vec![
            "--install",
            "grok",
            "--bin",
            "/abs/fi-auth",
            "--set-default",
        ],
        vec![
            "--install",
            "grok",
            "--set-default",
            "--bin",
            "/abs/fi-auth",
        ],
        vec!["--bin", "/abs/fi-auth", "--install", "grok"],
        vec!["--set-default", "--install", "grok"],
        vec![
            "--bin",
            "/abs/fi-auth",
            "--set-default",
            "--install",
            "grok",
        ],
        vec![
            "--install",
            "--bin",
            "/abs/fi-auth",
            "grok",
            "--set-default",
        ],
    ] {
        let out = bin_cmd(&args)
            .env("HOME", dir.path())
            .env(
                "FIELDS_OIDC_ISSUER",
                "https://192.168.1.1/application/o/fi-auth/",
            )
            .env("FIELDS_OIDC_CLIENT_ID", "fi-auth-test")
            .output()
            .unwrap();
        assert_ne!(out.status.code(), Some(2), "{args:?}");
        assert!(!out.status.success(), "{args:?}");
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(err.contains("private or mesh"), "{args:?}: {err}");
        assert!(!dir.path().join(".grok/config.toml").exists(), "{args:?}");
    }
}

#[test]
fn cli_relative_bin_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let out = bin_cmd(&["--install", "grok", "--bin", "relative/fi-auth"])
        .env("HOME", dir.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("absolute"), "{err}");
    assert!(!dir.path().join(".grok/config.toml").exists());
}

#[test]
fn cli_preflight_failure_does_not_write() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join(".grok/config.toml");
    let out = bin_cmd(&["--install", "grok"])
        .env("HOME", dir.path())
        .env(
            "FIELDS_OIDC_ISSUER",
            "https://192.168.1.1/application/o/fi-auth/",
        )
        .env("FIELDS_OIDC_CLIENT_ID", "fi-auth-test")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_ne!(out.status.code(), Some(2));
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("private or mesh"), "{err}");
    assert!(!dest.exists());
}

#[test]
fn cli_missing_or_relative_home_fails_clearly() {
    let missing = bin_cmd(&["--install", "grok"]).output().unwrap();
    assert!(!missing.status.success());
    let err = String::from_utf8(missing.stderr).unwrap();
    assert!(err.contains("HOME"), "{err}");

    let relative = bin_cmd(&["--install", "grok"])
        .env("HOME", "not-absolute")
        .output()
        .unwrap();
    assert!(!relative.status.success());
    let err = String::from_utf8(relative.stderr).unwrap();
    assert!(err.contains("HOME"), "{err}");
}

#[test]
fn parse_install_args_from_lib() {
    assert!(parse_install_args(&["--set-default", "--bin", "/x"]).is_some());
    assert!(parse_install_args(&["--bin"]).is_none());
}

#[test]
fn install_grok_configures_token_flag_and_warns_on_stale_fi_token() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let stale_dir = dir.path().join("stale-bin");
    std::fs::create_dir_all(&stale_dir).unwrap();
    std::fs::write(stale_dir.join("fi-token"), b"stale").unwrap();
    let resolver = FixedResolver::new(PUBLIC);
    let mut diag = Vec::new();
    let mut out = Vec::new();
    let dest = install(
        env_of(&[
            ("HOME", home.to_str().unwrap()),
            ("PATH", stale_dir.to_str().unwrap()),
        ]),
        None,
        Path::new(BIN),
        false,
        &resolver,
        &NoConnector,
        &mut diag,
        &mut out,
    )
    .unwrap();
    let diag = String::from_utf8(diag).unwrap();
    assert!(
        diag.contains("stale") && diag.contains("fi-token"),
        "expected a stale fi-token warning, got {diag:?}"
    );
    let doc = parse_written(&dest);
    assert_fields_tables(&doc, BIN);
}
