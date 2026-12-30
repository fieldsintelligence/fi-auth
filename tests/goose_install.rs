//! Goose provider install: paths, JSON, atomic write, preflight abort, CLI.
//!
//! Fakes only: no DNS, no TCP, no real personal data.
#![cfg(unix)]

use fi_auth::goose::{
    build_provider_json, config_dir, install, install_from_template, provider_destination,
    write_provider_file, PROVIDER_TEMPLATE,
};
use fi_auth::preflight::{Connector, Resolver};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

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

struct PanicResolver;

impl Resolver for PanicResolver {
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        panic!("preflight resolved {host} before the https check");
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

fn install_ok(root: &Path, bin: Option<&Path>) -> PathBuf {
    install_ok_with_output(root, bin).0
}

fn install_ok_with_output(root: &Path, bin: Option<&Path>) -> (PathBuf, String) {
    let home = root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let resolver = FixedResolver::new(PUBLIC);
    let mut diag = Vec::new();
    let mut out = Vec::new();
    let dest = install(
        env_of(&[
            ("HOME", home.to_str().unwrap()),
            ("GOOSE_PATH_ROOT", root.join("goose-root").to_str().unwrap()),
        ]),
        bin,
        Path::new(BIN),
        &resolver,
        &NoConnector,
        &mut diag,
        &mut out,
    )
    .unwrap();
    (dest, String::from_utf8(out).unwrap())
}

fn install_ok_with_diag(root: &Path) -> (PathBuf, String) {
    let home = root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let resolver = FixedResolver::new(PUBLIC);
    let mut diag = Vec::new();
    let mut out = Vec::new();
    let dest = install(
        env_of(&[
            ("HOME", home.to_str().unwrap()),
            ("GOOSE_PATH_ROOT", root.join("goose-root").to_str().unwrap()),
        ]),
        None,
        Path::new(BIN),
        &resolver,
        &NoConnector,
        &mut diag,
        &mut out,
    )
    .unwrap();
    (dest, String::from_utf8(diag).unwrap())
}

fn custom_providers_dir(root: &Path) -> PathBuf {
    root.join("goose-root/config/custom_providers")
}

fn write_legacy_provider(root: &Path, body: &str) -> PathBuf {
    let dir = custom_providers_dir(root);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("custom_fields_gateway.json");
    std::fs::write(&path, body).unwrap();
    path
}

fn owned_legacy_json(command: &str) -> String {
    format!(
        r#"{{
  "name": "custom_fields_gateway",
  "auth": {{
    "command": {command},
    "args": ["--token"]
  }}
}}
"#,
        command = serde_json::to_string(command).unwrap()
    )
}

#[test]
fn config_dir_precedence_matches_goose() {
    #[cfg(windows)]
    let (g_abs, x_abs, h_abs) = (r"C:\g", r"C:\x", r"C:\h");
    #[cfg(not(windows))]
    let (g_abs, x_abs, h_abs) = ("/g", "/x", "/h");

    assert_eq!(
        config_dir(env_of(&[
            ("GOOSE_PATH_ROOT", g_abs),
            ("XDG_CONFIG_HOME", x_abs),
            ("HOME", h_abs),
        ]))
        .unwrap(),
        PathBuf::from(g_abs).join("config")
    );
    assert_eq!(
        config_dir(env_of(&[("XDG_CONFIG_HOME", x_abs), ("HOME", h_abs)])).unwrap(),
        PathBuf::from(x_abs).join("goose")
    );
    assert_eq!(
        config_dir(env_of(&[("HOME", h_abs)])).unwrap(),
        PathBuf::from(h_abs).join(".config").join("goose")
    );
    assert_eq!(
        config_dir(env_of(&[
            ("GOOSE_PATH_ROOT", "rel"),
            ("XDG_CONFIG_HOME", "also-rel"),
            ("HOME", h_abs),
        ]))
        .unwrap(),
        PathBuf::from(h_abs).join(".config").join("goose")
    );
    assert!(config_dir(env_of(&[])).is_err());
}

#[test]
fn destination_is_under_custom_providers() {
    let dest = provider_destination(Path::new("/g/config"));
    assert_eq!(
        dest,
        PathBuf::from("/g/config/custom_providers/custom_fields_intelligence_gateway.json")
    );
}

#[test]
fn provider_json_rewrites_command_with_serde() {
    let bin = Path::new("/tmp/fi token/\"q\"|pipe&and\\slash/fi-auth");
    let (body, base_url) = build_provider_json(PROVIDER_TEMPLATE, bin).unwrap();
    assert!(base_url.starts_with("https://"), "{base_url}");
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["auth"]["command"], bin.to_str().unwrap());
    assert_eq!(value["auth"]["args"], serde_json::json!(["--token"]));
    assert_ne!(value["auth"]["command"], "fi-auth");
}

#[test]
fn atomic_write_is_mode_0600_and_replaces_existing() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir
        .path()
        .join("custom_providers")
        .join("custom_fields_intelligence_gateway.json");
    write_provider_file(&dest, "{\"v\":1}\n").unwrap();
    #[cfg(unix)]
    assert_eq!(mode_of(&dest), 0o600);
    write_provider_file(&dest, "{\"v\":2}\n").unwrap();
    assert_eq!(std::fs::read_to_string(&dest).unwrap(), "{\"v\":2}\n");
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
fn install_writes_provider_after_preflight() {
    let dir = tempfile::tempdir().unwrap();
    let dest = install_ok(dir.path(), None);
    assert!(dest.is_file());
    #[cfg(unix)]
    assert_eq!(mode_of(&dest), 0o600);
    let value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&dest).unwrap()).unwrap();
    assert_eq!(value["auth"]["command"], BIN);
    assert_eq!(value["name"], "custom_fields_intelligence_gateway");
    assert_eq!(
        dest.file_name().and_then(|n| n.to_str()),
        Some("custom_fields_intelligence_gateway.json")
    );
    assert_eq!(value["base_url"], "https://ai.fieldsintelligence.com/v1");
    let models = value["models"].as_array().unwrap();
    assert_eq!(models.len(), 3);
    assert_eq!(models[0]["name"], "fields-core");
    assert_eq!(models[0]["context_limit"], 262144);
    assert_eq!(models[1]["name"], "fields-aux");
    assert_eq!(models[1]["context_limit"], 262144);
    assert_eq!(models[2]["name"], "fields-sec");
    assert_eq!(models[2]["context_limit"], 262144);
}

#[test]
fn install_next_step_prints_fi_auth_login_on_path() {
    let dir = tempfile::tempdir().unwrap();
    let (dest, out) = install_ok_with_output(dir.path(), None);
    assert!(dest.is_file());
    assert!(out.contains("Next:"), "{out}");
    assert!(out.contains("  1. fi-auth --login"), "{out}");
    assert!(
        !out.contains(&format!("{BIN} --login")),
        "Next: must print fi-auth --login, not the full binary path: {out}"
    );
    let value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&dest).unwrap()).unwrap();
    assert_eq!(value["auth"]["command"], BIN);
}

#[test]
fn bin_override_is_written_into_auth_command() {
    let dir = tempfile::tempdir().unwrap();
    let override_bin = Path::new("/custom/path/fi-auth");
    let (dest, out) = install_ok_with_output(dir.path(), Some(override_bin));
    let value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&dest).unwrap()).unwrap();
    assert_eq!(value["auth"]["command"], override_bin.to_str().unwrap());
    assert!(out.contains("  1. fi-auth --login"), "{out}");
    assert!(
        !out.contains(&format!("{} --login", override_bin.display())),
        "Next: must print fi-auth --login, not the --bin path: {out}"
    );
}

#[test]
fn preflight_failure_does_not_write_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let goose_root = dir.path().join("goose-root");
    let dest = provider_destination(&goose_root.join("config"));
    let resolver = FixedResolver::new(PRIVATE);
    let mut diag = Vec::new();
    let mut out = Vec::new();
    let err = install(
        env_of(&[
            ("HOME", home.to_str().unwrap()),
            ("GOOSE_PATH_ROOT", goose_root.to_str().unwrap()),
        ]),
        None,
        Path::new(BIN),
        &resolver,
        &NoConnector,
        &mut diag,
        &mut out,
    )
    .unwrap_err();
    assert!(err.contains("private or mesh"), "{err}");
    assert!(!dest.exists(), "preflight failure wrote {}", dest.display());
    assert!(out.is_empty());
}

#[test]
fn non_https_base_url_is_rejected_before_preflight() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let goose_root = dir.path().join("goose-root");
    let dest = provider_destination(&goose_root.join("config"));
    let template = PROVIDER_TEMPLATE.replace(
        "https://ai.fieldsintelligence.com/v1",
        "http://ai.fieldsintelligence.com/v1",
    );
    let mut diag = Vec::new();
    let mut out = Vec::new();
    let err = install_from_template(
        env_of(&[
            ("HOME", home.to_str().unwrap()),
            ("GOOSE_PATH_ROOT", goose_root.to_str().unwrap()),
        ]),
        None,
        Path::new(BIN),
        &template,
        &PanicResolver,
        &NoConnector,
        &mut diag,
        &mut out,
    )
    .unwrap_err();
    assert!(err.contains("https://"), "{err}");
    assert!(!dest.exists());
}

fn bin_cmd(args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fi-auth"));
    cmd.args(args).env_clear();
    cmd
}

#[test]
fn cli_goose_install_and_bin_are_accepted_flags() {
    let help = bin_cmd(&["--help"]).output().unwrap();
    assert!(help.status.success());
    let usage = String::from_utf8(help.stderr).unwrap();
    assert!(usage.contains("--install goose"), "{usage}");
    assert!(usage.contains("--bin PATH"), "{usage}");
    assert!(
        usage.contains(
            "usage: fi-auth [--token|--login|--logout|--password|--mfa-register|--install grok|goose]"
        ),
        "{usage}"
    );
}

#[test]
fn cli_install_goose_with_and_without_bin_are_accepted() {
    let dir = tempfile::tempdir().unwrap();
    for args in [
        vec!["--install", "goose"],
        vec!["--install", "goose", "--bin", "/abs/fi-auth"],
        vec!["--bin", "/abs/fi-auth", "--install", "goose"],
        vec!["--install", "--bin", "/abs/fi-auth", "goose"],
    ] {
        let out = bin_cmd(&args)
            .env("HOME", dir.path())
            .env("GOOSE_PATH_ROOT", dir.path().join("goose-root"))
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
        assert!(
            !dir.path()
                .join("goose-root/config/custom_providers/custom_fields_intelligence_gateway.json")
                .exists(),
            "{args:?}"
        );
    }
}

#[test]
fn cli_invalid_goose_flags_exit_2() {
    for args in [
        vec!["--install", "goose", "--bin"],
        vec!["--install", "goose", "--unknown"],
        vec!["--install", "goose", "--bin", "/abs/fi-auth", "extra"],
        vec!["--install", "goose", "-b", "/abs/fi-auth"],
        vec!["--install", "goose", "--set-default"],
        vec!["--install"],
        vec!["--install", "unknown"],
        vec!["install"],
        vec!["install", "goose"],
        vec!["install", "unknown"],
        vec!["--bin", "/abs/fi-auth"],
        vec!["--set-default"],
        vec!["--token", "--install", "goose"],
        vec!["--install", "goose", "login"],
        vec!["login", "--install", "goose"],
    ] {
        let out = bin_cmd(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(err.contains("usage: fi-auth"), "{args:?}: {err}");
    }
}

#[test]
fn cli_missing_install_harness_is_a_usage_error() {
    let out = bin_cmd(&["--install"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("--install requires a harness"), "{err}");
    assert!(err.contains("usage: fi-auth"), "{err}");
}

#[test]
fn cli_bare_install_subcommand_is_rejected() {
    for args in [
        vec!["install"],
        vec!["install", "goose"],
        vec!["install", "grok"],
    ] {
        let out = bin_cmd(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(err.contains("usage: fi-auth"), "{args:?}: {err}");
        assert!(
            !err.contains("install requires a harness"),
            "{args:?}: {err}"
        );
        assert!(!err.contains("unknown install target"), "{args:?}: {err}");
    }
}

#[test]
fn cli_unknown_install_harness_is_a_usage_error() {
    let out = bin_cmd(&["--install", "unknown"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("unknown install target"), "{err}");
    assert!(err.contains("usage: fi-auth"), "{err}");
}

#[test]
fn cli_old_goose_install_points_to_install_goose() {
    for args in [
        vec!["goose"],
        vec!["goose", "install"],
        vec!["goose", "install", "--bin", "/abs/fi-auth"],
        vec!["goose", "uninstall"],
    ] {
        let out = bin_cmd(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(
            err.contains("use 'fi-auth --install goose' instead"),
            "{args:?}: {err}"
        );
    }
}

#[test]
fn cli_relative_bin_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let out = bin_cmd(&["--install", "goose", "--bin", "relative/fi-auth"])
        .env("HOME", dir.path())
        .env("GOOSE_PATH_ROOT", dir.path().join("goose-root"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("absolute"), "{err}");
    let dest = dir
        .path()
        .join("goose-root/config/custom_providers/custom_fields_intelligence_gateway.json");
    assert!(!dest.exists());
}

#[test]
fn cli_preflight_failure_does_not_write() {
    let dir = tempfile::tempdir().unwrap();
    let goose_root = dir.path().join("goose-root");
    let dest = goose_root.join("config/custom_providers/custom_fields_intelligence_gateway.json");
    let out = bin_cmd(&["--install", "goose"])
        .env("HOME", dir.path())
        .env("GOOSE_PATH_ROOT", &goose_root)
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
fn cli_missing_home_fails_clearly() {
    let out = bin_cmd(&["--install", "goose"]).output().unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("HOME"), "{err}");
}

#[test]
fn install_goose_configures_token_flag_and_warns_on_stale_fi_token() {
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
            (
                "GOOSE_PATH_ROOT",
                dir.path().join("goose-root").to_str().unwrap(),
            ),
            ("PATH", stale_dir.to_str().unwrap()),
        ]),
        None,
        Path::new(BIN),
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
    let value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&dest).unwrap()).unwrap();
    assert_eq!(value["auth"]["args"], serde_json::json!(["--token"]));
}

#[test]
fn install_goose_is_quiet_when_path_has_no_stale_binary() {
    let dir = tempfile::tempdir().unwrap();
    let dest = install_ok(dir.path(), None);
    let value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&dest).unwrap()).unwrap();
    assert_eq!(value["auth"]["args"], serde_json::json!(["--token"]));
}

#[test]
fn install_writes_new_provider_file_name_and_id() {
    let dir = tempfile::tempdir().unwrap();
    let dest = install_ok(dir.path(), None);
    assert_eq!(
        dest,
        custom_providers_dir(dir.path()).join("custom_fields_intelligence_gateway.json")
    );
    assert!(dest.is_file());
    let value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&dest).unwrap()).unwrap();
    assert_eq!(value["name"], "custom_fields_intelligence_gateway");
    assert!(
        !custom_providers_dir(dir.path())
            .join("custom_fields_gateway.json")
            .exists(),
        "install must not write the legacy provider file"
    );
}

#[test]
fn install_removes_legacy_provider_owned_by_fi_auth() {
    let dir = tempfile::tempdir().unwrap();
    let legacy = write_legacy_provider(dir.path(), &owned_legacy_json("/opt/fi-auth/bin/fi-auth"));
    let (dest, diag) = install_ok_with_diag(dir.path());
    assert!(dest.is_file(), "new provider file must be written first");
    assert!(
        !legacy.exists(),
        "owned legacy provider must be removed after the new file is written"
    );
    assert!(
        diag.contains("fi-auth: removed legacy Goose provider custom_fields_gateway.json"),
        "{diag}"
    );
}

#[test]
fn install_removes_legacy_provider_owned_by_fi_auth_exe() {
    let dir = tempfile::tempdir().unwrap();
    let legacy = write_legacy_provider(
        dir.path(),
        &owned_legacy_json(r"C:\Program Files\fi-auth\fi-auth.exe"),
    );
    let dest = install_ok(dir.path(), None);
    assert!(dest.is_file());
    assert!(
        !legacy.exists(),
        "legacy provider whose command basename is fi-auth.exe must be removed"
    );
}

#[test]
fn install_keeps_legacy_provider_with_foreign_command() {
    let dir = tempfile::tempdir().unwrap();
    let body = owned_legacy_json("/usr/bin/other-token");
    let legacy = write_legacy_provider(dir.path(), &body);
    let (dest, diag) = install_ok_with_diag(dir.path());
    assert!(dest.is_file());
    assert_eq!(std::fs::read_to_string(&legacy).unwrap(), body);
    assert!(
        diag.contains(&legacy.display().to_string()),
        "kept-file note must name the path: {diag}"
    );
    assert!(
        !diag.contains("removed legacy Goose provider"),
        "must not claim removal of a foreign file: {diag}"
    );
}

#[test]
fn install_keeps_legacy_provider_with_foreign_name() {
    let dir = tempfile::tempdir().unwrap();
    let body = r#"{
  "name": "someone_elses_provider",
  "auth": {
    "command": "/opt/fi-auth/bin/fi-auth",
    "args": ["--token"]
  }
}
"#;
    let legacy = write_legacy_provider(dir.path(), body);
    let (dest, diag) = install_ok_with_diag(dir.path());
    assert!(dest.is_file());
    assert_eq!(std::fs::read_to_string(&legacy).unwrap(), body);
    assert!(
        diag.contains(&legacy.display().to_string()),
        "kept-file note must name the path: {diag}"
    );
    assert!(
        !diag.contains("removed legacy Goose provider"),
        "must not claim removal of a foreign file: {diag}"
    );
}

#[test]
fn install_keeps_legacy_provider_with_invalid_json() {
    let dir = tempfile::tempdir().unwrap();
    let body = "this is not json\n";
    let legacy = write_legacy_provider(dir.path(), body);
    let (dest, diag) = install_ok_with_diag(dir.path());
    assert!(dest.is_file());
    assert_eq!(std::fs::read_to_string(&legacy).unwrap(), body);
    assert!(
        diag.contains(&legacy.display().to_string()),
        "kept-file note must name the path: {diag}"
    );
    assert!(
        !diag.contains("removed legacy Goose provider"),
        "must not claim removal of invalid JSON: {diag}"
    );
}

#[test]
fn install_without_legacy_provider_prints_no_cleanup_note() {
    let dir = tempfile::tempdir().unwrap();
    let (dest, diag) = install_ok_with_diag(dir.path());
    assert!(dest.is_file());
    assert!(
        !diag.contains("legacy Goose provider"),
        "no legacy file means no cleanup note: {diag}"
    );
    assert!(
        !diag.contains("custom_fields_gateway.json"),
        "no legacy file means no cleanup note: {diag}"
    );
}

#[test]
fn install_goose_legacy_cleanup_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let legacy = write_legacy_provider(dir.path(), &owned_legacy_json(BIN));
    let (first, first_diag) = install_ok_with_diag(dir.path());
    assert!(first.is_file());
    assert!(!legacy.exists());
    assert!(
        first_diag.contains("fi-auth: removed legacy Goose provider custom_fields_gateway.json"),
        "{first_diag}"
    );
    let first_body = std::fs::read_to_string(&first).unwrap();

    let (second, second_diag) = install_ok_with_diag(dir.path());
    assert_eq!(second, first);
    assert_eq!(std::fs::read_to_string(&second).unwrap(), first_body);
    assert!(!legacy.exists());
    assert!(
        !second_diag.contains("legacy Goose provider"),
        "re-running install must not print a cleanup note: {second_diag}"
    );
    assert!(
        !second_diag.contains("custom_fields_gateway.json"),
        "re-running install must not print a cleanup note: {second_diag}"
    );
}

#[test]
fn preflight_failure_does_not_remove_legacy_provider() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let body = owned_legacy_json(BIN);
    let legacy = write_legacy_provider(dir.path(), &body);
    let dest = provider_destination(&dir.path().join("goose-root/config"));
    let resolver = FixedResolver::new(PRIVATE);
    let mut diag = Vec::new();
    let mut out = Vec::new();
    let err = install(
        env_of(&[
            ("HOME", home.to_str().unwrap()),
            (
                "GOOSE_PATH_ROOT",
                dir.path().join("goose-root").to_str().unwrap(),
            ),
        ]),
        None,
        Path::new(BIN),
        &resolver,
        &NoConnector,
        &mut diag,
        &mut out,
    )
    .unwrap_err();
    assert!(err.contains("private or mesh"), "{err}");
    assert!(!dest.exists(), "preflight failure wrote {}", dest.display());
    assert_eq!(
        std::fs::read_to_string(&legacy).unwrap(),
        body,
        "legacy file must stay until the new file is written"
    );
}
