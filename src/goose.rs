//! Install the Fields Intelligence custom provider for Goose.
//!
//! `fi-auth --install goose` writes [`PROVIDER_FILE`] into Goose's config
//! directory. The `fi-auth` binary is already built or installed; this
//! module does not invoke `cargo`, `install`, or `sed`.
//!
//! Path resolution, JSON rewriting, preflight, and the file write are
//! separate so tests can inject env values and fake [`Resolver`] /
//! [`Connector`] implementations.

use crate::install;
use crate::preflight::{Connector, Resolver};
use serde_json::Value;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Provider template. The same file `tests/provider_json.rs` reads.
pub const PROVIDER_TEMPLATE: &str =
    include_str!("../integrations/goose/custom_fields_intelligence_gateway.json");

/// File name Goose loads from `custom_providers/`.
pub const PROVIDER_FILE: &str = "custom_fields_intelligence_gateway.json";

/// Previous provider file written by earlier `fi-auth --install goose` runs.
pub const LEGACY_PROVIDER_FILE: &str = "custom_fields_gateway.json";

/// Previous provider id written into [`LEGACY_PROVIDER_FILE`].
pub const LEGACY_PROVIDER_NAME: &str = "custom_fields_gateway";

fn absolute(v: Option<String>) -> Option<PathBuf> {
    v.map(PathBuf::from).filter(|p| p.is_absolute())
}

#[cfg(windows)]
fn platform_goose_config_dir(env: &impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    absolute(env("APPDATA"))
        .map(|d| d.join("Block").join("goose").join("config"))
        .or_else(|| absolute(env("USERPROFILE")).map(|h| h.join(".config").join("goose")))
        .or_else(|| absolute(env("HOME")).map(|h| h.join(".config").join("goose")))
}

#[cfg(not(windows))]
fn platform_goose_config_dir(env: &impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    absolute(env("HOME")).map(|h| h.join(".config").join("goose"))
}

/// Goose config directory.
///
/// Same precedence as Goose's `Paths::config_dir()`:
/// 1. `$GOOSE_PATH_ROOT/config` when `GOOSE_PATH_ROOT` is absolute
/// 2. `$XDG_CONFIG_HOME/goose` when `XDG_CONFIG_HOME` is absolute
/// 3. On Windows, `%APPDATA%\Block\goose\config` when `APPDATA` is absolute,
///    else `%USERPROFILE%\.config\goose`
/// 4. `$HOME/.config/goose` when `HOME` is absolute
///
/// A relative or empty value is ignored. Missing or relative home/config
/// variables return an error when no override supplies an absolute path.
pub fn config_dir(env: impl Fn(&str) -> Option<String>) -> Result<PathBuf, String> {
    if let Some(root) = absolute(env("GOOSE_PATH_ROOT")) {
        return Ok(root.join("config"));
    }
    if let Some(xdg) = absolute(env("XDG_CONFIG_HOME")) {
        return Ok(xdg.join("goose"));
    }
    match platform_goose_config_dir(&env) {
        Some(dir) => Ok(dir),
        None => Err(
            "cannot locate the Goose config directory (set HOME, or GOOSE_PATH_ROOT or XDG_CONFIG_HOME, to an absolute path)"
                .into(),
        ),
    }
}

/// `<goose_config>/custom_providers/custom_fields_intelligence_gateway.json`.
pub fn provider_destination(goose_config: &Path) -> PathBuf {
    goose_config.join("custom_providers").join(PROVIDER_FILE)
}

/// `<goose_config>/custom_providers/` plus [`LEGACY_PROVIDER_FILE`].
pub fn legacy_provider_destination(goose_config: &Path) -> PathBuf {
    goose_config
        .join("custom_providers")
        .join(LEGACY_PROVIDER_FILE)
}

fn command_basename(command: &str) -> &str {
    command.rsplit(['/', '\\']).next().unwrap_or(command)
}

/// True when `contents` is a provider file written by fi-auth: JSON with
/// `name` equal to [`LEGACY_PROVIDER_NAME`], `auth.args` equal to
/// `["--token"]`, and `auth.command` whose basename is `fi-auth` or
/// `fi-auth.exe`.
pub fn legacy_provider_owned_by_fi_auth(contents: &str) -> bool {
    let Ok(value) = serde_json::from_str::<Value>(contents) else {
        return false;
    };
    if value.get("name").and_then(Value::as_str) != Some(LEGACY_PROVIDER_NAME) {
        return false;
    }
    let Some(auth) = value.get("auth") else {
        return false;
    };
    if auth.get("args") != Some(&serde_json::json!(["--token"])) {
        return false;
    }
    let Some(command) = auth.get("command").and_then(Value::as_str) else {
        return false;
    };
    matches!(command_basename(command), "fi-auth" | "fi-auth.exe")
}

/// After the new provider file is in place, remove [`LEGACY_PROVIDER_FILE`]
/// from the same `custom_providers` directory when it is clearly fi-auth's.
/// A file that fails the ownership checks is left in place and noted on
/// `diag`. Missing files produce no note.
fn cleanup_legacy_provider(goose_config: &Path, diag: &mut dyn Write) {
    let legacy = legacy_provider_destination(goose_config);
    if !legacy.exists() {
        return;
    }
    let owned = std::fs::read_to_string(&legacy)
        .ok()
        .is_some_and(|contents| legacy_provider_owned_by_fi_auth(&contents));
    if owned {
        match std::fs::remove_file(&legacy) {
            Ok(()) => {
                let _ = writeln!(
                    diag,
                    "fi-auth: removed legacy Goose provider {LEGACY_PROVIDER_FILE}"
                );
            }
            Err(_) => {
                let _ = writeln!(
                    diag,
                    "fi-auth: left {} in place; could not remove the legacy Goose provider file",
                    legacy.display()
                );
            }
        }
        return;
    }
    let _ = writeln!(
        diag,
        "fi-auth: left {} in place; it is not an fi-auth Goose provider file",
        legacy.display()
    );
}

/// Flags for `--install goose`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstallArgs<'a> {
    pub bin: Option<&'a str>,
}

/// Parse flags for `--install goose`. Only `--bin PATH` is accepted.
/// Unknown flags or extra arguments are rejected. An empty `--bin` value
/// is kept so [`resolve_bin`] can reject it.
pub fn parse_install_args<'a>(args: &'a [&'a str]) -> Option<InstallArgs<'a>> {
    match args {
        [] => Some(InstallArgs { bin: None }),
        ["--bin", path] => Some(InstallArgs { bin: Some(path) }),
        _ => None,
    }
}

/// Absolute path written into `auth.command`.
///
/// `--bin` wins when present. Otherwise `current_exe` is used. Both must be
/// absolute so Goose can run the command without a shell or `PATH` lookup.
pub fn resolve_bin(bin_override: Option<&Path>, current_exe: &Path) -> Result<PathBuf, String> {
    install::resolve_bin(bin_override, current_exe)
}

/// `base_url` must start with `https://` before any preflight runs.
pub fn require_https_base_url(base_url: &str) -> Result<(), String> {
    install::require_https_base_url("provider base_url", base_url)
}

/// Parse `template`, set `auth.command` to `bin`, and return pretty JSON
/// plus the provider `base_url`.
pub fn build_provider_json(template: &str, bin: &Path) -> Result<(String, String), String> {
    let mut value: Value =
        serde_json::from_str(template).map_err(|e| format!("provider JSON is invalid: {e}"))?;
    let base_url = value
        .get("base_url")
        .and_then(Value::as_str)
        .ok_or_else(|| "provider JSON has no base_url".to_string())?
        .to_string();
    let command = bin
        .to_str()
        .ok_or_else(|| "fi-auth binary path is not valid UTF-8".to_string())?;
    let auth = value
        .get_mut("auth")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| "provider JSON has no auth object".to_string())?;
    if !auth.contains_key("command") {
        return Err("provider JSON has no auth.command".into());
    }
    auth.insert("command".into(), Value::String(command.to_string()));
    auth.insert("args".into(), serde_json::json!(["--token"]));
    let mut body = serde_json::to_string_pretty(&value)
        .map_err(|e| format!("cannot serialize provider JSON: {e}"))?;
    body.push('\n');
    Ok((body, base_url))
}

/// Configured issuer, then the provider `base_url`, through [`crate::preflight::run`].
pub fn run_install_preflight(
    issuer: &str,
    base_url: &str,
    resolver: &dyn Resolver,
    connector: &dyn Connector,
    err: &mut dyn Write,
) -> Result<(), String> {
    install::run_install_preflight(issuer, base_url, resolver, connector, err)
}

/// Write `body` to `path` atomically. On Unix the file is mode `0600`.
/// Creates `custom_providers/` (and missing parents) when needed.
pub fn write_provider_file(path: &Path, body: &str) -> Result<(), String> {
    install::write_atomic_private(path, body, PROVIDER_FILE)
}

/// Resolve paths, rewrite the provider JSON, preflight, then write the file.
///
/// Preflight failure leaves any existing provider file untouched and does
/// not create a new one.
#[allow(clippy::too_many_arguments)]
pub fn install(
    env: impl Fn(&str) -> Option<String>,
    bin_override: Option<&Path>,
    current_exe: &Path,
    resolver: &dyn Resolver,
    connector: &dyn Connector,
    diag: &mut dyn Write,
    out: &mut dyn Write,
) -> Result<PathBuf, String> {
    install_from_template(
        env,
        bin_override,
        current_exe,
        PROVIDER_TEMPLATE,
        resolver,
        connector,
        diag,
        out,
    )
}

/// [`install`] with an explicit provider template. Production uses
/// [`PROVIDER_TEMPLATE`]. Tests pass a mutated copy to cover a bad `base_url`.
#[allow(clippy::too_many_arguments)]
pub fn install_from_template(
    env: impl Fn(&str) -> Option<String>,
    bin_override: Option<&Path>,
    current_exe: &Path,
    template: &str,
    resolver: &dyn Resolver,
    connector: &dyn Connector,
    diag: &mut dyn Write,
    out: &mut dyn Write,
) -> Result<PathBuf, String> {
    install::warn_stale_previous_binary(&env, diag);
    let goose_config = config_dir(&env)?;
    let dest = provider_destination(&goose_config);
    let bin = resolve_bin(bin_override, current_exe)?;
    let (body, base_url) = build_provider_json(template, &bin)?;
    require_https_base_url(&base_url)?;
    let cfg = install::load_install_config(&env)?;
    run_install_preflight(&cfg.issuer, &base_url, resolver, connector, diag)?;
    write_provider_file(&dest, &body)?;
    cleanup_legacy_provider(&goose_config, diag);
    let _ = writeln!(out, "Installed {}", dest.display());
    let _ = writeln!(out);
    let _ = writeln!(out, "Next:");
    let _ = writeln!(out, "  1. fi-auth --login");
    let _ = writeln!(out, "     (defaults to the fi-auth client)");
    let _ = writeln!(
        out,
        "  2. In Goose, pick the \"Fields Intelligence\" provider and model fields-core (or fields-aux or fields-sec)."
    );
    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |k| map.get(k).cloned()
    }

    fn abs(rel: &str) -> String {
        #[cfg(windows)]
        {
            format!("C:\\{}", rel.trim_start_matches('/').replace('/', "\\"))
        }
        #[cfg(not(windows))]
        {
            format!("/{}", rel.trim_start_matches('/'))
        }
    }

    #[test]
    fn goose_path_root_wins_when_absolute() {
        let root = abs("goose-root");
        let xdg = abs("xdg");
        let home = abs("home/u");
        let dir = config_dir(env_of(&[
            ("GOOSE_PATH_ROOT", &root),
            ("XDG_CONFIG_HOME", &xdg),
            ("HOME", &home),
        ]))
        .unwrap();
        assert_eq!(dir, PathBuf::from(&root).join("config"));
    }

    #[test]
    fn xdg_config_home_used_when_goose_root_missing_or_relative() {
        let xdg = abs("xdg");
        let home = abs("home/u");
        let from_xdg = config_dir(env_of(&[("XDG_CONFIG_HOME", &xdg), ("HOME", &home)])).unwrap();
        assert_eq!(from_xdg, PathBuf::from(&xdg).join("goose"));

        let relative_root = config_dir(env_of(&[
            ("GOOSE_PATH_ROOT", "relative-root"),
            ("XDG_CONFIG_HOME", &xdg),
            ("HOME", &home),
        ]))
        .unwrap();
        assert_eq!(relative_root, PathBuf::from(&xdg).join("goose"));
    }

    #[test]
    fn home_fallback_and_relative_xdg_ignored() {
        let home = abs("home/u");
        let dir = config_dir(env_of(&[("XDG_CONFIG_HOME", "rel-xdg"), ("HOME", &home)])).unwrap();
        assert_eq!(dir, PathBuf::from(&home).join(".config").join("goose"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_appdata_and_userprofile_fallbacks() {
        let appdata = r"C:\Users\alice\AppData\Roaming";
        let profile = r"C:\Users\alice";
        assert_eq!(
            config_dir(env_of(&[("APPDATA", appdata), ("USERPROFILE", profile)])).unwrap(),
            PathBuf::from(appdata)
                .join("Block")
                .join("goose")
                .join("config")
        );
        assert_eq!(
            config_dir(env_of(&[("USERPROFILE", profile)])).unwrap(),
            PathBuf::from(profile).join(".config").join("goose")
        );
    }

    #[test]
    fn missing_or_relative_home_fails_when_no_absolute_override() {
        let missing = config_dir(env_of(&[])).unwrap_err();
        assert!(missing.contains("HOME"), "{missing}");
        let relative = config_dir(env_of(&[("HOME", "not-absolute")])).unwrap_err();
        assert!(relative.contains("HOME"), "{relative}");
        let empty = config_dir(env_of(&[("HOME", "")])).unwrap_err();
        assert!(empty.contains("HOME"), "{empty}");
    }

    #[test]
    fn absolute_goose_root_does_not_need_home() {
        let root = abs("goose-root");
        let dir = config_dir(env_of(&[("GOOSE_PATH_ROOT", &root)])).unwrap();
        assert_eq!(dir, PathBuf::from(&root).join("config"));
    }

    #[test]
    fn provider_json_sets_auth_command_including_sed_breakers() {
        let bin = Path::new("/opt/fi token/\"weird\"|bin&x\\y/fi-auth");
        let (body, base_url) = build_provider_json(PROVIDER_TEMPLATE, bin).unwrap();
        assert_eq!(base_url, "https://ai.fieldsintelligence.com/v1");
        let value: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(value["auth"]["command"], bin.to_str().unwrap());
        assert_eq!(value["auth"]["args"], serde_json::json!(["--token"]));
        assert_eq!(value["name"], "custom_fields_intelligence_gateway");
        assert_eq!(value["models"][0]["name"], "fields-core");
        assert_eq!(value["models"][0]["context_limit"], 262144);
        assert_eq!(value["models"][1]["name"], "fields-aux");
        assert_eq!(value["models"][1]["context_limit"], 262144);
        assert_eq!(value["models"][2]["name"], "fields-sec");
        assert_eq!(value["models"][2]["context_limit"], 262144);
        assert_eq!(value["models"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn https_base_url_is_required() {
        assert!(require_https_base_url("https://ai.fieldsintelligence.com/v1").is_ok());
        for bad in [
            "http://ai.fieldsintelligence.com/v1",
            "https:/missing-slash",
            "ai.fieldsintelligence.com/v1",
            "",
        ] {
            let err = require_https_base_url(bad).unwrap_err();
            assert!(err.contains("https://"), "{err}");
        }
    }

    #[test]
    fn parse_install_args_accepts_bin() {
        assert_eq!(parse_install_args(&[]), Some(InstallArgs { bin: None }));
        assert_eq!(
            parse_install_args(&["--bin", "/opt/fi-auth"]),
            Some(InstallArgs {
                bin: Some("/opt/fi-auth")
            })
        );
        assert_eq!(
            parse_install_args(&["--bin", ""]),
            Some(InstallArgs { bin: Some("") })
        );
    }

    #[test]
    fn parse_install_args_rejects_bad_flags() {
        for args in [
            vec!["--bin"],
            vec!["--unknown"],
            vec!["--bin", "/a", "extra"],
            vec!["-b", "/a"],
            vec!["--set-default"],
            vec!["--bin", "/a", "--bin", "/b"],
        ] {
            assert!(parse_install_args(&args).is_none(), "{args:?}");
        }
    }

    #[test]
    fn resolve_bin_requires_absolute_paths() {
        let exe_s = abs("usr/local/bin/fi-auth");
        let opt_s = abs("opt/fi-auth");
        let exe = Path::new(&exe_s);
        assert_eq!(resolve_bin(None, exe).unwrap(), exe);
        assert_eq!(
            resolve_bin(Some(Path::new(&opt_s)), exe).unwrap(),
            PathBuf::from(&opt_s)
        );
        let rel = resolve_bin(Some(Path::new("fi-auth")), exe).unwrap_err();
        assert!(rel.contains("absolute"), "{rel}");
        let rel_exe = resolve_bin(None, Path::new("target/debug/fi-auth")).unwrap_err();
        assert!(rel_exe.contains("absolute"), "{rel_exe}");
    }

    fn owned_legacy(command: &str) -> String {
        format!(
            r#"{{"name":"{LEGACY_PROVIDER_NAME}","auth":{{"command":{},"args":["--token"]}}}}"#,
            serde_json::to_string(command).unwrap()
        )
    }

    #[test]
    fn legacy_provider_owned_when_name_args_and_fi_auth_command_match() {
        assert!(legacy_provider_owned_by_fi_auth(&owned_legacy(
            "/opt/fi-auth/bin/fi-auth"
        )));
        assert!(legacy_provider_owned_by_fi_auth(&owned_legacy("fi-auth")));
        assert!(legacy_provider_owned_by_fi_auth(&owned_legacy(
            r"C:\Program Files\fi-auth\fi-auth.exe"
        )));
        assert!(legacy_provider_owned_by_fi_auth(&owned_legacy(
            "/opt/fi-auth/fi-auth.exe"
        )));
    }

    #[test]
    fn legacy_provider_not_owned_for_foreign_command_name_args_or_invalid_json() {
        assert!(!legacy_provider_owned_by_fi_auth("not json"));
        assert!(!legacy_provider_owned_by_fi_auth(&owned_legacy(
            "/usr/bin/other-token"
        )));
        assert!(!legacy_provider_owned_by_fi_auth(
            r#"{"name":"someone_elses_provider","auth":{"command":"/opt/fi-auth/bin/fi-auth","args":["--token"]}}"#
        ));
        assert!(!legacy_provider_owned_by_fi_auth(&format!(
            r#"{{"name":"{LEGACY_PROVIDER_NAME}","auth":{{"command":"/opt/fi-auth/bin/fi-auth","args":["--login"]}}}}"#
        )));
        assert!(!legacy_provider_owned_by_fi_auth(&format!(
            r#"{{"name":"{LEGACY_PROVIDER_NAME}","auth":{{"command":"/opt/fi-auth/bin/fi-auth"}}}}"#
        )));
    }
}
