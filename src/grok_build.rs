//! Install the Fields Intelligence models for the grok-build CLI.
//!
//! `fi-auth --install grok` merges `[auth_provider.fields]`,
//! `[model.fields-core]`, `[model.fields-aux]`, `[model.fields-sec]`, and,
//! when needed, `[models].default` into `$HOME/.grok/config.toml`. That file
//! is shared with the user's other grok-build settings, so the merge uses
//! `toml_edit` and leaves unrelated sections, keys, comments, and formatting
//! in place.
//!
//! grok-build honours per-model auth providers only from the trusted user
//! file, never from a project `.grok/config.toml`.

use crate::install;
use crate::preflight::{Connector, Resolver};
use std::io::Write;
use std::path::{Path, PathBuf};
use toml_edit::{value, Array, DocumentMut, Item, Table};

/// Fields Intelligence model endpoint written into `[model.fields-core]`,
/// `[model.fields-aux]`, and `[model.fields-sec]`.
pub const BASE_URL: &str = "https://ai.fieldsintelligence.com/v1";
/// Default model id grok-build sends to the Fields endpoint.
pub const MODEL_ID: &str = "fields-core";
/// Display name in the grok-build model picker for [`MODEL_ID`].
pub const MODEL_NAME: &str = "Fields Core";
/// Second Fields model id written beside [`MODEL_ID`].
pub const AUX_MODEL_ID: &str = "fields-aux";
/// Display name in the grok-build model picker for [`AUX_MODEL_ID`].
pub const AUX_MODEL_NAME: &str = "Fields Aux";
/// Third Fields model id written after [`AUX_MODEL_ID`].
pub const SEC_MODEL_ID: &str = "fields-sec";
/// Display name in the grok-build model picker for [`SEC_MODEL_ID`].
pub const SEC_MODEL_NAME: &str = "Fields Sec";
/// Named auth provider that runs `fi-auth --token`.
pub const AUTH_PROVIDER: &str = "fields";
/// Context window written on the Fields models, in tokens.
pub const CONTEXT_WINDOW: i64 = 262_144;
/// File name under `$HOME/.grok/`.
pub const CONFIG_FILE: &str = "config.toml";

fn absolute(v: Option<String>) -> Option<PathBuf> {
    v.map(PathBuf::from).filter(|p| p.is_absolute())
}

#[cfg(windows)]
fn platform_home_dir(env: &impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    absolute(env("HOME")).or_else(|| absolute(env("USERPROFILE")))
}

#[cfg(not(windows))]
fn platform_home_dir(env: &impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    absolute(env("HOME"))
}

/// `$HOME/.grok/config.toml` (or `%USERPROFILE%\.grok\config.toml` on
/// Windows when `HOME` is unset). The resolved home directory must be absolute.
pub fn config_path(env: impl Fn(&str) -> Option<String>) -> Result<PathBuf, String> {
    match platform_home_dir(&env) {
        Some(home) => Ok(home.join(".grok").join(CONFIG_FILE)),
        None => Err("cannot locate ~/.grok/config.toml (set HOME to an absolute path)".into()),
    }
}

/// Parsed `--install grok` flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstallArgs<'a> {
    pub bin: Option<&'a str>,
    pub set_default: bool,
}

/// Parse flags for `--install grok`. `--bin PATH` and `--set-default`
/// may appear in either order. Unknown, duplicate, or missing-value flags
/// are rejected.
pub fn parse_install_args<'a>(args: &'a [&'a str]) -> Option<InstallArgs<'a>> {
    let mut bin = None;
    let mut set_default = false;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--bin" => {
                if bin.is_some() {
                    return None;
                }
                i += 1;
                let path = args.get(i).copied()?;
                if path.is_empty() {
                    return None;
                }
                bin = Some(path);
            }
            "--set-default" => {
                if set_default {
                    return None;
                }
                set_default = true;
            }
            _ => return None,
        }
        i += 1;
    }
    Some(InstallArgs { bin, set_default })
}

/// What install did with `[models].default`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefaultAction {
    /// `[models].default` was absent or already `fields-core`, or `--set-default` set it.
    Set,
    /// An existing default was left in place.
    Kept(String),
}

fn parse_document(existing: Option<&str>) -> Result<DocumentMut, String> {
    match existing {
        None => Ok(DocumentMut::new()),
        Some(raw) if raw.trim().is_empty() => Ok(DocumentMut::new()),
        Some(raw) => raw.parse::<DocumentMut>().map_err(|e| {
            format!("existing ~/.grok/config.toml is invalid TOML and was left unchanged: {e}")
        }),
    }
}

fn ensure_table<'a>(item: &'a mut Item, label: &str) -> Result<&'a mut Table, String> {
    if item.is_none() {
        *item = Item::Table(Table::new());
    }
    item.as_table_mut()
        .ok_or_else(|| format!("{label} is not a table"))
}

fn ensure_child_table<'a>(
    parent: &'a mut Table,
    key: &str,
    label: &str,
) -> Result<&'a mut Table, String> {
    if !parent.contains_key(key) {
        parent[key] = Item::Table(Table::new());
    }
    parent
        .get_mut(key)
        .and_then(Item::as_table_mut)
        .ok_or_else(|| format!("{label} is not a table"))
}

fn token_args() -> Array {
    let mut args = Array::new();
    args.push("--token");
    args
}

fn default_value(models: &Table) -> Option<String> {
    models.get("default").map(|item| {
        item.as_str()
            .map(str::to_string)
            .unwrap_or_else(|| item.to_string().trim().to_string())
    })
}

/// Upsert one Fields model table. Extra keys already on the table stay.
fn upsert_model(models_table: &mut Table, id: &str, name: &str) -> Result<(), String> {
    let label = format!("model.{id}");
    let model = ensure_child_table(models_table, id, &label)?;
    model["model"] = value(id);
    model["base_url"] = value(BASE_URL);
    model["name"] = value(name);
    model["auth_provider"] = value(AUTH_PROVIDER);
    model["context_window"] = value(CONTEXT_WINDOW);
    Ok(())
}

/// Merge Fields tables into `existing` TOML. `existing` is `None` when the
/// file does not exist. Invalid TOML is an error; the caller must not write.
pub fn merge_config(
    existing: Option<&str>,
    bin: &Path,
    set_default: bool,
) -> Result<(String, DefaultAction), String> {
    let command = bin
        .to_str()
        .ok_or_else(|| "fi-auth binary path is not valid UTF-8".to_string())?;
    let mut doc = parse_document(existing)?;

    {
        let auth = ensure_table(&mut doc["auth_provider"], "auth_provider")?;
        let fields = ensure_child_table(auth, AUTH_PROVIDER, "auth_provider.fields")?;
        fields["command"] = value(command);
        fields["args"] = value(token_args());
    }

    {
        let models_table = ensure_table(&mut doc["model"], "model")?;
        upsert_model(models_table, MODEL_ID, MODEL_NAME)?;
        upsert_model(models_table, AUX_MODEL_ID, AUX_MODEL_NAME)?;
        upsert_model(models_table, SEC_MODEL_ID, SEC_MODEL_NAME)?;
    }

    let action = {
        let models = ensure_table(&mut doc["models"], "models")?;
        match default_value(models) {
            None => {
                models["default"] = value(MODEL_ID);
                DefaultAction::Set
            }
            Some(current) if current == MODEL_ID => DefaultAction::Set,
            Some(_) if set_default => {
                models["default"] = value(MODEL_ID);
                DefaultAction::Set
            }
            Some(current) => DefaultAction::Kept(current),
        }
    };

    let mut body = doc.to_string();
    if !body.ends_with('\n') {
        body.push('\n');
    }
    Ok((body, action))
}

fn read_existing(path: &Path) -> Result<Option<String>, String> {
    match std::fs::read_to_string(path) {
        Ok(raw) => Ok(Some(raw)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

/// Resolve paths, merge `~/.grok/config.toml`, preflight, then write.
///
/// Preflight failure leaves any existing file untouched and does not create
/// a new one. Invalid existing TOML is rejected before preflight and is not
/// overwritten.
#[allow(clippy::too_many_arguments)]
pub fn install(
    env: impl Fn(&str) -> Option<String>,
    bin_override: Option<&Path>,
    current_exe: &Path,
    set_default: bool,
    resolver: &dyn Resolver,
    connector: &dyn Connector,
    diag: &mut dyn Write,
    out: &mut dyn Write,
) -> Result<PathBuf, String> {
    install::warn_stale_previous_binary(&env, diag);
    let dest = config_path(&env)?;
    let bin = install::resolve_bin(bin_override, current_exe)?;
    install::require_https_base_url("base_url", BASE_URL)?;
    let existing = read_existing(&dest)?;
    let (body, default_action) = merge_config(existing.as_deref(), &bin, set_default)?;
    let cfg = install::load_install_config(&env)?;
    install::run_install_preflight(&cfg.issuer, BASE_URL, resolver, connector, diag)?;
    install::write_atomic_private(&dest, &body, CONFIG_FILE)?;
    let _ = writeln!(out, "Installed {}", dest.display());
    if let DefaultAction::Kept(current) = &default_action {
        let _ = writeln!(
            out,
            "Kept [models].default = {current:?}. Pass --set-default to use {MODEL_ID}, or select {MODEL_ID} in grok."
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "Next:");
    let _ = writeln!(out, "  1. {} --login", bin.display());
    let _ = writeln!(out, "  2. Start grok.");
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
    fn config_path_requires_absolute_home() {
        let home = abs("home/u");
        assert_eq!(
            config_path(env_of(&[("HOME", &home)])).unwrap(),
            PathBuf::from(&home).join(".grok").join("config.toml")
        );
        #[cfg(windows)]
        assert_eq!(
            config_path(env_of(&[("USERPROFILE", r"C:\Users\alice")])).unwrap(),
            PathBuf::from(r"C:\Users\alice")
                .join(".grok")
                .join("config.toml")
        );
        let missing = config_path(env_of(&[])).unwrap_err();
        assert!(missing.contains("HOME"), "{missing}");
        let relative = config_path(env_of(&[("HOME", "not-absolute")])).unwrap_err();
        assert!(relative.contains("HOME"), "{relative}");
        let empty = config_path(env_of(&[("HOME", "")])).unwrap_err();
        assert!(empty.contains("HOME"), "{empty}");
    }

    #[test]
    fn parse_install_args_accepts_flag_order() {
        assert_eq!(
            parse_install_args(&[]),
            Some(InstallArgs {
                bin: None,
                set_default: false
            })
        );
        assert_eq!(
            parse_install_args(&["--bin", "/opt/fi-auth"]),
            Some(InstallArgs {
                bin: Some("/opt/fi-auth"),
                set_default: false
            })
        );
        assert_eq!(
            parse_install_args(&["--set-default"]),
            Some(InstallArgs {
                bin: None,
                set_default: true
            })
        );
        assert_eq!(
            parse_install_args(&["--bin", "/opt/fi-auth", "--set-default"]),
            Some(InstallArgs {
                bin: Some("/opt/fi-auth"),
                set_default: true
            })
        );
        assert_eq!(
            parse_install_args(&["--set-default", "--bin", "/opt/fi-auth"]),
            Some(InstallArgs {
                bin: Some("/opt/fi-auth"),
                set_default: true
            })
        );
    }

    #[test]
    fn parse_install_args_rejects_bad_flags() {
        for args in [
            vec!["--bin"],
            vec!["--unknown"],
            vec!["--bin", "/a", "--bin", "/b"],
            vec!["--set-default", "--set-default"],
            vec!["extra"],
            vec!["--bin", "/a", "extra"],
            vec!["-b", "/a"],
        ] {
            assert!(parse_install_args(&args).is_none(), "{args:?}");
        }
    }

    #[test]
    fn merge_fresh_document_sets_fields_tables_and_default() {
        let (body, action) =
            merge_config(None, Path::new("/opt/fi-auth/bin/fi-auth"), false).unwrap();
        assert_eq!(action, DefaultAction::Set);
        let doc: DocumentMut = body.parse().unwrap();
        assert_eq!(
            doc["auth_provider"]["fields"]["command"].as_str(),
            Some("/opt/fi-auth/bin/fi-auth")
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
        assert_eq!(doc["models"]["default"].as_str(), Some(MODEL_ID));
        let core_at = body.find("[model.fields-core]").expect("fields-core table");
        let aux_at = body.find("[model.fields-aux]").expect("fields-aux table");
        let sec_at = body.find("[model.fields-sec]").expect("fields-sec table");
        assert!(core_at < aux_at, "{body}");
        assert!(aux_at < sec_at, "{body}");
    }

    #[test]
    fn merge_preserves_comments_unrelated_tables_and_existing_default() {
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
        let (body, action) =
            merge_config(Some(existing), Path::new("/opt/fi-auth"), false).unwrap();
        assert_eq!(action, DefaultAction::Kept("other".into()));
        assert!(body.contains("# keep this header"), "{body}");
        assert!(body.contains("# another model"), "{body}");
        assert!(body.contains("# keep me"), "{body}");
        assert!(body.contains("auto_update = true"), "{body}");
        let doc: DocumentMut = body.parse().unwrap();
        assert_eq!(doc["models"]["default"].as_str(), Some("other"));
        assert_eq!(doc["models"]["web_search"].as_str(), Some("other"));
        assert_eq!(doc["model"]["other"]["model"].as_str(), Some("other"));
        assert_eq!(
            doc["auth_provider"]["other"]["command"].as_str(),
            Some("/usr/bin/other")
        );
        assert_eq!(doc["ui"]["max_thoughts_width"].as_integer(), Some(120));
        assert_eq!(
            doc["auth_provider"]["fields"]["command"].as_str(),
            Some("/opt/fi-auth")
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
    fn set_default_overwrites_existing_default() {
        let existing = "[models]\ndefault = \"other\"\n";
        let (body, action) = merge_config(Some(existing), Path::new("/opt/fi-auth"), true).unwrap();
        assert_eq!(action, DefaultAction::Set);
        let doc: DocumentMut = body.parse().unwrap();
        assert_eq!(doc["models"]["default"].as_str(), Some(MODEL_ID));
    }

    #[test]
    fn merge_updates_existing_fields_tables_and_forces_token_args() {
        let existing = r#"
[auth_provider.fields]
command = "old-fi-auth"
args = ["print", "extra"]
timeout_secs = 15

[model.fields-core]
model = "old"
context_window = 128000
temperature = 0.2

[model.fields-aux]
model = "old-aux"
context_window = 64000
max_tokens = 4096

[model.fields-sec]
model = "old-sec"
context_window = 32000
timeout_secs = 30
"#;
        let (body, _) = merge_config(Some(existing), Path::new("/new/fi-auth"), false).unwrap();
        let doc: DocumentMut = body.parse().unwrap();
        assert_eq!(
            doc["auth_provider"]["fields"]["command"].as_str(),
            Some("/new/fi-auth")
        );
        let args = doc["auth_provider"]["fields"]["args"].as_array().unwrap();
        assert_eq!(args.len(), 1);
        assert_eq!(args.get(0).and_then(|v| v.as_str()), Some("--token"));
        assert_eq!(
            doc["auth_provider"]["fields"]["timeout_secs"].as_integer(),
            Some(15)
        );
        assert_eq!(
            doc["model"]["fields-core"]["model"].as_str(),
            Some(MODEL_ID)
        );
        assert_eq!(
            doc["model"]["fields-core"]["context_window"].as_integer(),
            Some(CONTEXT_WINDOW)
        );
        assert_eq!(
            doc["model"]["fields-core"]["temperature"].as_float(),
            Some(0.2)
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
            doc["model"]["fields-aux"]["max_tokens"].as_integer(),
            Some(4096)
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
        assert_eq!(
            doc["model"]["fields-sec"]["timeout_secs"].as_integer(),
            Some(30)
        );
    }

    #[test]
    fn invalid_toml_is_rejected() {
        let err = merge_config(Some("[[[not toml"), Path::new("/opt/fi-auth"), false).unwrap_err();
        assert!(err.contains("invalid TOML"), "{err}");
        assert!(err.contains("left unchanged"), "{err}");
    }

    #[test]
    fn https_base_url_constant_is_required() {
        assert!(install::require_https_base_url("base_url", BASE_URL).is_ok());
        let err =
            install::require_https_base_url("base_url", "http://example.invalid/v1").unwrap_err();
        assert!(err.contains("https://"), "{err}");
    }
}
