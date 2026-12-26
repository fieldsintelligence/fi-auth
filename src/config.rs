//! Issuer and client ID, from env vars and an optional JSON config file.

use serde::Deserialize;
use std::path::{Path, PathBuf};

pub const ENV_ISSUER: &str = "FIELDS_OIDC_ISSUER";
pub const ENV_CLIENT_ID: &str = "FIELDS_OIDC_CLIENT_ID";
pub const ENV_SCOPE: &str = "FIELDS_OIDC_SCOPE";
pub const ENV_CONFIG: &str = "FI_TOKEN_CONFIG";
/// Built-in defaults; env vars and the config file override them.
pub const DEFAULT_ISSUER: &str = "https://ai.fieldsintelligence.com/application/o/fi-token/";
/// Public client ID (not a secret).
pub const DEFAULT_CLIENT_ID: &str = "fi-token";
/// `offline_access` asks Authentik for a refresh token. `login` drops it
/// from the authorize request when a refresh token cannot be stored.
/// `tenant_id` is required so the gateway accepts the access token; the
/// IdP sets the value.
pub const DEFAULT_SCOPE: &str = "openid offline_access tenant_id";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub scope: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigFile {
    pub issuer: Option<String>,
    pub client_id: Option<String>,
    pub scope: Option<String>,
}

fn absolute(v: Option<String>) -> Option<PathBuf> {
    v.map(PathBuf::from).filter(|p| p.is_absolute())
}

#[cfg(windows)]
fn platform_config_base(env: &impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    absolute(env("APPDATA"))
        .or_else(|| absolute(env("USERPROFILE")).map(|h| h.join(".config")))
        .or_else(|| absolute(env("HOME")).map(|h| h.join(".config")))
}

#[cfg(not(windows))]
fn platform_config_base(env: &impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    absolute(env("HOME")).map(|h| h.join(".config"))
}

/// Config path: `$FI_TOKEN_CONFIG` if absolute, else
/// `$XDG_CONFIG_HOME/fi-token/config.json` if absolute, else on Windows
/// `%APPDATA%\fi-token\config.json` (or `%USERPROFILE%\.config\fi-token\config.json`),
/// else `$HOME/.config/fi-token/config.json`.
pub fn default_config_path(env: impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    if let Some(p) = absolute(env(ENV_CONFIG)) {
        return Some(p);
    }
    let base = absolute(env("XDG_CONFIG_HOME")).or_else(|| platform_config_base(&env))?;
    Some(base.join("fi-token").join("config.json"))
}

fn non_empty(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// Env vars override the file, which overrides the built-in defaults. The
/// file may be absent.
pub fn load(
    env: impl Fn(&str) -> Option<String>,
    file: Option<&Path>,
) -> Result<OidcConfig, String> {
    let from_file = match file {
        Some(p) if p.exists() => {
            let raw = std::fs::read_to_string(p)
                .map_err(|e| format!("cannot read {}: {e}", p.display()))?;
            serde_json::from_str::<ConfigFile>(&raw)
                .map_err(|e| format!("invalid config {}: {e}", p.display()))?
        }
        _ => ConfigFile::default(),
    };
    let issuer = non_empty(env(ENV_ISSUER))
        .or_else(|| non_empty(from_file.issuer))
        .unwrap_or_else(|| DEFAULT_ISSUER.to_string());
    let client_id = non_empty(env(ENV_CLIENT_ID))
        .or_else(|| non_empty(from_file.client_id))
        .unwrap_or_else(|| DEFAULT_CLIENT_ID.to_string());
    let scope = non_empty(env(ENV_SCOPE))
        .or_else(|| non_empty(from_file.scope))
        .unwrap_or_else(|| DEFAULT_SCOPE.to_string());

    for (what, v) in [("issuer", &issuer), ("client ID", &client_id)] {
        if v.contains("REPLACE_WITH") {
            return Err(format!("{what} is a REPLACE_WITH placeholder"));
        }
    }
    let url: url::Url = issuer
        .parse()
        .map_err(|e| format!("issuer is not a URL: {e}"))?;
    check_url_scheme(&url)?;
    Ok(OidcConfig {
        issuer,
        client_id,
        scope,
    })
}

/// `https`, or `http` only for a loopback host (tests and local mocks).
pub fn check_url_scheme(url: &url::Url) -> Result<(), String> {
    match url.scheme() {
        "https" => Ok(()),
        "http" => {
            let loopback = match url.host() {
                Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                Some(url::Host::Domain(d)) => d == "localhost",
                None => false,
            };
            if loopback {
                Ok(())
            } else {
                Err(format!("refusing non-https URL {url}"))
            }
        }
        other => Err(format!("unsupported URL scheme {other}")),
    }
}
