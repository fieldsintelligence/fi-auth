//! Issuer and client ID, from env vars and an optional JSON config file.

use serde::Deserialize;
use std::path::{Path, PathBuf};

pub const ENV_ISSUER: &str = "FIELDS_OIDC_ISSUER";
pub const ENV_CLIENT_ID: &str = "FIELDS_OIDC_CLIENT_ID";
pub const ENV_SCOPE: &str = "FIELDS_OIDC_SCOPE";
pub const ENV_PASSWORD_CHANGE_URL: &str = "FIELDS_PASSWORD_CHANGE_URL";
pub const ENV_MFA_REGISTER_URL: &str = "FIELDS_MFA_REGISTER_URL";
pub const ENV_CONFIG: &str = "FI_AUTH_CONFIG";
/// Built-in defaults; env vars and the config file override them.
pub const DEFAULT_ISSUER: &str = "https://ai.fieldsintelligence.com/application/o/fi-auth/";
/// Public client ID (not a secret).
pub const DEFAULT_CLIENT_ID: &str = "fi-auth";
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
    /// Explicit self-service password-change URL. When unset, `--password`
    /// derives Authentik's default flow from an Authentik issuer.
    pub password_change_url: Option<String>,
    /// Explicit WebAuthn / YubiKey enrollment URL. When unset, `--mfa-register`
    /// derives Authentik's default authenticator setup flow from an
    /// Authentik issuer.
    pub mfa_register_url: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigFile {
    pub issuer: Option<String>,
    pub client_id: Option<String>,
    pub scope: Option<String>,
    pub password_change_url: Option<String>,
    pub mfa_register_url: Option<String>,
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

/// Config path: `$FI_AUTH_CONFIG` if absolute, else
/// `$XDG_CONFIG_HOME/fi-auth/config.json` if absolute, else on Windows
/// `%APPDATA%\fi-auth\config.json` (or `%USERPROFILE%\.config\fi-auth\config.json`),
/// else `$HOME/.config/fi-auth/config.json`.
pub fn default_config_path(env: impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    if let Some(p) = absolute(env(ENV_CONFIG)) {
        return Some(p);
    }
    let base = absolute(env("XDG_CONFIG_HOME")).or_else(|| platform_config_base(&env))?;
    Some(base.join("fi-auth").join("config.json"))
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
    let password_change_url = non_empty(env(ENV_PASSWORD_CHANGE_URL))
        .or_else(|| non_empty(from_file.password_change_url));
    let mfa_register_url =
        non_empty(env(ENV_MFA_REGISTER_URL)).or_else(|| non_empty(from_file.mfa_register_url));

    for (what, v) in [("issuer", &issuer), ("client ID", &client_id)] {
        if v.contains("REPLACE_WITH") {
            return Err(format!("{what} is a REPLACE_WITH placeholder"));
        }
    }
    let url: url::Url = issuer
        .parse()
        .map_err(|e| format!("issuer is not a URL: {e}"))?;
    check_url_scheme(&url)?;
    check_optional_url(password_change_url.as_deref(), "password_change_url")?;
    check_optional_url(mfa_register_url.as_deref(), "mfa_register_url")?;
    Ok(OidcConfig {
        issuer,
        client_id,
        scope,
        password_change_url,
        mfa_register_url,
    })
}

fn check_optional_url(raw: Option<&str>, what: &str) -> Result<(), String> {
    let Some(raw) = raw else {
        return Ok(());
    };
    if raw.contains("REPLACE_WITH") {
        return Err(format!("{what} is a REPLACE_WITH placeholder"));
    }
    let url: url::Url = raw
        .parse()
        .map_err(|e| format!("{what} is not a URL: {e}"))?;
    check_url_scheme(&url)
}

/// `https`, or `http` only for a loopback host (tests and local mocks).
pub fn check_url_scheme(url: &url::Url) -> Result<(), String> {
    match url.scheme() {
        "https" => Ok(()),
        "http" => {
            let loopback = match url.host() {
                Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                Some(url::Host::Domain(d)) => {
                    crate::preflight::normalize_host(d).ok().as_deref() == Some("localhost")
                }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn env(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let v: Vec<(String, String)> = vars
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect();
        move |k| v.iter().find(|(n, _)| n == k).map(|(_, x)| x.clone())
    }

    #[test]
    fn password_change_url_env_overrides_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(
            &path,
            r#"{"password_change_url":"https://idp.example/from-file"}"#,
        )
        .unwrap();
        let from_file = load(env(&[]), Some(&path)).unwrap();
        assert_eq!(
            from_file.password_change_url.as_deref(),
            Some("https://idp.example/from-file")
        );
        let from_env = load(
            env(&[(ENV_PASSWORD_CHANGE_URL, "https://idp.example/from-env")]),
            Some(&path),
        )
        .unwrap();
        assert_eq!(
            from_env.password_change_url.as_deref(),
            Some("https://idp.example/from-env")
        );
    }

    #[test]
    fn unknown_config_fields_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(&path, r#"{"not_a_field":"x"}"#).unwrap();
        assert!(load(env(&[]), Some(Path::new(&path))).is_err());
    }

    #[test]
    fn non_https_password_change_url_is_rejected() {
        let err = load(
            env(&[(ENV_PASSWORD_CHANGE_URL, "http://idp.example/password")]),
            None,
        )
        .unwrap_err();
        assert!(err.contains("non-https") || err.contains("https"), "{err}");
    }

    #[test]
    fn replace_with_password_change_url_is_rejected() {
        let err = load(
            env(&[(
                ENV_PASSWORD_CHANGE_URL,
                "https://REPLACE_WITH_PASSWORD_CHANGE_URL",
            )]),
            None,
        )
        .unwrap_err();
        assert!(err.contains("REPLACE_WITH"), "{err}");
    }

    #[test]
    fn loopback_http_password_change_url_is_allowed() {
        let cfg = load(
            env(&[(ENV_PASSWORD_CHANGE_URL, "http://127.0.0.1/password")]),
            None,
        )
        .unwrap();
        assert_eq!(
            cfg.password_change_url.as_deref(),
            Some("http://127.0.0.1/password")
        );
    }

    #[test]
    fn mfa_register_url_env_overrides_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(
            &path,
            r#"{"mfa_register_url":"https://idp.example/from-file"}"#,
        )
        .unwrap();
        let from_file = load(env(&[]), Some(&path)).unwrap();
        assert_eq!(
            from_file.mfa_register_url.as_deref(),
            Some("https://idp.example/from-file")
        );
        let from_env = load(
            env(&[(ENV_MFA_REGISTER_URL, "https://idp.example/from-env")]),
            Some(&path),
        )
        .unwrap();
        assert_eq!(
            from_env.mfa_register_url.as_deref(),
            Some("https://idp.example/from-env")
        );
    }

    #[test]
    fn non_https_mfa_register_url_is_rejected() {
        let err = load(
            env(&[(ENV_MFA_REGISTER_URL, "http://idp.example/mfa")]),
            None,
        )
        .unwrap_err();
        assert!(err.contains("non-https") || err.contains("https"), "{err}");
    }

    #[test]
    fn replace_with_mfa_register_url_is_rejected() {
        let err = load(
            env(&[(
                ENV_MFA_REGISTER_URL,
                "https://REPLACE_WITH_MFA_REGISTER_URL",
            )]),
            None,
        )
        .unwrap_err();
        assert!(err.contains("REPLACE_WITH"), "{err}");
    }

    #[test]
    fn loopback_http_mfa_register_url_is_allowed() {
        let cfg = load(env(&[(ENV_MFA_REGISTER_URL, "http://127.0.0.1/mfa")]), None).unwrap();
        assert_eq!(
            cfg.mfa_register_url.as_deref(),
            Some("http://127.0.0.1/mfa")
        );
    }
}
