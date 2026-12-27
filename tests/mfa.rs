//! `fi-token mfa register` URL resolution, browser launch, and CLI dispatch.
//!
//! Fakes only: no real browser, DNS, or identity provider.

use fi_token::account::{
    mfa_register_command, open_self_service_flow, resolve_mfa_register_url, MFA_REGISTER_GUIDANCE,
};
use fi_token::config::OidcConfig;
use fi_token::login::BrowserOpener;
use fi_token::preflight::{Connector, Resolver};
use std::net::{IpAddr, SocketAddr};
use std::process::Command;
use std::sync::Mutex;
use std::time::Duration;

fn cfg(issuer: &str, mfa_register_url: Option<&str>) -> OidcConfig {
    OidcConfig {
        issuer: issuer.into(),
        client_id: "fi-token".into(),
        scope: "openid".into(),
        password_change_url: None,
        mfa_register_url: mfa_register_url.map(str::to_string),
    }
}

struct Rec {
    urls: Mutex<Vec<String>>,
    fail: bool,
}

impl Rec {
    fn ok() -> Self {
        Self {
            urls: Mutex::new(Vec::new()),
            fail: false,
        }
    }

    fn fail() -> Self {
        Self {
            urls: Mutex::new(Vec::new()),
            fail: true,
        }
    }

    fn urls(&self) -> Vec<String> {
        self.urls.lock().unwrap().clone()
    }
}

impl BrowserOpener for Rec {
    fn open(&self, url: &str) -> Result<(), String> {
        self.urls.lock().unwrap().push(url.to_string());
        if self.fail {
            Err("browser unavailable".into())
        } else {
            Ok(())
        }
    }
}

struct PublicResolver;

impl Resolver for PublicResolver {
    fn resolve(&self, _host: &str) -> Result<Vec<IpAddr>, String> {
        Ok(vec!["209.97.151.153".parse().unwrap()])
    }
}

struct PrivateResolver;

impl Resolver for PrivateResolver {
    fn resolve(&self, _host: &str) -> Result<Vec<IpAddr>, String> {
        Ok(vec!["192.168.1.1".parse().unwrap()])
    }
}

struct NoConnector;

impl Connector for NoConnector {
    fn connect(&self, addr: SocketAddr, _: Duration) -> bool {
        panic!("preflight probed {addr}");
    }
}

#[test]
fn resolve_authentik_with_and_without_slash_and_port() {
    let with_slash =
        resolve_mfa_register_url(&cfg("https://idp.example/application/o/fi-token/", None))
            .unwrap();
    assert_eq!(
        with_slash.as_str(),
        "https://idp.example/if/flow/default-authenticator-webauthn-setup/"
    );
    let without =
        resolve_mfa_register_url(&cfg("https://idp.example/application/o/fi-token", None)).unwrap();
    assert_eq!(without.as_str(), with_slash.as_str());
    let port = resolve_mfa_register_url(&cfg(
        "https://idp.example:8443/application/o/fi-token/",
        None,
    ))
    .unwrap();
    assert_eq!(
        port.as_str(),
        "https://idp.example:8443/if/flow/default-authenticator-webauthn-setup/"
    );
}

#[test]
fn resolve_non_authentik_requires_override() {
    let err = resolve_mfa_register_url(&cfg("https://login.microsoftonline.com/tenant/v2.0", None))
        .unwrap_err();
    assert!(err.contains("FIELDS_MFA_REGISTER_URL"), "{err}");
    assert!(err.contains("mfa_register_url"), "{err}");
}

#[test]
fn resolve_override_wins() {
    let url = resolve_mfa_register_url(&cfg(
        "https://idp.example/application/o/fi-token/",
        Some("https://accounts.example/webauthn"),
    ))
    .unwrap();
    assert_eq!(url.as_str(), "https://accounts.example/webauthn");
}

#[test]
fn flow_preflight_failure_skips_browser() {
    let opener = Rec::ok();
    let mut err = Vec::new();
    let url = "https://idp.example/if/flow/default-authenticator-webauthn-setup/"
        .parse()
        .unwrap();
    let result = open_self_service_flow(
        &url,
        "register your YubiKey",
        MFA_REGISTER_GUIDANCE,
        &opener,
        &PrivateResolver,
        &NoConnector,
        &mut err,
    );
    assert!(result.is_err());
    assert!(opener.urls().is_empty());
}

#[test]
fn mfa_register_success_writes_guidance_only_to_stderr() {
    let opener = Rec::ok();
    let mut err = Vec::new();
    let ok = mfa_register_command(
        &cfg("https://idp.example/application/o/fi-token/", None),
        &opener,
        &PublicResolver,
        &NoConnector,
        &mut err,
    );
    let stderr = String::from_utf8(err).unwrap();
    assert!(ok, "{stderr}");
    assert_eq!(opener.urls().len(), 1);
    assert!(stderr.contains("touch your YubiKey"), "{stderr}");
    assert!(stderr.contains("fi-token login --fresh"), "{stderr}");
    assert!(
        stderr.contains("opening your browser to register your YubiKey"),
        "{stderr}"
    );
}

#[test]
fn mfa_register_opener_failure_prints_fallback_url() {
    let opener = Rec::fail();
    let mut err = Vec::new();
    let ok = mfa_register_command(
        &cfg("https://idp.example/application/o/fi-token/", None),
        &opener,
        &PublicResolver,
        &NoConnector,
        &mut err,
    );
    let stderr = String::from_utf8(err).unwrap();
    assert!(ok, "{stderr}");
    assert!(
        stderr.contains("https://idp.example/if/flow/default-authenticator-webauthn-setup/"),
        "{stderr}"
    );
    assert!(
        stderr.contains("open this link in your browser to register your YubiKey"),
        "{stderr}"
    );
    assert!(stderr.contains("touch your YubiKey"), "{stderr}");
}

#[test]
fn mfa_register_preflight_failure_exits_nonzero_without_browser() {
    let opener = Rec::ok();
    let mut err = Vec::new();
    let ok = mfa_register_command(
        &cfg("https://idp.example/application/o/fi-token/", None),
        &opener,
        &PrivateResolver,
        &NoConnector,
        &mut err,
    );
    let stderr = String::from_utf8(err).unwrap();
    assert!(!ok, "{stderr}");
    assert!(opener.urls().is_empty());
    assert!(stderr.contains("private or mesh"), "{stderr}");
}

#[test]
fn bin_mfa_missing_subcommand_exits_2() {
    let out = Command::new(env!("CARGO_BIN_EXE_fi-token"))
        .arg("mfa")
        .env_clear()
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("mfa requires a subcommand"), "{err}");
    assert!(err.contains("usage: fi-token"), "{err}");
}

#[test]
fn bin_mfa_unknown_subcommand_exits_2() {
    let out = Command::new(env!("CARGO_BIN_EXE_fi-token"))
        .args(["mfa", "list"])
        .env_clear()
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("unknown mfa subcommand"), "{err}");
    assert!(err.contains("usage: fi-token"), "{err}");
}

#[test]
fn bin_mfa_register_extra_args_exit_2() {
    let out = Command::new(env!("CARGO_BIN_EXE_fi-token"))
        .args(["mfa", "register", "--bogus"])
        .env_clear()
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("usage: fi-token"), "{err}");
}

#[test]
fn bin_help_documents_mfa_register() {
    let out = Command::new(env!("CARGO_BIN_EXE_fi-token"))
        .arg("help")
        .env_clear()
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(out.stdout.is_empty());
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("mfa register"), "{err}");
    assert!(err.contains("YubiKey"), "{err}");
    assert!(err.contains("login --fresh"), "{err}");
}

#[test]
fn bin_mfa_register_non_authentik_without_override_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_fi-token"))
        .args(["mfa", "register"])
        .env_clear()
        .env("HOME", dir.path())
        .env(
            "FIELDS_OIDC_ISSUER",
            "https://login.microsoftonline.com/tenant/v2.0",
        )
        .env("FIELDS_OIDC_CLIENT_ID", "fi-token-test")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("FIELDS_MFA_REGISTER_URL"), "{err}");
    assert!(err.contains("mfa_register_url"), "{err}");
}
