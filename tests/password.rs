//! `fi-token password` URL resolution, browser launch, and CLI dispatch.
//!
//! Fakes only: no real browser, DNS, or identity provider.

use fi_token::account::{
    open_self_service_flow, password_command, resolve_password_change_url, PASSWORD_CHANGE_GUIDANCE,
};
use fi_token::config::OidcConfig;
use fi_token::login::BrowserOpener;
use fi_token::preflight::{Connector, Resolver};
use std::net::{IpAddr, SocketAddr};
use std::process::Command;
use std::sync::Mutex;
use std::time::Duration;

fn cfg(issuer: &str, password_change_url: Option<&str>) -> OidcConfig {
    OidcConfig {
        issuer: issuer.into(),
        client_id: "fi-token".into(),
        scope: "openid".into(),
        password_change_url: password_change_url.map(str::to_string),
        mfa_register_url: None,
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
        resolve_password_change_url(&cfg("https://idp.example/application/o/fi-token/", None))
            .unwrap();
    assert_eq!(
        with_slash.as_str(),
        "https://idp.example/if/flow/default-password-change/"
    );
    let without =
        resolve_password_change_url(&cfg("https://idp.example/application/o/fi-token", None))
            .unwrap();
    assert_eq!(without.as_str(), with_slash.as_str());
    let port = resolve_password_change_url(&cfg(
        "https://idp.example:8443/application/o/fi-token/",
        None,
    ))
    .unwrap();
    assert_eq!(
        port.as_str(),
        "https://idp.example:8443/if/flow/default-password-change/"
    );
}

#[test]
fn resolve_non_authentik_requires_override() {
    let err =
        resolve_password_change_url(&cfg("https://login.microsoftonline.com/tenant/v2.0", None))
            .unwrap_err();
    assert!(err.contains("FIELDS_PASSWORD_CHANGE_URL"), "{err}");
    assert!(err.contains("password_change_url"), "{err}");
}

#[test]
fn resolve_override_wins() {
    let url = resolve_password_change_url(&cfg(
        "https://idp.example/application/o/fi-token/",
        Some("https://accounts.example/password"),
    ))
    .unwrap();
    assert_eq!(url.as_str(), "https://accounts.example/password");
}

#[test]
fn flow_preflight_failure_skips_browser() {
    let opener = Rec::ok();
    let mut err = Vec::new();
    let url = "https://idp.example/if/flow/default-password-change/"
        .parse()
        .unwrap();
    let result = open_self_service_flow(
        &url,
        "change your password",
        PASSWORD_CHANGE_GUIDANCE,
        &opener,
        &PrivateResolver,
        &NoConnector,
        &mut err,
    );
    assert!(result.is_err());
    assert!(opener.urls().is_empty());
}

#[test]
fn password_success_writes_guidance_only_to_stderr() {
    let opener = Rec::ok();
    let mut err = Vec::new();
    let ok = password_command(
        &cfg("https://idp.example/application/o/fi-token/", None),
        &opener,
        &PublicResolver,
        &NoConnector,
        &mut err,
    );
    let stderr = String::from_utf8(err).unwrap();
    assert!(ok, "{stderr}");
    assert_eq!(opener.urls().len(), 1);
    assert!(stderr.contains("fi-token login --fresh"), "{stderr}");
    assert!(
        stderr.contains("opening your browser to change your password"),
        "{stderr}"
    );
}

#[test]
fn password_opener_failure_prints_fallback_url() {
    let opener = Rec::fail();
    let mut err = Vec::new();
    let ok = password_command(
        &cfg("https://idp.example/application/o/fi-token/", None),
        &opener,
        &PublicResolver,
        &NoConnector,
        &mut err,
    );
    let stderr = String::from_utf8(err).unwrap();
    assert!(ok, "{stderr}");
    assert!(
        stderr.contains("https://idp.example/if/flow/default-password-change/"),
        "{stderr}"
    );
    assert!(
        stderr.contains("open this link in your browser to change your password"),
        "{stderr}"
    );
}

#[test]
fn bin_password_extra_args_exit_2() {
    let out = Command::new(env!("CARGO_BIN_EXE_fi-token"))
        .args(["password", "--bogus"])
        .env_clear()
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("usage: fi-token"), "{err}");
}

#[test]
fn bin_help_documents_password() {
    let out = Command::new(env!("CARGO_BIN_EXE_fi-token"))
        .arg("help")
        .env_clear()
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(out.stdout.is_empty());
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("password"), "{err}");
    assert!(err.contains("login --fresh"), "{err}");
}

#[test]
fn bin_password_non_authentik_without_override_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_fi-token"))
        .arg("password")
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
    assert!(err.contains("FIELDS_PASSWORD_CHANGE_URL"), "{err}");
    assert!(err.contains("password_change_url"), "{err}");
}
