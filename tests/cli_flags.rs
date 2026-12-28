//! Root CLI flags: login, logout, password, MFA register, help, and version.
//!
//! Acceptance checks fail closed on a bad cache path or a non-Authentik
//! issuer so they do not open a browser or talk to a real identity provider.

use std::process::{Command, Output};

fn bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fi-auth"));
    cmd.env_clear();
    // Winsock needs SystemRoot; env_clear() drops it and bind() then fails
    // with os error 10106 before the self-service command can run.
    #[cfg(windows)]
    if let Ok(system_root) = std::env::var("SystemRoot") {
        cmd.env("SystemRoot", system_root);
    }
    cmd
}

fn run(args: &[&str]) -> Output {
    bin().args(args).output().unwrap()
}

fn assert_usage(args: &[&str]) {
    let out = run(args);
    assert_eq!(out.status.code(), Some(2), "{args:?}");
    assert!(out.stdout.is_empty(), "{args:?}");
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("usage: fi-auth"), "{args:?}: {err}");
}

fn assert_accepted_login(args: &[&str]) {
    let dir = tempfile::tempdir().unwrap();
    let out = bin()
        .args(args)
        .env("HOME", dir.path())
        .env("FI_AUTH_CACHE", "rel.json")
        .env(
            "FIELDS_OIDC_ISSUER",
            "https://fi-auth-test.invalid/application/o/fi-auth/",
        )
        .env("FIELDS_OIDC_CLIENT_ID", "fi-auth-test")
        .output()
        .unwrap();
    assert_ne!(out.status.code(), Some(2), "{args:?}");
    assert!(!out.status.success(), "{args:?}");
    assert!(out.stdout.is_empty(), "{args:?}");
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(
        err.contains("FI_AUTH_CACHE"),
        "{args:?} did not reach --login cache validation: {err}"
    );
    assert!(!err.contains("usage: fi-auth"), "{args:?}: {err}");
}

fn assert_accepted_logout(args: &[&str]) {
    let dir = tempfile::tempdir().unwrap();
    let out = bin()
        .args(args)
        .env("HOME", dir.path())
        .env("FI_AUTH_CACHE", "rel.json")
        .env(
            "FIELDS_OIDC_ISSUER",
            "https://fi-auth-test.invalid/application/o/fi-auth/",
        )
        .env("FIELDS_OIDC_CLIENT_ID", "fi-auth-test")
        .output()
        .unwrap();
    assert_ne!(out.status.code(), Some(2), "{args:?}");
    assert!(!out.status.success(), "{args:?}");
    assert!(out.stdout.is_empty(), "{args:?}");
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(
        err.contains("FI_AUTH_CACHE"),
        "{args:?} did not reach --logout cache validation: {err}"
    );
    assert!(!err.contains("usage: fi-auth"), "{args:?}: {err}");
}

fn assert_accepted_self_service(args: &[&str], missing: &str) {
    let dir = tempfile::tempdir().unwrap();
    let out = bin()
        .args(args)
        .env("HOME", dir.path())
        .env(
            "FIELDS_OIDC_ISSUER",
            "https://login.microsoftonline.com/tenant/v2.0",
        )
        .env("FIELDS_OIDC_CLIENT_ID", "fi-auth-test")
        .output()
        .unwrap();
    assert_ne!(out.status.code(), Some(2), "{args:?}");
    assert!(!out.status.success(), "{args:?}");
    assert!(out.stdout.is_empty(), "{args:?}");
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(
        err.contains(missing),
        "{args:?} did not reach the self-service command: {err}"
    );
    assert!(!err.contains("usage: fi-auth"), "{args:?}: {err}");
}

#[test]
fn login_flag_and_fresh_modifier_are_accepted_in_either_order() {
    assert_accepted_login(&["--login"]);
    assert_accepted_login(&["--login", "--fresh"]);
    assert_accepted_login(&["--fresh", "--login"]);
}

#[test]
fn logout_flag_and_local_only_modifier_are_accepted_in_either_order() {
    assert_accepted_logout(&["--logout"]);
    assert_accepted_logout(&["--logout", "--local-only"]);
    assert_accepted_logout(&["--local-only", "--logout"]);
}

#[test]
fn password_and_mfa_register_flags_are_accepted() {
    assert_accepted_self_service(&["--password"], "FIELDS_PASSWORD_CHANGE_URL");
    assert_accepted_self_service(&["--mfa-register"], "FIELDS_MFA_REGISTER_URL");
}

#[test]
fn bare_subcommands_are_rejected() {
    for args in [
        vec!["login"],
        vec!["logout"],
        vec!["password"],
        vec!["mfa"],
        vec!["mfa", "register"],
        vec!["help"],
        vec!["install"],
        vec!["print"],
        vec!["preflight"],
    ] {
        assert_usage(&args);
    }
}

#[test]
fn orphaned_modifiers_and_conflicting_primary_flags_are_rejected() {
    for args in [
        vec!["--fresh"],
        vec!["--local-only"],
        vec!["--bin", "/abs/fi-auth"],
        vec!["--set-default"],
        vec!["--fresh", "--logout"],
        vec!["--local-only", "--login"],
        vec!["--login", "--logout"],
        vec!["--token", "--password"],
        vec!["--login", "--mfa-register"],
        vec!["--install", "grok", "--token"],
        vec!["--password", "--mfa-register"],
        vec!["--login", "--password"],
        vec!["--logout", "--token"],
        vec!["--login", "--install", "goose"],
    ] {
        assert_usage(&args);
    }
}

#[test]
fn version_flags_print_package_version() {
    for flag in ["-V", "--version"] {
        let out = run(&[flag]);
        assert!(out.status.success(), "{flag}");
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
            "fi-auth 0.4.3\n",
            "{flag}"
        );
        assert!(out.stderr.is_empty(), "{flag}");
    }
}

#[test]
fn no_args_and_help_flags_print_help() {
    for args in [vec![], vec!["-h"], vec!["--help"]] {
        let out = run(&args);
        assert!(out.status.success(), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(err.starts_with("usage: fi-auth "), "{args:?}: {err}");
        assert!(err.contains("--login"), "{args:?}: {err}");
        assert!(err.contains("--logout"), "{args:?}: {err}");
        assert!(err.contains("--password"), "{args:?}: {err}");
        assert!(err.contains("--mfa-register"), "{args:?}: {err}");
    }
}
