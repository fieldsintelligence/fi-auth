//! Root CLI flags: login, logout, password, MFA register, help, and version.
//!
//! Acceptance checks fail closed on a bad cache path or a non-Authentik
//! issuer so they do not open a browser or talk to a real identity provider.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

/// Linux returns ETXTBSY when a binary is executed while any process still
/// holds a write fd on it. A sibling test can fork while this file is being
/// copied and inherit that fd until the child execs. Serialize copy and
/// spawn in this test binary, close the copy before any spawn, and retry
/// the brief window where another child has not exec'd yet.
static SPAWN_LOCK: Mutex<()> = Mutex::new(());

fn spawn_lock() -> MutexGuard<'static, ()> {
    SPAWN_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn executable_file_busy(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::ExecutableFileBusy {
        return true;
    }
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(26)
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn command_output(cmd: &mut Command) -> Output {
    let _guard = spawn_lock();
    command_output_locked(cmd)
}

fn command_output_locked(cmd: &mut Command) -> Output {
    let mut delay = Duration::from_millis(5);
    for attempt in 0..8 {
        match cmd.output() {
            Ok(out) => return out,
            Err(err) if executable_file_busy(&err) && attempt + 1 < 8 => {
                std::thread::sleep(delay);
                delay = delay.saturating_mul(2).min(Duration::from_millis(40));
            }
            Err(err) => panic!("failed to spawn {cmd:?}: {err}"),
        }
    }
    unreachable!("spawn retry loop returns or panics")
}

fn copy_executable(src: &Path, dest: &Path) {
    let bytes = std::fs::read(src).unwrap();
    {
        let mut file = std::fs::File::create(dest).unwrap();
        file.write_all(&bytes).unwrap();
        file.sync_all().unwrap();
    }
}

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
    let mut cmd = bin();
    command_output(cmd.args(args))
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
    let mut cmd = bin();
    cmd.args(args)
        .env("HOME", dir.path())
        .env("FI_AUTH_CACHE", "rel.json")
        .env(
            "FIELDS_OIDC_ISSUER",
            "https://fi-auth-test.invalid/application/o/fi-auth/",
        )
        .env("FIELDS_OIDC_CLIENT_ID", "fi-auth-test");
    let out = command_output(&mut cmd);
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
    let mut cmd = bin();
    cmd.args(args)
        .env("HOME", dir.path())
        .env("FI_AUTH_CACHE", "rel.json")
        .env(
            "FIELDS_OIDC_ISSUER",
            "https://fi-auth-test.invalid/application/o/fi-auth/",
        )
        .env("FIELDS_OIDC_CLIENT_ID", "fi-auth-test");
    let out = command_output(&mut cmd);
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
    let mut cmd = bin();
    cmd.args(args)
        .env("HOME", dir.path())
        .env(
            "FIELDS_OIDC_ISSUER",
            "https://login.microsoftonline.com/tenant/v2.0",
        )
        .env("FIELDS_OIDC_CLIENT_ID", "fi-auth-test");
    let out = command_output(&mut cmd);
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
        vec!["--force"],
        vec!["--allow-downgrade"],
        vec!["--allow-downgrade", "--login"],
        vec!["--upgrade", "--token"],
        vec!["--upgrade", "--login"],
        vec!["--upgrade", "--install", "goose"],
        vec!["--force", "--login"],
        vec!["--upgrade", "--fresh"],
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
            "fi-auth 0.5.2\n",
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
        assert!(err.contains("--upgrade"), "{args:?}: {err}");
    }
}

#[test]
fn upgrade_flag_is_accepted_and_force_is_an_upgrade_modifier() {
    // Cargo-path refusal happens before any network or installer work, so
    // this stays hermetic while proving --upgrade is a primary action.
    let dir = tempfile::tempdir().unwrap();
    let cargo_home = dir.path().join("cargo-home");
    let cargo_bin = cargo_home.join("bin");
    std::fs::create_dir_all(&cargo_bin).unwrap();
    let dest = cargo_bin.join(if cfg!(windows) {
        "fi-auth.exe"
    } else {
        "fi-auth"
    });
    let _guard = spawn_lock();
    copy_executable(Path::new(env!("CARGO_BIN_EXE_fi-auth")), &dest);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&dest).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&dest, perms).unwrap();
    }

    for args in [
        &["--upgrade"][..],
        &["--upgrade", "--force"],
        &["--force", "--upgrade"],
        &["--upgrade", "--allow-downgrade"],
        &["--allow-downgrade", "--upgrade"],
        &["--upgrade", "--force", "--allow-downgrade"],
    ] {
        let mut cmd = std::process::Command::new(&dest);
        cmd.args(args)
            .env_clear()
            .env("CARGO_HOME", &cargo_home)
            .env("HOME", dir.path())
            .env("USERPROFILE", dir.path());
        let out = command_output_locked(&mut cmd);
        assert_ne!(out.status.code(), Some(2), "{args:?}");
        assert!(!out.status.success(), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(
            err.contains("installed by cargo; run: cargo install fi-auth --force"),
            "{args:?}: {err}"
        );
        assert!(!err.contains("usage: fi-auth"), "{args:?}: {err}");
    }
}
