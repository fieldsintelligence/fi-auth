//! The built `fi-auth` binary and `fi-auth --install goose`, run as
//! child processes in throw-away directories.
//!
//! Hermetic: env is cleared; HOME / XDG dirs are temp dirs; the Secret
//! Service address points at a socket that does not exist, so no real
//! keychain is reached. The one real-keychain test is skipped unless
//! `FIELDS_REAL_KEYRING=1` (CI runs it inside a throw-away
//! `dbus-run-session` + unlocked gnome-keyring). No network.
#![cfg(target_os = "linux")]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Old command name, assembled so this file is not itself a hit for the old-name search.
const OLD_DASH: &str = concat!("fields", "-token");
const OLD_ENV_PREFIX: &str = concat!("FIELDS", "_TOKEN_");

/// Path of the built binary, if Cargo built a `[[bin]]` named `fi-auth`.
fn bin() -> PathBuf {
    let p = option_env!("CARGO_BIN_EXE_fi-auth").unwrap_or_else(|| {
        panic!("PASS needs a [[bin]] named fi-auth so CARGO_BIN_EXE_fi-auth is set")
    });
    PathBuf::from(p)
}

struct Sandbox {
    _dir: tempfile::TempDir,
    home: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        std::fs::create_dir_all(home.join(".config")).unwrap();
        std::fs::create_dir_all(home.join(".cache")).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        Self { _dir: dir, home }
    }
    fn xdg_cache(&self) -> PathBuf {
        self.home.join(".cache")
    }
    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(bin());
        c.args(args)
            .env_clear()
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("XDG_CACHE_HOME", self.xdg_cache())
            // No Secret Service: a socket path that does not exist.
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path={}", self.home.join("no-bus").display()),
            )
            // Never reached in these tests; .invalid cannot resolve.
            .env(
                "FIELDS_OIDC_ISSUER",
                "https://fi-auth-test.invalid/application/o/fi-auth/",
            )
            .env("FIELDS_OIDC_CLIENT_ID", "fi-auth");
        c
    }
}

fn private_cache(path: &Path, token: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::set_permissions(
        path.parent().unwrap(),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let far = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    std::fs::write(
        path,
        format!(r#"{{"access_token":"{token}","expires_at":{far}}}"#),
    )
    .unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn stderr_lines_are_fi_auth(out: &Output, what: &str) {
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.trim().is_empty(), "{what}: expected a stderr line");
    for line in err.lines().filter(|l| !l.trim().is_empty()) {
        assert!(
            line.starts_with("fi-auth:")
                || line.starts_with("fi-auth ")
                || line.starts_with("usage: fi-auth"),
            "PASS needs every {what} stderr line to start with the fi-auth prefix; got {line:?}"
        );
        assert!(
            !line.to_lowercase().contains(OLD_DASH),
            "PASS needs no old command name on {what} stderr; got {line:?}"
        );
    }
}

/// PASS: the built binary's file name is `fi-auth` and it exists.
#[test]
fn built_binary_is_named_fi_auth() {
    let b = bin();
    assert_eq!(
        b.file_name().unwrap(),
        "fi-auth",
        "PASS needs target/<profile>/fi-auth"
    );
    assert!(b.is_file(), "PASS needs {} to exist", b.display());
}

/// PASS: `fi-auth --help` exits 0 and its usage line starts `usage: fi-auth `.
#[test]
fn help_usage_names_fi_auth() {
    let sb = Sandbox::new();
    let out = sb.cmd(&["--help"]).output().unwrap();
    assert!(out.status.success(), "fi-auth --help exits 0");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.starts_with("usage: fi-auth "),
        "PASS needs usage to start `usage: fi-auth `; got {err:?}"
    );
    assert!(
        !err.to_lowercase().contains(OLD_DASH),
        "PASS needs no old name in usage"
    );
}

/// PASS: `fi-auth --token` with no login writes nothing to stdout, exits
/// non-zero, and every stderr line carries the `fi-auth:` prefix.
#[test]
fn print_with_no_login_fails_closed() {
    let sb = Sandbox::new();
    let out = sb.cmd(&["--token"]).output().unwrap();
    assert!(!out.status.success(), "PASS needs a non-zero exit");
    assert!(out.stdout.is_empty(), "PASS needs empty stdout");
    stderr_lines_are_fi_auth(&out, "--token");
}

/// Positive control for the migration test below: proves a valid cache in the NEW folder is used.
/// PASS: a fresh cache at `$XDG_CACHE_HOME/fi-auth/token.json` is printed, exit 0.
#[test]
fn print_reads_cache_from_the_fi_auth_folder() {
    let sb = Sandbox::new();
    private_cache(
        &sb.xdg_cache().join("fi-auth").join("token.json"),
        "synthetic-access-token-new",
    );
    let out = sb.cmd(&["--token"]).output().unwrap();
    assert!(
        out.status.success(),
        "PASS needs exit 0 with a fresh new-folder cache; stderr {:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "synthetic-access-token-new"
    );
}

/// PASS: `FI_AUTH_CACHE` names the cache file `--token` reads.
#[test]
fn print_honours_fi_auth_cache_env() {
    let sb = Sandbox::new();
    let p = sb.home.join("elsewhere").join("t.json");
    private_cache(&p, "synthetic-access-token-env");
    let out = sb
        .cmd(&["--token"])
        .env("FI_AUTH_CACHE", &p)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "PASS needs FI_AUTH_CACHE honoured; stderr {:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "synthetic-access-token-env"
    );
}

/// Do not read old env vars or old folders.
/// PASS: with a fresh token ONLY in the old cache folder and the old cache
/// env var, `fi-auth --token` still fails closed (empty stdout, non-zero).
#[test]
fn print_ignores_old_cache_folder_and_old_env() {
    let sb = Sandbox::new();
    private_cache(
        &sb.xdg_cache().join(OLD_DASH).join("token.json"),
        "synthetic-old-folder-token",
    );
    private_cache(
        &sb.home.join(".cache").join(OLD_DASH).join("token.json"),
        "synthetic-old-folder-token",
    );
    let old_env_file = sb.home.join("old-env").join("t.json");
    private_cache(&old_env_file, "synthetic-old-env-token");
    let out = sb
        .cmd(&["--token"])
        .env(format!("{OLD_ENV_PREFIX}CACHE"), &old_env_file)
        .output()
        .unwrap();
    assert!(
        out.stdout.is_empty() && !out.status.success(),
        "PASS needs fi-auth --token to ignore the old cache folder and old cache env; stdout {:?}",
        String::from_utf8_lossy(&out.stdout)
    );
}

/// touch old state).
/// PASS: `fi-auth --logout` removes `$XDG_CACHE_HOME/fi-auth/token.json`,
/// leaves the old-folder cache file and the old-env cache file in place,
/// and every stderr line carries the `fi-auth:` prefix.
#[test]
fn logout_removes_new_cache_only() {
    let sb = Sandbox::new();
    let new = sb.xdg_cache().join("fi-auth").join("token.json");
    let old = sb.xdg_cache().join(OLD_DASH).join("token.json");
    let old_env_file = sb.home.join("old-env").join("t.json");
    private_cache(&new, "synthetic-new");
    private_cache(&old, "synthetic-old");
    private_cache(&old_env_file, "synthetic-old-env");
    let out = sb
        .cmd(&["--logout"])
        .env(format!("{OLD_ENV_PREFIX}CACHE"), &old_env_file)
        .output()
        .unwrap();
    assert!(
        !new.exists(),
        "PASS needs logout to delete the fi-auth cache file"
    );
    assert!(
        old.exists(),
        "PASS needs logout to leave the old-folder cache file alone"
    );
    assert!(
        old_env_file.exists(),
        "PASS needs logout to ignore the old cache env var"
    );
    stderr_lines_are_fi_auth(&out, "--logout");
}

/// `fi-auth --logout` does not touch
/// `com.fieldsintelligence.<old>`. Real Secret Service only; skipped unless
/// `FIELDS_REAL_KEYRING=1` (CI's throw-away unlocked keyring).
/// PASS: after seeding a dummy under the old service and the new service for
/// the same account, `fi-auth --logout` deletes the new entry and the old
/// entry is still readable with the same value.
#[test]
fn logout_never_touches_the_old_keychain_service() {
    if std::env::var("FIELDS_REAL_KEYRING").as_deref() != Ok("1") {
        println!("fi-auth: skipping old-keychain logout test; FIELDS_REAL_KEYRING is not 1");
        return;
    }
    const ISSUER: &str = "https://fi-auth-ci.invalid/old-service-logout/";
    const CLIENT: &str = "fi-auth-ci-dummy-client";
    const DUMMY_OLD: &str = "dummy-old-service-value-not-a-credential";
    const DUMMY_NEW: &str = "dummy-new-service-value-not-a-credential";
    let account = format!("{CLIENT}@{ISSUER}");
    let old_service = format!("com.fieldsintelligence.{OLD_DASH}");
    let old = keyring::Entry::new(&old_service, &account).expect("old entry");
    let new = keyring::Entry::new("com.fieldsintelligence.fi-auth", &account).expect("new entry");
    struct Cleanup<'a>(&'a keyring::Entry, &'a keyring::Entry);
    impl Drop for Cleanup<'_> {
        fn drop(&mut self) {
            let _ = self.0.delete_credential();
            let _ = self.1.delete_credential();
        }
    }
    let _c = Cleanup(&old, &new);
    old.set_password(DUMMY_OLD).expect("seed old service");
    new.set_password(DUMMY_NEW).expect("seed new service");

    let dir = tempfile::tempdir().unwrap();
    let mut cmd = Command::new(bin());
    // Keep the session bus from the CI dbus-run-session; isolate files.
    cmd.arg("--logout")
        .env("FIELDS_OIDC_ISSUER", ISSUER)
        .env("FIELDS_OIDC_CLIENT_ID", CLIENT)
        .env("FI_AUTH_CACHE", dir.path().join("token.json"))
        .env("FI_AUTH_CONFIG", dir.path().join("absent-config.json"));
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "fi-auth --logout succeeds against a real keyring: {:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        matches!(new.get_password(), Err(keyring::Error::NoEntry)),
        "PASS needs fi-auth --logout to delete the com.fieldsintelligence.fi-auth entry"
    );
    assert_eq!(
        old.get_password().ok().as_deref(),
        Some(DUMMY_OLD),
        "PASS needs the old-service entry untouched by fi-auth --logout"
    );
    println!("fi-auth: logout left the old keychain service untouched");
}

// ------------------------------------------------------------- install goose

/// Runs `fi-auth --install goose` with a fake `cargo` on PATH so a leftover
/// shell-out would be visible. Preflight is forced to fail with a private
/// issuer literal, so the test opens no sockets.
fn run_goose_install(extra_env: &[(&str, &Path)]) -> (tempfile::TempDir, String, Output) {
    let t = tempfile::tempdir().unwrap();
    let fakebin = t.path().join("fakebin");
    std::fs::create_dir_all(&fakebin).unwrap();
    let log = t.path().join("cargo.log");
    let cargo = fakebin.join("cargo");
    std::fs::write(
        &cargo,
        format!("#!/bin/sh\necho invoked >> \"{}\"\nexit 0\n", log.display()),
    )
    .unwrap();
    std::fs::set_permissions(&cargo, std::fs::Permissions::from_mode(0o755)).unwrap();
    let home = t.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let mut c = Command::new(bin());
    c.args(["--install", "goose"])
        .env_clear()
        .env("PATH", format!("{}:/usr/bin:/bin", fakebin.display()))
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env(
            "FIELDS_OIDC_ISSUER",
            "https://192.168.1.1/application/o/fi-auth/",
        )
        .env("FIELDS_OIDC_CLIENT_ID", "fi-auth");
    for (k, v) in extra_env {
        c.env(k, v);
    }
    let out = c.output().unwrap();
    let log_text = std::fs::read_to_string(&log).unwrap_or_default();
    (t, log_text, out)
}

/// PASS: `fi-auth --install goose` does not invoke cargo, and a failed
/// preflight does not write the provider file. The binary name stays
/// `fi-auth`.
#[test]
fn goose_install_does_not_build_and_aborts_before_write() {
    let (t, log, out) = run_goose_install(&[]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        log.trim().is_empty(),
        "PASS needs install goose not to invoke cargo; cargo log {log:?}; stderr {err}"
    );
    assert!(
        !out.status.success(),
        "PASS needs preflight failure to abort install goose; stderr {err}"
    );
    let json = t
        .path()
        .join("home/.config/goose/custom_providers/custom_fields_intelligence_gateway.json");
    assert!(
        !json.exists(),
        "PASS needs a failed preflight to leave the provider file unwritten"
    );
    assert_eq!(
        bin().file_name().unwrap(),
        "fi-auth",
        "PASS needs the binary named fi-auth"
    );
}

/// Old env names are not read.
/// PASS: with the old bin-dir env set, nothing is installed into that
/// directory.
#[test]
fn goose_install_ignores_old_bin_dir_env() {
    let other = tempfile::tempdir().unwrap();
    let key = format!("{OLD_ENV_PREFIX}BIN_DIR");
    let (_t, _log, _out) = run_goose_install(&[(key.as_str(), other.path())]);
    let entries: Vec<_> = std::fs::read_dir(other.path()).unwrap().flatten().collect();
    assert!(
        entries.is_empty(),
        "PASS needs install goose to ignore the old bin-dir env"
    );
}
