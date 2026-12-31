//! `print` must print the token only when the cache is present, private,
//! well formed and unexpired; otherwise nothing on stdout and exit non-zero.
#![cfg(unix)]

use fi_auth::cache::*;
use fi_auth::EXPIRY_MARGIN_SECS;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const TOKEN: &str = "synthetic-access-token-0123456789";
const NOW: u64 = 2_000_000_000;

fn private_file(dir: &Path, contents: &str) -> PathBuf {
    let p = dir.join("token.json");
    fs::write(&p, contents).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    p
}

fn cache_json(token: &str, expires_at: u64) -> String {
    serde_json::json!({"access_token": token, "expires_at": expires_at}).to_string()
}

// ---- library level ----

#[test]
fn valid_token_is_returned() {
    let d = tempfile::tempdir().unwrap();
    let p = private_file(d.path(), &cache_json(TOKEN, NOW + 3600));
    assert_eq!(read_valid_token(&p, NOW, 60), Ok(TOKEN.to_string()));
}

#[test]
fn missing_cache_fails() {
    let d = tempfile::tempdir().unwrap();
    assert_eq!(
        read_valid_token(&d.path().join("nope.json"), NOW, 60),
        Err(PrintError::Missing)
    );
}

#[test]
fn expired_token_fails() {
    let d = tempfile::tempdir().unwrap();
    let p = private_file(d.path(), &cache_json(TOKEN, NOW - 1));
    assert_eq!(read_valid_token(&p, NOW, 60), Err(PrintError::Expired));
}

#[test]
fn token_inside_safety_margin_fails() {
    let d = tempfile::tempdir().unwrap();
    let p = private_file(d.path(), &cache_json(TOKEN, NOW + 60));
    assert_eq!(read_valid_token(&p, NOW, 60), Err(PrintError::Expired));
    let p = private_file(d.path(), &cache_json(TOKEN, NOW + 61));
    assert_eq!(read_valid_token(&p, NOW, 60), Ok(TOKEN.to_string()));
}

#[test]
fn malformed_files_fail() {
    let d = tempfile::tempdir().unwrap();
    for bad in [
        "",
        "not json",
        "{}",
        r#"{"access_token": "x"}"#,
        r#"{"expires_at": 9999999999}"#,
        r#"{"access_token": 5, "expires_at": 9999999999}"#,
        r#"{"access_token": "x", "expires_at": "soon"}"#,
        r#"{"access_token": "x", "expires_at": -1}"#,
        r#"{"access_token": "x", "expires_at": 9999999999, "refresh_token": "y"}"#,
    ] {
        let p = private_file(d.path(), bad);
        assert_eq!(
            read_valid_token(&p, NOW, 60),
            Err(PrintError::Malformed),
            "{bad}"
        );
    }
}

#[test]
fn unusable_token_values_fail() {
    let d = tempfile::tempdir().unwrap();
    for bad in ["", "has space", "line\nbreak", "tab\t", "caf\u{e9}"] {
        let p = private_file(d.path(), &cache_json(bad, NOW + 3600));
        assert_eq!(
            read_valid_token(&p, NOW, 60),
            Err(PrintError::InvalidToken),
            "{bad:?}"
        );
    }
    let p = private_file(d.path(), &cache_json(&"a".repeat(8193), NOW + 3600));
    assert_eq!(read_valid_token(&p, NOW, 60), Err(PrintError::InvalidToken));
}

#[cfg(unix)]
#[test]
fn loose_permissions_fail() {
    let d = tempfile::tempdir().unwrap();
    for mode in [0o644, 0o640, 0o604, 0o660, 0o666, 0o610, 0o601] {
        let p = private_file(d.path(), &cache_json(TOKEN, NOW + 3600));
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            read_valid_token(&p, NOW, 60),
            Err(PrintError::BadPermissions(mode)),
            "{mode:o}"
        );
    }
}

#[cfg(unix)]
#[test]
fn owner_only_read_is_accepted() {
    let d = tempfile::tempdir().unwrap();
    let p = private_file(d.path(), &cache_json(TOKEN, NOW + 3600));
    fs::set_permissions(&p, fs::Permissions::from_mode(0o400)).unwrap();
    assert_eq!(read_valid_token(&p, NOW, 60), Ok(TOKEN.to_string()));
}

#[test]
fn symlink_and_directory_fail() {
    let d = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        let real = private_file(d.path(), &cache_json(TOKEN, NOW + 3600));
        let link = d.path().join("link.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(
            read_valid_token(&link, NOW, 60),
            Err(PrintError::NotRegularFile)
        );
    }
    let sub = d.path().join("dir.json");
    fs::create_dir(&sub).unwrap();
    assert_eq!(
        read_valid_token(&sub, NOW, 60),
        Err(PrintError::NotRegularFile)
    );
}

#[test]
fn errors_never_contain_the_token() {
    for e in [
        PrintError::Missing,
        PrintError::Unreadable,
        PrintError::NotRegularFile,
        PrintError::BadPermissions(0o644),
        PrintError::Malformed,
        PrintError::InvalidToken,
        PrintError::Expired,
        PrintError::NoCachePath,
    ] {
        let s = e.to_string();
        assert!(!s.is_empty());
        assert!(!s.contains(TOKEN));
    }
}

#[test]
fn debug_redacts_token() {
    let t = CachedToken {
        access_token: TOKEN.into(),
        expires_at: 1,
        id_token: Some("synthetic-id-token".into()),
    };
    let debug = format!("{t:?}");
    assert!(!debug.contains(TOKEN));
    assert!(!debug.contains("synthetic-id-token"));
}

#[test]
fn write_cache_is_private_and_round_trips() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("nested").join("token.json");
    let t = CachedToken {
        access_token: TOKEN.into(),
        expires_at: NOW + 3600,
        id_token: None,
    };
    write_cache(&p, &t).unwrap();
    #[cfg(unix)]
    {
        let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let dmode = fs::metadata(p.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dmode, 0o700);
    }
    assert_eq!(read_valid_token(&p, NOW, 60), Ok(TOKEN.to_string()));
}

#[cfg(unix)]
#[test]
fn write_cache_replaces_a_loose_file_with_a_private_one() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("token.json");
    fs::write(&p, "old").unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    let t = CachedToken {
        access_token: TOKEN.into(),
        expires_at: NOW + 3600,
        id_token: None,
    };
    write_cache(&p, &t).unwrap();
    assert_eq!(
        fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn cache_path_resolution() {
    let env = |vars: &[(&str, &str)]| {
        let pairs: Vec<(String, String)> = vars
            .iter()
            .map(|(n, v)| ((*n).to_string(), (*v).to_string()))
            .collect();
        move |k: &str| pairs.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
    };
    #[cfg(windows)]
    let (cache_abs, xdg_abs, home_abs) = (r"C:\x\t.json", r"C:\c", r"C:\h");
    #[cfg(not(windows))]
    let (cache_abs, xdg_abs, home_abs) = ("/x/t.json", "/c", "/h");

    assert_eq!(
        default_cache_path(env(&[("FI_AUTH_CACHE", cache_abs), ("HOME", home_abs)])),
        Ok(PathBuf::from(cache_abs))
    );
    assert_eq!(
        default_cache_path(env(&[("XDG_CACHE_HOME", xdg_abs), ("HOME", home_abs)])),
        Ok(PathBuf::from(xdg_abs).join("fi-auth").join("token.json"))
    );
    // A relative FI_AUTH_CACHE is an error. A relative XDG_CACHE_HOME
    // is ignored, as the XDG spec requires.
    assert!(matches!(
        default_cache_path(env(&[
            ("FI_AUTH_CACHE", "rel.json"),
            ("XDG_CACHE_HOME", "rel"),
            ("HOME", home_abs)
        ])),
        Err(CachePathError::NotAbsolute)
    ));
    assert_eq!(
        default_cache_path(env(&[("XDG_CACHE_HOME", "rel"), ("HOME", home_abs)])),
        Ok(PathBuf::from(home_abs)
            .join(".cache")
            .join("fi-auth")
            .join("token.json"))
    );
    #[cfg(windows)]
    {
        assert_eq!(
            default_cache_path(env(&[
                ("LOCALAPPDATA", r"C:\Users\alice\AppData\Local"),
                ("USERPROFILE", r"C:\Users\alice"),
            ])),
            Ok(PathBuf::from(r"C:\Users\alice\AppData\Local")
                .join("fi-auth")
                .join("token.json"))
        );
        assert_eq!(
            default_cache_path(env(&[("USERPROFILE", r"C:\Users\alice")])),
            Ok(PathBuf::from(r"C:\Users\alice")
                .join(".cache")
                .join("fi-auth")
                .join("token.json"))
        );
    }
    assert!(matches!(
        default_cache_path(env(&[])),
        Err(CachePathError::NoHome)
    ));
}

#[test]
fn fi_auth_cache_relative_or_empty_is_an_error() {
    let env = |vars: &'static [(&'static str, &'static str)]| {
        move |k: &str| {
            vars.iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| (*v).to_string())
        }
    };
    let rel = default_cache_path(env(&[
        ("FI_AUTH_CACHE", "rel.json"),
        ("XDG_CACHE_HOME", "/c"),
        ("HOME", "/h"),
    ]));
    let empty = default_cache_path(env(&[
        ("FI_AUTH_CACHE", ""),
        ("XDG_CACHE_HOME", "/c"),
        ("HOME", "/h"),
    ]));
    for (label, got) in [("relative", rel), ("empty", empty)] {
        let err = match got {
            Err(err @ CachePathError::NotAbsolute) => err,
            other => panic!("{label} FI_AUTH_CACHE returned {other:?}"),
        };
        let text = err.to_string();
        assert!(
            text.contains("FI_AUTH_CACHE"),
            "{label} error did not name the variable: {text}"
        );
    }
}

// ---- binary level: exactly what Goose sees ----

/// Points the binary at a dead loopback issuer and a throwaway client ID, so
/// a refresh attempt can never reach a real keychain entry or Authentik.
fn isolated<'a>(cmd: &'a mut Command, cache: &Path) -> &'a mut Command {
    cmd.env_clear()
        .env("FI_AUTH_CACHE", cache)
        .env(
            "FIELDS_OIDC_ISSUER",
            "http://127.0.0.1:9/application/o/test/",
        )
        .env(
            "FIELDS_OIDC_CLIENT_ID",
            format!("fi-auth-test-{}", std::process::id()),
        )
}

fn run_print(cache: &Path) -> Output {
    isolated(
        Command::new(env!("CARGO_BIN_EXE_fi-auth")).arg("--token"),
        cache,
    )
    .output()
    .unwrap()
}

fn assert_fails_closed(out: &Output) {
    assert!(!out.status.success(), "must exit non-zero");
    assert!(out.stdout.is_empty(), "stdout must be empty");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.trim().is_empty(), "must say why on stderr");
    assert!(!err.contains(TOKEN), "stderr must not leak the token");
}

#[test]
fn bin_print_succeeds_for_valid_token() {
    let d = tempfile::tempdir().unwrap();
    let p = private_file(d.path(), &cache_json(TOKEN, fi_auth::now_unix() + 3600));
    let out = run_print(&p);
    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout).unwrap(), format!("{TOKEN}\n"));
    assert!(!String::from_utf8_lossy(&out.stderr).contains(TOKEN));
}

#[test]
fn bin_no_args_prints_help() {
    let d = tempfile::tempdir().unwrap();
    let p = private_file(d.path(), &cache_json(TOKEN, fi_auth::now_unix() + 3600));
    let out = isolated(&mut Command::new(env!("CARGO_BIN_EXE_fi-auth")), &p)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(out.stdout.is_empty(), "no-args must not print a token");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.starts_with("usage: fi-auth "), "{err}");
    assert!(!err.contains(TOKEN), "{err}");
}

#[test]
fn bin_print_subcommand_is_rejected() {
    let out = Command::new(env!("CARGO_BIN_EXE_fi-auth"))
        .arg("print")
        .env_clear()
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
}

#[test]
fn bin_token_conflicts_with_subcommands() {
    let out = Command::new(env!("CARGO_BIN_EXE_fi-auth"))
        .args(["--token", "login"])
        .env_clear()
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
}

#[test]
fn bin_version_flags_print_package_version() {
    for flag in ["-V", "--version"] {
        let out = Command::new(env!("CARGO_BIN_EXE_fi-auth"))
            .arg(flag)
            .env_clear()
            .output()
            .unwrap();
        assert!(out.status.success(), "{flag}");
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
            "fi-auth 0.5.3\n",
            "{flag}"
        );
        assert!(out.stderr.is_empty(), "{flag}");
    }
}

#[test]
fn bin_preflight_subcommand_is_rejected() {
    let out = Command::new(env!("CARGO_BIN_EXE_fi-auth"))
        .arg("preflight")
        .env_clear()
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
}

#[test]
fn bin_install_subcommand_is_rejected() {
    for args in [
        vec!["install"],
        vec!["install", "grok"],
        vec!["install", "goose"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_fi-auth"))
            .args(&args)
            .env_clear()
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(err.contains("usage: fi-auth"), "{args:?}: {err}");
    }
}

#[test]
fn bin_print_fails_closed_missing() {
    let d = tempfile::tempdir().unwrap();
    assert_fails_closed(&run_print(&d.path().join("absent.json")));
}

#[test]
fn bin_print_fails_closed_expired() {
    let d = tempfile::tempdir().unwrap();
    let now = fi_auth::now_unix();
    let p = private_file(d.path(), &cache_json(TOKEN, now - 10));
    let out = run_print(&p);
    assert_fails_closed(&out);
    let err = String::from_utf8_lossy(&out.stderr);
    // A cache hit does not resolve. This expired cache may refresh; the
    // isolated issuer is loopback, so a refresh must fail closed either at
    // the address guard or at the keychain, and must not print a token.
    assert!(!err.contains(TOKEN), "{err}");
    let p = private_file(d.path(), &cache_json(TOKEN, now + EXPIRY_MARGIN_SECS / 2));
    assert_fails_closed(&run_print(&p));
}

#[test]
fn bin_print_fails_closed_malformed() {
    let d = tempfile::tempdir().unwrap();
    let p = private_file(d.path(), &format!("{{\"access_token\": \"{TOKEN}\""));
    assert_fails_closed(&run_print(&p));
}

#[cfg(unix)]
#[test]
fn bin_print_fails_closed_loose_permissions() {
    let d = tempfile::tempdir().unwrap();
    let p = private_file(d.path(), &cache_json(TOKEN, fi_auth::now_unix() + 3600));
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    assert_fails_closed(&run_print(&p));
}

#[test]
fn bin_print_fails_closed_without_any_cache_location() {
    let out = Command::new(env!("CARGO_BIN_EXE_fi-auth"))
        .arg("--token")
        .env_clear()
        .output()
        .unwrap();
    assert_fails_closed(&out);
}

#[test]
fn bin_unknown_subcommand_fails() {
    let out = Command::new(env!("CARGO_BIN_EXE_fi-auth"))
        .arg("bogus")
        .env_clear()
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
}

#[test]
fn bin_logout_removes_the_cache_file() {
    let d = tempfile::tempdir().unwrap();
    let p = private_file(d.path(), &cache_json(TOKEN, fi_auth::now_unix() + 3600));
    let out = isolated(
        Command::new(env!("CARGO_BIN_EXE_fi-auth")).arg("--logout"),
        &p,
    )
    .output()
    .unwrap();
    assert!(
        !p.exists(),
        "cache removed even if no keychain is reachable"
    );
    assert!(out.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&out.stderr).contains(TOKEN));
}

#[test]
fn new_error_texts_are_short_and_token_free() {
    for e in [
        PrintError::NotLoggedIn,
        PrintError::KeychainUnavailable,
        PrintError::RefreshRejected,
        PrintError::RefreshFailed("timed out".into()),
        PrintError::Config("bad".into()),
    ] {
        let s = e.to_string();
        assert!(!s.is_empty() && s.len() < 200);
        assert!(!s.contains(TOKEN));
    }
}
