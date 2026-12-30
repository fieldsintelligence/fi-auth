//! Cache-path checks used by `login`. The `preflight` CLI subcommand is gone.
#![cfg(unix)]

use fi_auth::cache::{check_cache_path, default_cache_path, CachePathError};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

#[cfg(unix)]
fn mode_of(path: &Path) -> u32 {
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777
}

#[test]
fn help_does_not_document_preflight() {
    let out = Command::new(env!("CARGO_BIN_EXE_fi-auth"))
        .arg("--help")
        .env_clear()
        .output()
        .unwrap();
    assert!(out.status.success());
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(
        !err.contains("preflight"),
        "help still documents preflight:\n{err}"
    );
}

#[test]
fn preflight_cli_is_rejected() {
    let out = Command::new(env!("CARGO_BIN_EXE_fi-auth"))
        .args(["preflight", "--cache"])
        .env_clear()
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
}

#[test]
fn relative_cache_override_is_an_error() {
    for value in ["rel.json", ""] {
        let err = default_cache_path(|k| {
            if k == "FI_AUTH_CACHE" {
                Some(value.to_string())
            } else {
                None
            }
        })
        .unwrap_err();
        assert_eq!(err, CachePathError::NotAbsolute, "{value:?}");
        assert!(err.stderr_line().contains("FI_AUTH_CACHE"), "{value:?}");
    }
}

#[test]
fn directory_cache_path_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("token-dir");
    std::fs::create_dir(&path).unwrap();
    let err = check_cache_path(&path).unwrap_err();
    assert!(err.contains("directory"), "{err}");
    assert!(err.contains(&path.display().to_string()), "{err}");
    assert!(!err.contains("synthetic"), "{err}");
}

#[test]
fn missing_parent_that_can_be_created_is_ok() {
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path().join("new-parent");
    let path = parent.join("token.json");
    check_cache_path(&path).unwrap();
    assert!(parent.is_dir(), "creatable parent was not created");
    #[cfg(unix)]
    assert_eq!(mode_of(&parent), 0o700);
    assert!(!path.exists(), "cache check wrote a token file");
    let names: Vec<_> = std::fs::read_dir(&parent)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.is_empty(), "probe file left behind: {names:?}");
}

#[test]
fn existing_token_file_is_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("token.json");
    let body = b"{\"access_token\":\"synthetic-access-token\",\"expires_at\":1}";
    std::fs::write(&path, body).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    check_cache_path(&path).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), body);
    #[cfg(unix)]
    assert_eq!(mode_of(&path), 0o644);
}

#[test]
fn login_still_runs_internal_preflight() {
    let src = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/login.rs"));
    assert!(
        src.contains("preflight::run"),
        "login must keep the internal preflight::run guard"
    );
    let print = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/print.rs"));
    assert!(
        print.contains("preflight::run"),
        "token refresh must keep the internal preflight::run guard"
    );
    let logout = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/logout.rs"));
    assert!(
        logout.contains("preflight::run"),
        "logout must keep the internal preflight::run guard"
    );
}
