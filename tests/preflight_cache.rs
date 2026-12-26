//! `fi-token preflight --cache` checks only the cache path.
#![cfg(unix)]
mod common;

use common::bind_first_localhost;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

#[cfg(unix)]
fn mode_of(path: &Path) -> u32 {
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777
}

fn preflight_cache(path: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_fi-token"))
        .args(["preflight", "--cache"])
        .env_clear()
        .env("FI_TOKEN_CACHE", path)
        .output()
        .unwrap()
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

#[test]
fn help_documents_preflight_cache_exit_5() {
    let out = Command::new(env!("CARGO_BIN_EXE_fi-token"))
        .arg("help")
        .env_clear()
        .output()
        .unwrap();
    assert!(out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains("--cache"),
        "help does not document preflight --cache:\n{err}"
    );
    assert!(err.contains('5'), "help does not document exit 5:\n{err}");
}

#[test]
fn relative_cache_override_exits_5() {
    let dir = tempfile::tempdir().unwrap();
    for value in ["rel.json", ""] {
        let out = Command::new(env!("CARGO_BIN_EXE_fi-token"))
            .args(["preflight", "--cache"])
            .env_clear()
            .env("HOME", dir.path())
            .env("XDG_CACHE_HOME", dir.path().join("xdg"))
            .env("FI_TOKEN_CACHE", value)
            .output()
            .unwrap();
        let err = stderr(&out);
        assert_eq!(out.status.code(), Some(5), "{value:?}\n{err}");
        assert!(out.stdout.is_empty());
        assert_eq!(err.lines().count(), 1, "{value:?}\n{err}");
        assert!(
            err.contains("FI_TOKEN_CACHE"),
            "{value:?} stderr did not name the variable:\n{err}"
        );
        assert!(!err.contains("synthetic"), "{err}");
    }
}

#[test]
fn directory_cache_path_exits_5() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("token-dir");
    std::fs::create_dir(&path).unwrap();
    let out = preflight_cache(&path);
    assert_eq!(out.status.code(), Some(5), "{}", stderr(&out));
    assert!(out.stdout.is_empty());
    let err = stderr(&out);
    assert_eq!(err.lines().count(), 1, "{err}");
    assert!(err.contains("directory"), "{err}");
    assert!(err.contains(&path.display().to_string()), "{err}");
    assert!(!err.contains("synthetic"), "{err}");
}

#[test]
fn missing_parent_that_can_be_created_is_ok() {
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path().join("new-parent");
    let path = parent.join("token.json");
    let out = preflight_cache(&path);
    assert!(
        out.status.success(),
        "exit {:?}\n{}",
        out.status.code(),
        stderr(&out)
    );
    assert!(out.stdout.is_empty());
    assert!(out.stderr.is_empty(), "{}", stderr(&out));
    assert!(parent.is_dir(), "creatable parent was not created");
    #[cfg(unix)]
    assert_eq!(mode_of(&parent), 0o700);
    assert!(!path.exists(), "preflight wrote a token file");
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
    let out = preflight_cache(&path);
    assert!(
        out.status.success(),
        "exit {:?}\n{}",
        out.status.code(),
        stderr(&out)
    );
    assert!(out.stderr.is_empty(), "{}", stderr(&out));
    assert_eq!(std::fs::read(&path).unwrap(), body);
    #[cfg(unix)]
    assert_eq!(mode_of(&path), 0o644);
}

#[test]
fn preflight_cache_does_not_touch_the_network() {
    let listener = bind_first_localhost();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = std::sync::Arc::new(AtomicUsize::new(0));
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let hits_thread = hits.clone();
    let stop_thread = stop.clone();
    let handle = std::thread::spawn(move || {
        while !stop_thread.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok(_) => {
                    hits_thread.fetch_add(1, Ordering::SeqCst);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("token.json");
    let out = Command::new(env!("CARGO_BIN_EXE_fi-token"))
        .args(["preflight", "--cache"])
        .env_clear()
        .env("FI_TOKEN_CACHE", &path)
        .env(
            "FIELDS_OIDC_ISSUER",
            format!("http://localhost:{}/application/o/fields/", addr.port()),
        )
        .env("FIELDS_OIDC_CLIENT_ID", "synthetic-client")
        .output()
        .unwrap();
    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();
    assert!(
        out.status.success(),
        "exit {:?}\n{}",
        out.status.code(),
        stderr(&out)
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "preflight --cache accepted a connection"
    );
}
