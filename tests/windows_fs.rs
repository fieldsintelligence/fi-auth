//! Windows-specific filesystem safety and path resolution tests.
//!
//! Covers reparse-point (directory junction) rejection, atomic replacement of
//! existing files, and Windows environment-variable path resolution.
#![cfg(windows)]

use fi_auth::cache::{
    check_cache_path, default_cache_path, read_valid_token, write_cache, CachedToken, PrintError,
};
use fi_auth::config::default_config_path;
use fi_auth::goose;
use fi_auth::grok_build;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn directory_junction_ancestor_is_rejected_by_cache_checks_and_write() {
    let dir = tempfile::tempdir().unwrap();
    let real_target = dir.path().join("real-target");
    std::fs::create_dir(&real_target).unwrap();
    let junction = dir.path().join("junction-dir");

    let status = Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&junction)
        .arg(&real_target)
        .status()
        .expect("run mklink /J");
    assert!(status.success(), "mklink /J failed");

    let cache = junction.join("token.json");
    let err = check_cache_path(&cache).unwrap_err();
    assert!(
        err.contains("reparse point"),
        "expected reparse point error, got: {err}"
    );

    let tok = CachedToken {
        access_token: "synthetic-windows-token".into(),
        expires_at: 2_000_000_000,
        id_token: None,
    };
    let werr = write_cache(&cache, &tok).unwrap_err();
    assert!(
        werr.to_string().contains("reparse point"),
        "expected reparse point write error, got: {werr}"
    );
}

#[test]
fn write_cache_and_install_atomically_replace_existing_files() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("cache").join("token.json");

    let first = CachedToken {
        access_token: "synthetic-first-token".into(),
        expires_at: 2_000_000_000,
        id_token: None,
    };
    let second = CachedToken {
        access_token: "synthetic-second-token".into(),
        expires_at: 2_000_000_100,
        id_token: None,
    };
    write_cache(&cache, &first).unwrap();
    write_cache(&cache, &second).unwrap();
    assert_eq!(
        read_valid_token(&cache, 1_900_000_000, 60),
        Ok("synthetic-second-token".to_string())
    );

    let leftovers: Vec<_> = std::fs::read_dir(cache.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name != "token.json")
        .collect();
    assert!(
        leftovers.is_empty(),
        "temp files left behind: {leftovers:?}"
    );

    // Directory at cache path fails closed.
    let sub = dir.path().join("dir.json");
    std::fs::create_dir(&sub).unwrap();
    assert_eq!(
        read_valid_token(&sub, 1_900_000_000, 60),
        Err(PrintError::NotRegularFile)
    );
    assert!(check_cache_path(&sub).is_err());
}

#[test]
fn windows_default_paths_use_appdata_localappdata_and_userprofile() {
    let env = |vars: &[(&str, &str)]| {
        let pairs: Vec<(String, String)> = vars
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |k: &str| pairs.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
    };

    let appdata = r"C:\Users\alice\AppData\Roaming";
    let local = r"C:\Users\alice\AppData\Local";
    let profile = r"C:\Users\alice";

    assert_eq!(
        default_config_path(env(&[("APPDATA", appdata), ("USERPROFILE", profile)])),
        Some(PathBuf::from(appdata).join("fi-auth").join("config.json"))
    );
    assert_eq!(
        default_cache_path(env(&[("LOCALAPPDATA", local), ("USERPROFILE", profile)])),
        Ok(PathBuf::from(local).join("fi-auth").join("token.json"))
    );
    assert_eq!(
        goose::config_dir(env(&[("APPDATA", appdata), ("USERPROFILE", profile)])).unwrap(),
        PathBuf::from(appdata)
            .join("Block")
            .join("goose")
            .join("config")
    );
    assert_eq!(
        grok_build::config_path(env(&[("USERPROFILE", profile)])).unwrap(),
        PathBuf::from(profile).join(".grok").join("config.toml")
    );
}

#[test]
fn old_exe_cleanup_deletes_a_regular_file_only_beside_fi_auth_exe() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("fi-auth.exe");
    let old = dir.path().join("fi-auth.exe.old");
    std::fs::write(&exe, b"exe").unwrap();
    std::fs::write(&old, b"old").unwrap();
    fi_auth::upgrade::cleanup_old_windows_binary(&exe);
    assert!(!old.exists(), "regular fi-auth.exe.old should be removed");

    let other = dir.path().join("other.exe");
    let other_old = dir.path().join("fi-auth.exe.old");
    std::fs::write(&other, b"exe").unwrap();
    std::fs::write(&other_old, b"old").unwrap();
    fi_auth::upgrade::cleanup_old_windows_binary(&other);
    assert!(
        other_old.exists(),
        "cleanup must not run unless the running file is fi-auth.exe"
    );
}

#[test]
fn old_exe_cleanup_leaves_a_reparse_point() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("fi-auth.exe");
    let target = dir.path().join("target-dir");
    let old = dir.path().join("fi-auth.exe.old");
    std::fs::write(&exe, b"exe").unwrap();
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("kept.txt"), b"keep").unwrap();
    let status = Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&old)
        .arg(&target)
        .status()
        .expect("run mklink /J");
    assert!(status.success(), "mklink /J failed");
    fi_auth::upgrade::cleanup_old_windows_binary(&exe);
    assert!(
        old.exists(),
        "reparse point fi-auth.exe.old must be left alone"
    );
    assert!(target.join("kept.txt").exists());
}
