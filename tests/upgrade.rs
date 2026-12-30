//! `fi-auth --upgrade` behavior through injected seams.
//!
//! No GitHub network and no real installer: the version source, downloader,
//! and runner are fakes. Production URLs stay https-only.

use fi_auth::upgrade::{
    self, allowed_upgrade_url, cargo_bin_dir, installer_url, is_cargo_install, parse_release_tag,
    require_https_url, versions_match, UpgradeHost, LATEST_RELEASE_URL,
};
use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};

struct FakeHost {
    exe: PathBuf,
    version: String,
    latest: Result<String, String>,
    cargo_home: Option<PathBuf>,
    home: Option<PathBuf>,
    fetch_error: Option<String>,
    installer_exit: i32,
    installer_error: Option<String>,
    new_version_line: String,
    fetched_url: RefCell<Option<String>>,
    ran_installer: Cell<bool>,
    ran_install_dir: RefCell<Option<PathBuf>>,
    ran_script: RefCell<Option<PathBuf>>,
    ran_tag: RefCell<Option<String>>,
    wrote_new_binary: Cell<bool>,
    old_binary_bytes: Vec<u8>,
    attest_error: Option<String>,
    verified_tag: RefCell<Option<String>>,
    #[cfg(unix)]
    fetch_dir_mode: Cell<Option<u32>>,
}

impl FakeHost {
    fn up_to_date(dir: &Path) -> Self {
        let exe = dir.join(bin_name());
        std::fs::write(&exe, b"old-binary").unwrap();
        Self {
            exe,
            version: "0.4.9".into(),
            latest: Ok("v0.4.9".into()),
            cargo_home: None,
            home: Some(dir.join("home")),
            fetch_error: None,
            installer_exit: 0,
            installer_error: None,
            new_version_line: "fi-auth 0.4.9".into(),
            fetched_url: RefCell::new(None),
            ran_installer: Cell::new(false),
            ran_install_dir: RefCell::new(None),
            ran_script: RefCell::new(None),
            ran_tag: RefCell::new(None),
            wrote_new_binary: Cell::new(false),
            old_binary_bytes: b"old-binary".to_vec(),
            attest_error: None,
            verified_tag: RefCell::new(None),
            #[cfg(unix)]
            fetch_dir_mode: Cell::new(None),
        }
    }

    fn outdated(dir: &Path) -> Self {
        let mut host = Self::up_to_date(dir);
        host.version = "0.4.8".into();
        host.latest = Ok("v0.4.9".into());
        host.new_version_line = "fi-auth 0.4.9".into();
        host
    }
}

fn bin_name() -> &'static str {
    if cfg!(windows) {
        "fi-auth.exe"
    } else {
        "fi-auth"
    }
}

impl UpgradeHost for FakeHost {
    fn current_exe(&self) -> Result<PathBuf, String> {
        Ok(self.exe.clone())
    }

    fn current_version(&self) -> &str {
        &self.version
    }

    fn cargo_home(&self) -> Option<PathBuf> {
        self.cargo_home.clone()
    }

    fn home_dir(&self) -> Option<PathBuf> {
        self.home.clone()
    }

    fn latest_release_tag(&self) -> Result<String, String> {
        self.latest.clone()
    }

    fn verify_release(&self, tag: &str) -> Result<(), String> {
        *self.verified_tag.borrow_mut() = Some(tag.to_string());
        if let Some(err) = &self.attest_error {
            return Err(err.clone());
        }
        Ok(())
    }

    fn fetch_installer(&self, url: &str, dest: &Path) -> Result<(), String> {
        *self.fetched_url.borrow_mut() = Some(url.to_string());
        #[cfg(unix)]
        if let Some(dir) = dest.parent() {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(dir) {
                self.fetch_dir_mode
                    .set(Some(meta.permissions().mode() & 0o777));
            }
        }
        if let Some(err) = &self.fetch_error {
            return Err(err.clone());
        }
        std::fs::write(dest, b"# fake installer\n").map_err(|e| e.to_string())
    }

    fn run_installer(
        &self,
        script: &Path,
        install_dir: &Path,
        version_tag: &str,
    ) -> Result<i32, String> {
        self.ran_installer.set(true);
        *self.ran_script.borrow_mut() = Some(script.to_path_buf());
        *self.ran_install_dir.borrow_mut() = Some(install_dir.to_path_buf());
        *self.ran_tag.borrow_mut() = Some(version_tag.to_string());
        if let Some(err) = &self.installer_error {
            return Err(err.clone());
        }
        if self.installer_exit == 0 {
            let dest = install_dir.join(bin_name());
            std::fs::write(&dest, b"new-binary").map_err(|e| e.to_string())?;
            self.wrote_new_binary.set(true);
        }
        Ok(self.installer_exit)
    }

    fn installed_binary_version(&self, bin: &Path) -> Result<String, String> {
        if !bin.is_file() {
            return Err(format!("missing binary {}", bin.display()));
        }
        Ok(self.new_version_line.clone())
    }
}

fn run_upgrade(host: &FakeHost, force: bool) -> (i32, String, String) {
    run_upgrade_flags(host, force, false)
}

fn run_upgrade_flags(host: &FakeHost, force: bool, allow_downgrade: bool) -> (i32, String, String) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = upgrade::run(host, force, allow_downgrade, &mut stdout, &mut stderr);
    (
        code,
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    )
}

#[test]
fn production_urls_are_https() {
    assert_eq!(
        LATEST_RELEASE_URL,
        "https://github.com/fieldsintelligence/fi-auth/releases/latest"
    );
    let url = installer_url("v0.5.0").unwrap();
    assert!(url.starts_with("https://raw.githubusercontent.com/fieldsintelligence/fi-auth/v0.5.0/"));
    assert!(require_https_url(LATEST_RELEASE_URL).is_ok());
    assert!(require_https_url(&url).is_ok());
    assert!(require_https_url("http://fieldsintelligence.com/install/fi-auth.sh").is_err());
    assert!(require_https_url("http://127.0.0.1/install/fi-auth.sh").is_err());
    assert!(require_https_url("file:///tmp/install.sh").is_err());
    assert!(installer_url("main").is_err());
    assert!(!url.contains("fieldsintelligence.com"));
    assert!(!url.contains("/main/"));
}

#[test]
fn installer_url_matches_the_platform_and_resolved_tag() {
    let url = installer_url("v0.5.1").unwrap();
    if cfg!(windows) {
        assert_eq!(
            url,
            "https://raw.githubusercontent.com/fieldsintelligence/fi-auth/v0.5.1/install.ps1"
        );
    } else {
        assert_eq!(
            url,
            "https://raw.githubusercontent.com/fieldsintelligence/fi-auth/v0.5.1/install.sh"
        );
    }
}

#[test]
fn upgrade_download_hosts_are_allow_listed() {
    for url in [
        "https://github.com/fieldsintelligence/fi-auth/releases/latest",
        "https://github.com/fieldsintelligence/fi-auth/releases/download/v0.5.0/SHA256SUMS.txt",
        "https://raw.githubusercontent.com/fieldsintelligence/fi-auth/v0.5.0/install.sh",
        "https://objects.githubusercontent.com/github-production-release-asset/1/2",
        "https://release-assets.githubusercontent.com/github-production-release-asset/1/2",
    ] {
        assert!(allowed_upgrade_url(url).is_ok(), "{url}");
    }
    for url in [
        "https://github.com/other/fi-auth/releases/latest",
        "https://raw.githubusercontent.com/other/fi-auth/v0.5.0/install.sh",
        "https://fieldsintelligence.com/install/fi-auth.sh",
        "https://example.com/install.sh",
        "http://github.com/fieldsintelligence/fi-auth/releases/latest",
        "https://api.github.com/repos/fieldsintelligence/fi-auth/attestations/sha256:00",
    ] {
        assert!(allowed_upgrade_url(url).is_err(), "{url}");
    }
}

#[test]
fn parse_release_tag_reads_the_latest_redirect_suffix() {
    assert_eq!(
        parse_release_tag("https://github.com/fieldsintelligence/fi-auth/releases/tag/v0.4.9")
            .unwrap(),
        "v0.4.9"
    );
    assert_eq!(
        parse_release_tag("https://github.com/fieldsintelligence/fi-auth/releases/tag/v0.4.9/")
            .unwrap(),
        "v0.4.9"
    );
    assert!(
        parse_release_tag("https://github.com/fieldsintelligence/fi-auth/releases/latest").is_err()
    );
}

#[test]
fn versions_match_accepts_tag_or_package_form() {
    assert!(versions_match("0.4.9", "v0.4.9"));
    assert!(versions_match("0.4.9", "0.4.9"));
    assert!(!versions_match("0.4.8", "v0.4.9"));
}

#[test]
fn up_to_date_is_a_noop() {
    let dir = tempfile::tempdir().unwrap();
    let host = FakeHost::up_to_date(dir.path());
    let (code, stdout, stderr) = run_upgrade(&host, false);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert_eq!(stdout, "fi-auth 0.4.9 is up to date\n");
    assert!(stderr.is_empty(), "{stderr}");
    assert!(!host.ran_installer.get());
    assert!(host.fetched_url.borrow().is_none());
    assert_eq!(std::fs::read(&host.exe).unwrap(), host.old_binary_bytes);
}

#[test]
fn force_reinstalls_when_already_up_to_date() {
    let dir = tempfile::tempdir().unwrap();
    let host = FakeHost::up_to_date(dir.path());
    let (code, stdout, stderr) = run_upgrade(&host, true);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(host.ran_installer.get());
    assert_eq!(
        host.fetched_url.borrow().as_deref(),
        Some(installer_url("v0.4.9").unwrap().as_str())
    );
    assert_eq!(host.verified_tag.borrow().as_deref(), Some("v0.4.9"));
    #[cfg(unix)]
    assert_eq!(host.fetch_dir_mode.get(), Some(0o700));
    assert!(
        stdout.contains("fi-auth 0.4.9 -> fi-auth 0.4.9"),
        "{stdout}"
    );
}

#[test]
fn upgrade_replaces_the_binary_in_the_running_exe_directory() {
    let dir = tempfile::tempdir().unwrap();
    let install_dir = dir.path().join("custom-bin");
    std::fs::create_dir(&install_dir).unwrap();
    let mut host = FakeHost::outdated(&install_dir);
    host.exe = install_dir.join(bin_name());
    std::fs::write(&host.exe, b"old-binary").unwrap();

    let (code, stdout, stderr) = run_upgrade(&host, false);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(host.ran_installer.get());
    let ran_dir = host.ran_install_dir.borrow().clone().unwrap();
    assert_eq!(
        std::fs::canonicalize(&ran_dir).unwrap(),
        std::fs::canonicalize(&install_dir).unwrap()
    );
    assert_eq!(host.ran_tag.borrow().as_deref(), Some("v0.4.9"));
    assert_eq!(
        std::fs::read(install_dir.join(bin_name())).unwrap(),
        b"new-binary"
    );
    assert!(
        stdout.contains("fi-auth 0.4.8 -> fi-auth 0.4.9"),
        "{stdout}"
    );
}

#[test]
fn checksum_or_installer_failure_leaves_the_old_binary() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = FakeHost::outdated(dir.path());
    host.installer_exit = 1;
    let (code, _stdout, stderr) = run_upgrade(&host, false);
    assert_ne!(code, 0);
    assert!(host.ran_installer.get());
    assert_eq!(std::fs::read(&host.exe).unwrap(), b"old-binary");
    assert!(
        stderr.contains("upgrade") || stderr.contains("installer") || !stderr.is_empty(),
        "{stderr}"
    );
}

#[test]
fn cargo_path_detection_refuses_without_running_the_installer() {
    let dir = tempfile::tempdir().unwrap();
    let cargo_home = dir.path().join("cargo-home");
    let cargo_bin = cargo_home.join("bin");
    std::fs::create_dir_all(&cargo_bin).unwrap();
    let mut host = FakeHost::outdated(&cargo_bin);
    host.cargo_home = Some(cargo_home.clone());
    host.exe = cargo_bin.join(bin_name());
    std::fs::write(&host.exe, b"old-binary").unwrap();

    let (code, stdout, stderr) = run_upgrade(&host, false);
    assert_ne!(code, 0);
    assert!(stdout.is_empty(), "{stdout}");
    assert!(
        stderr.contains("installed by cargo; run: cargo install fi-auth --force"),
        "{stderr}"
    );
    assert!(!host.ran_installer.get());
    assert!(host.fetched_url.borrow().is_none());
    assert_eq!(std::fs::read(&host.exe).unwrap(), b"old-binary");
}

#[test]
fn cargo_bin_dir_defaults_to_home_dot_cargo_bin() {
    let home = PathBuf::from(if cfg!(windows) {
        r"C:\Users\me"
    } else {
        "/home/me"
    });
    let dir = cargo_bin_dir(None, Some(home.as_path())).unwrap();
    assert_eq!(dir, home.join(".cargo").join("bin"));
    let custom = PathBuf::from(if cfg!(windows) {
        r"D:\cargo"
    } else {
        "/opt/cargo"
    });
    let dir = cargo_bin_dir(Some(custom.as_path()), Some(home.as_path())).unwrap();
    assert_eq!(dir, custom.join("bin"));
}

#[test]
fn is_cargo_install_matches_the_cargo_bin_directory() {
    let dir = tempfile::tempdir().unwrap();
    let cargo_bin = dir.path().join("bin");
    std::fs::create_dir(&cargo_bin).unwrap();
    let exe = cargo_bin.join(bin_name());
    std::fs::write(&exe, b"x").unwrap();
    assert!(is_cargo_install(&exe, &cargo_bin));
    let other = dir.path().join("other").join(bin_name());
    std::fs::create_dir(dir.path().join("other")).unwrap();
    std::fs::write(&other, b"x").unwrap();
    assert!(!is_cargo_install(&other, &cargo_bin));
}

#[test]
fn lower_latest_is_refused_without_allow_downgrade() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = FakeHost::up_to_date(dir.path());
    host.version = "0.5.1".into();
    host.latest = Ok("v0.5.0".into());
    let (code, stdout, stderr) = run_upgrade(&host, false);
    assert_ne!(code, 0);
    assert!(stdout.is_empty(), "{stdout}");
    assert_eq!(
        stderr,
        "latest 0.5.0 is older than installed 0.5.1; use --allow-downgrade to downgrade\n"
    );
    assert!(!host.ran_installer.get());
    assert!(host.fetched_url.borrow().is_none());
    assert_eq!(std::fs::read(&host.exe).unwrap(), host.old_binary_bytes);
}

#[test]
fn lower_latest_with_force_is_still_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = FakeHost::up_to_date(dir.path());
    host.version = "0.5.1".into();
    host.latest = Ok("v0.5.0".into());
    let (code, stdout, stderr) = run_upgrade(&host, true);
    assert_ne!(code, 0);
    assert!(stdout.is_empty(), "{stdout}");
    assert_eq!(
        stderr,
        "latest 0.5.0 is older than installed 0.5.1; use --allow-downgrade to downgrade\n"
    );
    assert!(!host.ran_installer.get());
    assert!(host.fetched_url.borrow().is_none());
    assert_eq!(std::fs::read(&host.exe).unwrap(), host.old_binary_bytes);
}

#[test]
fn lower_latest_with_allow_downgrade_proceeds() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = FakeHost::up_to_date(dir.path());
    host.version = "0.5.1".into();
    host.latest = Ok("v0.5.0".into());
    host.new_version_line = "fi-auth 0.5.0".into();
    let (code, stdout, stderr) = run_upgrade_flags(&host, false, true);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(host.ran_installer.get());
    assert_eq!(host.ran_tag.borrow().as_deref(), Some("v0.5.0"));
    assert_eq!(std::fs::read(&host.exe).unwrap(), b"new-binary");
    assert!(
        stdout.contains("fi-auth 0.5.1 -> fi-auth 0.5.0"),
        "{stdout}"
    );
}

#[test]
fn equal_latest_stays_the_up_to_date_noop() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = FakeHost::up_to_date(dir.path());
    host.version = "0.5.0".into();
    host.latest = Ok("v0.5.0".into());
    let (code, stdout, stderr) = run_upgrade(&host, false);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert_eq!(stdout, "fi-auth 0.5.0 is up to date\n");
    assert!(stderr.is_empty(), "{stderr}");
    assert!(!host.ran_installer.get());
    assert!(host.fetched_url.borrow().is_none());
    assert_eq!(std::fs::read(&host.exe).unwrap(), host.old_binary_bytes);
}

#[test]
fn higher_latest_upgrades() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = FakeHost::outdated(dir.path());
    host.version = "0.5.0".into();
    host.latest = Ok("v0.5.1".into());
    host.new_version_line = "fi-auth 0.5.1".into();
    let (code, stdout, stderr) = run_upgrade(&host, false);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(host.ran_installer.get());
    assert_eq!(host.ran_tag.borrow().as_deref(), Some("v0.5.1"));
    assert_eq!(std::fs::read(&host.exe).unwrap(), b"new-binary");
    assert!(
        stdout.contains("fi-auth 0.5.0 -> fi-auth 0.5.1"),
        "{stdout}"
    );
}

#[test]
fn prerelease_latest_is_a_downgrade_from_the_matching_release() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = FakeHost::up_to_date(dir.path());
    host.version = "0.5.1".into();
    host.latest = Ok("v0.5.1-rc.1".into());
    let (code, stdout, stderr) = run_upgrade(&host, false);
    assert_ne!(code, 0);
    assert!(stdout.is_empty(), "{stdout}");
    assert_eq!(
        stderr,
        "latest 0.5.1-rc.1 is older than installed 0.5.1; use --allow-downgrade to downgrade\n"
    );
    assert!(!host.ran_installer.get());
    assert!(host.fetched_url.borrow().is_none());
    assert_eq!(std::fs::read(&host.exe).unwrap(), host.old_binary_bytes);
}

#[test]
fn prerelease_latest_upgrades_an_older_release() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = FakeHost::outdated(dir.path());
    host.version = "0.5.0".into();
    host.latest = Ok("v0.5.1-rc.1".into());
    host.new_version_line = "fi-auth 0.5.1-rc.1".into();
    let (code, stdout, stderr) = run_upgrade(&host, false);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(host.ran_installer.get());
    assert_eq!(host.ran_tag.borrow().as_deref(), Some("v0.5.1-rc.1"));
    assert_eq!(std::fs::read(&host.exe).unwrap(), b"new-binary");
    assert!(
        stdout.contains("fi-auth 0.5.0 -> fi-auth 0.5.1-rc.1"),
        "{stdout}"
    );
}

#[test]
fn force_and_allow_downgrade_reinstall_a_lower_latest() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = FakeHost::up_to_date(dir.path());
    host.version = "0.5.1".into();
    host.latest = Ok("v0.5.0".into());
    host.new_version_line = "fi-auth 0.5.0".into();
    let (code, stdout, stderr) = run_upgrade_flags(&host, true, true);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(host.ran_installer.get());
    assert_eq!(host.ran_tag.borrow().as_deref(), Some("v0.5.0"));
    assert_eq!(std::fs::read(&host.exe).unwrap(), b"new-binary");
    assert!(
        stdout.contains("fi-auth 0.5.1 -> fi-auth 0.5.0"),
        "{stdout}"
    );
}

#[test]
fn unparseable_latest_tag_errors_and_leaves_the_binary() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = FakeHost::up_to_date(dir.path());
    host.latest = Ok("vnot-a-version".into());
    let (code, stdout, stderr) = run_upgrade(&host, false);
    assert_ne!(code, 0);
    assert!(stdout.is_empty(), "{stdout}");
    assert!(!stderr.is_empty(), "{stderr}");
    assert!(!host.ran_installer.get());
    assert!(host.fetched_url.borrow().is_none());
    assert_eq!(std::fs::read(&host.exe).unwrap(), host.old_binary_bytes);
}

#[test]
fn missing_or_mismatched_attestation_does_not_fetch_the_installer() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = FakeHost::outdated(dir.path());
    host.attest_error = Some("release attestation is missing or mismatched".into());
    let (code, stdout, stderr) = run_upgrade(&host, false);
    assert_ne!(code, 0);
    assert!(stdout.is_empty(), "{stdout}");
    assert!(
        stderr.contains("release attestation is missing or mismatched"),
        "{stderr}"
    );
    assert_eq!(host.verified_tag.borrow().as_deref(), Some("v0.4.9"));
    assert!(!host.ran_installer.get());
    assert!(host.fetched_url.borrow().is_none());
    assert_eq!(std::fs::read(&host.exe).unwrap(), b"old-binary");
}

#[test]
fn installed_version_must_equal_the_resolved_tag() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = FakeHost::outdated(dir.path());
    host.new_version_line = "fi-auth 0.4.8".into();
    let (code, stdout, stderr) = run_upgrade(&host, false);
    assert_ne!(code, 0);
    assert!(host.ran_installer.get());
    assert!(
        stderr.contains("0.4.9") || stderr.contains("version"),
        "{stderr}"
    );
    let _ = stdout;
}

#[test]
fn fetch_failure_does_not_run_the_installer() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = FakeHost::outdated(dir.path());
    host.fetch_error = Some("curl is required for --upgrade".into());
    let (code, _stdout, stderr) = run_upgrade(&host, false);
    assert_ne!(code, 0);
    assert!(!host.ran_installer.get());
    assert!(
        stderr.contains("curl is required for --upgrade"),
        "{stderr}"
    );
    assert_eq!(std::fs::read(&host.exe).unwrap(), b"old-binary");
}
