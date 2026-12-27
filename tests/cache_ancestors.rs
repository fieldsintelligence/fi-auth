//! Symlinked ancestors of the cache directory, and the sticky-bit exception.
//! Synthetic values only. Nothing here prints a token.
#![cfg(unix)]
mod common;

use common::{browse, discovery_doc, BrowserRun, MockServer, Recorded};
use fi_token::cache::{check_cache_path, resolved_ancestor_allowed};
use fi_token::callback::Limits;
use fi_token::config::OidcConfig;
use fi_token::login::{login_command, run_login, BrowserOpener};
use fi_token::store::MemoryStore;
use std::fs::Permissions;
use std::net::TcpListener;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::thread::JoinHandle;
use std::time::Duration;

const AT: &str = "synthetic-access-token-cache";
const RT: &str = "synthetic-refresh-token-cache";

fn mode_of(path: &Path) -> u32 {
    std::fs::symlink_metadata(path).unwrap().mode() & 0o777
}

fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .unwrap()
        .file_type()
        .is_symlink()
}

fn is_real_dir(path: &Path) -> bool {
    let meta = std::fs::symlink_metadata(path).unwrap();
    meta.is_dir() && !meta.file_type().is_symlink()
}

fn token_body() -> String {
    serde_json::json!({
        "access_token": AT,
        "token_type": "Bearer",
        "expires_in": 3600,
        "refresh_token": RT
    })
    .to_string()
}

fn route(
    body: String,
) -> impl Fn(&str, &str, &str) -> (u16, &'static str, String) + Send + 'static {
    move |method, target, base| match (method, target) {
        ("GET", "/application/o/fields/.well-known/openid-configuration") => (
            200,
            "application/json",
            discovery_doc(
                &format!("{base}/application/o/fields/"),
                base,
                Some(&["S256"]),
            ),
        ),
        ("POST", "/application/o/token/") => (200, "application/json", body.clone()),
        _ => (404, "text/plain", String::new()),
    }
}

struct DrivingOpener {
    browser: Mutex<Option<JoinHandle<BrowserRun>>>,
}

impl BrowserOpener for DrivingOpener {
    fn open(&self, url: &str) -> Result<(), String> {
        let start: url::Url = url.parse().map_err(|_| "bad url".to_string())?;
        let handle = browse(start, |state| format!("code=synthetic-code&state={state}"));
        *self.browser.lock().unwrap() = Some(handle);
        Ok(())
    }
}

fn callback_listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0")
        .unwrap_or_else(|e| panic!("callback listener failed to bind 127.0.0.1: {e}"))
}

fn login_limits() -> Limits {
    Limits {
        login_timeout: Duration::from_secs(20),
        ..Limits::production()
    }
}

struct Ran {
    ok: bool,
    stderr: String,
    requests: Vec<Recorded>,
}

fn login_refused(cache: &Path) -> Ran {
    let server = MockServer::start_idle(route(token_body()));
    let cfg = OidcConfig {
        issuer: format!("{}/application/o/fields/", server.base),
        client_id: "synthetic-client".into(),
        scope: "openid offline_access tenant_id".into(),
        password_change_url: None,
        mfa_register_url: None,
    };
    let listener = callback_listener();
    let redirect = format!("http://{}/callback", listener.local_addr().unwrap());
    let store = MemoryStore::default();
    let opener = DrivingOpener {
        browser: Mutex::new(None),
    };
    let mut err = Vec::new();
    let ok = login_command(
        &cfg,
        cache,
        &store,
        listener,
        &redirect,
        login_limits(),
        &opener,
        &mut err,
        &common::PublicResolver,
        &common::NoConnector,
    );
    if let Some(handle) = opener.browser.lock().unwrap().take() {
        handle.join().unwrap();
    }
    Ran {
        ok,
        stderr: String::from_utf8(err).unwrap(),
        requests: server.finish(),
    }
}

fn assert_nothing_issued(run: &Ran) {
    assert!(
        run.requests.is_empty(),
        "a request was issued before the cache path was accepted: {:?}",
        run.requests
            .iter()
            .map(|r| format!("{} {}", r.method, r.target))
            .collect::<Vec<_>>()
    );
    assert!(!run.ok, "login exit was zero:\n{}", run.stderr);
    assert_eq!(run.stderr.lines().count(), 1, "stderr:\n{}", run.stderr);
    assert!(!run.stderr.contains(AT), "{}", run.stderr);
    assert!(!run.stderr.contains(RT), "{}", run.stderr);
    assert!(!run.stderr.contains("synthetic-code"), "{}", run.stderr);
}

fn preflight(cache: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_fi-token"))
        .args(["preflight", "--cache"])
        .env_clear()
        .env("FI_TOKEN_CACHE", cache)
        .output()
        .unwrap()
}

fn stderr_of(out: &std::process::Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

fn assert_refused_naming(err: &str, cache: &Path, offending: &Path) {
    assert!(err.starts_with("fi-token: cache path "), "{err}");
    assert!(err.contains(&cache.display().to_string()), "{err}");
    assert!(
        err.contains(&format!(
            "ancestor {} is group or world writable",
            offending.display()
        )),
        "{err}"
    );
    assert_eq!(err.lines().count(), 1, "{err}");
    assert!(!err.contains(AT), "{err}");
    assert!(!err.contains(RT), "{err}");
}

fn mkdir(path: &Path, mode: u32) {
    std::fs::create_dir(path).unwrap();
    std::fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

/// `base/var/home/u` is real. `base/home` points at `base/var/home`.
fn atomic_home(base: &Path) -> PathBuf {
    mkdir(&base.join("var"), 0o755);
    mkdir(&base.join("var/home"), 0o755);
    mkdir(&base.join("var/home/u"), 0o755);
    std::os::unix::fs::symlink(base.join("var/home"), base.join("home")).unwrap();
    base.join("home/u/.cache/fi-token/token.json")
}

fn assert_created_private(base: &Path) {
    let user = base.join("var/home/u");
    let cache_dir = user.join(".cache");
    let final_dir = cache_dir.join("fi-token");
    assert_eq!(
        mode_of(&user),
        0o755,
        "chmodded a directory it did not create"
    );
    assert!(is_real_dir(&cache_dir));
    assert!(is_real_dir(&final_dir));
    assert_eq!(mode_of(&cache_dir), 0o700);
    assert_eq!(mode_of(&final_dir), 0o700);
    assert!(!is_symlink(&cache_dir));
    assert!(!is_symlink(&final_dir));
}

fn login_accepts(cache: &Path) {
    let server = MockServer::start_idle(route(token_body()));
    let cfg = OidcConfig {
        issuer: format!("{}/application/o/fields/", server.base),
        client_id: "synthetic-client".into(),
        scope: "openid".into(),
        password_change_url: None,
        mfa_register_url: None,
    };
    let listener = callback_listener();
    let redirect = format!("http://{}/callback", listener.local_addr().unwrap());
    let store = MemoryStore::default();
    let mut browser = None;
    let result = run_login(
        &cfg,
        cache,
        &store,
        listener,
        &redirect,
        login_limits(),
        |start| {
            browser = Some(browse(start.clone(), |state| {
                format!("code=synthetic-code&state={state}")
            }));
        },
        &common::PublicResolver,
        &common::NoConnector,
        &mut Vec::new(),
    );
    if let Some(handle) = browser {
        handle.join().unwrap();
    }
    let requests = server.finish();
    assert!(result.is_ok(), "{result:?}");
    assert!(
        requests.iter().any(|r| r.target.contains("/token")),
        "login did not reach the token endpoint"
    );
    assert_eq!(store.peek().as_deref(), Some(RT));
    let meta = std::fs::symlink_metadata(cache).unwrap();
    assert!(
        meta.file_type().is_file(),
        "cache file is not a regular file"
    );
    assert_eq!(meta.mode() & 0o777, 0o600);
    let raw = std::fs::read_to_string(cache).unwrap();
    assert!(raw.contains(AT));
    assert!(!raw.contains(RT));
}

#[test]
fn symlinked_home_ancestor_is_accepted_by_login_and_preflight() {
    let login_base = tempfile::tempdir().unwrap();
    let login_cache = atomic_home(login_base.path());
    login_accepts(&login_cache);
    assert_created_private(login_base.path());
    let resolved = login_base
        .path()
        .join("var/home/u/.cache/fi-token/token.json");
    assert_eq!(
        std::fs::metadata(&login_cache).unwrap().ino(),
        std::fs::metadata(&resolved).unwrap().ino()
    );

    let preflight_base = tempfile::tempdir().unwrap();
    let cache = atomic_home(preflight_base.path());
    let out = preflight(&cache);
    let err = stderr_of(&out);
    assert!(
        out.status.success(),
        "preflight exit {:?}\n{err}",
        out.status.code()
    );
    assert!(out.stdout.is_empty());
    assert!(err.is_empty(), "{err}");
    assert_created_private(preflight_base.path());
    assert!(!cache.exists(), "preflight wrote a token file");
    let final_dir = preflight_base.path().join("var/home/u/.cache/fi-token");
    let names: Vec<_> = std::fs::read_dir(&final_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.is_empty(), "probe file left behind: {names:?}");
}

#[test]
fn symlinked_ancestor_with_group_writable_target_is_refused() {
    let base = tempfile::tempdir().unwrap();
    mkdir(&base.path().join("var"), 0o755);
    let real = base.path().join("var/home");
    mkdir(&real, 0o775);
    std::os::unix::fs::symlink(&real, base.path().join("home")).unwrap();
    let cache = base.path().join("home/u/.cache/fi-token/token.json");
    let offending = std::fs::canonicalize(&real).unwrap();

    let run = login_refused(&cache);
    assert_nothing_issued(&run);
    assert_refused_naming(&run.stderr, &cache, &offending);
    assert_eq!(mode_of(&real), 0o775, "chmod followed the symlink");
    assert!(
        !base.path().join("home/u").exists(),
        "created a directory under the group-writable target"
    );
    assert!(!real.join("u").exists());

    let out = preflight(&cache);
    let err = stderr_of(&out);
    assert_eq!(out.status.code(), Some(5), "{err}");
    assert!(out.stdout.is_empty());
    assert_refused_naming(&err, &cache, &offending);
    assert_eq!(mode_of(&real), 0o775);
    assert!(!real.join("u").exists());
}

#[test]
fn symlink_at_the_final_cache_directory_is_refused() {
    let base = tempfile::tempdir().unwrap();
    let real = base.path().join("real");
    mkdir(&real, 0o755);
    let link = base.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let cache = link.join("token.json");

    let run = login_refused(&cache);
    assert_nothing_issued(&run);
    assert!(
        run.stderr.contains("symlink"),
        "stderr did not refuse the final symlink:\n{}",
        run.stderr
    );
    assert!(
        run.stderr.contains(&link.display().to_string()),
        "{}",
        run.stderr
    );
    assert_eq!(mode_of(&real), 0o755, "chmod followed the final symlink");
    assert!(!real.join("token.json").exists());

    let out = preflight(&cache);
    let err = stderr_of(&out);
    assert_eq!(out.status.code(), Some(5), "{err}");
    assert!(err.contains("symlink"), "{err}");
    assert!(err.contains(&link.display().to_string()), "{err}");
    assert_eq!(mode_of(&real), 0o755);
    assert!(!real.join("token.json").exists());
    assert!(is_symlink(&link));
}

#[test]
fn root_owned_sticky_ancestor_is_accepted() {
    let meta = match std::fs::symlink_metadata("/tmp") {
        Ok(meta) => meta,
        Err(err) => {
            println!("fi-token: skipping root-owned sticky ancestor test; /tmp: {err}");
            return;
        }
    };
    let mode = meta.mode() & 0o7777;
    if meta.uid() != 0 || mode != 0o1777 {
        println!(
            "fi-token: skipping root-owned sticky ancestor test; /tmp is uid {} mode {mode:04o}, not root-owned 1777",
            meta.uid()
        );
        return;
    }
    let euid = unsafe { libc::geteuid() };
    assert!(
        resolved_ancestor_allowed(meta.uid(), meta.mode(), euid),
        "root-owned mode 1777 was refused"
    );

    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("fi-token").join("token.json");
    check_cache_path(&cache).unwrap();
    let parent = cache.parent().unwrap();
    assert!(is_real_dir(parent));
    assert_eq!(mode_of(parent), 0o700);

    let out = preflight(&dir.path().join("preflight-only").join("token.json"));
    let err = stderr_of(&out);
    assert!(
        out.status.success(),
        "preflight exit {:?}\n{err}",
        out.status.code()
    );
    assert!(err.is_empty(), "{err}");
}

#[test]
fn world_writable_ancestor_without_sticky_bit_is_refused() {
    let base = tempfile::tempdir().unwrap();
    let loose = base.path().join("loose");
    mkdir(&loose, 0o777);
    assert_eq!(
        mode_of(&loose) & 0o1000,
        0,
        "temp dir gained the sticky bit"
    );
    let cache = loose.join("nested").join("token.json");

    let run = login_refused(&cache);
    assert_nothing_issued(&run);
    assert_refused_naming(&run.stderr, &cache, &loose);
    assert_eq!(mode_of(&loose), 0o777, "chmodded a pre-existing ancestor");
    assert!(
        !loose.join("nested").exists(),
        "created a directory under the world-writable ancestor"
    );

    let out = preflight(&cache);
    let err = stderr_of(&out);
    assert_eq!(out.status.code(), Some(5), "{err}");
    assert!(out.stdout.is_empty());
    assert_refused_naming(&err, &cache, &loose);
    assert_eq!(mode_of(&loose), 0o777);
    assert!(!loose.join("nested").exists());
}

#[test]
fn sticky_world_writable_ancestor_owned_by_another_user_is_refused() {
    let current = 1000u32;
    let other = 1001u32;
    let sticky_world = 0o1777u32;
    let dir_type = 0o040000u32;
    assert!(
        !resolved_ancestor_allowed(other, sticky_world, current),
        "sticky world-writable ancestor owned by another user was allowed"
    );
    assert!(
        !resolved_ancestor_allowed(other, dir_type | sticky_world, current),
        "file-type bits hid the other-user sticky directory"
    );
    assert!(resolved_ancestor_allowed(0, sticky_world, current));
    assert!(resolved_ancestor_allowed(
        0,
        dir_type | sticky_world,
        current
    ));
    assert!(!resolved_ancestor_allowed(0, 0o0777, current));
    assert!(!resolved_ancestor_allowed(current, 0o0777, current));
    assert!(!resolved_ancestor_allowed(current, sticky_world, current));
    assert!(resolved_ancestor_allowed(current, 0o755, current));
    assert!(resolved_ancestor_allowed(0, 0o755, current));
    assert!(!resolved_ancestor_allowed(other, 0o755, current));
}
