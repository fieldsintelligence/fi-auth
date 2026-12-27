//! Library constants and pure functions, through the crate root `fi_token`.
//!
//! Hermetic: env is passed as closures, `MemoryStore` stands in for the
//! keychain, the User-Agent check uses a loopback listener only.

use fi_token::{cache, config, messages, oidc, store};
use std::collections::HashMap;
use std::path::PathBuf;

const OLD_DASH: &str = concat!("fields", "-token");
const OLD_ENV_PREFIX: &str = concat!("FIELDS", "_TOKEN_");
const NEW_ISSUER: &str = "https://ai.fieldsintelligence.com/application/o/fi-token/";

fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let m: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    move |k| m.get(k).cloned()
}

/// PASS: DEFAULT_CLIENT_ID is `fi-token` and DEFAULT_ISSUER is
/// `https://ai.fieldsintelligence.com/application/o/fi-token/`.
#[test]
fn default_client_and_issuer_are_fi_token() {
    assert_eq!(
        config::DEFAULT_CLIENT_ID,
        "fi-token",
        "PASS needs DEFAULT_CLIENT_ID = fi-token"
    );
    assert_eq!(
        config::DEFAULT_ISSUER,
        NEW_ISSUER,
        "PASS needs DEFAULT_ISSUER = …/o/fi-token/"
    );
}

/// Env names unchanged, values default.
/// PASS: with no env and no file, `config::load` yields client `fi-token`
/// and issuer `…/application/o/fi-token/`.
#[test]
fn load_with_nothing_set_uses_fi_token_defaults() {
    let c = config::load(env_of(&[]), None).unwrap();
    assert_eq!(
        c.client_id, "fi-token",
        "PASS needs default client fi-token"
    );
    assert_eq!(
        c.issuer, NEW_ISSUER,
        "PASS needs default issuer …/o/fi-token/"
    );
}

/// PASS: OIDC env names stay `FIELDS_OIDC_*`; config env is `FI_TOKEN_CONFIG`.
#[test]
fn env_names() {
    assert_eq!(
        config::ENV_ISSUER,
        "FIELDS_OIDC_ISSUER",
        "environment variable name"
    );
    assert_eq!(
        config::ENV_CLIENT_ID,
        "FIELDS_OIDC_CLIENT_ID",
        "environment variable name"
    );
    assert_eq!(
        config::ENV_SCOPE,
        "FIELDS_OIDC_SCOPE",
        "environment variable name"
    );
    assert_eq!(
        config::ENV_PASSWORD_CHANGE_URL,
        "FIELDS_PASSWORD_CHANGE_URL",
        "environment variable name"
    );
    assert_eq!(
        config::ENV_CONFIG,
        "FI_TOKEN_CONFIG",
        "PASS needs FI_TOKEN_CONFIG"
    );
    assert_eq!(
        cache::ENV_CACHE,
        "FI_TOKEN_CACHE",
        "PASS needs FI_TOKEN_CACHE"
    );
}

/// Env still overrides the new default values.
/// PASS: FIELDS_OIDC_ISSUER / FIELDS_OIDC_CLIENT_ID override the defaults.
#[test]
fn fields_oidc_env_still_overrides() {
    let c = config::load(
        env_of(&[
            (
                "FIELDS_OIDC_ISSUER",
                "https://idp.test.invalid/application/o/other/",
            ),
            ("FIELDS_OIDC_CLIENT_ID", "other"),
        ]),
        None,
    )
    .unwrap();
    assert_eq!(c.client_id, "other");
    assert_eq!(c.issuer, "https://idp.test.invalid/application/o/other/");
}

fn abs(rel: &str) -> String {
    #[cfg(windows)]
    {
        format!("C:\\{}", rel.trim_start_matches('/').replace('/', "\\"))
    }
    #[cfg(not(windows))]
    {
        format!("/{}", rel.trim_start_matches('/'))
    }
}

/// PASS: config path is `$XDG_CONFIG_HOME/fi-token/config.json`, else
/// `$HOME/.config/fi-token/config.json`.
#[test]
fn config_folder_is_fi_token() {
    let xcfg = abs("x/cfg");
    let h = abs("h");
    assert_eq!(
        config::default_config_path(env_of(&[("XDG_CONFIG_HOME", &xcfg)])),
        Some(PathBuf::from(&xcfg).join("fi-token").join("config.json")),
        "PASS needs $XDG_CONFIG_HOME/fi-token/config.json"
    );
    assert_eq!(
        config::default_config_path(env_of(&[("HOME", &h)])),
        Some(
            PathBuf::from(&h)
                .join(".config")
                .join("fi-token")
                .join("config.json")
        ),
        "PASS needs $HOME/.config/fi-token/config.json"
    );
}

/// PASS: absolute FI_TOKEN_CONFIG wins; relative or empty falls back to the
/// XDG default; the old config env var is ignored.
#[test]
fn fi_token_config_env_behaviour() {
    let abs_c = abs("abs/c.json");
    let old_c = abs("old/c.json");
    let x = abs("x");
    let h = abs("h");
    assert_eq!(
        config::default_config_path(env_of(&[("FI_TOKEN_CONFIG", &abs_c), ("HOME", &h)])),
        Some(PathBuf::from(&abs_c)),
        "PASS needs absolute FI_TOKEN_CONFIG honoured"
    );
    for v in ["rel/c.json", ""] {
        assert_eq!(
            config::default_config_path(env_of(&[("FI_TOKEN_CONFIG", v), ("XDG_CONFIG_HOME", &x)])),
            Some(PathBuf::from(&x).join("fi-token").join("config.json")),
            "PASS needs FI_TOKEN_CONFIG={v:?} to fall back to the XDG default"
        );
    }
    let old = format!("{OLD_ENV_PREFIX}CONFIG");
    assert_eq!(
        config::default_config_path(env_of(&[(old.as_str(), &old_c), ("HOME", &h)])),
        Some(
            PathBuf::from(&h)
                .join(".config")
                .join("fi-token")
                .join("config.json")
        ),
        "PASS needs the old config env var ignored"
    );
}

/// PASS: cache path is `$XDG_CACHE_HOME/fi-token/token.json`, else
/// `$HOME/.cache/fi-token/token.json`; FI_TOKEN_CACHE (absolute) wins; the
/// old cache env var is ignored.
#[test]
fn cache_folder_and_env() {
    let xc = abs("x/c");
    let h = abs("h");
    let abs_t = abs("abs/t.json");
    let old_t = abs("old/t.json");
    assert_eq!(
        cache::default_cache_path(env_of(&[("XDG_CACHE_HOME", &xc)])).unwrap(),
        PathBuf::from(&xc).join("fi-token").join("token.json"),
        "PASS needs $XDG_CACHE_HOME/fi-token/token.json"
    );
    assert_eq!(
        cache::default_cache_path(env_of(&[("HOME", &h)])).unwrap(),
        PathBuf::from(&h)
            .join(".cache")
            .join("fi-token")
            .join("token.json"),
        "PASS needs $HOME/.cache/fi-token/token.json"
    );
    assert_eq!(
        cache::default_cache_path(env_of(&[("FI_TOKEN_CACHE", &abs_t), ("HOME", &h)])).unwrap(),
        PathBuf::from(&abs_t),
        "PASS needs FI_TOKEN_CACHE honoured"
    );
    let old = format!("{OLD_ENV_PREFIX}CACHE");
    assert_eq!(
        cache::default_cache_path(env_of(&[(old.as_str(), &old_t), ("HOME", &h)])).unwrap(),
        PathBuf::from(&h)
            .join(".cache")
            .join("fi-token")
            .join("token.json"),
        "PASS needs the old cache env var ignored"
    );
}

/// PASS: keychain service `com.fieldsintelligence.fi-token`; probe account
/// and value `fi-token-probe`; account format `{client_id}@{issuer}` kept.
#[test]
fn keychain_names() {
    assert_eq!(
        store::KEYCHAIN_SERVICE,
        "com.fieldsintelligence.fi-token",
        "PASS needs new keychain service"
    );
    assert_eq!(
        store::PROBE_ACCOUNT,
        "fi-token-probe",
        "PASS needs probe account fi-token-probe"
    );
    assert_eq!(
        store::PROBE_VALUE,
        "fi-token-probe",
        "PASS needs probe value fi-token-probe"
    );
    assert_eq!(
        store::keychain_account(NEW_ISSUER, "fi-token"),
        format!("fi-token@{NEW_ISSUER}")
    );
}

/// No shim reads or deletes the old service.
/// PASS: no file under src/ names `com.fieldsintelligence.<old command>`.
#[test]
fn no_source_names_the_old_keychain_service() {
    let old = format!("com.fieldsintelligence.{OLD_DASH}");
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    for e in std::fs::read_dir(src).unwrap().flatten() {
        let t = std::fs::read_to_string(e.path()).unwrap_or_default();
        assert!(
            !t.contains(&old),
            "PASS needs {} not to name {old}",
            e.path().display()
        );
    }
}

/// PASS: `REFRESH_TOKEN_MAY_BE_LIVE` starts with `fi-token: `.
#[test]
fn message_prefix_is_fi_token() {
    assert!(
        messages::REFRESH_TOKEN_MAY_BE_LIVE.starts_with("fi-token: "),
        "PASS needs the fi-token: prefix; got {:?}",
        messages::REFRESH_TOKEN_MAY_BE_LIVE
    );
}

/// Cache-path error lines and print errors.
/// PASS: CachePathError stderr lines start `fi-token: `; print error text
/// says `run \`fi-token login\`` and never the old name.
#[test]
fn cache_error_lines_use_fi_token() {
    for e in [
        cache::CachePathError::NotAbsolute,
        cache::CachePathError::NoHome,
    ] {
        let l = e.stderr_line();
        assert!(
            l.starts_with("fi-token: "),
            "PASS needs fi-token: prefix; got {l:?}"
        );
        assert!(
            !l.to_lowercase().contains(OLD_DASH),
            "PASS needs no old name; got {l:?}"
        );
    }
    let t = cache::PrintError::NotLoggedIn.to_string();
    assert!(
        t.contains("fi-token login"),
        "PASS needs `fi-token login` hint; got {t:?}"
    );
}

/// PASS: redirect `http://127.0.0.1:8765/callback` and listen `127.0.0.1:8765`.
#[test]
fn redirect_and_listen_unchanged() {
    assert_eq!(
        oidc::REDIRECT_URI,
        "http://127.0.0.1:8765/callback",
        "redirect URI"
    );
    assert_eq!(oidc::LISTEN_ADDR, "127.0.0.1:8765", "listen address");
}

fn jwt(payload: serde_json::Value) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    format!(
        "{}.{}.sig",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#),
        URL_SAFE_NO_PAD.encode(payload.to_string())
    )
}

/// PASS: under the default client, a token with azp/client_id `fi-token`
/// and a `sid` is Usable; one with `other-client` is ForeignClient.
#[test]
fn default_client_accepts_fi_token_and_refuses_other_client() {
    let id = config::DEFAULT_CLIENT_ID;
    let mine = jwt(serde_json::json!({"azp": "fi-token", "client_id": "fi-token", "sid": "s"}));
    let theirs = jwt(serde_json::json!({"azp": "other-client", "sid": "s"}));
    assert_eq!(
        oidc::check_access_token(&mine, id),
        oidc::AccessTokenCheck::Usable,
        "PASS needs fi-token azp Usable"
    );
    assert_eq!(
        oidc::check_access_token(&theirs, id),
        oidc::AccessTokenCheck::ForeignClient,
        "PASS needs other-client azp ForeignClient"
    );
}

/// PASS: the HTTP client sends `User-Agent: fi-token/<CARGO_PKG_VERSION>`
/// (observed on a loopback listener; no external network).
#[test]
fn user_agent_is_fi_token() {
    use std::io::{BufRead, BufReader, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        let mut r = BufReader::new(s.try_clone().unwrap());
        let mut ua = None;
        loop {
            let mut line = String::new();
            if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                break;
            }
            if let Some(v) = line.to_ascii_lowercase().strip_prefix("user-agent:") {
                ua = Some(v.trim().to_string());
            }
        }
        let mut s = s;
        let _ = s
            .write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
        ua
    });
    let client = oidc::http_client().unwrap();
    let _ = oidc::fetch_discovery_within(
        &client,
        &format!("http://127.0.0.1:{port}/application/o/fi-token/"),
        std::time::Duration::from_secs(10),
    );
    let ua = h.join().unwrap();
    assert_eq!(
        ua,
        Some(format!("fi-token/{}", env!("CARGO_PKG_VERSION"))),
        "PASS needs User-Agent fi-token/<version>"
    );
}

/// `run_logout` deletes only the store it is given
/// (the new service); there is no second store parameter for old state.
/// PASS: logout clears the given MemoryStore and the given cache file only.
#[test]
fn run_logout_is_local_and_single_store() {
    let d = tempfile::tempdir().unwrap();
    let new_cache = d.path().join("fi-token").join("token.json");
    let old_cache = d.path().join(OLD_DASH).join("token.json");
    for p in [&new_cache, &old_cache] {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, "{}").unwrap();
    }
    let s = store::MemoryStore::with("synthetic-refresh");
    fi_token::logout::run_logout(Some(&new_cache), &s).unwrap();
    assert_eq!(s.peek(), None);
    assert!(!new_cache.exists());
    assert!(
        old_cache.exists(),
        "PASS needs logout to leave old-folder state alone"
    );
}
