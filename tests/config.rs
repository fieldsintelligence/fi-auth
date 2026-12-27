use fi_token::config::*;
use std::path::PathBuf;

fn env(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let v: Vec<(String, String)> = vars
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    move |k| v.iter().find(|(n, _)| n == k).map(|(_, x)| x.clone())
}

#[test]
fn env_only() {
    let c = load(
        env(&[
            (ENV_ISSUER, "https://idp.example/application/o/fields/"),
            (ENV_CLIENT_ID, "synthetic-client"),
        ]),
        None,
    )
    .unwrap();
    assert_eq!(c.issuer, "https://idp.example/application/o/fields/");
    assert_eq!(c.client_id, "synthetic-client");
    assert_eq!(c.scope, DEFAULT_SCOPE);
    assert_eq!(c.password_change_url, None);
    assert_eq!(c.mfa_register_url, None);
}

#[test]
fn file_then_env_override() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("config.json");
    std::fs::write(
        &p,
        r#"{"issuer":"https://idp.example/o/a/","client_id":"from-file","scope":"openid profile"}"#,
    )
    .unwrap();
    let c = load(env(&[]), Some(&p)).unwrap();
    assert_eq!(c.client_id, "from-file");
    assert_eq!(c.scope, "openid profile");
    let c = load(env(&[(ENV_CLIENT_ID, "from-env")]), Some(&p)).unwrap();
    assert_eq!(c.client_id, "from-env");
    assert_eq!(c.issuer, "https://idp.example/o/a/");
}

#[test]
fn defaults_are_the_fi_token_client() {
    assert_eq!(DEFAULT_CLIENT_ID, "fi-token");
    assert_eq!(
        DEFAULT_ISSUER,
        "https://ai.fieldsintelligence.com/application/o/fi-token/"
    );
    assert_eq!(DEFAULT_SCOPE, "openid offline_access tenant_id");
    let d = tempfile::tempdir().unwrap();
    let c = load(env(&[]), Some(&d.path().join("absent.json"))).unwrap();
    assert_eq!(c.issuer, DEFAULT_ISSUER);
    assert_eq!(c.client_id, DEFAULT_CLIENT_ID);
    assert_eq!(c.scope, DEFAULT_SCOPE);
    assert_eq!(load(env(&[]), None).unwrap().client_id, DEFAULT_CLIENT_ID);
}

#[test]
fn env_overrides_defaults_one_at_a_time() {
    let c = load(env(&[(ENV_CLIENT_ID, "other-client")]), None).unwrap();
    assert_eq!(c.client_id, "other-client");
    assert_eq!(c.issuer, DEFAULT_ISSUER);
    let c = load(env(&[(ENV_ISSUER, "https://idp.example/o/x/")]), None).unwrap();
    assert_eq!(c.issuer, "https://idp.example/o/x/");
    assert_eq!(c.client_id, DEFAULT_CLIENT_ID);
}

#[test]
fn malformed_file_fails() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("config.json");
    std::fs::write(&p, r#"{"issuer": 1}"#).unwrap();
    assert!(load(env(&[]), Some(&p)).is_err());
    std::fs::write(&p, r#"{"client_secret": "x"}"#).unwrap();
    assert!(
        load(env(&[]), Some(&p)).is_err(),
        "unknown keys, incl. secrets, are refused"
    );
}

#[test]
fn placeholder_client_id_is_refused() {
    let e = env(&[
        (ENV_ISSUER, "https://idp.example/o/"),
        (ENV_CLIENT_ID, "REPLACE_WITH_CLIENT_ID"),
    ]);
    assert!(load(e, None).is_err());
}

#[test]
fn insecure_issuer_is_refused() {
    let e = env(&[(ENV_ISSUER, "http://idp.example/o/"), (ENV_CLIENT_ID, "x")]);
    assert!(load(e, None).is_err());
}

#[test]
fn url_scheme_rule() {
    for ok in [
        "https://a.example/",
        "http://127.0.0.1:1/",
        "http://localhost:1/",
        "http://[::1]:1/",
    ] {
        assert!(check_url_scheme(&ok.parse().unwrap()).is_ok(), "{ok}");
    }
    for bad in [
        "http://a.example/",
        "ftp://a.example/",
        "http://127.0.0.2.example/",
    ] {
        assert!(check_url_scheme(&bad.parse().unwrap()).is_err(), "{bad}");
    }
}

#[test]
fn config_path_resolution() {
    #[cfg(windows)]
    let (cfg_abs, xdg_abs, home_abs) = (r"C:\etc\x.json", r"C:\xc", r"C:\h");
    #[cfg(not(windows))]
    let (cfg_abs, xdg_abs, home_abs) = ("/etc/x.json", "/xc", "/h");

    assert_eq!(
        default_config_path(env(&[(ENV_CONFIG, cfg_abs)])),
        Some(PathBuf::from(cfg_abs))
    );
    assert_eq!(
        default_config_path(env(&[("XDG_CONFIG_HOME", xdg_abs), ("HOME", home_abs)])),
        Some(PathBuf::from(xdg_abs).join("fi-token").join("config.json"))
    );
    assert_eq!(
        default_config_path(env(&[("HOME", home_abs)])),
        Some(
            PathBuf::from(home_abs)
                .join(".config")
                .join("fi-token")
                .join("config.json")
        )
    );
    #[cfg(windows)]
    {
        assert_eq!(
            default_config_path(env(&[
                ("APPDATA", r"C:\Users\alice\AppData\Roaming"),
                ("USERPROFILE", r"C:\Users\alice"),
            ])),
            Some(
                PathBuf::from(r"C:\Users\alice\AppData\Roaming")
                    .join("fi-token")
                    .join("config.json")
            )
        );
        assert_eq!(
            default_config_path(env(&[("USERPROFILE", r"C:\Users\alice")])),
            Some(
                PathBuf::from(r"C:\Users\alice")
                    .join(".config")
                    .join("fi-token")
                    .join("config.json")
            )
        );
    }
}

#[test]
fn password_change_url_env_beats_file() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("config.json");
    std::fs::write(
        &p,
        r#"{"issuer":"https://idp.example/application/o/a/","client_id":"from-file","password_change_url":"https://idp.example/from-file"}"#,
    )
    .unwrap();
    let c = load(env(&[]), Some(&p)).unwrap();
    assert_eq!(
        c.password_change_url.as_deref(),
        Some("https://idp.example/from-file")
    );
    let c = load(
        env(&[(ENV_PASSWORD_CHANGE_URL, "https://idp.example/from-env")]),
        Some(&p),
    )
    .unwrap();
    assert_eq!(
        c.password_change_url.as_deref(),
        Some("https://idp.example/from-env")
    );
}

#[test]
fn unknown_password_field_is_still_rejected() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("config.json");
    std::fs::write(&p, r#"{"password_change_uri":"https://idp.example/x"}"#).unwrap();
    assert!(load(env(&[]), Some(&p)).is_err());
}

#[test]
fn insecure_password_change_url_is_refused() {
    let e = env(&[
        (ENV_ISSUER, "https://idp.example/application/o/a/"),
        (ENV_CLIENT_ID, "x"),
        (ENV_PASSWORD_CHANGE_URL, "http://idp.example/password"),
    ]);
    assert!(load(e, None).is_err());
}

#[test]
fn placeholder_password_change_url_is_refused() {
    let e = env(&[
        (ENV_ISSUER, "https://idp.example/application/o/a/"),
        (ENV_CLIENT_ID, "x"),
        (
            ENV_PASSWORD_CHANGE_URL,
            "https://REPLACE_WITH_PASSWORD_CHANGE_URL",
        ),
    ]);
    assert!(load(e, None).is_err());
}

#[test]
fn loopback_http_password_change_url_is_allowed() {
    for url in [
        "http://127.0.0.1:9/password",
        "http://localhost:9/password",
        "http://[::1]:9/password",
    ] {
        let c = load(
            env(&[
                (ENV_ISSUER, "https://idp.example/application/o/a/"),
                (ENV_CLIENT_ID, "x"),
                (ENV_PASSWORD_CHANGE_URL, url),
            ]),
            None,
        )
        .unwrap();
        assert_eq!(c.password_change_url.as_deref(), Some(url));
    }
}

#[test]
fn mfa_register_url_env_beats_file() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("config.json");
    std::fs::write(
        &p,
        r#"{"issuer":"https://idp.example/application/o/a/","client_id":"from-file","mfa_register_url":"https://idp.example/from-file"}"#,
    )
    .unwrap();
    let c = load(env(&[]), Some(&p)).unwrap();
    assert_eq!(
        c.mfa_register_url.as_deref(),
        Some("https://idp.example/from-file")
    );
    let c = load(
        env(&[(ENV_MFA_REGISTER_URL, "https://idp.example/from-env")]),
        Some(&p),
    )
    .unwrap();
    assert_eq!(
        c.mfa_register_url.as_deref(),
        Some("https://idp.example/from-env")
    );
}

#[test]
fn unknown_mfa_field_is_still_rejected() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("config.json");
    std::fs::write(&p, r#"{"mfa_register_uri":"https://idp.example/x"}"#).unwrap();
    assert!(load(env(&[]), Some(&p)).is_err());
}

#[test]
fn insecure_mfa_register_url_is_refused() {
    let e = env(&[
        (ENV_ISSUER, "https://idp.example/application/o/a/"),
        (ENV_CLIENT_ID, "x"),
        (ENV_MFA_REGISTER_URL, "http://idp.example/mfa"),
    ]);
    assert!(load(e, None).is_err());
}

#[test]
fn placeholder_mfa_register_url_is_refused() {
    let e = env(&[
        (ENV_ISSUER, "https://idp.example/application/o/a/"),
        (ENV_CLIENT_ID, "x"),
        (
            ENV_MFA_REGISTER_URL,
            "https://REPLACE_WITH_MFA_REGISTER_URL",
        ),
    ]);
    assert!(load(e, None).is_err());
}

#[test]
fn loopback_http_mfa_register_url_is_allowed() {
    for url in [
        "http://127.0.0.1:9/mfa",
        "http://localhost:9/mfa",
        "http://[::1]:9/mfa",
    ] {
        let c = load(
            env(&[
                (ENV_ISSUER, "https://idp.example/application/o/a/"),
                (ENV_CLIENT_ID, "x"),
                (ENV_MFA_REGISTER_URL, url),
            ]),
            None,
        )
        .unwrap();
        assert_eq!(c.mfa_register_url.as_deref(), Some(url));
    }
}

#[test]
fn example_config_has_the_real_public_values() {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/config.example.json");
    let raw = std::fs::read_to_string(p).unwrap();
    let f: ConfigFile = serde_json::from_str(&raw).unwrap();
    assert_eq!(f.client_id.as_deref(), Some(DEFAULT_CLIENT_ID));
    assert_eq!(f.issuer.as_deref(), Some(DEFAULT_ISSUER));
    let c = load(env(&[]), Some(std::path::Path::new(p))).unwrap();
    assert_eq!(c.client_id, DEFAULT_CLIENT_ID);
    assert!(!raw.to_lowercase().contains("secret"));
}
