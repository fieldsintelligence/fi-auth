mod common;

use common::{discovery_doc, MockServer};
use fi_auth::oidc::*;
use fi_auth::pkce::challenge_s256;

const CLIENT_ID: &str = "synthetic-client-id";

#[test]
fn discovery_url_respects_trailing_slash() {
    assert_eq!(
        discovery_url("https://idp.example/application/o/fields/")
            .unwrap()
            .as_str(),
        "https://idp.example/application/o/fields/.well-known/openid-configuration"
    );
    assert_eq!(
        discovery_url("https://idp.example/application/o/fields")
            .unwrap()
            .as_str(),
        "https://idp.example/application/o/fields/.well-known/openid-configuration"
    );
}

#[test]
fn discovery_url_rejects_plain_http_and_queries() {
    assert!(discovery_url("http://idp.example/o/").is_err());
    assert!(discovery_url("https://idp.example/o/?x=1").is_err());
    assert!(discovery_url("not a url").is_err());
    assert!(discovery_url("http://127.0.0.1:9/o/").is_ok());
}

#[test]
fn discovered_endpoints_are_used_verbatim_not_built_from_issuer() {
    let issuer = "https://idp.example/application/o/fields/";
    let doc = discovery_doc(issuer, "https://shared.example", Some(&["S256"]));
    let e = parse_discovery(&doc, issuer).unwrap();
    assert_eq!(
        e.authorization_endpoint.as_str(),
        "https://shared.example/application/o/authorize/"
    );
    assert_eq!(
        e.token_endpoint.as_str(),
        "https://shared.example/application/o/token/"
    );
}

#[test]
fn discovery_fails_closed_without_s256() {
    let issuer = "https://idp.example/o/a/";
    let base = "https://idp.example";
    assert!(parse_discovery(&discovery_doc(issuer, base, None), issuer).is_err());
    assert!(parse_discovery(&discovery_doc(issuer, base, Some(&["plain"])), issuer).is_err());
    assert!(parse_discovery(&discovery_doc(issuer, base, Some(&[])), issuer).is_err());
    assert!(parse_discovery(
        &discovery_doc(issuer, base, Some(&["plain", "S256"])),
        issuer
    )
    .is_ok());
}

#[test]
fn discovery_fails_closed_on_issuer_mismatch_or_bad_endpoints() {
    let issuer = "https://idp.example/o/a/";
    let other = discovery_doc(
        "https://idp.example/o/b/",
        "https://idp.example",
        Some(&["S256"]),
    );
    assert!(parse_discovery(&other, issuer).is_err());
    let http = discovery_doc(issuer, "http://idp.example", Some(&["S256"]));
    assert!(parse_discovery(&http, issuer).is_err());
    assert!(parse_discovery("not json", issuer).is_err());
    assert!(parse_discovery(r#"{"issuer":"https://idp.example/o/a/"}"#, issuer).is_err());
}

#[test]
fn fetch_discovery_uses_mock_doc_with_endpoints_outside_issuer_path() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let server = MockServer::start(1, |_, target, base| {
        assert_eq!(
            target,
            "/application/o/fields/.well-known/openid-configuration"
        );
        let issuer = format!("{base}/application/o/fields/");
        (
            200,
            "application/json",
            discovery_doc(&issuer, base, Some(&["S256"])),
        )
    });
    let issuer = format!("{}/application/o/fields/", server.base);
    let e = fetch_discovery(&http_client().unwrap(), &issuer).unwrap();
    assert_eq!(
        e.authorization_endpoint.as_str(),
        format!("{}/application/o/authorize/", server.base)
    );
    assert_eq!(
        e.token_endpoint.as_str(),
        format!("{}/application/o/token/", server.base)
    );
    assert!(!e.token_endpoint.as_str().starts_with(&issuer));
    let reqs = server.join();
    assert_eq!(reqs[0].method, "GET");
}

#[test]
fn fetch_discovery_fails_closed_on_http_error() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let server = MockServer::start(1, |_, _, _| (500, "text/plain", "boom".into()));
    let issuer = format!("{}/application/o/fields/", server.base);
    assert!(fetch_discovery(&http_client().unwrap(), &issuer).is_err());
    server.join();
}

#[test]
fn fetch_discovery_fails_closed_when_unreachable() {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let issuer = format!("http://127.0.0.1:{port}/application/o/fields/");
    assert!(fetch_discovery(&http_client().unwrap(), &issuer).is_err());
}

const VERIFIER: &str = "synthetic-verifier-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn endpoints() -> Endpoints {
    Endpoints {
        authorization_endpoint: "https://shared.example/application/o/authorize/"
            .parse()
            .unwrap(),
        token_endpoint: "https://shared.example/application/o/token/"
            .parse()
            .unwrap(),
        revocation_endpoint: None,
        end_session_endpoint: None,
    }
}

fn query(u: &url::Url) -> Vec<(String, String)> {
    u.query_pairs().into_owned().collect()
}

/// The OIDC provider may not enforce PKCE server-side, so the client must
/// always send S256 and a challenge. There is no `plain`.
#[test]
fn authorize_always_sends_s256() {
    for verifier in [VERIFIER, &"z".repeat(128)] {
        let u = authorize_url(
            &endpoints(),
            CLIENT_ID,
            REDIRECT_URI,
            "openid",
            "st",
            verifier,
            true,
        );
        let q = query(&u);
        let all = |k: &str| {
            q.iter()
                .filter(|(n, _)| n == k)
                .map(|(_, v)| v.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(all("code_challenge_method"), vec!["S256".to_string()]);
        assert_eq!(all("code_challenge"), vec![challenge_s256(verifier)]);
        assert_ne!(
            all("code_challenge")[0],
            verifier,
            "never the plain verifier"
        );
        assert!(!u.as_str().contains("plain"));
        assert!(
            !u.as_str().contains(verifier),
            "verifier never leaves in the URL"
        );
    }
}

#[test]
fn authorize_url_carries_state_scope_and_exact_redirect() {
    let u = authorize_url(
        &endpoints(),
        CLIENT_ID,
        REDIRECT_URI,
        "openid offline_access",
        "st",
        VERIFIER,
        true,
    );
    assert!(u
        .as_str()
        .starts_with("https://shared.example/application/o/authorize/?"));
    let q = query(&u);
    let get = |k: &str| q.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    assert_eq!(get("response_type"), Some("code"));
    assert_eq!(get("client_id"), Some(CLIENT_ID));
    assert_eq!(get("redirect_uri"), Some("http://127.0.0.1:8765/callback"));
    assert_eq!(get("scope"), Some("openid offline_access"));
    assert_eq!(get("state"), Some("st"));
    assert_eq!(get("client_secret"), None);
}

#[test]
fn redirect_constants_are_fixed() {
    assert_eq!(REDIRECT_URI, "http://127.0.0.1:8765/callback");
    assert_eq!(LISTEN_ADDR, "127.0.0.1:8765");
}

fn token_ok() -> String {
    serde_json::json!({
        "access_token": "synthetic-access-token",
        "token_type": "Bearer",
        "expires_in": 3600,
        "refresh_token": "synthetic-refresh-token",
        "id_token": "synthetic.id.token"
    })
    .to_string()
}

/// The exchange always sends the verifier, client_id and exact redirect,
/// and never a secret or basic auth.
#[test]
fn token_exchange_always_sends_code_verifier() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let server = MockServer::start(1, |method, target, _| {
        assert_eq!(method, "POST");
        assert_eq!(target, "/application/o/token/");
        (200, "application/json", token_ok())
    });
    let endpoint: url::Url = format!("{}/application/o/token/", server.base)
        .parse()
        .unwrap();
    let t = exchange_code(
        &http_client().unwrap(),
        &endpoint,
        "synthetic-code",
        VERIFIER,
        CLIENT_ID,
        REDIRECT_URI,
        1_000,
    )
    .unwrap();
    assert_eq!(t.cached.access_token, "synthetic-access-token");
    assert_eq!(t.cached.expires_at, 4_600);
    assert_eq!(t.cached.id_token.as_deref(), Some("synthetic.id.token"));
    assert_eq!(t.refresh_token.as_deref(), Some("synthetic-refresh-token"));
    assert!(!format!("{t:?}").contains("synthetic-refresh-token"));
    assert!(!format!("{t:?}").contains("synthetic.id.token"));
    assert!(!format!("{t:?}").contains("synthetic-access-token"));

    let reqs = server.join();
    let r = &reqs[0];
    assert!(r
        .header("content-type")
        .unwrap()
        .starts_with("application/x-www-form-urlencoded"));
    assert_eq!(
        r.header("authorization"),
        None,
        "public client: no basic auth"
    );
    let mut form = r.form();
    form.sort();
    let mut expected = vec![
        ("client_id".to_string(), CLIENT_ID.to_string()),
        ("code".to_string(), "synthetic-code".to_string()),
        ("code_verifier".to_string(), VERIFIER.to_string()),
        ("grant_type".to_string(), "authorization_code".to_string()),
        (
            "redirect_uri".to_string(),
            "http://127.0.0.1:8765/callback".to_string(),
        ),
    ];
    expected.sort();
    assert_eq!(form, expected);
    assert!(!r.body.contains("client_secret"));
}

/// No request goes out without a valid PKCE verifier.
#[test]
fn token_exchange_refuses_missing_or_invalid_verifier() {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let endpoint: url::Url = format!("http://127.0.0.1:{port}/token/").parse().unwrap();
    for bad in [
        "",
        "short",
        &"a".repeat(129),
        &format!("{}+", "a".repeat(43)),
    ] {
        let err = exchange_code(
            &http_client().unwrap(),
            &endpoint,
            "c",
            bad,
            CLIENT_ID,
            REDIRECT_URI,
            0,
        )
        .unwrap_err();
        assert!(err.contains("verifier"), "{err}");
    }
}

#[test]
fn token_exchange_error_does_not_leak_code_or_verifier() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let server = MockServer::start(1, |_, _, _| {
        (
            400,
            "application/json",
            r#"{"error":"invalid_grant","error_description":"bad"}"#.into(),
        )
    });
    let endpoint: url::Url = format!("{}/token/", server.base).parse().unwrap();
    let err = exchange_code(
        &http_client().unwrap(),
        &endpoint,
        "synthetic-code",
        VERIFIER,
        CLIENT_ID,
        REDIRECT_URI,
        0,
    )
    .unwrap_err();
    assert!(err.contains("invalid_grant"));
    assert!(!err.contains("synthetic-code"));
    assert!(!err.contains(VERIFIER));
    server.join();
}

#[test]
fn token_exchange_does_not_follow_redirects() {
    if !common::fake_ip_dns_ready() {
        return;
    }
    let server = MockServer::start(1, |_, _, base| {
        (302, "text/plain", format!("see {base}/elsewhere"))
    });
    let endpoint: url::Url = format!("{}/token/", server.base).parse().unwrap();
    assert!(exchange_code(
        &http_client().unwrap(),
        &endpoint,
        "c",
        VERIFIER,
        CLIENT_ID,
        REDIRECT_URI,
        0
    )
    .is_err());
    assert_eq!(server.join().len(), 1);
}

#[test]
fn token_response_parsing_fails_closed() {
    let ok = r#"{"access_token":"t","token_type":"bearer","expires_in":60}"#;
    let t = parse_token_response(ok, 10).unwrap();
    assert_eq!(t.cached.expires_at, 70);
    assert_eq!(t.refresh_token, None);
    let with_rt =
        r#"{"access_token":"t","token_type":"Bearer","expires_in":60,"refresh_token":"r"}"#;
    assert_eq!(
        parse_token_response(with_rt, 0)
            .unwrap()
            .refresh_token
            .as_deref(),
        Some("r")
    );
    for bad in [
        "nope",
        r#"{"token_type":"Bearer","expires_in":60}"#,
        r#"{"access_token":"t","expires_in":60}"#,
        r#"{"access_token":"t","token_type":"mac","expires_in":60}"#,
        r#"{"access_token":"t","token_type":"Bearer"}"#,
        r#"{"access_token":"t","token_type":"Bearer","expires_in":0}"#,
        r#"{"access_token":"t","token_type":"Bearer","expires_in":-5}"#,
        r#"{"access_token":"has space","token_type":"Bearer","expires_in":60}"#,
        r#"{"access_token":"","token_type":"Bearer","expires_in":60}"#,
        r#"{"access_token":"t","token_type":"Bearer","expires_in":60,"refresh_token":"has space"}"#,
        r#"{"access_token":"t","token_type":"Bearer","expires_in":60,"refresh_token":""}"#,
    ] {
        assert!(parse_token_response(bad, 10).is_err(), "{bad}");
    }
}

/// Authentik issues no refresh token without `offline_access`, so when a
/// refresh token can be stored the authorize request asks for
/// `openid offline_access`, whatever the configured scope says.
#[test]
fn authorize_scope_always_has_openid_and_offline_access() {
    for configured in [
        "openid offline_access",
        "openid",
        "",
        "profile email",
        "offline_access openid profile",
    ] {
        let u = authorize_url(
            &endpoints(),
            CLIENT_ID,
            REDIRECT_URI,
            configured,
            "st",
            VERIFIER,
            true,
        );
        let scope = u
            .query_pairs()
            .find(|(k, _)| k == "scope")
            .unwrap()
            .1
            .into_owned();
        let parts: Vec<&str> = scope.split(' ').collect();
        assert!(parts.contains(&"openid"), "{configured:?} -> {scope:?}");
        assert!(
            parts.contains(&"offline_access"),
            "{configured:?} -> {scope:?}"
        );
        assert_eq!(
            parts.len(),
            parts.iter().collect::<std::collections::HashSet<_>>().len(),
            "no duplicates: {scope:?}"
        );
        for extra in configured.split_whitespace() {
            assert!(parts.contains(&extra), "keeps configured {extra:?}");
        }
    }
}

#[test]
fn discovery_reads_optional_logout_endpoints() {
    let issuer = "https://idp.example/o/a/";
    let base = "https://idp.example";
    let mut doc: serde_json::Value =
        serde_json::from_str(&discovery_doc(issuer, base, Some(&["S256"]))).unwrap();
    doc["revocation_endpoint"] = serde_json::json!("https://idp.example/application/o/revoke/");
    doc["end_session_endpoint"] =
        serde_json::json!("https://idp.example/application/o/end-session/");
    let e = parse_discovery(&doc.to_string(), issuer).unwrap();
    assert_eq!(
        e.revocation_endpoint.unwrap().as_str(),
        "https://idp.example/application/o/revoke/"
    );
    assert_eq!(
        e.end_session_endpoint.unwrap().as_str(),
        "https://idp.example/application/o/end-session/"
    );

    let bare = parse_discovery(&discovery_doc(issuer, base, Some(&["S256"])), issuer).unwrap();
    assert!(bare.revocation_endpoint.is_none());
    assert!(bare.end_session_endpoint.is_none());

    doc["revocation_endpoint"] = serde_json::json!("http://idp.example/revoke");
    assert!(parse_discovery(&doc.to_string(), issuer).is_err());
}

#[test]
fn end_session_url_sends_client_id_and_optional_id_token_hint() {
    let endpoint: url::Url = "https://idp.example/application/o/end-session/"
        .parse()
        .unwrap();
    let with_hint = end_session_url(&endpoint, CLIENT_ID, Some("synthetic-id-token"));
    let pairs: Vec<(String, String)> = with_hint.query_pairs().into_owned().collect();
    assert_eq!(
        pairs,
        vec![
            ("id_token_hint".into(), "synthetic-id-token".into()),
            ("client_id".into(), CLIENT_ID.into()),
        ]
    );
    let bare = end_session_url(&endpoint, CLIENT_ID, None);
    let pairs: Vec<(String, String)> = bare.query_pairs().into_owned().collect();
    assert_eq!(pairs, vec![("client_id".into(), CLIENT_ID.into())]);
    assert!(!bare.as_str().contains("id_token_hint"));
}
