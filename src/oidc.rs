//! Discovery, the authorize URL, and the code-for-token exchange.

use crate::cache::{is_valid_token, CachedToken};
use crate::config::check_url_scheme;
use crate::pkce::{challenge_s256, constant_time_eq, is_valid_verifier};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::Deserialize;
use std::time::Duration;
use url::Url;

/// Fixed redirect URI. Authentik must match it exactly.
pub const REDIRECT_URI: &str = "http://127.0.0.1:8765/callback";
/// The listener binds only this address.
pub const LISTEN_ADDR: &str = "127.0.0.1:8765";
/// Largest discovery or token response read.
const MAX_BODY: usize = 256 * 1024;

/// The parts of the discovery document this client uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoints {
    pub authorization_endpoint: Url,
    pub token_endpoint: Url,
    /// RFC 7009. Absent when the issuer does not advertise one.
    pub revocation_endpoint: Option<Url>,
    /// RP-initiated logout. Absent when the issuer does not advertise one.
    pub end_session_endpoint: Option<Url>,
}

/// `<issuer>.well-known/openid-configuration`, adding one `/` only if the
/// issuer lacks a trailing slash.
pub fn discovery_url(issuer: &str) -> Result<Url, String> {
    let base: Url = issuer
        .parse()
        .map_err(|e| format!("issuer is not a URL: {e}"))?;
    check_url_scheme(&base)?;
    if base.query().is_some() || base.fragment().is_some() {
        return Err("issuer must not have a query or fragment".into());
    }
    let sep = if issuer.ends_with('/') { "" } else { "/" };
    format!("{issuer}{sep}.well-known/openid-configuration")
        .parse()
        .map_err(|e| format!("bad discovery URL: {e}"))
}

#[derive(Deserialize)]
struct DiscoveryDoc {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    #[serde(default)]
    revocation_endpoint: Option<String>,
    #[serde(default)]
    end_session_endpoint: Option<String>,
    #[serde(default)]
    code_challenge_methods_supported: Vec<String>,
}

fn endpoint(raw: &str, what: &str) -> Result<Url, String> {
    let u: Url = raw
        .parse()
        .map_err(|e| format!("discovery {what} is not a URL: {e}"))?;
    check_url_scheme(&u).map_err(|e| format!("discovery {what}: {e}"))?;
    Ok(u)
}

/// Validates a discovery document against the configured issuer. Fails if
/// the issuer differs, an endpoint is missing or not https (loopback http
/// allowed), or S256 is not in `code_challenge_methods_supported`.
pub fn parse_discovery(body: &str, configured_issuer: &str) -> Result<Endpoints, String> {
    let doc: DiscoveryDoc =
        serde_json::from_str(body).map_err(|e| format!("invalid discovery document: {e}"))?;
    if doc.issuer != configured_issuer {
        return Err(format!(
            "discovery issuer {:?} does not match configured issuer {configured_issuer:?}",
            doc.issuer
        ));
    }
    if !doc
        .code_challenge_methods_supported
        .iter()
        .any(|m| m == "S256")
    {
        return Err("authorization server does not advertise PKCE S256; refusing to log in".into());
    }
    Ok(Endpoints {
        authorization_endpoint: endpoint(&doc.authorization_endpoint, "authorization_endpoint")?,
        token_endpoint: endpoint(&doc.token_endpoint, "token_endpoint")?,
        revocation_endpoint: optional_endpoint(doc.revocation_endpoint, "revocation_endpoint")?,
        end_session_endpoint: optional_endpoint(doc.end_session_endpoint, "end_session_endpoint")?,
    })
}

/// Empty or missing optional endpoints are absent. A present value is
/// checked the same way as the required endpoints.
fn optional_endpoint(raw: Option<String>, what: &str) -> Result<Option<Url>, String> {
    match raw {
        None => Ok(None),
        Some(value) if value.is_empty() => Ok(None),
        Some(value) => endpoint(&value, what).map(Some),
    }
}

/// HTTP client: no redirects, bounded timeouts, rustls.
pub fn http_client() -> Result<reqwest::blocking::Client, String> {
    http_client_pinned(&[])
}

/// Rewrite a request URL so its host is the same normalized form as the pin.
///
/// `host.` becomes `host`. Two or more trailing dots fail closed.
fn url_with_normalized_host(mut url: Url) -> Result<Url, String> {
    if let Some(url::Host::Domain(name)) = url.host() {
        let host = crate::preflight::normalize_host(name)?;
        if host != name {
            url.set_host(Some(&host))
                .map_err(|e| format!("fi-auth: cannot normalize host: {e}"))?;
        }
    }
    Ok(url)
}

/// [`http_client`] pinned to the addresses the guard checked.
///
/// Each named host is resolved only from `pins`. TLS verification and SNI
/// still use the URL hostname. Redirects stay disabled. Request URLs use
/// the same normalized host as the pin, so `host.` looks up `host`.
pub fn http_client_pinned(
    pins: &[crate::preflight::HostPin],
) -> Result<reqwest::blocking::Client, String> {
    let mut builder = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .user_agent(concat!("fi-auth/", env!("CARGO_PKG_VERSION")));
    for pin in pins {
        if pin.host.is_empty() || pin.addrs.is_empty() {
            continue;
        }
        // `pin.host` is already the single normalized form from preflight.
        builder = builder.resolve_to_addrs(&pin.host, &pin.addrs);
    }
    builder
        .build()
        .map_err(|e| format!("cannot build HTTP client: {e}"))
}

fn read_body(resp: reqwest::blocking::Response) -> Result<String, String> {
    let bytes = resp.bytes().map_err(|e| format!("reading response: {e}"))?;
    if bytes.len() > MAX_BODY {
        return Err("response too large".into());
    }
    String::from_utf8(bytes.to_vec()).map_err(|_| "response is not UTF-8".to_string())
}

/// GETs and validates the discovery document.
pub fn fetch_discovery(
    client: &reqwest::blocking::Client,
    issuer: &str,
) -> Result<Endpoints, String> {
    fetch_discovery_within(client, issuer, Duration::from_secs(30))
}

/// [`fetch_discovery`] with a whole-request timeout.
pub fn fetch_discovery_within(
    client: &reqwest::blocking::Client,
    issuer: &str,
    timeout: Duration,
) -> Result<Endpoints, String> {
    let url = url_with_normalized_host(discovery_url(issuer)?)?;
    let resp = client
        .get(url.clone())
        .timeout(timeout)
        .header("Accept", "application/json")
        .send()
        .map_err(|e| format!("discovery request to {url} failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("discovery at {url} returned HTTP {status}"));
    }
    parse_discovery(&read_body(resp)?, issuer)
}

/// The authorize URL a person opens in a browser. Takes the verifier, not
/// a challenge, and always sends `code_challenge_method=S256` with
/// `BASE64URL(SHA256(verifier))`. There is no `plain` path: Authentik
/// cannot require PKCE server-side, so this client is the enforcement point.
pub fn authorize_url(
    endpoints: &Endpoints,
    client_id: &str,
    redirect_uri: &str,
    scope: &str,
    state: &str,
    verifier: &str,
    request_offline_access: bool,
) -> Url {
    let mut u = endpoints.authorization_endpoint.clone();
    u.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", &authorize_scope(scope, request_offline_access))
        .append_pair("state", state)
        .append_pair("code_challenge", &challenge_s256(verifier))
        .append_pair("code_challenge_method", "S256");
    u
}

/// [`authorize_url`] plus the OIDC `nonce` this login expects in an ID token.
#[allow(clippy::too_many_arguments)]
pub fn authorize_url_with_nonce(
    endpoints: &Endpoints,
    client_id: &str,
    redirect_uri: &str,
    scope: &str,
    state: &str,
    verifier: &str,
    request_offline_access: bool,
    nonce: &str,
) -> Url {
    let mut u = authorize_url(
        endpoints,
        client_id,
        redirect_uri,
        scope,
        state,
        verifier,
        request_offline_access,
    );
    u.query_pairs_mut().append_pair("nonce", nonce);
    u
}

/// RP-initiated logout URL. `id_token_hint` is omitted when logout has no
/// cached ID token; `client_id` is always sent.
pub fn end_session_url(endpoint: &Url, client_id: &str, id_token_hint: Option<&str>) -> Url {
    let mut u = endpoint.clone();
    {
        let mut query = u.query_pairs_mut();
        if let Some(hint) = id_token_hint {
            query.append_pair("id_token_hint", hint);
        }
        query.append_pair("client_id", client_id);
    }
    u
}

/// `openid`, then `offline_access` when `request_offline_access` is set,
/// then any other configured scopes, deduplicated.
///
/// Authentik issues no refresh token without `offline_access`. When a
/// refresh token cannot be stored, `offline_access` is left out even if
/// `configured` lists it.
pub fn authorize_scope(configured: &str, request_offline_access: bool) -> String {
    let mut parts = vec!["openid"];
    if request_offline_access {
        parts.push("offline_access");
    }
    for s in configured.split_whitespace() {
        if s == "offline_access" && !request_offline_access {
            continue;
        }
        if !parts.contains(&s) {
            parts.push(s);
        }
    }
    parts.join(" ")
}

/// A token endpoint success: what gets cached, plus the refresh token, which
/// goes only to the keychain.
#[derive(Clone, PartialEq, Eq)]
pub struct TokenSet {
    pub cached: CachedToken,
    pub refresh_token: Option<String>,
}

impl std::fmt::Debug for TokenSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenSet")
            .field("cached", &self.cached)
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    token_type: String,
    expires_in: i64,
    #[serde(default)]
    refresh_token: Option<String>,
    /// Kept for RP-initiated logout. Never printed.
    #[serde(default)]
    id_token: Option<String>,
}

#[derive(Deserialize)]
struct TokenErrorResponse {
    error: String,
}

/// Parses a token endpoint success body.
pub fn parse_token_response(body: &str, now: u64) -> Result<TokenSet, String> {
    // serde's error text can quote input; keep it out of messages.
    let r: TokenResponse = serde_json::from_str(body)
        .map_err(|_| "token response missing access_token, token_type or expires_in".to_string())?;
    if !r.token_type.eq_ignore_ascii_case("bearer") {
        return Err("token response is not a bearer token".into());
    }
    if r.expires_in <= 0 {
        return Err("token response has non-positive expires_in".into());
    }
    if !is_valid_token(&r.access_token) {
        return Err("token response access_token is not usable".into());
    }
    if let Some(rt) = &r.refresh_token {
        if !is_valid_token(rt) {
            return Err("token response refresh_token is not usable".into());
        }
    }
    // An unusable ID token must not fail sign-in. Logout then sends client_id only.
    let id_token = r.id_token.filter(|id| is_valid_token(id));
    Ok(TokenSet {
        cached: CachedToken {
            access_token: r.access_token,
            expires_at: now.saturating_add(r.expires_in as u64),
            id_token,
        },
        refresh_token: r.refresh_token,
    })
}

/// The OAuth `error` code from an error body, cleaned for display.
fn error_code(body: &str) -> Option<String> {
    serde_json::from_str::<TokenErrorResponse>(body)
        .ok()
        .map(|e| {
            e.error
                .chars()
                .filter(|c| c.is_ascii_graphic())
                .take(64)
                .collect()
        })
}

/// POSTs a form to the token endpoint. Errors never carry the form.
fn post_token(
    client: &reqwest::blocking::Client,
    token_endpoint: &Url,
    form: &[(&str, &str)],
    timeout: Duration,
) -> Result<(reqwest::StatusCode, String), String> {
    check_url_scheme(token_endpoint)?;
    let token_endpoint = url_with_normalized_host(token_endpoint.clone())?;
    let resp = client
        .post(token_endpoint)
        .header("Accept", "application/json")
        .timeout(timeout)
        .form(form)
        .send()
        .map_err(|e| {
            if e.is_timeout() {
                "token request timed out".to_string()
            } else {
                format!("token request failed: {}", e.without_url())
            }
        })?;
    let status = resp.status();
    Ok((status, read_body(resp)?))
}

/// RFC 7009 revocation for a public client: `token`, `token_type_hint`, and
/// `client_id`. No client secret. The error text never includes `token`.
pub fn revoke_token(
    client: &reqwest::blocking::Client,
    endpoint: &Url,
    token: &str,
    token_type_hint: &str,
    client_id: &str,
) -> Result<(), String> {
    check_url_scheme(endpoint)?;
    let endpoint = url_with_normalized_host(endpoint.clone())?;
    let resp = client
        .post(endpoint)
        .header("Accept", "application/json")
        .form(&[
            ("token", token),
            ("token_type_hint", token_type_hint),
            ("client_id", client_id),
        ])
        .send()
        .map_err(|e| {
            if e.is_timeout() {
                "revocation request timed out".to_string()
            } else {
                format!("revocation request failed: {}", e.without_url())
            }
        })?;
    let status = resp.status();
    // Drop the body. It can echo the token, so it never enters an error.
    let _ = read_body(resp);
    if status.is_success() {
        Ok(())
    } else {
        Err(format!("revocation endpoint returned HTTP {status}"))
    }
}

/// POSTs `grant_type=authorization_code` with the code, verifier,
/// client_id and exact redirect_uri. Sends no client secret. Refuses to send
/// without a valid PKCE verifier.
#[doc(hidden)]
pub fn exchange_code(
    client: &reqwest::blocking::Client,
    token_endpoint: &Url,
    code: &str,
    verifier: &str,
    client_id: &str,
    redirect_uri: &str,
    now: u64,
) -> Result<TokenSet, String> {
    exchange_checked(
        client,
        token_endpoint,
        code,
        verifier,
        client_id,
        redirect_uri,
        now,
        None,
    )
}

/// [`exchange_code`] that rejects a JWT ID token whose `nonce` does not match.
#[allow(clippy::too_many_arguments)]
pub fn exchange_code_with_nonce(
    client: &reqwest::blocking::Client,
    token_endpoint: &Url,
    code: &str,
    verifier: &str,
    client_id: &str,
    redirect_uri: &str,
    now: u64,
    expected_nonce: &str,
) -> Result<TokenSet, String> {
    exchange_checked(
        client,
        token_endpoint,
        code,
        verifier,
        client_id,
        redirect_uri,
        now,
        Some(expected_nonce),
    )
}

#[allow(clippy::too_many_arguments)]
fn exchange_checked(
    client: &reqwest::blocking::Client,
    token_endpoint: &Url,
    code: &str,
    verifier: &str,
    client_id: &str,
    redirect_uri: &str,
    now: u64,
    expected_nonce: Option<&str>,
) -> Result<TokenSet, String> {
    if !is_valid_verifier(verifier) {
        return Err("refusing token exchange without a valid PKCE code_verifier".into());
    }
    let (status, body) = post_token(
        client,
        token_endpoint,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("client_id", client_id),
            ("code_verifier", verifier),
        ],
        Duration::from_secs(30),
    )?;
    if !status.is_success() {
        let detail = error_code(&body).unwrap_or_else(|| "no error code".into());
        return Err(format!("token endpoint returned HTTP {status}: {detail}"));
    }
    if let Some(expected) = expected_nonce {
        if let Some(id) = id_token_of(&body) {
            check_id_token_nonce(&id, expected)?;
        }
    }
    let tokens = parse_token_response(&body, now)?;
    if check_access_token(&tokens.cached.access_token, client_id) == AccessTokenCheck::ForeignClient
    {
        return Err("sign-in failed: access token is for a different client".into());
    }
    Ok(tokens)
}

/// Why a refresh failed.
#[derive(Debug, PartialEq, Eq)]
pub enum RefreshError {
    /// `invalid_grant`: the refresh token is dead; drop it.
    Rejected,
    /// Anything else (network, timeout, other HTTP error, bad response).
    /// The text never contains token material.
    Failed(String),
}

/// POSTs `grant_type=refresh_token` with the refresh token and client_id
/// only (no secret), within `timeout`.
pub fn refresh_grant(
    client: &reqwest::blocking::Client,
    token_endpoint: &Url,
    refresh_token: &str,
    client_id: &str,
    timeout: Duration,
    now: u64,
) -> Result<TokenSet, RefreshError> {
    let (status, body) = post_token(
        client,
        token_endpoint,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", client_id),
        ],
        timeout,
    )
    .map_err(RefreshError::Failed)?;
    if !status.is_success() {
        let code = error_code(&body);
        if code.as_deref() == Some("invalid_grant") {
            return Err(RefreshError::Rejected);
        }
        return Err(RefreshError::Failed(format!(
            "token endpoint returned HTTP {status}: {}",
            code.unwrap_or_else(|| "no error code".into())
        )));
    }
    parse_token_response(&body, now).map_err(RefreshError::Failed)
}

/// Whether an ID token's `nonce` matches the one this login sent.
///
/// A value that is not a JWT is not an ID token this client can check.
pub fn check_id_token_nonce(id_token: &str, expected_nonce: &str) -> Result<(), String> {
    let Some(payload) = jwt_object(id_token) else {
        return Ok(());
    };
    match payload.get("nonce").and_then(|v| v.as_str()) {
        Some(n) if constant_time_eq(n, expected_nonce) => Ok(()),
        _ => Err("id token nonce mismatch".into()),
    }
}

/// What a refreshed access token is allowed to do.
#[derive(Debug, PartialEq, Eq)]
pub enum AccessTokenCheck {
    /// Opaque, or a JWT with `sid` and no foreign client claim.
    Usable,
    /// JWT with no `sid`. The refresh token must be deleted.
    MissingSid,
    /// JWT whose `azp` or `client_id` is another client.
    ForeignClient,
}

/// Inspects a JWT access token. Opaque tokens stay usable.
pub fn check_access_token(token: &str, client_id: &str) -> AccessTokenCheck {
    let Some(payload) = jwt_object(token) else {
        return AccessTokenCheck::Usable;
    };
    if foreign_client(&payload, "azp", client_id)
        || foreign_client(&payload, "client_id", client_id)
    {
        return AccessTokenCheck::ForeignClient;
    }
    match payload.get("sid").and_then(|v| v.as_str()) {
        Some(sid) if !sid.is_empty() => AccessTokenCheck::Usable,
        _ => AccessTokenCheck::MissingSid,
    }
}

fn foreign_client(payload: &serde_json::Value, claim: &str, client_id: &str) -> bool {
    payload
        .get(claim)
        .and_then(|v| v.as_str())
        .is_some_and(|value| value != client_id)
}

fn id_token_of(body: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()?
        .get("id_token")?
        .as_str()
        .map(str::to_string)
}

fn jwt_object(token: &str) -> Option<serde_json::Value> {
    let mut parts = token.split('.');
    let _header = parts.next()?;
    let payload = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() || payload.is_empty() {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    value.as_object()?;
    Some(value)
}
