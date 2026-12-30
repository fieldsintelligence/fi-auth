//! Checks the provider file against the field names of Goose's
//! `DeclarativeProviderConfig` / `AuthConfig` (crates/goose-providers/src/declarative.rs)
//! without depending on Goose crates.

use serde_json::Value;

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/integrations/goose/custom_fields_intelligence_gateway.json"
);

fn provider() -> Value {
    serde_json::from_str(&std::fs::read_to_string(PATH).unwrap()).unwrap()
}

/// Top-level keys `DeclarativeProviderConfig` knows. Unknown keys would be
/// silently ignored by Goose, so a typo would go unnoticed.
const KNOWN_KEYS: &[&str] = &[
    "name",
    "engine",
    "display_name",
    "description",
    "api_key_env",
    "base_url",
    "models",
    "headers",
    "session_id_header_override",
    "timeout_seconds",
    "supports_streaming",
    "requires_auth",
    "catalog_provider_id",
    "base_path",
    "env_vars",
    "auth",
    "dynamic_models",
    "skip_canonical_filtering",
    "model_doc_link",
    "setup_steps",
    "toolshim",
    "preserves_thinking",
    "emit_clear_thinking",
    "setup",
];
const AUTH_KEYS: &[&str] = &[
    "command",
    "args",
    "refresh_interval",
    "timeout_seconds",
    "cwd",
];

#[test]
fn only_known_keys() {
    let p = provider();
    for k in p.as_object().unwrap().keys() {
        assert!(KNOWN_KEYS.contains(&k.as_str()), "unknown key {k}");
    }
    for k in p["auth"].as_object().unwrap().keys() {
        assert!(AUTH_KEYS.contains(&k.as_str()), "unknown auth key {k}");
    }
}

#[test]
fn identity_and_engine() {
    let p = provider();
    let name = p["name"].as_str().unwrap();
    // Goose's registry treats `custom_`-prefixed ids as user providers
    // (`remove_custom_providers` on refresh), and the file is `<name>.json`.
    assert_eq!(name, "custom_fields_intelligence_gateway");
    assert!(PATH.ends_with(&format!("{name}.json")));
    assert_eq!(p["engine"], "openai");
    assert!(p["display_name"].as_str().is_some_and(|s| !s.is_empty()));
}

#[test]
fn gateway_and_model() {
    let p = provider();
    assert_eq!(p["base_url"], "https://ai.fieldsintelligence.com/v1");
    let models = p["models"].as_array().unwrap();
    assert_eq!(models.len(), 3);
    assert_eq!(models[0]["name"], "fields-core");
    assert_eq!(models[0]["context_limit"], 262144);
    assert_eq!(models[1]["name"], "fields-aux");
    assert_eq!(models[1]["context_limit"], 262144);
    assert_eq!(models[2]["name"], "fields-sec");
    assert_eq!(models[2]["context_limit"], 262144);
    // Static list only: no /v1/models call before login.
    assert_eq!(p["dynamic_models"], false);
}

#[test]
fn uses_command_auth_not_a_static_key() {
    let p = provider();
    assert!(
        p.get("api_key_env").is_none(),
        "auth and api_key_env are exclusive"
    );
    assert!(p.get("env_vars").is_none());
    assert!(p.get("headers").is_none());
    assert_ne!(p["requires_auth"], false);
    let auth = &p["auth"];
    assert_eq!(auth["command"], "fi-auth");
    assert_eq!(auth["args"], serde_json::json!(["--token"]));
    assert!(auth.get("cwd").is_none());
}

#[test]
fn refresh_interval_never_outlives_the_print_margin() {
    let auth = &provider()["auth"];
    let interval = auth["refresh_interval"].as_u64().unwrap();
    // 0 would mean "cache forever until a 401"; not wanted.
    assert!(interval > 0);
    // --token only hands out tokens with > EXPIRY_MARGIN_SECS left, so Goose
    // caching for at most that long never sends an expired token.
    assert!(interval <= fi_auth::EXPIRY_MARGIN_SECS);
}

#[test]
fn goose_timeout_leaves_room_for_a_refresh() {
    // --token gives up on a refresh after REFRESH_BUDGET; Goose must not kill
    // it first (a kill mid-rotation could lose the new refresh token).
    let timeout = provider()["auth"]["timeout_seconds"].as_u64().unwrap();
    let budget = fi_auth::print::REFRESH_BUDGET.as_secs();
    assert!(
        timeout >= budget + 5,
        "timeout {timeout}s vs budget {budget}s"
    );
    assert!(timeout <= 30);
}

#[test]
fn no_secrets_in_the_file() {
    let raw = std::fs::read_to_string(PATH).unwrap().to_lowercase();
    for bad in ["secret", "password", "bearer ", "eyj"] {
        assert!(!raw.contains(bad), "{bad}");
    }
}
