//! Repository check: the pinned Rust toolchain. Reads `rust-toolchain.toml`,
//! which is not part of the published crate, so this file is excluded from
//! the crate tarball.

use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// PASS: a root rust-toolchain.toml has `[toolchain]` with `channel = "1.96.1"`.
#[test]
fn root_rust_toolchain_pins_1_96_1() {
    let p = root().join("rust-toolchain.toml");
    let t = std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("PASS needs root rust-toolchain.toml: {e}"));
    let mut in_tc = false;
    let mut channel = None;
    for l in t.lines().map(str::trim) {
        if l.starts_with('[') {
            in_tc = l == "[toolchain]";
            continue;
        }
        if in_tc {
            if let Some(v) = l.strip_prefix("channel") {
                if let Some(v) = v.trim_start().strip_prefix('=') {
                    channel = Some(v.trim().trim_matches('"').to_string());
                }
            }
        }
    }
    assert_eq!(
        channel.as_deref(),
        Some("1.96.1"),
        "PASS needs rust-toolchain.toml [toolchain] channel = \"1.96.1\""
    );
}
