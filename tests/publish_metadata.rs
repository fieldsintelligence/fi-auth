//! crates.io metadata: Cargo.toml is publishable, and README.md covers
//! Goose and the grok CLI without the stale `grok-build` install command.

use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(rel: &str) -> String {
    let p = root().join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("cannot read {}: {e}", p.display()))
}

#[test]
fn cargo_toml_is_ready_to_publish() {
    let toml = read("Cargo.toml");
    assert!(
        !toml.lines().any(|l| l.trim() == "publish = false"),
        "Cargo.toml must not set publish = false"
    );
    assert!(
        !toml.lines().any(|l| l.trim() == "[workspace]"),
        "Cargo.toml must not keep the stale Goose-monorepo [workspace] block"
    );
    for needle in [
        "readme = \"README.md\"",
        "repository = \"https://github.com/fieldsintelligence/fi-auth\"",
        "homepage = \"https://fieldsintelligence.com\"",
        "license = \"Apache-2.0\"",
        "\"command-line-utilities\"",
        "\"authentication\"",
        ".github/",
    ] {
        assert!(
            toml.contains(needle),
            "Cargo.toml is missing publishing metadata {needle:?}"
        );
    }
    let description = toml
        .lines()
        .find_map(|l| l.trim().strip_prefix("description = "))
        .expect("Cargo.toml has a description");
    let description = description.to_ascii_lowercase();
    assert!(
        description.contains("oidc")
            && description.contains("goose")
            && description.contains("grok"),
        "description must cover Fields Intelligence OIDC login for Goose and grok: {description}"
    );
}

#[test]
fn apache_license_file_is_present() {
    let license = read("LICENSE");
    assert!(
        license.contains("Apache License") && license.contains("Version 2.0, January 2004"),
        "LICENSE must be the standard Apache-2.0 text"
    );
}

#[test]
fn readme_covers_goose_and_grok_install() {
    let readme = read("README.md");
    assert!(
        readme.contains("fi-auth --install goose"),
        "README.md must document fi-auth --install goose"
    );
    assert!(
        readme.contains("fi-auth --install grok"),
        "README.md must document fi-auth --install grok"
    );
    assert!(
        !readme.contains("fi-auth install goose"),
        "README.md must not document the old fi-auth install goose command"
    );
    assert!(
        !readme.contains("fi-auth install grok"),
        "README.md must not document the old fi-auth install grok command"
    );
    assert!(
        !readme.contains("fi-auth goose install"),
        "README.md must not document the old fi-auth goose install command"
    );
    assert!(
        !readme.contains("fi-auth grok install"),
        "README.md must not document the old fi-auth grok install command"
    );
    assert!(
        !readme.contains("fi-auth grok-build"),
        "README.md must not use the stale fi-auth grok-build command"
    );
    for needle in [
        "fi-auth --login",
        "fi-auth --logout",
        "fi-auth --password",
        "fi-auth --mfa-register",
        "fi-auth --help",
        "fi-auth --upgrade",
    ] {
        assert!(
            readme.contains(needle),
            "README.md must document {needle:?}"
        );
    }
}
