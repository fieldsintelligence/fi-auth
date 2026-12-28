//! The POSIX installer at the repository root, plus the README Install section.
//! On Unix the shell tests in tests/install.sh run as a child process.
//! No GitHub network: those tests use a local file:// release tree.

use std::path::PathBuf;
#[cfg(unix)]
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(rel: &str) -> String {
    let p = root().join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("cannot read {}: {e}", p.display()))
}

#[test]
fn install_sh_is_posix_sh_with_strict_mode() {
    let script = read("install.sh");
    assert_eq!(
        script.lines().next(),
        Some("#!/bin/sh"),
        "install.sh must start with #!/bin/sh"
    );
    assert!(
        script.lines().any(|l| l == "set -eu"),
        "install.sh must set -eu"
    );
    for needle in [
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
        "x86_64-unknown-linux-musl",
        "aarch64-unknown-linux-musl",
        "armv7-unknown-linux-musleabihf",
        "FI_TOKEN_LONG_BIT",
        "getconf LONG_BIT",
        "SHA256SUMS.txt",
        "FI_TOKEN_VERSION",
        "FI_TOKEN_INSTALL_DIR",
        "FI_TOKEN_NO_MODIFY_PATH",
        "https://github.com/fieldsintelligence/fi-token/releases/latest",
        "sha256sum",
        "shasum -a 256",
        "fi-token login",
        "fi-token install grok",
        "fi-token install goose",
    ] {
        assert!(
            script.contains(needle),
            "install.sh must contain {needle:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn install_sh_is_executable() {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(root().join("install.sh"))
        .expect("install.sh metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o755, "install.sh must be mode 0755");
}

#[cfg(unix)]
#[test]
fn install_sh_shell_tests_pass() {
    let script = root().join("tests/install.sh");
    let output = Command::new("sh")
        .arg(&script)
        .current_dir(root())
        .output()
        .unwrap_or_else(|e| panic!("failed to run {}: {e}", script.display()));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "tests/install.sh failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("all install.sh tests passed"),
        "tests/install.sh did not report success\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

#[test]
fn readme_documents_curl_installer() {
    let readme = read("README.md");
    for needle in [
        "curl -fsSL https://fieldsintelligence.com/install/fi-token.sh | sh",
        "irm https://fieldsintelligence.com/install/fi-token.ps1 | iex",
        "FI_TOKEN_VERSION",
        "FI_TOKEN_INSTALL_DIR",
        "FI_TOKEN_NO_MODIFY_PATH",
        "https://github.com/fieldsintelligence/fi-token/releases",
        "x86_64-pc-windows-msvc",
        ".zip",
        r"%LOCALAPPDATA%\Programs\fi-token\bin",
    ] {
        assert!(
            readme.contains(needle),
            "README.md Install section must mention {needle:?}"
        );
    }
}
