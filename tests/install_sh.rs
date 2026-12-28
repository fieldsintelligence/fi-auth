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
        "FI_AUTH_LONG_BIT",
        "getconf LONG_BIT",
        "SHA256SUMS.txt",
        "FI_AUTH_VERSION",
        "FI_AUTH_INSTALL_DIR",
        "FI_AUTH_NO_MODIFY_PATH",
        "https://github.com/fieldsintelligence/fi-auth/releases/latest",
        "sha256sum",
        "shasum -a 256",
        "fi-auth --login",
        "fi-auth --install grok",
        "fi-auth --install goose",
        "Next steps:",
        "print_next_steps",
        "path_next_step",
        "user_shell_path",
    ] {
        assert!(
            script.contains(needle),
            "install.sh must contain {needle:?}"
        );
    }
    assert!(
        script.contains("source %s"),
        "install.sh must print a source command for the rc file"
    );
    assert!(
        script.contains("path_next_step='source'"),
        "install.sh must lead Next steps with source when the rc file has the PATH export"
    );
    assert!(
        script.contains("path_next_step='export'"),
        "install.sh must lead Next steps with the PATH export when the rc file was not updated"
    );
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
    assert!(
        stdout.contains(
            "Next steps leads with source or export PATH only when the install dir is missing from PATH"
        ),
        "tests/install.sh must cover the Next steps PATH cases\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

#[test]
fn readme_documents_curl_installer() {
    let readme = read("README.md");
    for needle in [
        "curl -fsSL https://fieldsintelligence.com/install/fi-auth.sh | sh",
        "irm https://fieldsintelligence.com/install/fi-auth.ps1 | iex",
        "FI_AUTH_VERSION",
        "FI_AUTH_INSTALL_DIR",
        "FI_AUTH_NO_MODIFY_PATH",
        "https://github.com/fieldsintelligence/fi-auth/releases",
        "x86_64-pc-windows-msvc",
        ".zip",
        r"%LOCALAPPDATA%\Programs\fi-auth\bin",
    ] {
        assert!(
            readme.contains(needle),
            "README.md Install section must mention {needle:?}"
        );
    }
}
