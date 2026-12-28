//! `fi-auth --token` prints a Fields Intelligence gateway access token.
//! `fi-auth login` signs a person in. `fi-auth logout` forgets it.
//! `fi-auth password` opens the identity provider's password-change page.
//! `fi-auth mfa register` opens the WebAuthn enrollment page.
//! `fi-auth --install grok` and `fi-auth --install goose` write harness config.

use fi_auth::cache::{self, CachePathError, PrintError};
use fi_auth::callback::Limits;
use fi_auth::preflight::{SystemConnector, SystemResolver};
use fi_auth::store::{self, KeyringStore};
use fi_auth::{
    account, config, goose, grok_build, login, logout, now_unix, oidc, print, EXPIRY_MARGIN_SECS,
};
use std::io::Write;
use std::process::ExitCode;

const USAGE: &str = "usage: fi-auth [--token|--install grok|goose] [login|logout|password|mfa|help]
  --token    print an access token to stdout, refreshing it if needed,
             or fail with no output
  login      sign in with the browser (OIDC + PKCE S256)
             --fresh  probe the browser session with prompt=none, then
                      finish sign-in in the same tab (prompt=login when
                      a session is already live)
  logout     revoke the refresh token at the issuer, end the browser session
             (this also signs the browser out of other FI web apps, including
             Fields Chat), then delete the cached tokens and the keychain
             refresh token. Exit 0 if the local delete succeeded, even when
             the issuer revoke did not complete
             --local-only  delete only the local cache and keychain entry
  password   open the identity provider's password-change page in the browser.
             fi-auth never reads or stores the password. After the change,
             run fi-auth login --fresh if the provider revoked the session
  mfa register
             open the identity provider's WebAuthn enrollment page in the
             browser. Insert and touch your YubiKey when prompted, then
             run fi-auth login --fresh to verify 2FA
  --install grok
             merge the Fields Intelligence models and auth provider into
             ~/.grok/config.toml without clobbering other settings.
             --bin PATH  absolute path of the fi-auth binary to put in
                         [auth_provider.fields].command (default: this executable)
             --set-default  set [models].default to fields-core even when
                            another default is already configured
  --install goose
             write the Goose custom provider file for Fields Intelligence.
             --bin PATH  absolute path of the fi-auth binary to put in
                         auth.command (default: this executable)
  -V, --version
             print fi-auth and the package version";

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok()
}

fn load_config() -> Result<config::OidcConfig, String> {
    let path = config::default_config_path(env);
    config::load(env, path.as_deref())
}

fn cache_path() -> Result<std::path::PathBuf, CachePathError> {
    cache::default_cache_path(env)
}

fn print_token() -> ExitCode {
    let path = match cache_path() {
        Ok(path) => path,
        Err(err) => {
            eprintln!("{}", err.stderr_line());
            return ExitCode::FAILURE;
        }
    };
    let result = (|| {
        // The common case needs neither config nor keychain.
        if let Ok(token) = cache::read_valid_token(&path, now_unix(), EXPIRY_MARGIN_SECS) {
            return Ok(token);
        }
        let cfg = load_config().map_err(PrintError::Config)?;
        let store = KeyringStore::new(&cfg.issuer, &cfg.client_id)
            .map_err(|_| PrintError::KeychainUnavailable)?;
        print::run_print(&path, &cfg, &store, now_unix(), print::REFRESH_BUDGET)
    })();
    match result {
        Ok(token) => {
            let mut out = std::io::stdout().lock();
            if writeln!(out, "{token}").and_then(|_| out.flush()).is_err() {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("fi-auth: {e}");
            ExitCode::FAILURE
        }
    }
}

fn login(fresh: bool) -> ExitCode {
    let cfg = match load_config() {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("fi-auth: login failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    let cache_path = match cache_path() {
        Ok(path) => path,
        Err(CachePathError::NotAbsolute) => {
            eprintln!("{}", CachePathError::NotAbsolute.stderr_line());
            return ExitCode::FAILURE;
        }
        Err(err) => {
            eprintln!("fi-auth: login failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    // A keychain that cannot be opened does not abort login. The probe
    // returns false and offline_access is left out.
    let store = store::open_login_store(&cfg.issuer, &cfg.client_id);
    let listener = match std::net::TcpListener::bind(oidc::LISTEN_ADDR) {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!(
                "fi-auth: login failed: cannot listen on {} ({e}); is another login running?",
                oidc::LISTEN_ADDR
            );
            return ExitCode::FAILURE;
        }
    };
    let ok = login::login_command_with(
        &cfg,
        &cache_path,
        store.as_ref(),
        listener,
        oidc::REDIRECT_URI,
        Limits::production(),
        &login::SystemBrowserOpener,
        &mut std::io::stderr(),
        &SystemResolver,
        &SystemConnector,
        fresh,
    );
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn password() -> ExitCode {
    let cfg = match load_config() {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("fi-auth: password failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    let ok = account::password_command(
        &cfg,
        &login::SystemBrowserOpener,
        &SystemResolver,
        &SystemConnector,
        &mut std::io::stderr(),
    );
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn mfa_register() -> ExitCode {
    let cfg = match load_config() {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("fi-auth: mfa register failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    let ok = account::mfa_register_command(
        &cfg,
        &login::SystemBrowserOpener,
        &SystemResolver,
        &SystemConnector,
        &mut std::io::stderr(),
    );
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn logout(local_only: bool) -> ExitCode {
    let cache_path = match cache_path() {
        Ok(path) => Some(path),
        Err(CachePathError::NotAbsolute) => {
            eprintln!("{}", CachePathError::NotAbsolute.stderr_line());
            return ExitCode::FAILURE;
        }
        Err(CachePathError::NoHome) => None,
    };
    let cfg = match load_config() {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("fi-auth: logout incomplete: {e}");
            return ExitCode::FAILURE;
        }
    };
    let opened = KeyringStore::new(&cfg.issuer, &cfg.client_id);
    let unopened;
    let store: &dyn fi_auth::store::SecretStore = match &opened {
        Ok(store) => store,
        Err(e) => {
            let reason = e.to_string();
            unopened = logout::UnopenedKeychain {
                reason: reason
                    .strip_prefix("keychain unavailable: ")
                    .unwrap_or(&reason)
                    .to_string(),
            };
            &unopened
        }
    };
    let ok = logout::logout_command(
        &cfg,
        cache_path.as_deref(),
        store,
        local_only,
        &login::SystemBrowserOpener,
        &SystemResolver,
        &SystemConnector,
        &mut std::io::stderr(),
    );
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn grok_build_install(bin_override: Option<&str>, set_default: bool) -> ExitCode {
    let current = match std::env::current_exe() {
        Ok(path) => path,
        Err(e) => {
            eprintln!("fi-auth: cannot resolve this executable: {e}");
            return ExitCode::FAILURE;
        }
    };
    let override_path = bin_override.map(std::path::PathBuf::from);
    match grok_build::install(
        env,
        override_path.as_deref(),
        &current,
        set_default,
        &SystemResolver,
        &SystemConnector,
        &mut std::io::stderr(),
        &mut std::io::stdout(),
    ) {
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            if e.starts_with("fi-auth:") {
                eprintln!("{e}");
            } else {
                eprintln!("fi-auth: {e}");
            }
            ExitCode::FAILURE
        }
    }
}

fn goose_install(bin_override: Option<&str>) -> ExitCode {
    let current = match std::env::current_exe() {
        Ok(path) => path,
        Err(e) => {
            eprintln!("fi-auth: cannot resolve this executable: {e}");
            return ExitCode::FAILURE;
        }
    };
    let override_path = bin_override.map(std::path::PathBuf::from);
    match goose::install(
        env,
        override_path.as_deref(),
        &current,
        &SystemResolver,
        &SystemConnector,
        &mut std::io::stderr(),
        &mut std::io::stdout(),
    ) {
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            if e.starts_with("fi-auth:") {
                eprintln!("{e}");
            } else {
                eprintln!("fi-auth: {e}");
            }
            ExitCode::FAILURE
        }
    }
}

fn print_help() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::SUCCESS
}

fn usage_error() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

/// Parse `--install grok|goose` with optional `--bin PATH` and, for grok,
/// `--set-default`. Flags may appear before or after the target.
fn install_from_args(args: &[&str]) -> ExitCode {
    let mut saw_install = false;
    let mut target: Option<&str> = None;
    let mut bin: Option<&str> = None;
    let mut set_default = false;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--install" => {
                if saw_install {
                    return usage_error();
                }
                saw_install = true;
            }
            "--bin" => {
                if bin.is_some() {
                    return usage_error();
                }
                i += 1;
                match args.get(i).copied() {
                    Some(path) => bin = Some(path),
                    None => return usage_error(),
                }
            }
            "--set-default" => {
                if set_default {
                    return usage_error();
                }
                set_default = true;
            }
            other if other.starts_with('-') => return usage_error(),
            other => {
                if target.is_some() {
                    return usage_error();
                }
                target = Some(other);
            }
        }
        i += 1;
    }
    if !saw_install {
        return usage_error();
    }
    match target {
        None => {
            eprintln!("fi-auth: --install requires a harness: grok or goose");
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
        Some("grok") => {
            if bin == Some("") {
                return usage_error();
            }
            grok_build_install(bin, set_default)
        }
        Some("goose") if !set_default => goose_install(bin),
        Some("goose") => usage_error(),
        Some(other) => {
            eprintln!("fi-auth: unknown install target '{other}'; use grok or goose");
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if args.contains(&"--token") {
        return if args.as_slice() == ["--token"] {
            print_token()
        } else {
            usage_error()
        };
    }
    match args.as_slice() {
        ["goose", ..] => {
            eprintln!("fi-auth: use 'fi-auth --install goose' instead");
            return ExitCode::from(2);
        }
        ["grok", ..] => {
            eprintln!("fi-auth: use 'fi-auth --install grok' instead");
            return ExitCode::from(2);
        }
        _ => {}
    }
    if args
        .iter()
        .any(|arg| matches!(*arg, "--install" | "--bin" | "--set-default"))
    {
        return install_from_args(&args);
    }
    match args.as_slice() {
        [] | ["help" | "-h" | "--help"] => print_help(),
        ["-V" | "--version"] => {
            println!("fi-auth {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        ["login"] => login(false),
        ["login", "--fresh"] => login(true),
        ["logout"] => logout(false),
        ["logout", "--local-only"] => logout(true),
        ["password"] => password(),
        ["password", ..] => usage_error(),
        ["mfa"] => {
            eprintln!("fi-auth: mfa requires a subcommand: register");
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
        ["mfa", "register"] => mfa_register(),
        ["mfa", "register", ..] => usage_error(),
        ["mfa", target, ..] => {
            eprintln!("fi-auth: unknown mfa subcommand '{target}'; use register");
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
        _ => usage_error(),
    }
}
