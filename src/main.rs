//! `fi-auth --token` prints a Fields Intelligence gateway access token.
//! `fi-auth --login` signs a person in. `fi-auth --logout` forgets it.
//! `fi-auth --password` opens the identity provider's password-change page.
//! `fi-auth --mfa-register` opens the WebAuthn enrollment page.
//! `fi-auth --install grok` and `fi-auth --install goose` write harness config.
//! `fi-auth --upgrade` updates this binary in place through the official installer.

use fi_auth::cache::{self, CachePathError, PrintError};
use fi_auth::callback::Limits;
use fi_auth::preflight::{SystemConnector, SystemResolver};
use fi_auth::store::{self, KeyringStore};
use fi_auth::{
    account, config, goose, grok_build, login, logout, now_unix, oidc, print, EXPIRY_MARGIN_SECS,
};
use std::io::Write;
use std::process::ExitCode;

const USAGE: &str =
    "usage: fi-auth [--token|--login|--logout|--password|--mfa-register|--upgrade|--install grok|goose]
  --token    print an access token to stdout, refreshing it if needed,
             or fail with no output
  --login    sign in with the browser (OIDC + PKCE S256)
             --fresh  probe the browser session with prompt=none, then
                      finish sign-in in the same tab (prompt=login when
                      a session is already live)
  --logout   revoke the refresh token at the issuer, end the browser session
             (this also signs the browser out of other FI web apps, including
             Fields Chat), then delete the cached tokens and the keychain
             refresh token. Exit 0 if the local delete succeeded, even when
             the issuer revoke did not complete
             --local-only  delete only the local cache and keychain entry
  --password probe the browser session, sign in if needed, then open the
             identity provider's password-change page. fi-auth never reads
             or stores the password. After the change, run
             fi-auth --login --fresh if the provider revoked the session
  --mfa-register
             probe the browser session, sign in if needed, then open the
             identity provider's WebAuthn enrollment page. Insert and touch
             your YubiKey when prompted, then run fi-auth --login --fresh
             to verify 2FA
  --upgrade  update this binary in place with the official installer.
             Skips the reinstall when already on the latest release.
             Refuses a downgrade unless --allow-downgrade is set.
             Refuses cargo installs. --force reinstalls the same
             version or a newer one, and does not allow a downgrade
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
             print fi-auth and the package version
  -h, --help
             print this help";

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
    if let Err(e) = account::resolve_password_change_url(&cfg) {
        eprintln!("fi-auth: password failed: {e}");
        return ExitCode::FAILURE;
    }
    let listener = match std::net::TcpListener::bind(oidc::LISTEN_ADDR) {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!(
                "fi-auth: password failed: cannot listen on {} ({e}); is another login running?",
                oidc::LISTEN_ADDR
            );
            return ExitCode::FAILURE;
        }
    };
    let ok = account::password_command(
        &cfg,
        listener,
        oidc::REDIRECT_URI,
        Limits::production(),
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
            eprintln!("fi-auth: mfa-register failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = account::resolve_mfa_register_url(&cfg) {
        eprintln!("fi-auth: mfa-register failed: {e}");
        return ExitCode::FAILURE;
    }
    let listener = match std::net::TcpListener::bind(oidc::LISTEN_ADDR) {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!(
                "fi-auth: mfa-register failed: cannot listen on {} ({e}); is another login running?",
                oidc::LISTEN_ADDR
            );
            return ExitCode::FAILURE;
        }
    };
    let ok = account::mfa_register_command(
        &cfg,
        listener,
        oidc::REDIRECT_URI,
        Limits::production(),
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

fn upgrade(force: bool, allow_downgrade: bool) -> ExitCode {
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    let code = fi_auth::upgrade::run(
        &fi_auth::upgrade::SystemHost,
        force,
        allow_downgrade,
        &mut stdout,
        &mut stderr,
    );
    if code == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(u8::try_from(code).unwrap_or(1))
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

fn set_once(flag: &mut bool) -> bool {
    if *flag {
        false
    } else {
        *flag = true;
        true
    }
}

/// Parse root flags. Primary actions are mutually exclusive. Modifier flags
/// may appear before or after their primary action.
fn dispatch(args: &[&str]) -> ExitCode {
    let mut token = false;
    let mut login_flag = false;
    let mut logout_flag = false;
    let mut password_flag = false;
    let mut mfa_register_flag = false;
    let mut install = false;
    let mut upgrade_flag = false;
    let mut force = false;
    let mut allow_downgrade = false;
    let mut fresh = false;
    let mut local_only = false;
    let mut set_default = false;
    let mut bin: Option<&str> = None;
    let mut target: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--token" => {
                if !set_once(&mut token) {
                    return usage_error();
                }
            }
            "--login" => {
                if !set_once(&mut login_flag) {
                    return usage_error();
                }
            }
            "--logout" => {
                if !set_once(&mut logout_flag) {
                    return usage_error();
                }
            }
            "--password" => {
                if !set_once(&mut password_flag) {
                    return usage_error();
                }
            }
            "--mfa-register" => {
                if !set_once(&mut mfa_register_flag) {
                    return usage_error();
                }
            }
            "--install" => {
                if !set_once(&mut install) {
                    return usage_error();
                }
            }
            "--upgrade" => {
                if !set_once(&mut upgrade_flag) {
                    return usage_error();
                }
            }
            "--force" => {
                if !set_once(&mut force) {
                    return usage_error();
                }
            }
            "--allow-downgrade" => {
                if !set_once(&mut allow_downgrade) {
                    return usage_error();
                }
            }
            "--fresh" => {
                if !set_once(&mut fresh) {
                    return usage_error();
                }
            }
            "--local-only" => {
                if !set_once(&mut local_only) {
                    return usage_error();
                }
            }
            "--set-default" => {
                if !set_once(&mut set_default) {
                    return usage_error();
                }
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
            "-h" | "--help" | "-V" | "--version" => return usage_error(),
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

    let primaries = [
        token,
        login_flag,
        logout_flag,
        password_flag,
        mfa_register_flag,
        install,
        upgrade_flag,
    ]
    .into_iter()
    .filter(|seen| *seen)
    .count();
    if primaries != 1 {
        return usage_error();
    }
    if fresh && !login_flag {
        return usage_error();
    }
    if local_only && !logout_flag {
        return usage_error();
    }
    if force && !upgrade_flag {
        return usage_error();
    }
    if allow_downgrade && !upgrade_flag {
        return usage_error();
    }
    if (bin.is_some() || set_default) && !install {
        return usage_error();
    }
    if target.is_some() && !install {
        return usage_error();
    }

    if token {
        return print_token();
    }
    if login_flag {
        return login(fresh);
    }
    if logout_flag {
        return logout(local_only);
    }
    if password_flag {
        return password();
    }
    if mfa_register_flag {
        return mfa_register();
    }
    if upgrade_flag {
        return upgrade(force, allow_downgrade);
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
    fi_auth::upgrade::cleanup_windows_old_exe();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        [] | ["-h" | "--help"] => print_help(),
        ["-V" | "--version"] => {
            println!("fi-auth {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        ["goose", ..] => {
            eprintln!("fi-auth: use 'fi-auth --install goose' instead");
            ExitCode::from(2)
        }
        ["grok", ..] => {
            eprintln!("fi-auth: use 'fi-auth --install grok' instead");
            ExitCode::from(2)
        }
        _ => dispatch(&args),
    }
}
