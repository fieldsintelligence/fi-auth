//! `fi-token [print]` prints a Fields Intelligence gateway access token.
//! `fi-token login` signs a person in. `fi-token logout` forgets it.
//! `fi-token password` opens the identity provider's password-change page.
//! `fi-token mfa register` opens the WebAuthn enrollment page.

use fi_token::cache::{self, CachePathError, PrintError, PREFLIGHT_CACHE_EXIT};
use fi_token::callback::Limits;
use fi_token::preflight::{SystemConnector, SystemResolver};
use fi_token::store::{self, KeyringStore};
use fi_token::{
    account, config, goose, grok_build, login, logout, now_unix, oidc, preflight, print,
    EXPIRY_MARGIN_SECS,
};
use std::io::Write;
use std::process::ExitCode;

const USAGE: &str = "usage: fi-token [print|login|logout|password|mfa|preflight|install|help]
  print      (default) print an access token to stdout, refreshing it if needed,
             or fail with no output
  login      sign in with the browser (OIDC + PKCE S256)
             --fresh  send prompt=login so the provider asks for credentials
                      even when a browser session is still live
  logout     revoke the refresh token at the issuer, end the browser session
             (this also signs the browser out of other FI web apps, including
             Fields Chat), then delete the cached tokens and the keychain
             refresh token. Exit 0 if the local delete succeeded, even when
             the issuer revoke did not complete
             --local-only  delete only the local cache and keychain entry
  password   open the identity provider's password-change page in the browser.
             fi-token never reads or stores the password. After the change,
             run fi-token login --fresh if the provider revoked the session
  mfa register
             open the identity provider's WebAuthn enrollment page in the
             browser. Insert and touch your YubiKey when prompted, then
             run fi-token login --fresh to verify 2FA
  preflight  [URL...]  check each host before use (default: the configured
             issuer). A mesh address is allowed only when TCP connects
  preflight --cache
             check that the token cache path is usable. No keychain and no
             network. Exit 5 when the path cannot be used
  install grok
             merge the Fields Intelligence models and auth provider into
             ~/.grok/config.toml without clobbering other settings.
             --bin PATH  absolute path of the fi-token binary to put in
                         [auth_provider.fields].command (default: this executable)
             --set-default  set [models].default to fields-core even when
                            another default is already configured
  install goose
             write the Goose custom provider file for Fields Intelligence.
             --bin PATH  absolute path of the fi-token binary to put in
                         auth.command (default: this executable)";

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

fn print() -> ExitCode {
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
            eprintln!("fi-token: {e}");
            ExitCode::FAILURE
        }
    }
}

fn login(fresh: bool) -> ExitCode {
    let cfg = match load_config() {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("fi-token: login failed: {e}");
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
            eprintln!("fi-token: login failed: {err}");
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
                "fi-token: login failed: cannot listen on {} ({e}); is another login running?",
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
            eprintln!("fi-token: password failed: {e}");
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
            eprintln!("fi-token: mfa register failed: {e}");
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
            eprintln!("fi-token: logout incomplete: {e}");
            return ExitCode::FAILURE;
        }
    };
    let opened = KeyringStore::new(&cfg.issuer, &cfg.client_id);
    let unopened;
    let store: &dyn fi_token::store::SecretStore = match &opened {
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

fn preflight_cache() -> ExitCode {
    match cache_path() {
        Ok(path) => match cache::check_cache_path(&path) {
            Ok(()) => ExitCode::SUCCESS,
            Err(line) => {
                eprintln!("{line}");
                ExitCode::from(PREFLIGHT_CACHE_EXIT)
            }
        },
        Err(err) => {
            eprintln!("{}", err.stderr_line());
            ExitCode::from(PREFLIGHT_CACHE_EXIT)
        }
    }
}

fn grok_build_install(bin_override: Option<&str>, set_default: bool) -> ExitCode {
    let current = match std::env::current_exe() {
        Ok(path) => path,
        Err(e) => {
            eprintln!("fi-token: cannot resolve this executable: {e}");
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
            if e.starts_with("fi-token:") {
                eprintln!("{e}");
            } else {
                eprintln!("fi-token: {e}");
            }
            ExitCode::FAILURE
        }
    }
}

fn goose_install(bin_override: Option<&str>) -> ExitCode {
    let current = match std::env::current_exe() {
        Ok(path) => path,
        Err(e) => {
            eprintln!("fi-token: cannot resolve this executable: {e}");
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
            if e.starts_with("fi-token:") {
                eprintln!("{e}");
            } else {
                eprintln!("fi-token: {e}");
            }
            ExitCode::FAILURE
        }
    }
}

fn preflight_cmd(urls: &[&str]) -> ExitCode {
    let configured;
    let list: Vec<&str> = if urls.is_empty() {
        match load_config() {
            Ok(cfg) => {
                configured = cfg.issuer;
                vec![configured.as_str()]
            }
            Err(e) => {
                eprintln!("fi-token: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        urls.to_vec()
    };
    match preflight::run(
        &list,
        &SystemResolver,
        &SystemConnector,
        &mut std::io::stderr(),
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(line) => {
            eprintln!("{line}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] | ["print"] => print(),
        ["login"] => login(false),
        ["login", "--fresh"] => login(true),
        ["logout"] => logout(false),
        ["logout", "--local-only"] => logout(true),
        ["password"] => password(),
        ["password", ..] => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
        ["mfa"] => {
            eprintln!("fi-token: mfa requires a subcommand: register");
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
        ["mfa", "register"] => mfa_register(),
        ["mfa", "register", ..] => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
        ["mfa", target, ..] => {
            eprintln!("fi-token: unknown mfa subcommand '{target}'; use register");
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
        ["preflight", "--cache"] => preflight_cache(),
        ["preflight", "--cache", ..] => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
        ["preflight", rest @ ..] => preflight_cmd(rest),
        ["install"] => {
            eprintln!("fi-token: install requires a harness: grok or goose");
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
        ["install", "grok", rest @ ..] => match grok_build::parse_install_args(rest) {
            Some(parsed) => grok_build_install(parsed.bin, parsed.set_default),
            None => {
                eprintln!("{USAGE}");
                ExitCode::from(2)
            }
        },
        ["install", "goose", rest @ ..] => match goose::parse_install_args(rest) {
            Some(parsed) => goose_install(parsed.bin),
            None => {
                eprintln!("{USAGE}");
                ExitCode::from(2)
            }
        },
        ["install", target, ..] => {
            eprintln!("fi-token: unknown install target '{target}'; use grok or goose");
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
        ["goose", ..] => {
            eprintln!("fi-token: use 'fi-token install goose' instead");
            ExitCode::from(2)
        }
        ["grok", ..] => {
            eprintln!("fi-token: use 'fi-token install grok' instead");
            ExitCode::from(2)
        }
        ["help" | "-h" | "--help"] => {
            eprintln!("{USAGE}");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
