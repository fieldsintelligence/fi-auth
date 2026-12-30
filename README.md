# fi-auth

`fi-auth` is a small, standalone sign-in helper. It gets a short-lived
access token from the identity provider (Authentik / Entra) and
prints that token for any program that needs one. It is not tied to any
harness. The model never sees the credentials.

- [Install](#install)
- [How it works](#how-it-works)
- [Where it fits](#where-it-fits)
- [Using it with harnesses](#using-it-with-harnesses)
- [Reference](#reference)

## Install

On macOS and Linux, install the latest release with:

```sh
curl -fsSL https://fieldsintelligence.com/install/fi-auth.sh | sh
```

That script detects the OS, CPU, and Linux userland bitness, downloads
the matching `fi-auth-<tag>-<target>.tar.gz` from
[GitHub Releases](https://github.com/fieldsintelligence/fi-auth/releases),
checks it against `SHA256SUMS.txt`, and installs `fi-auth` to
`$HOME/.local/bin`. On Linux it selects a static musl build:
`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, or
`armv7-unknown-linux-musleabihf`. 32-bit Raspberry Pi OS (`armhf`) is
supported, including when a 64-bit kernel reports `aarch64` from
`uname -m`. If that directory is not on `PATH`, the installer
appends an `export PATH=...` line to your shell profile: `$HOME/.zshrc`
for zsh, `$HOME/.bashrc` for bash, and `$HOME/.profile` otherwise. Open a
new terminal, or `source` that file, so the current shell can find
`fi-auth`. Pin a release or choose another directory with:

```sh
FI_AUTH_VERSION=v0.2.0 FI_AUTH_INSTALL_DIR="$HOME/bin" \
  sh -c "$(curl -fsSL https://fieldsintelligence.com/install/fi-auth.sh)"
```

Or export those variables before the `curl | sh` pipeline. To leave your
shell profile unchanged, set `FI_AUTH_NO_MODIFY_PATH=1`; the installer
then prints the `export PATH=...` line for you to add yourself.

On Windows, install the latest release with Windows PowerShell 5.1 or
PowerShell 7:

```powershell
irm https://fieldsintelligence.com/install/fi-auth.ps1 | iex
```

That script downloads `fi-auth-<tag>-x86_64-pc-windows-msvc.zip` from
GitHub Releases, checks it against `SHA256SUMS.txt`, and installs
`fi-auth.exe` to `%LOCALAPPDATA%\Programs\fi-auth\bin`
(`Join-Path $env:LOCALAPPDATA 'Programs\fi-auth\bin'`). If
`LOCALAPPDATA` is unset, the destination is `$HOME\.local\bin`. Pin a
release or choose another directory with:

```powershell
$env:FI_AUTH_VERSION = "v0.3.0"
$env:FI_AUTH_INSTALL_DIR = "$env:LOCALAPPDATA\Programs\fi-auth\bin"
irm https://fieldsintelligence.com/install/fi-auth.ps1 | iex
```

If you prefer to unpack a release yourself, download the archive for your
platform from GitHub Releases and check it against `SHA256SUMS.txt` from
the same release. Archives are named `fi-auth-<tag>-<target>` and hold
`fi-auth` (or `fi-auth.exe` on Windows), `LICENSE`, and `README.md` at
the archive root. Windows uses the `.zip`
`fi-auth-<tag>-x86_64-pc-windows-msvc.zip`. Checksums, `cargo binstall`,
and `cargo install` are under [Reference: Install](#install-1).

To update a copy that the official installer placed, run `fi-auth --upgrade`.
That command resolves the latest release tag, checks the GitHub
attestation for `SHA256SUMS.txt`, downloads the platform archive once,
downloads `install.sh` or `install.ps1` from the attested commit SHA, and reinstalls
into the directory of the running binary from those local files. If
this copy is already the latest release, it prints that it is up to date
and exits 0. If the latest release is older than this copy, it prints
`latest <x> is older than installed <y>; use --allow-downgrade to downgrade`
and exits non-zero without changing the binary. `--force` does not allow
that downgrade. `fi-auth --upgrade --force` reinstalls when the latest
release is the same version or newer. `fi-auth --upgrade --allow-downgrade`
installs a lower latest release. A binary installed with `cargo install`
is left alone; update that copy with `cargo install fi-auth --force`.

## How it works

Think of it as a hotel key card.

1. **Check in once.** Run `fi-auth --login`. Your browser opens to the sign-in
   page, and you sign in the usual way. `fi-auth` never sees your
   password.
2. **Get two cards.** The sign-in page gives back a short-lived pass, good
   for minutes, and a longer-lived renewal card. The renewal card goes into
   the OS's locked keychain.
3. **Show the pass at every door.** Each time the harness talks to the
   model, it asks `fi-auth --token` for a pass. If the current pass is still
   good, that pass is reused. If the pass has expired, `fi-auth` uses the
   renewal card to get a new one, without bothering you.
4. **No pass, no entry.** If the renewal card is gone or revoked,
   `fi-auth --token` prints nothing and exits non-zero, so the harness
   stops. There is no fallback.
5. **The model never holds a card.** Only `fi-auth` holds the cards, outside
   the chat. The sign-in provider can revoke the renewal card at any time,
   and access then ends.

```mermaid
sequenceDiagram
  participant You as User
  participant FT as fi-auth
  participant IDP as Sign-in provider (Authentik / Entra)
  participant H as Harness (goose, grok, ...)
  participant M as FI model
  You->>FT: login (once)
  FT->>IDP: open browser
  You->>IDP: sign in
  IDP-->>FT: short pass + renewal card
  FT->>FT: renewal card to keychain
  H->>FT: need a pass (fi-auth --token)
  FT-->>H: short pass (renew if expired)
  H->>M: chat + pass
  M-->>H: answer
```

In more technical terms: `fi-auth` is a public OIDC client (PKCE S256, no
client secret). `--login` opens the system browser to
`http://127.0.0.1:8765/start`, and the identity provider redirects to
`http://127.0.0.1:8765/callback`. The refresh token is stored only in the
OS keychain. The access token, its expiry, and the ID token (when the
issuer sends one) go to a mode `0600` cache file. `--token` writes a
still-valid cached access token to stdout, or
refreshes once from the keychain, or fails closed: nothing on stdout, and
a non-zero exit.

## Where it fits

`fi-auth` sits beside the harness, not inside it. It talks to the identity
provider to get tokens. The harness sends those tokens to the
Fields Intelligence model endpoint.

```mermaid
flowchart TB
  IDP@{ shape: cloud, label: "Sign-in provider (Authentik / Entra)" }
  MODEL@{ shape: cloud, label: "FI model (ai.fieldsintelligence.com/v1)" }

  IDP ~~~ LOCAL

  subgraph LOCAL["User computer"]
    direction LR
    FT[fi-auth]
    H["Harness (goose, grok, …)"]
    K[OS keychain]
  end

  FT -->|login / renew| IDP
  IDP -->|short pass + renewal card| FT
  FT --- K
  H -->|fi-auth --token| FT
  FT -->|short pass| H
  H -->|chat + pass| MODEL
  MODEL -->|answer| H
```

The default model endpoint is `https://ai.fieldsintelligence.com/v1`. The
default model name is `fields-core`. The default issuer is
`https://ai.fieldsintelligence.com/application/o/fi-auth/`, and the
default client id is `fi-auth`.

## Using it with harnesses

Any client can use `fi-auth` if it lets you set the base URL and pass a
bearer key. It works best when the client runs a key command on each
request, or when the pass expires, because the pass lasts only minutes.

### goose

goose already has that hook. The provider file
`integrations/goose/custom_fields_intelligence_gateway.json` names the Fields
Intelligence provider, points `base_url` at
`https://ai.fieldsintelligence.com/v1`, offers models `fields-core`,
`fields-aux`, then `fields-sec` with `"context_limit": 262144` on each,
and sets `auth.command` to `fi-auth --token`. goose refreshes the command
every `refresh_interval` of 60 seconds, with a 15 second timeout.

Install the `fi-auth` binary first (see [Install](#install)), then
write the provider file with:

```sh
cargo build --release --locked
./target/release/fi-auth --install goose
```

`--install goose` copies the provider file into goose's `custom_providers`
directory. It rewrites `auth.command` to the absolute path of the running
binary (`std::env::current_exe()`), or to `--bin PATH` when that flag is
set, because goose runs that command without a shell (no `~` or `$VAR`
expansion, and the macOS desktop app does not get your shell `PATH`). It
does not resolve or check the configured issuer or the provider
`base_url`. Honour `GOOSE_PATH_ROOT` and
`XDG_CONFIG_HOME` the same way goose does: the provider file lands under
`$GOOSE_PATH_ROOT/config` when that variable is an absolute path,
otherwise under `$XDG_CONFIG_HOME/goose`, `%APPDATA%\Block\goose\config` on Windows, or `~/.config/goose`.

After a successful write, `--install goose` removes an earlier
`custom_providers/custom_fields_gateway.json` only when that file is
clearly fi-auth's: it parses as JSON with `name` equal to
`custom_fields_gateway`, `auth.args` equal to `["--token"]`, and the
basename of `auth.command` equal to `fi-auth` or `fi-auth.exe`. Any other
file at that path is left in place and a note naming the path is printed
on stderr. `--install goose` does not write Goose `config.yaml` or a
`GOOSE_PROVIDER` / `active_provider` value.

After install:

1. Run `fi-auth --login`.
2. In goose, pick the "Fields Intelligence" provider and model
   `fields-core` (or `fields-aux` or `fields-sec`).

### grok (xAI grok-build CLI)

The [grok-build](https://github.com/xai-org/grok-build) CLI can run a token
command per custom model and read the pass from stdout. It runs that
command again when the pass expires or the server refuses it. That is the
same pattern goose uses, so no local proxy is necessary.

grok-build reads per-model auth providers from the trusted user file
`~/.grok/config.toml` (never from a project `.grok/config.toml`). That
file is shared with the rest of the user's grok-build settings, so
install merges into it.

Install the `fi-auth` binary first (see [Install](#install)), then
merge the Fields models with:

```sh
cargo build --release --locked
./target/release/fi-auth --install grok
```

`--install grok` writes `$HOME/.grok/config.toml` (or `%USERPROFILE%\.grok\config.toml` on Windows when `HOME` is unset). It upserts:

```toml
[auth_provider.fields]
command = "<absolute path to fi-auth>"
args = ["--token"]

[model.fields-core]
model = "fields-core"
base_url = "https://ai.fieldsintelligence.com/v1"
name = "Fields Core"
auth_provider = "fields"
context_window = 262144

[model.fields-aux]
model = "fields-aux"
base_url = "https://ai.fieldsintelligence.com/v1"
name = "Fields Aux"
auth_provider = "fields"
context_window = 262144

[model.fields-sec]
model = "fields-sec"
base_url = "https://ai.fieldsintelligence.com/v1"
name = "Fields Sec"
auth_provider = "fields"
context_window = 262144
```

`command` is the absolute path of the running binary
(`std::env::current_exe()`), or `--bin PATH` when that flag is set,
because grok-build runs the command without a shell when `args` is set
(no `~` or `$VAR` expansion). Existing comments, unrelated `[model.*]`
and `[auth_provider.*]` tables, and other sections are left in place. If
`[models].default` is absent, install sets `default = "fields-core"`. If
another default is already configured, install keeps it unless
`--set-default` is passed; the command then prints a note that mentions
`--set-default` or selecting `fields-core` in grok.

It does not resolve or check the configured issuer or
`https://ai.fieldsintelligence.com/v1`. Invalid existing TOML is left
unchanged.

See [Per-Model Auth Providers](https://github.com/xai-org/grok-build/blob/main/crates/codegen/xai-grok-shell/README.md#per-model-auth-providers)
in the grok-build README.

After install:

1. Run `fi-auth --login`.
2. Start `grok`. If another default model is still configured, pass
   `--set-default` on a later install or select `fields-core` in grok.

The grok CLI keeps its own local shell and file tools. That is fine for
personal or development use, but it is not the chat-only shape.

This configuration has not yet been tested end to end against
`ai.fieldsintelligence.com`.

### Any OpenAI-compatible client

If the client lets you set a base URL and an API key, but reads the key
only once at start-up, you can start it with a fresh pass:

```sh
OPENAI_API_KEY="$(fi-auth --token)"
```

Set that client's base URL to `https://ai.fieldsintelligence.com/v1`. Use
the client's own environment variable or flag name if it is not
`OPENAI_API_KEY`.

The pass lasts only minutes. When it expires, the client stops working
until you restart it with a new pass. The reliable fix is a key command
that the client runs on each request or on expiry, or a small local proxy
that adds a fresh token to each request.

This path has not yet been tested end to end against
`ai.fieldsintelligence.com`.

### curl

```sh
curl -sS https://ai.fieldsintelligence.com/v1/models \
  -H "Authorization: Bearer $(fi-auth --token)"
```

This one-liner has not yet been tested end to end against
`ai.fieldsintelligence.com`.

## Reference

### Commands

```
usage: fi-auth [--token|--login|--logout|--password|--mfa-register|--upgrade|--install grok|goose]
```

Running `fi-auth` with no arguments prints this help and exits 0.

| Command | What it does |
| --- | --- |
| `fi-auth --login` | Sign in with the browser (OIDC + PKCE S256). |
| `fi-auth --login --fresh` | Probe the browser session with `prompt=none`, then finish sign-in in the same tab. A logged-out session continues to a plain authorize request. A live session continues to authorize with `prompt=login`. |
| `fi-auth --token` | Print an access token to stdout, refreshing it if needed, or fail with no token on stdout. |
| `fi-auth --logout` | Revoke the refresh token at the issuer, open the browser to end the provider session, then delete the cached tokens and the keychain refresh token. This also signs the browser out of other FI web apps (Fields Chat). |
| `fi-auth --logout --local-only` | Delete only the local cache file and the keychain refresh token. Does not call the issuer and does not open a browser. |
| `fi-auth --password` | Probe the browser session with `prompt=none`, sign in if the browser is logged out, then open the identity provider's self-service password-change page. `fi-auth` never prompts for, reads, or stores the password, and it never exchanges the probe or login code. If the browser cannot be opened, the loopback start URL is printed on stderr. After the change, run `fi-auth --login --fresh` if the provider revoked the current session. |
| `fi-auth --mfa-register` | Probe the browser session with `prompt=none`, sign in if the browser is logged out, then open the identity provider's WebAuthn enrollment page so a YubiKey can be registered. `fi-auth` never talks to the key. Insert and touch the YubiKey when the browser prompts. If the browser cannot be opened, the loopback start URL is printed on stderr. After enrollment, run `fi-auth --login --fresh` to verify 2FA. |
| `fi-auth --upgrade` | Update this binary in place by running the official installer against the directory of the running executable. Resolves the latest GitHub Release tag the same way the installer does and compares it with the running version as SemVer. If this copy is already that version, prints `fi-auth <ver> is up to date` and exits 0. If the latest release is older, prints `latest <x> is older than installed <y>; use --allow-downgrade to downgrade` and exits non-zero without fetching or running the installer. `--force` does not allow that downgrade. An unparseable version or tag exits non-zero and leaves the binary untouched. Refuses a cargo install (`$CARGO_HOME/bin`, default `~/.cargo/bin`) with `installed by cargo; run: cargo install fi-auth --force`. Downloads the installer from `https://raw.githubusercontent.com/fieldsintelligence/fi-auth/<commit>/install.sh` or `install.ps1` for the commit SHA in the verified SLSA provenance of `SHA256SUMS.txt`. Verifies the GitHub artifact attestation for `SHA256SUMS.txt` through `https://api.github.com/repos/fieldsintelligence/fi-auth/attestations/sha256:<digest>`, then checks the platform archive against that attested checksum file. The archive is downloaded once. The installer receives the local archive as `FI_AUTH_ARCHIVE` and the local checksum file as `FI_AUTH_SUMS`, re-checks the checksum, and does not download the archive again. On Unix, downloads with curl to a temp file and runs it with `sh`. On Windows, downloads `install.ps1` and runs `powershell -NoProfile -ExecutionPolicy Bypass -File`. If the attestations API cannot be reached or answers with an error, the command fails and prints the tools-page installer command pinned to the resolved tag. After the installer returns, the new binary `--version` must match the resolved tag. After success, prints the old and new `--version` lines. Does not touch provider files or tokens. |
| `fi-auth --upgrade --force` | Reinstall with the official installer when the latest release is the same version or newer. Does not allow a downgrade. A cargo install is still refused. |
| `fi-auth --upgrade --allow-downgrade` | Install the latest release even when it is older than this copy. `--force` may be combined with it. A cargo install is still refused. |
| `fi-auth --install goose` | Write the Goose custom provider file for Fields Intelligence. Rewrites `auth.command` to this binary's absolute path and `auth.args` to `--token`. `--bin PATH` sets that path explicitly; `PATH` must be absolute. |
| `fi-auth --install grok` | Merge the Fields Intelligence models (`fields-core`, `fields-aux`, and `fields-sec`) and auth provider into `~/.grok/config.toml`. Writes the absolute `fi-auth` path into `[auth_provider.fields].command` and `args = ["--token"]`. `--bin PATH` sets that path explicitly; `PATH` must be absolute. `--set-default` sets `[models].default` to `fields-core` even when another default is already configured. |
| `fi-auth --help` | Print the usage text. `-h` and `--help` do the same. Running `fi-auth` with no arguments does the same. |
| `fi-auth --version` | Print `fi-auth` and the package version. `-V` does the same. |

`--login` opens the system browser to `http://127.0.0.1:8765/start` (`open`
on macOS, `xdg-open` on Linux, `cmd /c start` on Windows) and waits up to
5 minutes. That page redirects to the Fields sign-in page. For plain
`--login`, every visit before the browser returns, or before the wait ends,
redirects to the same authorize URL (same `state` and PKCE challenge).
`--login --fresh` uses a probe hop and then a final hop in the same tab.
The command prints the link only when it cannot open a browser. That
printed line is a fallback.

After sign-in completes, or after the 5 minute wait, `/start` responds
410 Gone with: "This sign-in link has expired. Run fi-auth --login again."
After the `fi-auth --login` process exits, a later visit to `/start` gets
"connection refused", not the 410 page.

The terminal never shows the state, the PKCE challenge or verifier, the
authorization code, or any token. `fi-auth --login --fresh` first sends
`prompt=none`. If the provider returns `login_required`, the callback
redirects in the same tab to a plain authorize request. If the probe
returns a code, that code is discarded and the callback redirects to
authorize with `prompt=login`. The final authorization code is exchanged
once. The default scope is `openid offline_access tenant_id`.
`tenant_id` is required so the gateway accepts the access token; the
identity provider sets the value.

`--login` includes `offline_access` only when a refresh token can be stored.
It probes the keychain with a fixed non-token value under a fixed account,
separate from the saved refresh token. If the keychain cannot be opened,
or the probe fails, the authorize request omits `offline_access` even when
the configured scope lists it. If a refresh token arrives and is not
stored, login writes no cache file and exits non-zero with exactly:

```
fi-auth: a refresh token may still be live at the issuer; it was not stored
```

That line contains no token.

`--logout` reads the refresh token from the keychain and the access token
and ID token from the cache. It POSTs the refresh token to the discovery
`revocation_endpoint` (RFC 7009, `token_type_hint=refresh_token`,
`client_id`, no client secret). When the cache holds an access token, it
POSTs that token too, with `token_type_hint=access_token`. It then opens
the discovery `end_session_endpoint` in the browser, the same way `--login`
opens its browser: `id_token_hint` when an ID token is cached, and
`client_id` always. That hint is only in the URL handed to the browser.
If the browser cannot be opened, logout prints the end-session URL with
`client_id` and no `id_token_hint`. No token is written to stdout or stderr.
The sign-out page ends the provider session, so the browser is also signed
out of other FI web apps (Fields Chat). The local cache file and the
keychain entry are deleted after those steps. If the revocation endpoint
is missing, the network fails, or the server returns a non-2xx status,
logout still deletes the local state, prints
`fi-auth: warning: issuer revoke did not complete: ...` on stderr, and
exits 0. `fi-auth --logout --local-only` skips the issuer and the browser. If this
host has no token store backend, that command still deletes the local cache
file, prints `fi-auth: warning: no token store backend is available on this host`,
and exits 0. If a store backend exists and `delete` fails, logout still
removes the cache file and exits 1 with `logout incomplete`.

`--password` never handles the password itself. It resolves a password-change
URL, runs the same host preflight as `--login`, then opens the system browser
to `http://127.0.0.1:8765/start` (`open` on macOS, `xdg-open` on Linux,
`cmd /c start` on Windows). That page redirects to an OIDC authorize request
with `prompt=none`. If the browser is already signed in, the callback
discards the authorization code and redirects to the password-change page.
If the provider returns `login_required`, the callback redirects to a plain
authorize request with no `prompt` and no `max_age`. After sign-in, that
login code is also discarded and the callback redirects to the
password-change page. An explicit `FIELDS_PASSWORD_CHANGE_URL` or
`password_change_url` in `config.json` is used when set. Otherwise, an
Authentik issuer of the form `<origin>/application/o/<slug>/` (trailing
slash optional) maps to
`<origin>/if/flow/default-password-change/`. Other identity providers need
the override. If the browser cannot be opened, `--password` prints the
loopback start URL on stderr. Stdout stays empty. After a successful
password change, some providers revoke active sessions and refresh tokens;
run `fi-auth --login --fresh` to sign in again and refresh the local tokens.

`--mfa-register` never talks to the YubiKey itself. WebAuthn enrollment is
bound to the identity provider's origin, so the command resolves an
enrollment URL, runs the same host preflight as `--login`, and uses the same
login-first `prompt=none` probe as `--password`. A live browser session
redirects to the enrollment page. A logged-out browser signs in first, then
redirects to the enrollment page. Authorization codes from the probe and
from that sign-in are discarded and never exchanged. An explicit
`FIELDS_MFA_REGISTER_URL` or `mfa_register_url` in `config.json` is used
when set. Otherwise, an Authentik issuer of the form
`<origin>/application/o/<slug>/` (trailing slash optional) maps to
`<origin>/if/flow/default-authenticator-webauthn-setup/`. Other identity
providers need the override. If the browser cannot be opened,
`--mfa-register` prints the loopback start URL on stderr. Stdout stays
empty. Insert and touch the YubiKey when the browser prompts, then run
`fi-auth --login --fresh` to verify 2FA.

If a cached access token is present, well formed, private, and still
valid for at least 60 seconds, `--token` writes it and does not open the
keychain or resolve the issuer. Otherwise it tries one refresh, with an
8 second budget, and holds an exclusive lock on `.token.lock` in the
cache directory so concurrent prints spend a rotating refresh token only
once. A refresh runs the same host check as `--login` before it talks to
the issuer. A cache file with group or world access, or a cache path
that is not a regular file, is refused without a refresh.

`--login`, a `--token` refresh, and `--logout` check that the issuer
host resolves to a public address, a `198.18.0.0/15` address, or a
reachable Fields mesh address. `198.18.0.0/15` is the RFC 2544
benchmarking range that fake-IP DNS proxies hand out; it is allowed with
no warning. Internal preflight treats a host as a mesh address when it
resolves to `100.64.0.0/10` or Tailscale's `fd7a:115c:a1e0::/48`. A mesh
address is allowed only when a TCP probe on the URL's port succeeds
within 3 seconds; the command then warns and continues. Loopback, RFC
1918, link-local, unique-local, unspecified, and other non-global
addresses fail the check. Customers always use the public address; the
mesh path works only on the Fields mesh. `--install goose` and
`--install grok` do not resolve or check a host. TLS certificate
verification against the configured issuer host remains the token
protection.

### Configuration

Optional JSON file, default path `~/.config/fi-auth/config.json`. The
file may be absent. Environment variables override the file, which
overrides the built-in defaults. Unknown fields are rejected. See
`config.example.json`.

```json
{
  "issuer": "https://ai.fieldsintelligence.com/application/o/fi-auth/",
  "client_id": "fi-auth",
  "scope": "openid offline_access tenant_id"
}
```

Optional `password_change_url` sets the self-service password-change page
used by `fi-auth --password`. When it is absent, an Authentik issuer derives
that page; other issuers need the field or `FIELDS_PASSWORD_CHANGE_URL`.

Optional `mfa_register_url` sets the WebAuthn enrollment page used by
`fi-auth --mfa-register`. When it is absent, an Authentik issuer derives
that page; other issuers need the field or `FIELDS_MFA_REGISTER_URL`.

The issuer and any configured `password_change_url` or `mfa_register_url`
must be an `https` URL, or `http` only for a loopback host (tests and local
mocks).

### Environment variables

| Variable | Role |
| --- | --- |
| `FI_AUTH_CONFIG` | Absolute path to the config file. A relative or empty value is ignored, and the XDG default path is used. |
| `FI_AUTH_CACHE` | When set (including to an empty string), must be an absolute path to the access-token cache file. A relative or empty value is an error for `--token`, `--login`, and `--logout`. There is no fallback to the XDG or home cache. |
| `FIELDS_OIDC_ISSUER` | Override the issuer URL. |
| `FIELDS_OIDC_CLIENT_ID` | Override the client id. |
| `FIELDS_OIDC_SCOPE` | Override the OIDC scope. |
| `FIELDS_PASSWORD_CHANGE_URL` | Override the password-change URL used by `fi-auth --password`. |
| `FIELDS_MFA_REGISTER_URL` | Override the WebAuthn enrollment URL used by `fi-auth --mfa-register`. |
| `XDG_CONFIG_HOME` | Config directory root when it is an absolute path. A relative value is ignored. |
| `XDG_CACHE_HOME` | Cache directory root when it is an absolute path. A relative value is ignored, as the XDG base directory spec says. |
| `GOOSE_PATH_ROOT` | Honoured by `fi-auth --install goose` the same way goose honours it. When absolute, the provider file is written under `$GOOSE_PATH_ROOT/config`. |


### Paths

| Item | Location |
| --- | --- |
| Config file | `$XDG_CONFIG_HOME/fi-auth/config.json` if `XDG_CONFIG_HOME` is absolute, else `%APPDATA%\fi-auth\config.json` on Windows (falling back to `%USERPROFILE%\.config\fi-auth\config.json`), else `$HOME/.config/fi-auth/config.json` |
| Access-token cache | `$XDG_CACHE_HOME/fi-auth/token.json` if `XDG_CACHE_HOME` is absolute, else `%LOCALAPPDATA%\fi-auth\token.json` on Windows (falling back to `%USERPROFILE%\.cache\fi-auth\token.json`), else `$HOME/.cache/fi-auth/token.json`. Mode `0600` on Unix. Holds the access token, expiry, and the ID token when the issuer sent one. |
| Keychain service | `com.fieldsintelligence.fi-auth` |
| Keychain account | `{client_id}@{issuer}` |
| Redirect / listen | `http://127.0.0.1:8765/callback`, listener `127.0.0.1:8765` only |
| HTTP User-Agent | `fi-auth/<version>` |
| Goose provider file | `$GOOSE_PATH_ROOT/config/custom_providers/custom_fields_intelligence_gateway.json` if `GOOSE_PATH_ROOT` is absolute, else `$XDG_CONFIG_HOME/goose/custom_providers/custom_fields_intelligence_gateway.json` if `XDG_CONFIG_HOME` is absolute, else `%APPDATA%\Block\goose\config\custom_providers\custom_fields_intelligence_gateway.json` on Windows, else `$HOME/.config/goose/custom_providers/custom_fields_intelligence_gateway.json`. Mode `0600` on Unix. |
| grok-build config | `$HOME/.grok/config.toml` (or `%USERPROFILE%\.grok\config.toml` on Windows when `HOME` is unset). Mode `0600` on Unix after `fi-auth --install grok`. Shared with the user's other grok-build settings. |

The cache check accepts an existing regular file and leaves its bytes and
mode alone. `--token` still refuses a group- or world-accessible file when
it reads one. A symlink at the cache file is not followed; `--login`
replaces it with a regular mode `0600` file. Existing ancestors may be
symlinks: they are resolved, and each directory on the resolved path must
be owned by root or the current user, with no group or world write, except
a root-owned sticky directory such as `/tmp` (mode `1777`), which may be
world-writable. The final cache directory, and any directory this check
creates, must not be a symlink. The final cache directory must be owned by
the current user and must not be group- or world-writable. A pre-existing
directory is not chmodded. Missing directories are created mode `0700`
under the resolved path. `--login` runs this check before discovery and
before the browser.

The refresh token never goes to a file, an environment variable, stdout,
stderr, or a log.

### Platform support

Linux, macOS, and Windows:

- **macOS:** Refresh tokens use the macOS Keychain.
- **Linux:** Refresh tokens use Secret Service (`org.freedesktop.secrets`)
  when that D-Bus service is available and has a default collection. On
  headless Linux and Raspberry Pi, where Secret Service is often missing
  or has no default collection, `fi-auth` falls back to the Linux
  kernel keyring (`keyutils`). Those kernel entries live in RAM and are
  cleared on reboot, so run `fi-auth --login` again after a restart. The
  Linux build vendors libdbus, so `libdbus-1-dev` is not required, and the
  kernel-keyring path uses Linux syscalls rather than a `libkeyutils` C
  library. Release binaries are static musl builds for x86_64, aarch64, and
  32-bit ARM (`armhf`), so they run on glibc and musl distros, including
  Raspberry Pi OS Bookworm and 32-bit Raspberry Pi OS on a 64-bit kernel.
  If neither Secret Service nor the kernel keyring is available,
  `fi-auth --logout --local-only` still removes the local token cache,
  prints a warning, and exits 0.
- **Windows:** Refresh tokens use Windows Credential Manager (with automatic
  chunking when a refresh token exceeds Windows's 2,560-byte credential blob
  limit). Cache and ancestor checks reject Windows reparse points (symlinks
  and directory junctions), file writes replace existing targets atomically,
  and `fi-auth --token` uses cross-platform OS file locking to serialize
  concurrent refreshes.

### Install

#### Prebuilt binaries

Each [GitHub Release](https://github.com/fieldsintelligence/fi-auth/releases)
has archives named `fi-auth-<tag>-<target>`, with `fi-auth` (or
`fi-auth.exe`), `LICENSE`, and `README.md` at the archive root:

| Platform | Target | Archive |
| --- | --- | --- |
| macOS, Apple silicon | `aarch64-apple-darwin` | `.tar.gz` |
| macOS, Intel | `x86_64-apple-darwin` | `.tar.gz` |
| Linux, x86_64 | `x86_64-unknown-linux-musl` | `.tar.gz` |
| Linux, arm64 | `aarch64-unknown-linux-musl` | `.tar.gz` |
| Linux, armv7 / armhf | `armv7-unknown-linux-musleabihf` | `.tar.gz` |
| Windows, x86_64 | `x86_64-pc-windows-msvc` | `.zip` |

Check the download against `SHA256SUMS.txt` from the same release before
unpacking it:

```sh
sha256sum --check --ignore-missing SHA256SUMS.txt   # Linux
shasum -a 256 --check SHA256SUMS.txt                # macOS
```

On Windows, compare `(Get-FileHash .\fi-auth-v0.2.0-x86_64-pc-windows-msvc.zip).Hash`
with the matching line in `SHA256SUMS.txt`.

#### cargo binstall

[`cargo binstall`](https://github.com/cargo-bins/cargo-binstall) installs the
prebuilt binary from GitHub Releases, without compiling:

```sh
cargo binstall fi-auth
```

#### cargo install

Build from the source published on crates.io (needs Rust):

```sh
cargo install fi-auth
```

### Release

`.github/workflows/release.yml` builds the platform archives and attaches
them to the GitHub Release. After that GitHub Release succeeds, the same
workflow publishes the crate to crates.io on a `v*` tag push, or on
`workflow_dispatch` with `publish_crate: true`. Manual dispatch leaves
`publish_crate` at `false`, so a backfill of GitHub Release assets does
not publish to crates.io unless that input is set.

Publishing needs the repository secret `CARGO_REGISTRY_TOKEN` (a crates.io
API token). The workflow fails if that secret is empty or unset.

### Build

```sh
cargo build --release --locked
```

### Testing

```sh
cargo test --locked
```

Pinned-network tests bind `198.18.128.7`, a fake-IP DNS address the
address guard treats as public. Assign it on loopback before those tests
can run:

```sh
# Linux
sudo ip addr add 198.18.128.7/32 dev lo
# macOS
sudo ifconfig lo0 alias 198.18.128.7
```

```powershell
# Windows
netsh interface ipv4 add address "Loopback Pseudo-Interface 1" 198.18.128.7 255.255.255.255
```

If that address is not bound and `CI` is unset or empty, those tests print
one skip line and pass. CI sets `CI`, so a missing address fails the job.
