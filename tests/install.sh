#!/bin/sh
# Tests for the POSIX installer at ./install.sh.
# Hermetic: no GitHub network. Uses uname/URL overrides and a local
# file:// download base, plus a loopback redirect for latest-tag parsing.

set -eu

ROOT=$(unset CDPATH && cd -- "$(dirname "$0")/.." && pwd)
INSTALL_SH="$ROOT/install.sh"
WORKDIR=$(mktemp -d)
SERVER_PID=''

cleanup() {
	if [ -n "$SERVER_PID" ]; then
		kill "$SERVER_PID" >/dev/null 2>&1 || true
		wait "$SERVER_PID" >/dev/null 2>&1 || true
	fi
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

fail() {
	printf 'FAIL: %s\n' "$1" >&2
	exit 1
}

pass() {
	printf 'ok: %s\n' "$1"
}

assert_eq() {
	got=$1
	want=$2
	msg=$3
	if [ "$got" != "$want" ]; then
		fail "$msg (got '$got', want '$want')"
	fi
}

assert_contains() {
	haystack=$1
	needle=$2
	msg=$3
	case $haystack in
	*"$needle"*) ;;
	*) fail "$msg (missing '$needle' in: $haystack)" ;;
	esac
}

assert_not_contains() {
	haystack=$1
	needle=$2
	msg=$3
	case $haystack in
	*"$needle"*) fail "$msg (unexpected '$needle' in: $haystack)" ;;
	esac
}

# Call an installer function in a child shell so `die` cannot abort this script
# and installer helpers cannot overwrite this script's trap or functions.
run_lib() {
	FI_AUTH_INSTALL_LIB=1 sh -c '
		# shellcheck disable=SC1090
		. "$1"
		shift
		"$@"
	' sh "$INSTALL_SH" "$@"
}

# ---------------------------------------------------------------- mapping

test_os_arch_mapping() {
	assert_eq "$(run_lib detect_target Darwin arm64)" 'aarch64-apple-darwin' 'Darwin arm64'
	assert_eq "$(run_lib detect_target Darwin aarch64)" 'aarch64-apple-darwin' 'Darwin aarch64'
	assert_eq "$(run_lib detect_target Darwin x86_64)" 'x86_64-apple-darwin' 'Darwin x86_64'
	assert_eq "$(run_lib detect_target Linux x86_64)" 'x86_64-unknown-linux-musl' 'Linux x86_64'
	assert_eq "$(run_lib detect_target Linux amd64)" 'x86_64-unknown-linux-musl' 'Linux amd64'
	assert_eq "$(FI_AUTH_LONG_BIT=64 run_lib detect_target Linux aarch64)" 'aarch64-unknown-linux-musl' 'Linux aarch64 64-bit userland'
	assert_eq "$(FI_AUTH_LONG_BIT=64 run_lib detect_target Linux arm64)" 'aarch64-unknown-linux-musl' 'Linux arm64 64-bit userland'
	assert_eq "$(FI_AUTH_LONG_BIT=32 run_lib detect_target Linux aarch64)" 'armv7-unknown-linux-musleabihf' 'Linux aarch64 32-bit userland'
	assert_eq "$(FI_AUTH_LONG_BIT=32 run_lib detect_target Linux arm64)" 'armv7-unknown-linux-musleabihf' 'Linux arm64 32-bit userland'
	assert_eq "$(run_lib detect_target Linux armv7l)" 'armv7-unknown-linux-musleabihf' 'Linux armv7l'
	assert_eq "$(run_lib detect_target Linux armv7)" 'armv7-unknown-linux-musleabihf' 'Linux armv7'
	assert_eq "$(run_lib detect_target Linux armhf)" 'armv7-unknown-linux-musleabihf' 'Linux armhf'
	pass 'OS/arch mapping for the supported Linux musl and macOS targets'
}

test_linux_userland_bitness() {
	assert_eq "$(FI_AUTH_LONG_BIT=32 run_lib host_long_bit)" '32' 'FI_AUTH_LONG_BIT seam'
	assert_eq "$(FI_AUTH_LONG_BIT=64 run_lib host_long_bit)" '64' 'FI_AUTH_LONG_BIT 64'
	if err=$(FI_AUTH_LONG_BIT='' run_lib host_long_bit 2>&1); then
		fail 'empty FI_AUTH_LONG_BIT should fail'
	fi
	assert_contains "$err" 'FI_AUTH_LONG_BIT is empty' 'empty LONG_BIT message'
	if err=$(FI_AUTH_LONG_BIT=16 run_lib detect_target Linux aarch64 2>&1); then
		fail 'unsupported LONG_BIT should fail'
	fi
	assert_contains "$err" 'unsupported userland bitness' 'unsupported LONG_BIT message'
	pass 'Linux userland bitness detection and 32-bit aarch64 mapping'
}

test_unsupported_os_arch() {
	if err=$(run_lib detect_target FreeBSD x86_64 2>&1); then
		fail 'unsupported OS should fail'
	fi
	assert_contains "$err" 'unsupported operating system' 'unsupported OS message'
	if err=$(run_lib detect_target Linux i686 2>&1); then
		fail 'unsupported Linux arch should fail'
	fi
	assert_contains "$err" 'unsupported architecture' 'unsupported Linux arch message'
	if err=$(run_lib detect_target Darwin ppc 2>&1); then
		fail 'unsupported Darwin arch should fail'
	fi
	assert_contains "$err" 'unsupported architecture' 'unsupported Darwin arch message'
	if err=$(run_lib detect_target Windows_NT x86_64 2>&1); then
		fail 'Windows should fail'
	fi
	assert_contains "$err" 'unsupported operating system' 'Windows message'

	if err=$(
		HOME="$WORKDIR/home-unsupported" \
			PATH="/usr/bin:/bin" \
			FI_AUTH_OS=FreeBSD \
			FI_AUTH_ARCH=x86_64 \
			FI_AUTH_VERSION=v0.2.0 \
			sh "$INSTALL_SH" 2>&1
	); then
		fail 'installer should exit non-zero on unsupported OS'
	fi
	assert_contains "$err" 'unsupported operating system' 'installer unsupported OS message'
	pass 'unsupported OS/arch fails closed'
}

# ---------------------------------------------------------------- version

test_parse_release_tag() {
	assert_eq "$(run_lib parse_tag_from_url 'https://github.com/fieldsintelligence/fi-auth/releases/tag/v0.2.0')" \
		'v0.2.0' 'plain tag URL'
	assert_eq "$(run_lib parse_tag_from_url 'https://github.com/fieldsintelligence/fi-auth/releases/tag/v0.2.0/')" \
		'v0.2.0' 'trailing slash'
	assert_eq "$(run_lib parse_tag_from_url 'https://github.com/fieldsintelligence/fi-auth/releases/tag/v1.2.3-rc.1')" \
		'v1.2.3-rc.1' 'pre-release tag'
	if err=$(run_lib parse_tag_from_url 'https://github.com/fieldsintelligence/fi-auth/releases/latest' 2>&1); then
		fail 'URL without /tag/ should fail'
	fi
	assert_contains "$err" 'could not parse a release tag' 'missing tag suffix'
	if err=$(run_lib parse_tag_from_url 'https://github.com/fieldsintelligence/fi-auth/releases/tag/latest' 2>&1); then
		fail 'invalid tag in URL should fail'
	fi
	assert_contains "$err" 'valid tag' 'invalid tag in URL'
	pass 'version resolution parses the /tag/<tag> redirect suffix'
}

test_version_pinning_and_invalid() {
	tag=$(FI_AUTH_VERSION=v0.2.0 run_lib resolve_version)
	assert_eq "$tag" 'v0.2.0' 'pinned version'
	tag=$(FI_AUTH_VERSION=v1.2.3-rc.1 run_lib resolve_version)
	assert_eq "$tag" 'v1.2.3-rc.1' 'pinned pre-release'
	if err=$(FI_AUTH_VERSION='' run_lib resolve_version 2>&1); then
		fail 'empty FI_AUTH_VERSION should fail'
	fi
	assert_contains "$err" 'FI_AUTH_VERSION must be a release tag' 'empty pin'
	if err=$(FI_AUTH_VERSION=0.2.0 run_lib resolve_version 2>&1); then
		fail 'tag without v should fail'
	fi
	assert_contains "$err" 'FI_AUTH_VERSION must be a release tag' 'missing v prefix'
	if err=$(FI_AUTH_VERSION=latest run_lib resolve_version 2>&1); then
		fail 'non-tag pin should fail'
	fi
	assert_contains "$err" 'FI_AUTH_VERSION must be a release tag' 'latest is not a tag'
	if err=$(FI_AUTH_VERSION='v0.2.0;id' run_lib resolve_version 2>&1); then
		fail 'tag with junk should fail'
	fi
	pass 'FI_AUTH_VERSION pinning and invalid/empty failure'
}

# ---------------------------------------------------------------- fixtures

TARGET_LINUX_X86='x86_64-unknown-linux-musl'
PIN_TAG='v0.2.0'
ARCHIVE_NAME="fi-auth-${PIN_TAG}-${TARGET_LINUX_X86}.tar.gz"

make_stub_archive() {
	dest_dir=$1
	tag=$2
	target=$3
	marker=$4
	stage="$WORKDIR/stage-$tag-$target"
	rm -rf "$stage"
	mkdir -p "$stage"
	cat >"$stage/fi-auth" <<EOF
#!/bin/sh
printf 'fi-auth-stub %s %s\\n' '$marker' "\$*"
EOF
	chmod 0755 "$stage/fi-auth"
	printf 'license\n' >"$stage/LICENSE"
	printf 'readme\n' >"$stage/README.md"
	mkdir -p "$dest_dir"
	archive="fi-auth-${tag}-${target}.tar.gz"
	tar -C "$stage" -czf "$dest_dir/$archive" fi-auth LICENSE README.md
}

write_sums() {
	dir=$1
	(
		cd "$dir"
		sha256sum fi-auth-*.tar.gz >SHA256SUMS.txt
	)
}

setup_release_tree() {
	release_root="$WORKDIR/releases/download/$PIN_TAG"
	mkdir -p "$release_root"
	make_stub_archive "$release_root" "$PIN_TAG" aarch64-apple-darwin 'darwin-arm'
	make_stub_archive "$release_root" "$PIN_TAG" x86_64-apple-darwin 'darwin-x86'
	make_stub_archive "$release_root" "$PIN_TAG" x86_64-unknown-linux-musl 'linux-x86'
	make_stub_archive "$release_root" "$PIN_TAG" aarch64-unknown-linux-musl 'linux-arm'
	make_stub_archive "$release_root" "$PIN_TAG" armv7-unknown-linux-musleabihf 'linux-armv7'
	write_sums "$release_root"
	DOWNLOAD_BASE="file://$WORKDIR/releases/download"
}

file_mode() {
	# Portable octal mode: prefer stat -c (GNU), then stat -f (BSD).
	if stat -c '%a' "$1" >/dev/null 2>&1; then
		stat -c '%a' "$1"
	else
		stat -f '%OLp' "$1"
	fi
}

# ---------------------------------------------------------------- checksums

test_checksum_pass_and_fail_closed() {
	sums="$WORKDIR/sums-ok"
	mkdir -p "$sums"
	printf 'payload\n' >"$sums/$ARCHIVE_NAME"
	hash=$(sha256sum "$sums/$ARCHIVE_NAME")
	hash=${hash%% *}
	printf '%s  %s\n' "$hash" "$ARCHIVE_NAME" >"$sums/SHA256SUMS.txt"
	run_lib verify_checksum "$sums/$ARCHIVE_NAME" "$sums/SHA256SUMS.txt" "$ARCHIVE_NAME"
	pass 'checksum verification accepts a matching SHA256SUMS.txt entry'

	printf '%s  %s\n' '0000000000000000000000000000000000000000000000000000000000000000' "$ARCHIVE_NAME" \
		>"$sums/SHA256SUMS.txt"
	if err=$(run_lib verify_checksum "$sums/$ARCHIVE_NAME" "$sums/SHA256SUMS.txt" "$ARCHIVE_NAME" 2>&1); then
		fail 'checksum mismatch should fail'
	fi
	assert_contains "$err" 'checksum mismatch' 'mismatch message'

	printf '%s  %s\n' "$hash" 'some-other-file.tar.gz' >"$sums/SHA256SUMS.txt"
	if err=$(run_lib verify_checksum "$sums/$ARCHIVE_NAME" "$sums/SHA256SUMS.txt" "$ARCHIVE_NAME" 2>&1); then
		fail 'missing checksum entry should fail'
	fi
	assert_contains "$err" 'no SHA-256 entry' 'missing entry message'
	pass 'checksum verification fails closed on mismatch and missing entry'
}

test_missing_hash_tool() {
	bindir="$WORKDIR/nohash-bin"
	mkdir -p "$bindir"
	# Link every needed tool except sha256sum and shasum.
	for cmd in sh curl tar mktemp mkdir chmod mv rm cp grep tr uname cat dash; do
		path=$(command -v "$cmd" 2>/dev/null || true)
		if [ -n "$path" ]; then
			ln -sf "$path" "$bindir/$cmd"
		fi
	done
	setup_release_tree
	install_dir="$WORKDIR/nohash-install"
	if err=$(
		PATH="$bindir" \
			HOME="$WORKDIR/home-nohash" \
			FI_AUTH_VERSION="$PIN_TAG" \
			FI_AUTH_OS=Linux \
			FI_AUTH_ARCH=x86_64 \
			FI_AUTH_DOWNLOAD_BASE="$DOWNLOAD_BASE" \
			FI_AUTH_INSTALL_DIR="$install_dir" \
			sh "$INSTALL_SH" 2>&1
	); then
		fail 'missing hash tool should fail'
	fi
	assert_contains "$err" 'need sha256sum or shasum' 'missing hash tool message'
	if [ -e "$install_dir/fi-auth" ]; then
		fail 'missing hash tool must not install a binary'
	fi
	pass 'checksum verification fails closed when no hash tool is available'
}

# ---------------------------------------------------------------- install

test_upgrade_local_archive_skips_download() {
	setup_release_tree
	home="$WORKDIR/home-local-upgrade"
	mkdir -p "$home"
	install_dir="$WORKDIR/prefix-local-upgrade/bin"
	tag_dir="$WORKDIR/releases/download/$PIN_TAG"
	archive="$tag_dir/fi-auth-${PIN_TAG}-x86_64-unknown-linux-musl.tar.gz"
	# A download base that cannot be fetched proves the installer used the local files.
	HOME="$home" \
		PATH="/usr/bin:/bin" \
		SHELL="/bin/zsh" \
		FI_AUTH_VERSION="$PIN_TAG" \
		FI_AUTH_OS=Linux \
		FI_AUTH_ARCH=x86_64 \
		FI_AUTH_DOWNLOAD_BASE="file://$WORKDIR/missing-download-base" \
		FI_AUTH_INSTALL_DIR="$install_dir" \
		FI_AUTH_ARCHIVE="$archive" \
		FI_AUTH_SUMS="$tag_dir/SHA256SUMS.txt" \
		sh "$INSTALL_SH" >"$WORKDIR/local-upgrade.out"
	got=$("$install_dir/fi-auth")
	assert_contains "$got" 'linux-x86' 'local archive install used FI_AUTH_ARCHIVE'
	pass 'FI_AUTH_ARCHIVE installs without a second archive download'

	printf 'tampered\n' >>"$archive"
	bad_dir="$WORKDIR/prefix-local-mismatch/bin"
	if err=$(
		HOME="$home" \
			PATH="/usr/bin:/bin" \
			FI_AUTH_VERSION="$PIN_TAG" \
			FI_AUTH_OS=Linux \
			FI_AUTH_ARCH=x86_64 \
			FI_AUTH_DOWNLOAD_BASE="file://$WORKDIR/missing-download-base" \
			FI_AUTH_INSTALL_DIR="$bad_dir" \
			FI_AUTH_ARCHIVE="$archive" \
			FI_AUTH_SUMS="$tag_dir/SHA256SUMS.txt" \
			sh "$INSTALL_SH" 2>&1
	); then
		fail 'checksum mismatch on the local archive should fail closed'
	fi
	assert_contains "$err" 'checksum mismatch' 'local archive mismatch message'
	[ ! -e "$bad_dir/fi-auth" ] || fail 'mismatched local archive must not install'
	pass 'FI_AUTH_ARCHIVE checksum mismatch fails closed'
}

test_existing_install_dir_keeps_its_mode() {
	setup_release_tree
	home="$WORKDIR/home-mode"
	mkdir -p "$home"
	install_dir="$WORKDIR/prefix-mode/bin"
	mkdir -p "$install_dir"
	chmod 0700 "$install_dir"
	HOME="$home" \
		PATH="/usr/bin:/bin" \
		SHELL="/bin/zsh" \
		FI_AUTH_VERSION="$PIN_TAG" \
		FI_AUTH_OS=Linux \
		FI_AUTH_ARCH=x86_64 \
		FI_AUTH_DOWNLOAD_BASE="$DOWNLOAD_BASE" \
		FI_AUTH_INSTALL_DIR="$install_dir" \
		sh "$INSTALL_SH" >/dev/null
	dir_mode=$(file_mode "$install_dir")
	assert_eq "$dir_mode" '700' 'existing install directory keeps its mode'
	pass 'existing install directory mode is preserved'
}

test_local_archive_install() {
	setup_release_tree
	home="$WORKDIR/home-install"
	mkdir -p "$home"
	install_dir="$WORKDIR/prefix/bin"
	out=$(
		HOME="$home" \
			PATH="/usr/bin:/bin" \
			SHELL="/bin/zsh" \
			FI_AUTH_VERSION="$PIN_TAG" \
			FI_AUTH_OS=Linux \
			FI_AUTH_ARCH=x86_64 \
			FI_AUTH_DOWNLOAD_BASE="$DOWNLOAD_BASE" \
			FI_AUTH_INSTALL_DIR="$install_dir" \
			sh "$INSTALL_SH"
	)
	bin="$install_dir/fi-auth"
	[ -f "$bin" ] || fail 'installed binary is missing'
	mode=$(file_mode "$bin")
	assert_eq "$mode" '755' 'installed binary mode 0755'
	dir_mode=$(file_mode "$install_dir")
	assert_eq "$dir_mode" '755' 'install directory mode 0755'
	got=$("$bin" --version)
	assert_contains "$got" 'linux-x86' 'installed stub runs and came from the linux x86_64 archive'
	assert_contains "$out" "Installed fi-auth $PIN_TAG" 'prints installed version'
	assert_contains "$out" 'fi-auth --login' 'next step login'
	assert_contains "$out" 'fi-auth --install grok' 'next step grok'
	assert_contains "$out" 'fi-auth --install goose' 'next step goose'
	assert_next_steps_lead "$out" '  source ~/.zshrc' 'fresh install with PATH miss'
	assert_contains "$out" 'is not on PATH' 'PATH guidance when install dir is absent from PATH'
	assert_contains "$out" "$home/.zshrc" 'zsh rc file guidance'
	assert_contains "$out" "source $home/.zshrc" 'tells the user how to reload the rc file'
	[ -f "$home/.zshrc" ] || fail 'installer should create ~/.zshrc when it is missing'
	grep -Fqx "export PATH=\"$install_dir:\$PATH\"" "$home/.zshrc" ||
		fail 'installer should append the PATH export to ~/.zshrc'

	# Atomic replace: a second install overwrites the binary and leaves no temp file.
	make_stub_archive "$WORKDIR/releases/download/$PIN_TAG" "$PIN_TAG" x86_64-unknown-linux-musl 'linux-x86-replaced'
	write_sums "$WORKDIR/releases/download/$PIN_TAG"
	HOME="$home" \
		PATH="$install_dir:/usr/bin:/bin" \
		SHELL="/bin/bash" \
		FI_AUTH_VERSION="$PIN_TAG" \
		FI_AUTH_OS=Linux \
		FI_AUTH_ARCH=amd64 \
		FI_AUTH_DOWNLOAD_BASE="$DOWNLOAD_BASE" \
		FI_AUTH_INSTALL_DIR="$install_dir" \
		sh "$INSTALL_SH" >"$WORKDIR/reinstall.out"
	got=$("$bin")
	assert_contains "$got" 'linux-x86-replaced' 'atomic replace installs the new binary'
	mode=$(file_mode "$bin")
	assert_eq "$mode" '755' 'replaced binary stays mode 0755'
	leftover=$(find "$install_dir" -name '.fi-auth.*' -print)
	assert_eq "$leftover" '' 'no leftover install temp file'
	reout=$(cat "$WORKDIR/reinstall.out")
	assert_not_contains "$reout" 'is not on PATH' 'no PATH guidance when install dir is already on PATH'
	assert_eq "$(next_step_line "$reout" 1)" '  fi-auth --login' 'reinstall on PATH starts Next steps with login'
	assert_not_contains "$(next_step_line "$reout" 1)" 'source ' 'reinstall on PATH does not lead Next steps with source'
	pass 'local archive install, 0755 mode, atomic replace, execution, and PATH guidance'
}

run_install() {
	home=$1
	install_dir=$2
	shell_path=$3
	path_value=$4
	shift 4
	# env(1) applies extra NAME=value operands after expansion. A bare
	# "$@" assignment prefix would be treated as the command name.
	env \
		HOME="$home" \
		PATH="$path_value" \
		SHELL="$shell_path" \
		FI_AUTH_VERSION="$PIN_TAG" \
		FI_AUTH_OS=Linux \
		FI_AUTH_ARCH=x86_64 \
		FI_AUTH_DOWNLOAD_BASE="$DOWNLOAD_BASE" \
		FI_AUTH_INSTALL_DIR="$install_dir" \
		"$@" \
		sh "$INSTALL_SH"
}

count_export_lines() {
	rc_file=$1
	export_line=$2
	if [ ! -f "$rc_file" ]; then
		printf '0\n'
		return 0
	fi
	grep -Fxc "$export_line" "$rc_file" || true
}

next_step_line() {
	out=$1
	n=$2
	printf '%s\n' "$out" | awk -v n="$n" '
		$0 == "Next steps:" { grab = 1; i = 0; next }
		grab {
			i++
			if (i == n) {
				print
				exit
			}
		}
	'
}

assert_next_steps_lead() {
	out=$1
	want_first=$2
	msg=$3
	assert_eq "$(next_step_line "$out" 1)" "$want_first" "$msg first Next steps line"
	assert_eq "$(next_step_line "$out" 2)" '  fi-auth --login' "$msg login follows the PATH step"
	assert_eq "$(next_step_line "$out" 3)" '  fi-auth --install grok' "$msg grok follows login"
	assert_eq "$(next_step_line "$out" 4)" '  fi-auth --install goose' "$msg goose follows grok"
}

test_path_auto_appends_shell_rc_files() {
	setup_release_tree
	export_for() {
		printf 'export PATH="%s:%s"\n' "$1" "\$PATH"
	}

	# zsh, missing ~/.zshrc
	home="$WORKDIR/home-path-zsh"
	mkdir -p "$home"
	install_dir="$WORKDIR/path-zsh-bin"
	out=$(run_install "$home" "$install_dir" /bin/zsh "/usr/bin:/bin")
	export_line=$(export_for "$install_dir")
	[ -f "$home/.zshrc" ] || fail 'zsh install should create ~/.zshrc'
	[ ! -e "$home/.bashrc" ] || fail 'zsh install must not create ~/.bashrc'
	[ ! -e "$home/.profile" ] || fail 'zsh install must not create ~/.profile'
	assert_eq "$(count_export_lines "$home/.zshrc" "$export_line")" '1' 'zsh rc contains one PATH export'
	assert_contains "$out" 'is not on PATH' 'zsh install reports PATH miss'
	assert_contains "$out" "$home/.zshrc" 'zsh install names ~/.zshrc'
	assert_contains "$out" "source $home/.zshrc" 'zsh install tells the user to source ~/.zshrc'
	assert_contains "$out" 'open a new terminal' 'zsh install mentions a new terminal'
	assert_next_steps_lead "$out" '  source ~/.zshrc' 'zsh PATH miss'

	# bash, missing ~/.bashrc
	home="$WORKDIR/home-path-bash"
	mkdir -p "$home"
	install_dir="$WORKDIR/path-bash-bin"
	out=$(run_install "$home" "$install_dir" /bin/bash "/usr/bin:/bin")
	export_line=$(export_for "$install_dir")
	[ -f "$home/.bashrc" ] || fail 'bash install should create ~/.bashrc'
	[ ! -e "$home/.zshrc" ] || fail 'bash install must not create ~/.zshrc'
	[ ! -e "$home/.profile" ] || fail 'bash install must not create ~/.profile'
	assert_eq "$(count_export_lines "$home/.bashrc" "$export_line")" '1' 'bash rc contains one PATH export'
	assert_contains "$out" "$home/.bashrc" 'bash install names ~/.bashrc'
	assert_contains "$out" "source $home/.bashrc" 'bash install tells the user to source ~/.bashrc'
	assert_next_steps_lead "$out" '  source ~/.bashrc' 'bash PATH miss'

	# other shells, missing ~/.profile
	home="$WORKDIR/home-path-profile"
	mkdir -p "$home"
	install_dir="$WORKDIR/path-profile-bin"
	out=$(run_install "$home" "$install_dir" /bin/sh "/usr/bin:/bin")
	export_line=$(export_for "$install_dir")
	[ -f "$home/.profile" ] || fail 'sh install should create ~/.profile'
	[ ! -e "$home/.zshrc" ] || fail 'sh install must not create ~/.zshrc'
	[ ! -e "$home/.bashrc" ] || fail 'sh install must not create ~/.bashrc'
	assert_eq "$(count_export_lines "$home/.profile" "$export_line")" '1' 'profile contains one PATH export'
	assert_contains "$out" "$home/.profile" 'sh install names ~/.profile'
	assert_contains "$out" "source $home/.profile" 'sh install tells the user to source ~/.profile'
	assert_next_steps_lead "$out" '  source ~/.profile' 'sh PATH miss'

	# default install dir uses the $HOME/.local/bin form
	home="$WORKDIR/home-path-default"
	mkdir -p "$home"
	out=$(
		HOME="$home" \
			PATH="/usr/bin:/bin" \
			SHELL="/bin/zsh" \
			FI_AUTH_VERSION="$PIN_TAG" \
			FI_AUTH_OS=Linux \
			FI_AUTH_ARCH=x86_64 \
			FI_AUTH_DOWNLOAD_BASE="$DOWNLOAD_BASE" \
			sh "$INSTALL_SH"
	)
	# The installer writes a literal $HOME and $PATH, so keep the single quotes.
	# shellcheck disable=SC2016
	default_line='export PATH="$HOME/.local/bin:$PATH"'
	[ -x "$home/.local/bin/fi-auth" ] || fail 'default install should place the binary in ~/.local/bin'
	# shellcheck disable=SC2016
	assert_eq "$(count_export_lines "$home/.zshrc" "$default_line")" '1' 'default install writes the $HOME/.local/bin export'
	assert_contains "$out" "$home/.local/bin" 'default install reports the default directory'
	pass 'PATH is appended to ~/.zshrc, ~/.bashrc, and ~/.profile when the rc file is missing'
}

test_path_preserves_rc_without_trailing_newline() {
	setup_release_tree
	home="$WORKDIR/home-path-nonewline"
	mkdir -p "$home"
	install_dir="$WORKDIR/path-nonewline-bin"
	printf 'alias ll="ls -l"' >"$home/.zshrc"
	run_install "$home" "$install_dir" /bin/zsh "/usr/bin:/bin" >/dev/null
	export_line=$(printf 'export PATH="%s:%s"\n' "$install_dir" "\$PATH")
	got=$(cat "$home/.zshrc")
	want=$(printf 'alias ll="ls -l"\n%s' "$export_line")
	assert_eq "$got" "$want" 'existing rc content is kept and a separating newline is inserted'
	# The file must end with a newline after the export line.
	last=$(tail -c 1 "$home/.zshrc")
	assert_eq "$last" '' 'updated rc file ends with a newline'
	pass 'PATH append preserves an rc file that has no trailing newline'
}

test_path_append_is_idempotent() {
	setup_release_tree
	home="$WORKDIR/home-path-idempotent"
	mkdir -p "$home"
	install_dir="$WORKDIR/path-idempotent-bin"
	printf '# existing bashrc\n' >"$home/.bashrc"
	run_install "$home" "$install_dir" /bin/bash "/usr/bin:/bin" >/dev/null
	first=$(cat "$home/.bashrc")
	out=$(run_install "$home" "$install_dir" /bin/bash "/usr/bin:/bin")
	second=$(cat "$home/.bashrc")
	export_line=$(printf 'export PATH="%s:%s"\n' "$install_dir" "\$PATH")
	assert_eq "$second" "$first" 'second install leaves the rc file unchanged'
	assert_eq "$(count_export_lines "$home/.bashrc" "$export_line")" '1' 'PATH export is not duplicated'
	assert_contains "$out" 'already contains' 'second install reports that the export is already present'
	assert_contains "$out" "$home/.bashrc" 'second install names the rc file'
	assert_contains "$out" "source $home/.bashrc" 'second install tells the user to source the rc file'
	assert_contains "$out" "$export_line" 'second install prints the export line for the current shell'
	assert_next_steps_lead "$out" '  source ~/.bashrc' 'idempotent install with PATH miss'
	pass 'running the installer twice does not duplicate the PATH export'
}

test_path_no_modify_opt_out() {
	setup_release_tree

	# Existing rc file is left untouched.
	home="$WORKDIR/home-path-optout-existing"
	mkdir -p "$home"
	install_dir="$WORKDIR/path-optout-existing-bin"
	printf '# keep me\n' >"$home/.zshrc"
	before=$(cat "$home/.zshrc")
	out=$(run_install "$home" "$install_dir" /bin/zsh "/usr/bin:/bin" FI_AUTH_NO_MODIFY_PATH=1)
	after=$(cat "$home/.zshrc")
	assert_eq "$after" "$before" 'opt-out leaves an existing rc file untouched'
	assert_contains "$out" 'is not on PATH' 'opt-out still reports the PATH miss'
	assert_contains "$out" "export PATH=\"$install_dir:\$PATH\"" 'opt-out prints the manual export line'
	assert_contains "$out" "append that line to $home/.zshrc" 'opt-out prints persist instructions'
	assert_not_contains "$out" 'Added ' 'opt-out does not claim to have updated the rc file'
	assert_next_steps_lead "$out" "  export PATH=\"$install_dir:\$PATH\"" 'opt-out PATH miss'

	# Missing rc file is not created.
	home="$WORKDIR/home-path-optout-missing"
	mkdir -p "$home"
	install_dir="$WORKDIR/path-optout-missing-bin"
	out=$(run_install "$home" "$install_dir" /bin/bash "/usr/bin:/bin" FI_AUTH_NO_MODIFY_PATH=1)
	[ ! -e "$home/.bashrc" ] || fail 'opt-out must not create ~/.bashrc'
	[ ! -e "$home/.zshrc" ] || fail 'opt-out must not create ~/.zshrc'
	[ ! -e "$home/.profile" ] || fail 'opt-out must not create ~/.profile'
	assert_contains "$out" "export PATH=\"$install_dir:\$PATH\"" 'opt-out prints the manual export when the rc file is missing'
	assert_contains "$out" "$home/.bashrc" 'opt-out names the bash rc file'
	pass 'FI_AUTH_NO_MODIFY_PATH=1 leaves the rc file untouched and prints manual instructions'
}

test_path_already_on_path_does_not_modify_rc() {
	setup_release_tree
	home="$WORKDIR/home-path-present"
	mkdir -p "$home"
	install_dir="$WORKDIR/path-present-bin"
	mkdir -p "$install_dir"
	printf '# untouched\n' >"$home/.zshrc"
	before=$(cat "$home/.zshrc")
	out=$(run_install "$home" "$install_dir" /bin/zsh "$install_dir:/usr/bin:/bin")
	after=$(cat "$home/.zshrc")
	assert_eq "$after" "$before" 'rc file is unchanged when install dir is already on PATH'
	assert_not_contains "$out" 'is not on PATH' 'no PATH guidance when install dir is already on PATH'
	assert_eq "$(next_step_line "$out" 1)" '  fi-auth --login' 'PATH already set starts Next steps with login'
	assert_not_contains "$out" 'source ~/.zshrc' 'PATH already set does not ask to source the rc file under Next steps'

	home="$WORKDIR/home-path-present-missing-rc"
	mkdir -p "$home"
	install_dir="$WORKDIR/path-present-missing-rc-bin"
	mkdir -p "$install_dir"
	out=$(run_install "$home" "$install_dir" /bin/bash "$install_dir:/usr/bin:/bin")
	[ ! -e "$home/.bashrc" ] || fail 'must not create ~/.bashrc when install dir is already on PATH'
	assert_not_contains "$out" 'is not on PATH' 'no PATH guidance when install dir is already on PATH and rc is missing'
	pass 'install dir already on PATH does not modify or create the rc file'
}

test_path_write_failure_falls_back() {
	setup_release_tree
	home="$WORKDIR/home-path-unwritable"
	mkdir -p "$home"
	install_dir="$WORKDIR/path-unwritable-bin"
	mkdir -p "$home/.zshrc"
	if err=$(run_install "$home" "$install_dir" /bin/zsh "/usr/bin:/bin" 2>&1); then
		out=$err
	else
		fail 'install should succeed even when the rc file cannot be written'
	fi
	[ -x "$install_dir/fi-auth" ] || fail 'binary should still be installed when rc update fails'
	assert_contains "$out" 'warning:' 'unwritable rc file prints a warning'
	assert_contains "$out" "export PATH=\"$install_dir:\$PATH\"" 'unwritable rc file falls back to manual instructions'
	assert_contains "$out" "$home/.zshrc" 'fallback still names the rc file'
	assert_next_steps_lead "$out" "  export PATH=\"$install_dir:\$PATH\"" 'unwritable rc PATH miss'
	pass 'unwritable rc file warns and falls back to manual PATH instructions'
}

test_path_home_unset_falls_back() {
	setup_release_tree
	install_dir="$WORKDIR/path-nohome-bin"
	if out=$(
		env -u HOME \
			PATH="/usr/bin:/bin" \
			SHELL="/bin/zsh" \
			FI_AUTH_VERSION="$PIN_TAG" \
			FI_AUTH_OS=Linux \
			FI_AUTH_ARCH=x86_64 \
			FI_AUTH_DOWNLOAD_BASE="$DOWNLOAD_BASE" \
			FI_AUTH_INSTALL_DIR="$install_dir" \
			sh "$INSTALL_SH" 2>&1
	); then
		:
	else
		fail 'install should succeed when HOME is unset and FI_AUTH_INSTALL_DIR is set'
	fi
	[ -x "$install_dir/fi-auth" ] || fail 'binary should still be installed when HOME is unset'
	assert_contains "$out" 'warning:' 'unset HOME prints a warning'
	assert_contains "$out" "export PATH=\"$install_dir:\$PATH\"" 'unset HOME falls back to manual instructions'
	assert_next_steps_lead "$out" "  export PATH=\"$install_dir:\$PATH\"" 'unset HOME PATH miss'
	pass 'unset HOME warns and falls back to manual PATH instructions'
}

test_next_steps_path_cases() {
	setup_release_tree

	# 1. install dir not on PATH, and the installer writes the export to the rc file.
	home="$WORKDIR/home-next-write"
	mkdir -p "$home"
	install_dir="$WORKDIR/next-write-bin"
	out=$(run_install "$home" "$install_dir" /bin/zsh "/usr/bin:/bin")
	assert_next_steps_lead "$out" '  source ~/.zshrc' 'rc write'

	# 2. install dir not on PATH, and the export is already in the rc file.
	out=$(run_install "$home" "$install_dir" /bin/zsh "/usr/bin:/bin")
	assert_contains "$out" 'already contains' 'second install sees the existing export'
	assert_next_steps_lead "$out" '  source ~/.zshrc' 'rc already configured'

	# 3. install dir not on PATH, and the rc file is left unchanged.
	home="$WORKDIR/home-next-optout"
	mkdir -p "$home"
	install_dir="$WORKDIR/next-optout-bin"
	out=$(run_install "$home" "$install_dir" /bin/bash "/usr/bin:/bin" FI_AUTH_NO_MODIFY_PATH=1)
	assert_next_steps_lead "$out" "  export PATH=\"$install_dir:\$PATH\"" 'opt-out'

	home="$WORKDIR/home-next-unwritable"
	mkdir -p "$home/.bashrc"
	install_dir="$WORKDIR/next-unwritable-bin"
	if out=$(run_install "$home" "$install_dir" /bin/bash "/usr/bin:/bin" 2>&1); then
		:
	else
		fail 'install should succeed when the rc file cannot be written'
	fi
	assert_next_steps_lead "$out" "  export PATH=\"$install_dir:\$PATH\"" 'unwritable rc'

	install_dir="$WORKDIR/next-nohome-bin"
	if out=$(
		env -u HOME \
			PATH="/usr/bin:/bin" \
			SHELL="/bin/zsh" \
			FI_AUTH_VERSION="$PIN_TAG" \
			FI_AUTH_OS=Linux \
			FI_AUTH_ARCH=x86_64 \
			FI_AUTH_DOWNLOAD_BASE="$DOWNLOAD_BASE" \
			FI_AUTH_INSTALL_DIR="$install_dir" \
			sh "$INSTALL_SH" 2>&1
	); then
		:
	else
		fail 'install should succeed when HOME is unset and FI_AUTH_INSTALL_DIR is set'
	fi
	assert_next_steps_lead "$out" "  export PATH=\"$install_dir:\$PATH\"" 'unset HOME'

	# 4. install dir already on PATH: Next steps is unchanged.
	home="$WORKDIR/home-next-onpath"
	mkdir -p "$home"
	install_dir="$WORKDIR/next-onpath-bin"
	mkdir -p "$install_dir"
	out=$(run_install "$home" "$install_dir" /bin/zsh "$install_dir:/usr/bin:/bin")
	assert_eq "$(next_step_line "$out" 1)" '  fi-auth --login' 'on PATH starts with login'
	assert_eq "$(next_step_line "$out" 2)" '  fi-auth --install grok' 'on PATH grok follows login'
	assert_eq "$(next_step_line "$out" 3)" '  fi-auth --install goose' 'on PATH goose follows grok'
	assert_eq "$(next_step_line "$out" 4)" '' 'on PATH Next steps has no extra line'
	assert_not_contains "$out" 'source ~/.zshrc' 'on PATH does not add a source step'
	pass 'Next steps leads with source or export PATH only when the install dir is missing from PATH'
}

test_mapping_selects_archive() {
	setup_release_tree
	home="$WORKDIR/home-map"
	mkdir -p "$home"
	check_one() {
		os=$1
		arch=$2
		marker=$3
		long_bit=${4:-}
		dir="$WORKDIR/map-$os-$arch-$marker"
		if [ -n "$long_bit" ]; then
			HOME="$home" \
				PATH="/usr/bin:/bin" \
				FI_AUTH_VERSION="$PIN_TAG" \
				FI_AUTH_OS="$os" \
				FI_AUTH_ARCH="$arch" \
				FI_AUTH_LONG_BIT="$long_bit" \
				FI_AUTH_DOWNLOAD_BASE="$DOWNLOAD_BASE" \
				FI_AUTH_INSTALL_DIR="$dir" \
				sh "$INSTALL_SH" >/dev/null
		else
			HOME="$home" \
				PATH="/usr/bin:/bin" \
				FI_AUTH_VERSION="$PIN_TAG" \
				FI_AUTH_OS="$os" \
				FI_AUTH_ARCH="$arch" \
				FI_AUTH_DOWNLOAD_BASE="$DOWNLOAD_BASE" \
				FI_AUTH_INSTALL_DIR="$dir" \
				sh "$INSTALL_SH" >/dev/null
		fi
		got=$("$dir/fi-auth")
		assert_contains "$got" "$marker" "archive selected for $os $arch ${long_bit:+LONG_BIT=$long_bit}"
	}
	check_one Darwin arm64 darwin-arm
	check_one Darwin x86_64 darwin-x86
	check_one Linux x86_64 linux-x86
	check_one Linux aarch64 linux-arm 64
	check_one Linux aarch64 linux-armv7 32
	check_one Linux armv7l linux-armv7
	pass 'full install uses the archive that matches OS/arch mapping'
}

test_install_checksum_mismatch_does_not_install() {
	setup_release_tree
	printf '%s  %s\n' 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff' "$ARCHIVE_NAME" \
		>"$WORKDIR/releases/download/$PIN_TAG/SHA256SUMS.txt"
	install_dir="$WORKDIR/bad-sum-install"
	if err=$(
		HOME="$WORKDIR/home-bad" \
			PATH="/usr/bin:/bin" \
			FI_AUTH_VERSION="$PIN_TAG" \
			FI_AUTH_OS=Linux \
			FI_AUTH_ARCH=x86_64 \
			FI_AUTH_DOWNLOAD_BASE="$DOWNLOAD_BASE" \
			FI_AUTH_INSTALL_DIR="$install_dir" \
			sh "$INSTALL_SH" 2>&1
	); then
		fail 'install with a bad checksum should fail'
	fi
	assert_contains "$err" 'checksum mismatch' 'install mismatch message'
	if [ -e "$install_dir/fi-auth" ]; then
		fail 'checksum mismatch must not install a binary'
	fi
	pass 'install fails closed on checksum mismatch and leaves no binary'
}

test_install_checksum_mismatch_leaves_existing_binary() {
	setup_release_tree
	home="$WORKDIR/home-bad-keep"
	mkdir -p "$home"
	install_dir="$WORKDIR/bad-sum-keep"
	HOME="$home" \
		PATH="/usr/bin:/bin" \
		FI_AUTH_VERSION="$PIN_TAG" \
		FI_AUTH_OS=Linux \
		FI_AUTH_ARCH=x86_64 \
		FI_AUTH_DOWNLOAD_BASE="$DOWNLOAD_BASE" \
		FI_AUTH_INSTALL_DIR="$install_dir" \
		sh "$INSTALL_SH" >/dev/null
	before=$("$install_dir/fi-auth")
	assert_contains "$before" 'linux-x86' 'existing binary runs before the failed upgrade'
	printf '%s  %s\n' 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff' "$ARCHIVE_NAME" \
		>"$WORKDIR/releases/download/$PIN_TAG/SHA256SUMS.txt"
	if err=$(
		HOME="$home" \
			PATH="/usr/bin:/bin" \
			FI_AUTH_VERSION="$PIN_TAG" \
			FI_AUTH_OS=Linux \
			FI_AUTH_ARCH=x86_64 \
			FI_AUTH_DOWNLOAD_BASE="$DOWNLOAD_BASE" \
			FI_AUTH_INSTALL_DIR="$install_dir" \
			sh "$INSTALL_SH" 2>&1
	); then
		fail 'upgrade install with a bad checksum should fail'
	fi
	assert_contains "$err" 'checksum mismatch' 'upgrade mismatch message'
	after=$("$install_dir/fi-auth")
	assert_eq "$after" "$before" 'checksum mismatch leaves the old binary working'
	pass 'checksum mismatch fails closed and leaves the old binary working'
}

test_latest_redirect() {
	if ! command -v python3 >/dev/null 2>&1; then
		fail 'python3 is required to test latest-release redirect parsing'
	fi
	setup_release_tree
	portfile="$WORKDIR/port"
	python3 - "$portfile" <<'PY' &
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

portfile = sys.argv[1]

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?", 1)[0].rstrip("/")
        if path == "/releases/latest":
            self.send_response(302)
            self.send_header("Location", "/releases/tag/v0.2.0")
            self.end_headers()
            return
        if path == "/releases/tag/v0.2.0":
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format, *args):
        return

httpd = HTTPServer(("127.0.0.1", 0), Handler)
with open(portfile, "w", encoding="ascii") as fh:
    fh.write(str(httpd.server_address[1]))
httpd.serve_forever()
PY
	SERVER_PID=$!
	i=0
	while [ ! -s "$portfile" ]; do
		i=$((i + 1))
		if [ "$i" -gt 50 ]; then
			fail 'redirect server did not start'
		fi
		sleep 0.1
	done
	port=$(cat "$portfile")
	home="$WORKDIR/home-latest"
	mkdir -p "$home"
	install_dir="$WORKDIR/latest-install"
	out=$(
		HOME="$home" \
			PATH="/usr/bin:/bin:/usr/local/bin" \
			FI_AUTH_OS=Linux \
			FI_AUTH_ARCH=x86_64 \
			FI_AUTH_LATEST_URL="http://127.0.0.1:${port}/releases/latest" \
			FI_AUTH_DOWNLOAD_BASE="$DOWNLOAD_BASE" \
			FI_AUTH_INSTALL_DIR="$install_dir" \
			sh "$INSTALL_SH"
	)
	assert_contains "$out" "Installed fi-auth $PIN_TAG" 'latest redirect resolved v0.2.0'
	got=$("$install_dir/fi-auth")
	assert_contains "$got" 'linux-x86' 'latest install used the resolved tag archive'
	pass 'latest version is resolved by following the releases/latest redirect'
}

test_script_header() {
	[ -x "$INSTALL_SH" ] || fail 'install.sh must be executable'
	first=$(sed -n '1p' "$INSTALL_SH")
	assert_eq "$first" '#!/bin/sh' 'shebang is #!/bin/sh'
	grep -q '^set -eu$' "$INSTALL_SH" || fail 'install.sh must set -eu'
	sh -n "$INSTALL_SH" || fail 'install.sh must parse with sh -n'
	pass 'install.sh is executable POSIX sh with set -eu'
}

test_script_header
test_os_arch_mapping
test_linux_userland_bitness
test_unsupported_os_arch
test_parse_release_tag
test_version_pinning_and_invalid
test_checksum_pass_and_fail_closed
test_missing_hash_tool
test_local_archive_install
test_existing_install_dir_keeps_its_mode
test_upgrade_local_archive_skips_download
test_mapping_selects_archive
test_install_checksum_mismatch_does_not_install
test_install_checksum_mismatch_leaves_existing_binary
test_latest_redirect
test_path_auto_appends_shell_rc_files
test_path_preserves_rc_without_trailing_newline
test_path_append_is_idempotent
test_path_no_modify_opt_out
test_path_already_on_path_does_not_modify_rc
test_path_write_failure_falls_back
test_path_home_unset_falls_back
test_next_steps_path_cases

printf 'all install.sh tests passed\n'
