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
	FI_TOKEN_INSTALL_LIB=1 sh -c '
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
	assert_eq "$(run_lib detect_target Linux x86_64)" 'x86_64-unknown-linux-gnu' 'Linux x86_64'
	assert_eq "$(run_lib detect_target Linux amd64)" 'x86_64-unknown-linux-gnu' 'Linux amd64'
	assert_eq "$(run_lib detect_target Linux aarch64)" 'aarch64-unknown-linux-gnu' 'Linux aarch64'
	assert_eq "$(run_lib detect_target Linux arm64)" 'aarch64-unknown-linux-gnu' 'Linux arm64'
	pass 'OS/arch mapping for the four supported targets'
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
			FI_TOKEN_OS=FreeBSD \
			FI_TOKEN_ARCH=x86_64 \
			FI_TOKEN_VERSION=v0.2.0 \
			sh "$INSTALL_SH" 2>&1
	); then
		fail 'installer should exit non-zero on unsupported OS'
	fi
	assert_contains "$err" 'unsupported operating system' 'installer unsupported OS message'
	pass 'unsupported OS/arch fails closed'
}

# ---------------------------------------------------------------- version

test_parse_release_tag() {
	assert_eq "$(run_lib parse_tag_from_url 'https://github.com/fieldsintelligence/fi-token/releases/tag/v0.2.0')" \
		'v0.2.0' 'plain tag URL'
	assert_eq "$(run_lib parse_tag_from_url 'https://github.com/fieldsintelligence/fi-token/releases/tag/v0.2.0/')" \
		'v0.2.0' 'trailing slash'
	assert_eq "$(run_lib parse_tag_from_url 'https://github.com/fieldsintelligence/fi-token/releases/tag/v1.2.3-rc.1')" \
		'v1.2.3-rc.1' 'pre-release tag'
	if err=$(run_lib parse_tag_from_url 'https://github.com/fieldsintelligence/fi-token/releases/latest' 2>&1); then
		fail 'URL without /tag/ should fail'
	fi
	assert_contains "$err" 'could not parse a release tag' 'missing tag suffix'
	if err=$(run_lib parse_tag_from_url 'https://github.com/fieldsintelligence/fi-token/releases/tag/latest' 2>&1); then
		fail 'invalid tag in URL should fail'
	fi
	assert_contains "$err" 'valid tag' 'invalid tag in URL'
	pass 'version resolution parses the /tag/<tag> redirect suffix'
}

test_version_pinning_and_invalid() {
	tag=$(FI_TOKEN_VERSION=v0.2.0 run_lib resolve_version)
	assert_eq "$tag" 'v0.2.0' 'pinned version'
	tag=$(FI_TOKEN_VERSION=v1.2.3-rc.1 run_lib resolve_version)
	assert_eq "$tag" 'v1.2.3-rc.1' 'pinned pre-release'
	if err=$(FI_TOKEN_VERSION='' run_lib resolve_version 2>&1); then
		fail 'empty FI_TOKEN_VERSION should fail'
	fi
	assert_contains "$err" 'FI_TOKEN_VERSION must be a release tag' 'empty pin'
	if err=$(FI_TOKEN_VERSION=0.2.0 run_lib resolve_version 2>&1); then
		fail 'tag without v should fail'
	fi
	assert_contains "$err" 'FI_TOKEN_VERSION must be a release tag' 'missing v prefix'
	if err=$(FI_TOKEN_VERSION=latest run_lib resolve_version 2>&1); then
		fail 'non-tag pin should fail'
	fi
	assert_contains "$err" 'FI_TOKEN_VERSION must be a release tag' 'latest is not a tag'
	if err=$(FI_TOKEN_VERSION='v0.2.0;id' run_lib resolve_version 2>&1); then
		fail 'tag with junk should fail'
	fi
	pass 'FI_TOKEN_VERSION pinning and invalid/empty failure'
}

# ---------------------------------------------------------------- fixtures

TARGET_LINUX_X86='x86_64-unknown-linux-gnu'
PIN_TAG='v0.2.0'
ARCHIVE_NAME="fi-token-${PIN_TAG}-${TARGET_LINUX_X86}.tar.gz"

make_stub_archive() {
	dest_dir=$1
	tag=$2
	target=$3
	marker=$4
	stage="$WORKDIR/stage-$tag-$target"
	rm -rf "$stage"
	mkdir -p "$stage"
	cat >"$stage/fi-token" <<EOF
#!/bin/sh
printf 'fi-token-stub %s %s\\n' '$marker' "\$*"
EOF
	chmod 0755 "$stage/fi-token"
	printf 'license\n' >"$stage/LICENSE"
	printf 'readme\n' >"$stage/README.md"
	mkdir -p "$dest_dir"
	archive="fi-token-${tag}-${target}.tar.gz"
	tar -C "$stage" -czf "$dest_dir/$archive" fi-token LICENSE README.md
}

write_sums() {
	dir=$1
	(
		cd "$dir"
		sha256sum fi-token-*.tar.gz >SHA256SUMS.txt
	)
}

setup_release_tree() {
	release_root="$WORKDIR/releases/download/$PIN_TAG"
	mkdir -p "$release_root"
	make_stub_archive "$release_root" "$PIN_TAG" aarch64-apple-darwin 'darwin-arm'
	make_stub_archive "$release_root" "$PIN_TAG" x86_64-apple-darwin 'darwin-x86'
	make_stub_archive "$release_root" "$PIN_TAG" x86_64-unknown-linux-gnu 'linux-x86'
	make_stub_archive "$release_root" "$PIN_TAG" aarch64-unknown-linux-gnu 'linux-arm'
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
			FI_TOKEN_VERSION="$PIN_TAG" \
			FI_TOKEN_OS=Linux \
			FI_TOKEN_ARCH=x86_64 \
			FI_TOKEN_DOWNLOAD_BASE="$DOWNLOAD_BASE" \
			FI_TOKEN_INSTALL_DIR="$install_dir" \
			sh "$INSTALL_SH" 2>&1
	); then
		fail 'missing hash tool should fail'
	fi
	assert_contains "$err" 'need sha256sum or shasum' 'missing hash tool message'
	if [ -e "$install_dir/fi-token" ]; then
		fail 'missing hash tool must not install a binary'
	fi
	pass 'checksum verification fails closed when no hash tool is available'
}

# ---------------------------------------------------------------- install

test_local_archive_install() {
	setup_release_tree
	home="$WORKDIR/home-install"
	mkdir -p "$home"
	install_dir="$WORKDIR/prefix/bin"
	out=$(
		HOME="$home" \
			PATH="/usr/bin:/bin" \
			SHELL="/bin/zsh" \
			FI_TOKEN_VERSION="$PIN_TAG" \
			FI_TOKEN_OS=Linux \
			FI_TOKEN_ARCH=x86_64 \
			FI_TOKEN_DOWNLOAD_BASE="$DOWNLOAD_BASE" \
			FI_TOKEN_INSTALL_DIR="$install_dir" \
			sh "$INSTALL_SH"
	)
	bin="$install_dir/fi-token"
	[ -f "$bin" ] || fail 'installed binary is missing'
	mode=$(file_mode "$bin")
	assert_eq "$mode" '755' 'installed binary mode 0755'
	dir_mode=$(file_mode "$install_dir")
	assert_eq "$dir_mode" '755' 'install directory mode 0755'
	got=$("$bin" --version)
	assert_contains "$got" 'linux-x86' 'installed stub runs and came from the linux x86_64 archive'
	assert_contains "$out" "Installed fi-token $PIN_TAG" 'prints installed version'
	assert_contains "$out" 'fi-token login' 'next step login'
	assert_contains "$out" 'fi-token install grok' 'next step grok'
	assert_contains "$out" 'fi-token install goose' 'next step goose'
	assert_contains "$out" 'is not on PATH' 'PATH guidance when install dir is absent from PATH'
	assert_contains "$out" "$home/.zshrc" 'zsh rc file guidance'
	assert_contains "$out" "export PATH=\"$install_dir:\$PATH\"" 'PATH export one-liner'

	# Atomic replace: a second install overwrites the binary and leaves no temp file.
	make_stub_archive "$WORKDIR/releases/download/$PIN_TAG" "$PIN_TAG" x86_64-unknown-linux-gnu 'linux-x86-replaced'
	write_sums "$WORKDIR/releases/download/$PIN_TAG"
	HOME="$home" \
		PATH="$install_dir:/usr/bin:/bin" \
		SHELL="/bin/bash" \
		FI_TOKEN_VERSION="$PIN_TAG" \
		FI_TOKEN_OS=Linux \
		FI_TOKEN_ARCH=amd64 \
		FI_TOKEN_DOWNLOAD_BASE="$DOWNLOAD_BASE" \
		FI_TOKEN_INSTALL_DIR="$install_dir" \
		sh "$INSTALL_SH" >"$WORKDIR/reinstall.out"
	got=$("$bin")
	assert_contains "$got" 'linux-x86-replaced' 'atomic replace installs the new binary'
	mode=$(file_mode "$bin")
	assert_eq "$mode" '755' 'replaced binary stays mode 0755'
	leftover=$(find "$install_dir" -name '.fi-token.*' -print)
	assert_eq "$leftover" '' 'no leftover install temp file'
	reout=$(cat "$WORKDIR/reinstall.out")
	assert_not_contains "$reout" 'is not on PATH' 'no PATH guidance when install dir is already on PATH'
	pass 'local archive install, 0755 mode, atomic replace, execution, and PATH guidance'
}

test_mapping_selects_archive() {
	setup_release_tree
	home="$WORKDIR/home-map"
	mkdir -p "$home"
	check_one() {
		os=$1
		arch=$2
		marker=$3
		dir="$WORKDIR/map-$os-$arch"
		HOME="$home" \
			PATH="/usr/bin:/bin" \
			FI_TOKEN_VERSION="$PIN_TAG" \
			FI_TOKEN_OS="$os" \
			FI_TOKEN_ARCH="$arch" \
			FI_TOKEN_DOWNLOAD_BASE="$DOWNLOAD_BASE" \
			FI_TOKEN_INSTALL_DIR="$dir" \
			sh "$INSTALL_SH" >/dev/null
		got=$("$dir/fi-token")
		assert_contains "$got" "$marker" "archive selected for $os $arch"
	}
	check_one Darwin arm64 darwin-arm
	check_one Darwin x86_64 darwin-x86
	check_one Linux x86_64 linux-x86
	check_one Linux aarch64 linux-arm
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
			FI_TOKEN_VERSION="$PIN_TAG" \
			FI_TOKEN_OS=Linux \
			FI_TOKEN_ARCH=x86_64 \
			FI_TOKEN_DOWNLOAD_BASE="$DOWNLOAD_BASE" \
			FI_TOKEN_INSTALL_DIR="$install_dir" \
			sh "$INSTALL_SH" 2>&1
	); then
		fail 'install with a bad checksum should fail'
	fi
	assert_contains "$err" 'checksum mismatch' 'install mismatch message'
	if [ -e "$install_dir/fi-token" ]; then
		fail 'checksum mismatch must not install a binary'
	fi
	pass 'install fails closed on checksum mismatch and leaves no binary'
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
			FI_TOKEN_OS=Linux \
			FI_TOKEN_ARCH=x86_64 \
			FI_TOKEN_LATEST_URL="http://127.0.0.1:${port}/releases/latest" \
			FI_TOKEN_DOWNLOAD_BASE="$DOWNLOAD_BASE" \
			FI_TOKEN_INSTALL_DIR="$install_dir" \
			sh "$INSTALL_SH"
	)
	assert_contains "$out" "Installed fi-token $PIN_TAG" 'latest redirect resolved v0.2.0'
	got=$("$install_dir/fi-token")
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
test_unsupported_os_arch
test_parse_release_tag
test_version_pinning_and_invalid
test_checksum_pass_and_fail_closed
test_missing_hash_tool
test_local_archive_install
test_mapping_selects_archive
test_install_checksum_mismatch_does_not_install
test_latest_redirect

printf 'all install.sh tests passed\n'
