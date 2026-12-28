#!/bin/sh
# Install the fi-token binary from a GitHub Release.
#
#   curl -fsSL https://fieldsintelligence.com/install/fi-token.sh | sh
#
# Optional environment:
#   FI_TOKEN_VERSION      Pin a release tag such as v0.2.0. When unset, the
#                         latest GitHub Release tag is resolved by following
#                         the /releases/latest redirect.
#   FI_TOKEN_INSTALL_DIR  Destination directory (default: $HOME/.local/bin).
#   FI_TOKEN_NO_MODIFY_PATH
#                         When set to 1, do not edit a shell profile if the
#                         install directory is not on PATH. The installer
#                         prints the export line instead.
#
# Test seams (production defaults stay in force when these are unset):
#   FI_TOKEN_OS, FI_TOKEN_ARCH, FI_TOKEN_LONG_BIT, FI_TOKEN_DOWNLOAD_BASE,
#   FI_TOKEN_LATEST_URL
#   FI_TOKEN_INSTALL_LIB=1  Source this file without running the installer.

set -eu

DEFAULT_DOWNLOAD_BASE='https://github.com/fieldsintelligence/fi-token/releases/download'
DEFAULT_LATEST_URL='https://github.com/fieldsintelligence/fi-token/releases/latest'

workdir=''
install_tmp=''

die() {
	printf 'fi-token install: %s\n' "$1" >&2
	exit 1
}

cleanup() {
	if [ -n "$install_tmp" ] && [ -e "$install_tmp" ]; then
		rm -f "$install_tmp"
	fi
	if [ -n "$workdir" ] && [ -d "$workdir" ]; then
		rm -rf "$workdir"
	fi
}

need_cmd() {
	if ! command -v "$1" >/dev/null 2>&1; then
		die "required command not found: $1"
	fi
}

# Release tags match the release workflow: vMAJOR.MINOR.PATCH with an
# optional pre-release or build suffix.
valid_release_tag() {
	printf '%s\n' "$1" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$'
}

detect_target() {
	os=$1
	arch=$2
	case $os in
	Darwin)
		case $arch in
		arm64 | aarch64)
			printf '%s\n' 'aarch64-apple-darwin'
			;;
		x86_64)
			printf '%s\n' 'x86_64-apple-darwin'
			;;
		*)
			die "unsupported architecture: $arch on macOS (supported: arm64, aarch64, x86_64)"
			;;
		esac
		;;
	Linux)
		case $arch in
		x86_64 | amd64)
			printf '%s\n' 'x86_64-unknown-linux-musl'
			;;
		aarch64 | arm64)
			# 32-bit Raspberry Pi OS on a 64-bit kernel reports aarch64
			# from uname -m. Userland bitness selects the armhf binary.
			bits=$(host_long_bit)
			case $bits in
			32)
				printf '%s\n' 'armv7-unknown-linux-musleabihf'
				;;
			64)
				printf '%s\n' 'aarch64-unknown-linux-musl'
				;;
			*)
				die "unsupported userland bitness: $bits (supported: 32, 64)"
				;;
			esac
			;;
		armv7l | armv7 | armhf)
			printf '%s\n' 'armv7-unknown-linux-musleabihf'
			;;
		*)
			die "unsupported architecture: $arch on Linux (supported: x86_64, amd64, aarch64, arm64, armv7l, armv7, armhf)"
			;;
		esac
		;;
	*)
		die "unsupported operating system: $os (this installer supports macOS and Linux; Windows users should download the .zip from GitHub Releases)"
		;;
	esac
}

host_os() {
	if [ "${FI_TOKEN_OS+set}" = set ]; then
		printf '%s\n' "$FI_TOKEN_OS"
	else
		uname -s
	fi
}

host_arch() {
	if [ "${FI_TOKEN_ARCH+set}" = set ]; then
		printf '%s\n' "$FI_TOKEN_ARCH"
	else
		uname -m
	fi
}

# Userland pointer width. `uname -m` reports the kernel architecture, so a
# 32-bit Raspberry Pi OS userland on a 64-bit kernel still prints aarch64.
host_long_bit() {
	if [ "${FI_TOKEN_LONG_BIT+set}" = set ]; then
		if [ -z "$FI_TOKEN_LONG_BIT" ]; then
			die "FI_TOKEN_LONG_BIT is empty"
		fi
		printf '%s\n' "$FI_TOKEN_LONG_BIT"
	else
		need_cmd getconf
		bits=$(getconf LONG_BIT) || die "could not detect userland bitness with getconf LONG_BIT"
		if [ -z "$bits" ]; then
			die "could not detect userland bitness"
		fi
		printf '%s\n' "$bits"
	fi
}

# Parse the /tag/<tag> suffix from a GitHub Releases URL.
parse_tag_from_url() {
	url=$1
	url=${url%%\?*}
	url=${url%%#*}
	while [ "${url%/}" != "$url" ]; do
		url=${url%/}
	done
	case $url in
	*/tag/*)
		tag=${url##*/tag/}
		;;
	*)
		die "could not parse a release tag from: $1"
		;;
	esac
	if [ -z "$tag" ] || ! valid_release_tag "$tag"; then
		die "latest release URL did not contain a valid tag: $1"
	fi
	printf '%s\n' "$tag"
}

resolve_latest_tag() {
	need_cmd curl
	latest_url=${FI_TOKEN_LATEST_URL:-$DEFAULT_LATEST_URL}
	effective=$(curl -fsSL -o /dev/null -w '%{url_effective}' "$latest_url") || die "could not resolve the latest release from $latest_url"
	parse_tag_from_url "$effective"
}

resolve_version() {
	if [ "${FI_TOKEN_VERSION+set}" = set ]; then
		if [ -z "$FI_TOKEN_VERSION" ] || ! valid_release_tag "$FI_TOKEN_VERSION"; then
			die "FI_TOKEN_VERSION must be a release tag such as v0.2.0"
		fi
		printf '%s\n' "$FI_TOKEN_VERSION"
	else
		resolve_latest_tag
	fi
}

download_base() {
	base=${FI_TOKEN_DOWNLOAD_BASE:-$DEFAULT_DOWNLOAD_BASE}
	while [ "${base%/}" != "$base" ]; do
		base=${base%/}
	done
	if [ -z "$base" ]; then
		die "download base URL is empty"
	fi
	printf '%s\n' "$base"
}

download() {
	url=$1
	dest=$2
	need_cmd curl
	if ! curl -fsSL -o "$dest" "$url"; then
		die "download failed: $url"
	fi
	if [ ! -f "$dest" ]; then
		die "download did not produce a file: $url"
	fi
}

# Look up the SHA-256 hex digest for `want_name` in a SHA256SUMS.txt file.
# Accepts the GNU coreutils format: "<hash>  <name>" or "<hash> *<name>".
expected_hash_for() {
	sums_file=$1
	want_name=$2
	found=''
	while IFS= read -r line || [ -n "$line" ]; do
		[ -n "$line" ] || continue
		hash=${line%% *}
		name=${line#"$hash"}
		while :; do
			case $name in
			' '*) name=${name# } ;;
			'	'*) name=${name#	} ;;
			*) break ;;
			esac
		done
		case $name in
		\**) name=${name#\*} ;;
		esac
		if [ "$name" = "$want_name" ]; then
			found=$hash
			break
		fi
	done <"$sums_file"
	if [ -z "$found" ]; then
		return 1
	fi
	case $found in
	*[!0123456789abcdefABCDEF]*)
		return 1
		;;
	esac
	if [ "${#found}" -ne 64 ]; then
		return 1
	fi
	printf '%s\n' "$found" | tr 'A-F' 'a-f'
}

file_sha256() {
	file=$1
	if command -v sha256sum >/dev/null 2>&1; then
		out=$(sha256sum "$file") || die "sha256sum failed for $file"
	elif command -v shasum >/dev/null 2>&1; then
		out=$(shasum -a 256 "$file") || die "shasum failed for $file"
	else
		die "need sha256sum or shasum -a 256 to verify the download"
	fi
	hash=${out%% *}
	printf '%s\n' "$hash" | tr 'A-F' 'a-f'
}

verify_checksum() {
	archive_path=$1
	sums_path=$2
	archive_name=$3
	if [ ! -f "$sums_path" ]; then
		die "SHA256SUMS.txt is missing"
	fi
	if ! expected=$(expected_hash_for "$sums_path" "$archive_name"); then
		die "SHA256SUMS.txt has no SHA-256 entry for $archive_name"
	fi
	actual=$(file_sha256 "$archive_path")
	if [ "$actual" != "$expected" ]; then
		die "checksum mismatch for $archive_name"
	fi
}

path_contains_dir() {
	want=$1
	oldifs=$IFS
	IFS=:
	# PATH splitting is intentional. Disable globbing so a PATH entry
	# cannot expand against the current directory.
	set -f
	# shellcheck disable=SC2086
	set -- ${PATH-}
	set +f
	IFS=$oldifs
	for entry in "$@"; do
		if [ "$entry" = "$want" ]; then
			return 0
		fi
	done
	return 1
}

shell_rc_file() {
	shell_path=${SHELL:-}
	shell_base=${shell_path##*/}
	case $shell_base in
	zsh)
		printf '%s\n' "$HOME/.zshrc"
		;;
	bash)
		printf '%s\n' "$HOME/.bashrc"
		;;
	*)
		printf '%s\n' "$HOME/.profile"
		;;
	esac
}

path_export_line() {
	dir=$1
	if [ -n "${HOME:-}" ] && [ "$dir" = "$HOME/.local/bin" ]; then
		printf '%s\n' "export PATH=\"\$HOME/.local/bin:\$PATH\""
	else
		printf 'export PATH="%s:%s"\n' "$dir" "\$PATH"
	fi
}

warn() {
	printf 'fi-token install: warning: %s\n' "$1" >&2
}

print_manual_path_instructions() {
	dir=$1
	rc_file=$2
	export_line=$3
	printf '\n%s is not on PATH.\n' "$dir"
	printf 'Add it for this shell and future sessions:\n\n'
	printf '  %s\n\n' "$export_line"
	if [ -n "$rc_file" ]; then
		printf 'To persist it, append that line to %s\n' "$rc_file"
	else
		printf 'To persist it, append that line to your shell profile.\n'
	fi
}

# Append the PATH export line to the shell rc file.
# Returns 0 if the line was appended, 2 if it was already present, and 1
# if the rc file could not be read or written.
persist_path_in_rc() {
	rc_file=$1
	export_line=$2

	if [ -e "$rc_file" ] && [ ! -f "$rc_file" ]; then
		return 1
	fi

	if [ -f "$rc_file" ]; then
		grep_status=0
		grep -Fqx "$export_line" "$rc_file" || grep_status=$?
		if [ "$grep_status" -eq 0 ]; then
			return 2
		fi
		if [ "$grep_status" -ne 1 ]; then
			return 1
		fi
	elif ! : >>"$rc_file"; then
		return 1
	fi

	if [ -s "$rc_file" ]; then
		if ! command -v tail >/dev/null 2>&1; then
			return 1
		fi
		# Command substitution strips a trailing newline, so an empty
		# result means the last byte was a newline.
		if ! last=$(tail -c 1 "$rc_file"); then
			return 1
		fi
		if [ -n "$last" ]; then
			if ! printf '\n' >>"$rc_file"; then
				return 1
			fi
		fi
	fi

	if ! printf '%s\n' "$export_line" >>"$rc_file"; then
		return 1
	fi
	return 0
}

ensure_path_configured() {
	dir=$1
	export_line=$(path_export_line "$dir")
	rc_file=''

	if [ "${FI_TOKEN_NO_MODIFY_PATH:-}" = 1 ]; then
		if [ -n "${HOME:-}" ]; then
			rc_file=$(shell_rc_file)
		fi
		print_manual_path_instructions "$dir" "$rc_file" "$export_line"
		return 0
	fi

	if [ -z "${HOME:-}" ]; then
		warn 'HOME is not set; cannot update a shell profile'
		print_manual_path_instructions "$dir" '' "$export_line"
		return 0
	fi

	rc_file=$(shell_rc_file)
	persist_status=0
	persist_path_in_rc "$rc_file" "$export_line" || persist_status=$?
	case $persist_status in
	0)
		printf '\n%s is not on PATH.\n' "$dir"
		printf 'Added %s to %s\n' "$dir" "$rc_file"
		printf 'Reload your shell to use fi-token in this session:\n\n'
		printf '  source %s\n\n' "$rc_file"
		printf 'or open a new terminal.\n'
		;;
	2)
		printf '\n%s is not on PATH.\n' "$dir"
		printf '%s already contains the PATH export for %s\n' "$rc_file" "$dir"
		printf 'Activate it in this shell:\n\n'
		printf '  source %s\n\n' "$rc_file"
		printf 'or:\n\n'
		printf '  %s\n' "$export_line"
		;;
	*)
		warn "could not update $rc_file"
		print_manual_path_instructions "$dir" "$rc_file" "$export_line"
		;;
	esac
}

install_binary() {
	src=$1
	dest_dir=$2
	mkdir -p "$dest_dir"
	chmod 0755 "$dest_dir"
	install_tmp=$(mktemp "$dest_dir/.fi-token.XXXXXX")
	cp "$src" "$install_tmp"
	chmod 0755 "$install_tmp"
	mv -f "$install_tmp" "$dest_dir/fi-token"
	install_tmp=''
}

main() {
	trap cleanup EXIT

	need_cmd uname
	need_cmd curl
	need_cmd mktemp
	need_cmd mkdir
	need_cmd tar
	need_cmd chmod
	need_cmd mv
	need_cmd rm
	need_cmd cp
	need_cmd grep
	need_cmd tr

	os=$(host_os)
	arch=$(host_arch)
	if [ -z "$os" ] || [ -z "$arch" ]; then
		die "could not detect operating system or architecture"
	fi
	target=$(detect_target "$os" "$arch")

	tag=$(resolve_version)
	archive="fi-token-${tag}-${target}.tar.gz"
	base=$(download_base)

	if [ -z "${FI_TOKEN_INSTALL_DIR:-}" ] && [ -z "${HOME:-}" ]; then
		die "HOME is not set; set FI_TOKEN_INSTALL_DIR to choose an install directory"
	fi
	install_dir=${FI_TOKEN_INSTALL_DIR:-$HOME/.local/bin}

	workdir=$(mktemp -d)
	download "$base/$tag/$archive" "$workdir/$archive"
	download "$base/$tag/SHA256SUMS.txt" "$workdir/SHA256SUMS.txt"
	verify_checksum "$workdir/$archive" "$workdir/SHA256SUMS.txt" "$archive"

	mkdir -p "$workdir/extract"
	if ! tar -xzf "$workdir/$archive" -C "$workdir/extract"; then
		die "could not extract $archive"
	fi
	if [ ! -f "$workdir/extract/fi-token" ]; then
		die "archive $archive did not contain fi-token at the archive root"
	fi

	install_binary "$workdir/extract/fi-token" "$install_dir"

	printf 'Installed fi-token %s to %s/fi-token\n' "$tag" "$install_dir"

	if ! path_contains_dir "$install_dir"; then
		ensure_path_configured "$install_dir"
	fi

	printf '\nNext steps:\n'
	printf '  fi-token login\n'
	printf '  fi-token install grok\n'
	printf '  fi-token install goose\n'
}

if [ "${FI_TOKEN_INSTALL_LIB:-}" != 1 ]; then
	main "$@"
fi
