#!/bin/sh
# Microsandbox installer
# Usage: curl -fsSL https://install.microsandbox.dev | sh
set -eu

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

GITHUB_REPO="superradcompany/microsandbox"
INSTALL_DIR="${MSB_HOME:-$HOME/.microsandbox}"
case "$INSTALL_DIR" in
    /*) ;;
    *) INSTALL_DIR="$(pwd -P)/$INSTALL_DIR" ;;
esac
BIN_DIR="$INSTALL_DIR/bin"
LIB_DIR="$INSTALL_DIR/lib"
LOCAL_BIN_DIR="$HOME/.local/bin"

# Published Linux release bundles are built and audited against the
# manylinux_2_28 baseline.
LINUX_GLIBC_MIN_VERSION="2.28"

# Progress bar
BAR_WIDTH=40

# Colors (disabled if not a terminal)
if [ -t 1 ]; then
    BOLD='\033[1m'
    DIM='\033[2m'
    GREEN='\033[0;32m'
    CYAN='\033[0;36m'
    RED='\033[0;31m'
    YELLOW='\033[0;33m'
    RESET='\033[0m'
else
    BOLD=''
    DIM=''
    GREEN=''
    CYAN=''
    RED=''
    YELLOW=''
    RESET=''
fi

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

info() {
    printf "${BOLD}${CYAN}info${RESET} %s\n" "$1"
}

success() {
    printf "${BOLD}${GREEN}done${RESET} %s\n" "$1"
}

warn() {
    printf "${BOLD}${YELLOW}warn${RESET} %s\n" "$1"
}

error() {
    printf "${BOLD}${RED}error${RESET} %s\n" "$1" >&2
    exit 1
}

need_cmd() {
    if ! command -v "$1" > /dev/null 2>&1; then
        error "required command not found: $1"
    fi
}

ensure_private_dir() {
    # Create each missing directory component with mode 700 so neither a
    # permissive umask nor an inherited Linux default ACL can leave a newly
    # created root or intermediate ancestor writable by other accounts.
    # Existing directories and symlink targets are left untouched.
    _target=$1
    _rest=${_target#/}
    _cur=""

    (
        umask 077
        while [ -n "$_rest" ]; do
            case "$_rest" in
                */*)
                    _part=${_rest%%/*}
                    _rest=${_rest#*/}
                    ;;
                *)
                    _part=$_rest
                    _rest=""
                    ;;
            esac
            [ -n "$_part" ] || continue
            _cur="${_cur}/${_part}"
            if [ ! -d "$_cur" ]; then
                mkdir -m 700 "$_cur" 2>/dev/null || [ -d "$_cur" ] || mkdir -m 700 "$_cur"
            fi
        done
    )
}

prepare_install_dir() {
    # The install root also contains the private catalog. Do not let the
    # caller's umask or an inherited default ACL make a new root or any newly
    # created intermediate parent writable by other accounts.
    ensure_private_dir "$INSTALL_DIR"

    # Existing roots may be shared or symlinked custom locations. Leave their
    # permissions alone and explain the repair instead of silently chmod'ing them.
    if [ -n "$(find -H "$INSTALL_DIR" -prune \( -perm -0020 -o -perm -0002 \) -print)" ]; then
        warn "$INSTALL_DIR is group or world writable; msb may reject it as a catalog ancestor that permits path substitution."
        warn "If this is your private MSB_HOME, run chmod 700 on this directory; otherwise choose a private MSB_HOME."
    fi
}

resolve_libkrunfw_artifact() {
    if [ "$OS" = "linux" ]; then
        # The full version belongs to the release artifact, so discover it
        # after extraction instead of keeping another version pin here.
        set -- libkrunfw.so.*.*.*
        if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then
            error "release bundle must contain exactly one versioned libkrunfw shared library"
        fi

        LIBKRUNFW_FILE=$1
        _libkrunfw_version=${LIBKRUNFW_FILE#libkrunfw.so.}
        LIBKRUNFW_ABI=${_libkrunfw_version%%.*}
    elif [ "$OS" = "darwin" ]; then
        set -- libkrunfw.*.dylib
        if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then
            error "release bundle must contain exactly one versioned libkrunfw shared library"
        fi

        LIBKRUNFW_FILE=$1
        LIBKRUNFW_ABI=${LIBKRUNFW_FILE#libkrunfw.}
        LIBKRUNFW_ABI=${LIBKRUNFW_ABI%.dylib}
    fi

    case "$LIBKRUNFW_ABI" in
        ''|*[!0-9]*) error "release bundle contains an invalid libkrunfw ABI version" ;;
    esac
}

link_command() {
    _name=$1
    _target=$2
    _link="$LOCAL_BIN_DIR/$_name"

    if [ -e "$_link" ] && [ ! -L "$_link" ]; then
        warn "Skipped $_link because it already exists and is not a symlink"
        return
    fi

    mkdir -p "$LOCAL_BIN_DIR"
    ln -sfn "$_target" "$_link"
    success "Linked $_link -> $_target"
}

link_commands() {
    link_command msb "$BIN_DIR/msb"
    link_command microsandbox "$BIN_DIR/microsandbox"

    COMMAND_HINT="msb"
    case ":$PATH:" in
        *":$LOCAL_BIN_DIR:"*) ;;
        *)
            COMMAND_HINT="$LOCAL_BIN_DIR/msb"
            printf "\n"
            printf "  ${YELLOW}Note:${RESET} %s is not on your PATH.\n" "$LOCAL_BIN_DIR"
            printf "  Add it to your shell profile if you want to run ${BOLD}msb${RESET} directly:\n"
            printf "\n"
            printf "    ${DIM}export${RESET} PATH=\"%s:\$PATH\"\n" "$LOCAL_BIN_DIR"
            printf "\n"
            ;;
    esac
}

# ---------------------------------------------------------------------------
# Progress bar
# ---------------------------------------------------------------------------

# Draw a progress bar: progress_bar <current> <total> <label>
progress_bar() {
    _current=$1
    _total=$2
    _label=$3

    if [ "$_total" -eq 0 ]; then
        return
    fi

    _percent=$(( _current * 100 / _total ))
    _filled=$(( _current * BAR_WIDTH / _total ))
    _empty=$(( BAR_WIDTH - _filled ))

    # Build filled and empty bar parts separately
    _filled_bar=""
    _i=0
    while [ "$_i" -lt "$_filled" ]; do
        _filled_bar="${_filled_bar}#"
        _i=$(( _i + 1 ))
    done
    _empty_bar=""
    _i=0
    while [ "$_i" -lt "$_empty" ]; do
        _empty_bar="${_empty_bar}-"
        _i=$(( _i + 1 ))
    done

    # Size in MB
    _current_mb=$(( _current / 1048576 ))
    _total_mb=$(( _total / 1048576 ))

    printf "\r${DIM}[${RESET}${GREEN}%s${RESET}${DIM}%s${RESET}${DIM}]${RESET} %3d%%  %dMB/%dMB  %s" \
        "$_filled_bar" "$_empty_bar" \
        "$_percent" "$_current_mb" "$_total_mb" "$_label"
}

# Download with custom progress bar: download <url> <dest>
download() {
    _url=$1
    _dest=$2
    _label=$(basename "$_dest")

    # Get file size via HEAD request
    _content_length=$(curl -fsSLI "$_url" 2>/dev/null | grep -i content-length | tail -1 | tr -d '[:space:]' | cut -d: -f2 || echo "0")

    if [ -z "$_content_length" ] || [ "$_content_length" = "0" ]; then
        # Fallback: download without progress
        info "Downloading $_label..."
        curl -fsSL "$_url" -o "$_dest" || error "Failed to download $_url"
        return
    fi

    # Download to a temp file in background
    _tmp="${_dest}.part"
    curl -fsSL "$_url" -o "$_tmp" 2>/dev/null &
    _pid=$!

    # Monitor progress
    while kill -0 "$_pid" 2>/dev/null; do
        if [ -f "$_tmp" ]; then
            _current=$(wc -c < "$_tmp" 2>/dev/null | tr -d '[:space:]' || echo "0")
            progress_bar "$_current" "$_content_length" "$_label"
        fi
        sleep 0.2 2>/dev/null || sleep 1
    done

    # Wait for curl to finish and check exit code
    if wait "$_pid"; then
        # Final progress bar at 100%
        progress_bar "$_content_length" "$_content_length" "$_label"
        printf "\n"
    else
        printf "\n"
        rm -f "$_tmp"
        error "Failed to download $_url"
    fi

    mv "$_tmp" "$_dest"
}

# ---------------------------------------------------------------------------
# Platform detection
# ---------------------------------------------------------------------------

detect_platform() {
    _os=$(uname -s | tr '[:upper:]' '[:lower:]')
    _arch=$(uname -m)

    case "$_os" in
        linux)  OS="linux" ;;
        darwin) OS="darwin" ;;
        *)      error "Unsupported operating system: $_os" ;;
    esac

    case "$_arch" in
        x86_64|amd64)   ARCH="x86_64" ;;
        aarch64|arm64)  ARCH="aarch64" ;;
        *)              error "Unsupported architecture: $_arch" ;;
    esac

    # x86_64 macOS is not supported (libkrun HVF backend is aarch64-only)
    if [ "$OS" = "darwin" ] && [ "$ARCH" = "x86_64" ]; then
        error "x86_64 macOS is not supported. Microsandbox requires Apple Silicon (M1+)."
    fi

    TARGET="${OS}-${ARCH}"
}

parse_glibc_version() {
    _value=$1
    _version=$(printf '%s\n' "$_value" | sed -n 's/.* \([0-9][0-9]*\.[0-9][0-9]*\).*/\1/p' | head -1)
    if [ -n "$_version" ]; then
        printf '%s\n' "$_version"
    fi
}

detect_glibc_version() {
    if command -v getconf > /dev/null 2>&1; then
        _glibc=$(getconf GNU_LIBC_VERSION 2>/dev/null || true)
        _version=$(parse_glibc_version "$_glibc")
        if [ -n "$_version" ]; then
            printf '%s\n' "$_version"
            return 0
        fi
    fi

    if command -v ldd > /dev/null 2>&1; then
        _ldd_version=$(ldd --version 2>&1 || true)
        case "$_ldd_version" in
            *musl*) return 1 ;;
        esac
        _version=$(parse_glibc_version "$_ldd_version")
        if [ -n "$_version" ]; then
            printf '%s\n' "$_version"
            return 0
        fi
    fi

    return 1
}

glibc_version_lt() {
    _lhs_major=$(printf '%s\n' "$1" | cut -d. -f1)
    _lhs_minor=$(printf '%s\n' "$1" | cut -d. -f2)
    _rhs_major=$(printf '%s\n' "$2" | cut -d. -f1)
    _rhs_minor=$(printf '%s\n' "$2" | cut -d. -f2)

    if [ "$_lhs_major" -lt "$_rhs_major" ]; then
        return 0
    fi
    if [ "$_lhs_major" -gt "$_rhs_major" ]; then
        return 1
    fi
    [ "$_lhs_minor" -lt "$_rhs_minor" ]
}

check_linux_compatibility() {
    _glibc_version=$(detect_glibc_version || true)
    _glibc_requirement="Microsandbox Linux releases require glibc ${LINUX_GLIBC_MIN_VERSION} or newer"

    if [ -z "$_glibc_version" ]; then
        error "${_glibc_requirement}, but a compatible glibc runtime was not detected. Please use a glibc-based Linux environment."
    fi

    if glibc_version_lt "$_glibc_version" "$LINUX_GLIBC_MIN_VERSION"; then
        error "${_glibc_requirement}, but this system has glibc ${_glibc_version}. Please use a newer glibc-based Linux environment."
    fi
}

# ---------------------------------------------------------------------------
# Version resolution
# ---------------------------------------------------------------------------

usage() {
    cat <<'USAGE'
Usage: install.sh [--channel stable|rc | --version VERSION] [--runtime vm|wasm|all]

No selection installs the latest stable release. RC selection is opt-in.
VERSION accepts a release tag or SemVer, for example v0.8.0-rc.1.

Runtime selection (--runtime or MSB_INSTALL_RUNTIME):
  vm        Native hardware-virtualized runtime (msb + libkrunfw).
  wasm      Portable WebAssembly runtime only (skips libkrunfw; no KVM needed).
            Installs the lean 13 MB bundle when Node.js >= 24 is on PATH, or
            the standalone SEA worker otherwise.
  all       Install both vm and wasm.

When omitted, defaults to vm on hosts with hardware virtualization
(macOS arm64, Linux with /dev/kvm) and wasm on Linux hosts without /dev/kvm.
Legacy --with-wasm (or MSB_INSTALL_WASM=1) is an alias for --runtime all.

Environment: MSB_INSTALL_CHANNEL, MSB_INSTALL_VERSION, MSB_INSTALL_RUNTIME,
             MSB_INSTALL_WASM, MSB_HOME.
Flags override the corresponding environment variable. Do not combine a
channel and an exact version. Selection applies only to this invocation.
USAGE
}

parse_selection() {
    CHANNEL=${MSB_INSTALL_CHANNEL:-}
    VERSION=${MSB_INSTALL_VERSION:-}
    RUNTIME=${MSB_INSTALL_RUNTIME:-}
    WITH_WASM=${MSB_INSTALL_WASM:-0}
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --channel|--version|--runtime)
                [ "$#" -ge 2 ] && [ -n "$2" ] || error "$1 requires a value"
                case "$1" in
                    --channel) CHANNEL=$2 ;;
                    --version) VERSION=$2 ;;
                    --runtime) RUNTIME=$2 ;;
                esac
                shift 2 ;;
            --with-wasm)
                WITH_WASM=1
                shift ;;
            --help|-h) usage; exit 0 ;;
            *) error "Unknown option: $1 (see --help)" ;;
        esac
    done
    [ -z "$CHANNEL" ] || [ -z "$VERSION" ] || error "Choose --channel or --version, not both"
    case "$CHANNEL" in ''|stable|rc) ;; *) error "Channel must be stable or rc" ;; esac
    CHANNEL=${CHANNEL:-stable}
    if [ -z "$RUNTIME" ] && [ "${WITH_WASM:-0}" = "1" ]; then
        RUNTIME="all"
    fi
    case "$RUNTIME" in
        ''|vm|wasm|all) ;;
        *) error "Runtime must be vm, wasm, or all" ;;
    esac
    if [ -n "$VERSION" ]; then
        VERSION=$(normalize_version "$VERSION") || error "Invalid release version"
    fi
}

resolve_runtime_choice() {
    if [ -n "$RUNTIME" ]; then
        return 0
    fi
    if [ "$OS" = "linux" ] && [ ! -e /dev/kvm ]; then
        RUNTIME="wasm"
        info "No /dev/kvm detected; defaulting to portable wasm runtime (override with --runtime vm|all)"
    else
        RUNTIME="vm"
    fi
}

has_node_24() {
    command -v node >/dev/null 2>&1 || return 1
    _node_ver=$(node --version 2>/dev/null || true)
    _node_major=$(printf '%s' "$_node_ver" | sed -n 's/^v\([0-9][0-9]*\)\..*/\1/p')
    [ -n "$_node_major" ] && [ "$_node_major" -ge 24 ]
}

verify_checksum() {
    _file="$1"
    _checksums_file="$2"
    if command -v sha256sum >/dev/null 2>&1; then
        _line=$(awk -v f="$_file" '$2 == f || $2 == "*" f || $2 == "./" f { print $1 "  " f; exit }' "$_checksums_file")
        [ -n "$_line" ] || error "Checksum entry missing for ${_file}"
        printf '%s\n' "$_line" | sha256sum -c --quiet - || error "Checksum verification failed for ${_file}"
    else
        _expected=$(awk -v f="$_file" '$2 == f || $2 == "*" f || $2 == "./" f { print $1; exit }' "$_checksums_file")
        [ -n "$_expected" ] || error "Checksum entry missing for ${_file}"
        _actual=$(shasum -a 256 "$_file" | awk '{print $1}')
        if [ "$_expected" != "$_actual" ]; then
            error "Checksum verification failed for ${_file}"
        fi
    fi
}

normalize_version() {
    # Validate before constructing a URL. Numeric prerelease identifiers cannot
    # have leading zeroes; build metadata is not a prerelease identifier.
    printf '%s\n' "$1" | awk '
        NR != 1 { exit 1 }
        {
            sub(/^v/, ""); version=$0
            if (!match(version, /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$/)) exit 1
            sub(/\+.*/, "")
            if (sub(/^[0-9]+\.[0-9]+\.[0-9]+-/, "")) {
                n=split($0, parts, ".")
                for (i=1; i<=n; i++) if (parts[i] ~ /^0[0-9]+$/) exit 1
            }
            print "v" version
        }'
}

release_records() {
    # Parse JSON structurally: notes and nested assets can contain tag_name,
    # braces or escaped quotes. Grepping those fields can select the wrong
    # release. This small parser needs only POSIX awk, not jq/Python/Node.
    LC_ALL=C awk '
        # BSD awk can rescan the whole string for each substr call. Keep
        # character lookups bounded even when GitHub returns megabytes of JSON.
        {
            line=$0 "\n"
            for (start=1; start<=length(line); start+=4096) {
                chunks[++chunk_count]=substr(line,start,4096)
                document_length+=length(chunks[chunk_count])
                chunk_ends[chunk_count]=document_length
            }
        }
        function char_at(position) {
            if (position<1 || position>document_length) return ""
            while (position>chunk_ends[chunk_index]) chunk_index++
            while (chunk_index>1 && position<=chunk_ends[chunk_index-1]) chunk_index--
            return substr(chunks[chunk_index],position-chunk_ends[chunk_index-1],1)
        }
        function fail() { failed=1; exit 1 }
        function next_token(    c,escape,i) {
            while (char_at(pos) ~ /[ \t\r\n]/ && pos<=document_length) pos++
            token=char_at(pos++); value=token
            if (token=="\"") {
                value=""
                while (pos<=document_length) {
                    c=char_at(pos++)
                    if (c=="\"") return
                    if (c ~ /[[:cntrl:]]/) fail()
                    if (c=="\\") {
                        escape=char_at(pos++)
                        if (escape=="u") {
                            for (i=0;i<4;i++) if (char_at(pos+i) !~ /^[0-9a-fA-F]$/) fail()
                            pos+=4
                        } else if (escape !~ /^["\\\/bfnrt]$/) fail()
                        # Escaped release identifiers are deliberately rejected;
                        # arbitrary escapes in descriptions are simply skipped.
                        c="?"
                    }
                    value=value c
                }
                fail()
            }
            if (token ~ /[0-9tfn-]/ && token!="") {
                pos--; token="literal"; value=""
                while (char_at(pos) ~ /[0-9A-Za-z.eE+-]/ && pos<=document_length) value=value char_at(pos++)
                if (value !~ /^(true|false|null|-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?)$/) fail()
            }
        }
        function item(depth,    key,kind,v) {
            if (depth>64) fail()
            if (token=="{") {
                next_token()
                if (token!="}") while (1) {
                    if (token!="\"") fail()
                    key=value; next_token(); if (token!=":") fail()
                    next_token(); kind=token; v=value
                    if (depth==record_depth && (key=="tag_name" || key=="draft" || key=="prerelease")) {
                        if (key in fields) fail()
                        if (key=="tag_name" && kind!="\"") fail()
                        if (key!="tag_name" && (kind!="literal" || v !~ /^(true|false)$/)) fail()
                        fields[key]=v
                    }
                    item(depth+1)
                    if (token=="}") break
                    if (token!=",") fail()
                    next_token()
                }
                next_token()
            } else if (token=="[") {
                next_token()
                if (token!="]") while (1) {
                    item(depth+1)
                    if (token=="]") break
                    if (token!=",") fail()
                    next_token()
                }
                next_token()
            } else if (token=="\"" || token=="literal") next_token()
            else fail()
        }
        function record(    key) {
            for (key in fields) delete fields[key]
            if (token!="{") fail()
            item(record_depth)
            if (!("tag_name" in fields) || !("draft" in fields) || !("prerelease" in fields)) fail()
            if (fields["tag_name"] ~ /^v[0-9A-Za-z.+-]+$/)
                print fields["tag_name"] " " fields["draft"] " " fields["prerelease"]
            count++
        }
        END {
            if (failed) exit 1
            pos=1; next_token(); if (token!="[") fail()
            record_depth=1; next_token()
            if (token!="]") while (1) {
                record()
                if (token=="]") break
                if (token!=",") fail()
                next_token()
            }
            next_token(); if (token!="") fail()
            print "#" (count+0)
        }'
}

select_rc() {
    awk '
        # Compare integer strings without awk floating-point rounding.
        function numbercmp(a,b) {
            if (length(a)!=length(b)) return length(a)>length(b) ? 1 : -1
            return ("x" a > "x" b) ? 1 : (("x" a < "x" b) ? -1 : 0)
        }
        function versioncmp(a,b,    aa,bb,i,c) {
            split(a,aa,/[^0-9]+/); split(b,bb,/[^0-9]+/)
            for (i=2;i<=4;i++) { c=numbercmp(aa[i],bb[i]); if (c) return c }
            return 0
        }
        $2=="false" && $3=="false" && $1 ~ /^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(\+[0-9A-Za-z.-]+)?$/ {
            if (!stable || versioncmp($1,stable)>0) stable=$1
        }
        $2=="false" && $3=="true" && $1 ~ /^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-rc\.(0|[1-9][0-9]*)$/ {
            candidate=$1; sequence=$1; sub(/^.*-rc\./,"",sequence)
            comparison=versioncmp(candidate,best)
            if (!best || comparison>0 || (comparison==0 && numbercmp(sequence,best_sequence)>0)) {
                best=candidate; best_sequence=sequence
            }
        }
        END {
            # A final release retires its candidates, including older trains.
            if (!best || (stable && versioncmp(best,stable)<=0)) exit 1
            print best
        }'
}

resolve_version() {
    [ -z "$VERSION" ] || return 0
    if [ "$CHANNEL" = stable ]; then
        get_latest_version
        VERSION=$(normalize_version "$VERSION") || error "Invalid latest release version"
        # GitHub latest excludes prereleases. Also reject a misclassified tag.
        _core=${VERSION%%+*}
        case "$_core" in *-*) error "Latest release is not stable" ;; esac
        return
    fi
    _page=1
    _records=""
    while [ "$_page" -le 100 ]; do
        _json=$(curl -fsSL "https://api.github.com/repos/${GITHUB_REPO}/releases?per_page=100&page=${_page}") || error "Could not list RC releases"
        _batch=$(printf '%s\n' "$_json" | release_records) || error "Invalid release list from GitHub"
        _count=$(printf '%s\n' "$_batch" | tail -1)
        _records="${_records}
${_batch}"
        [ "$_count" = '#100' ] || break
        _page=$((_page + 1))
    done
    [ "$_page" -le 100 ] || error "Release list exceeded pagination limit; use --version"
    VERSION=$(printf '%s\n' "$_records" | select_rc) || error "No active RC release found; use --version to select an older candidate"
}

get_latest_version() {
    _url="https://api.github.com/repos/${GITHUB_REPO}/releases/latest"
    VERSION=$(curl -fsSL "$_url" | grep '"tag_name"' | head -1 | sed 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/')

    if [ -z "$VERSION" ]; then
        error "Could not determine latest release version"
    fi
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

main() {
    parse_selection "$@"
    need_cmd curl
    need_cmd tar
    need_cmd uname
    need_cmd find
    if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
        error "required command not found: sha256sum or shasum"
    fi

    printf "\n"
    printf "  ${BOLD}Microsandbox Installer${RESET}\n"
    printf "\n"

    detect_platform
    info "Detected platform: $TARGET"

    if [ "$OS" = "linux" ]; then
        check_linux_compatibility
    fi

    resolve_runtime_choice
    info "Selected runtime: $RUNTIME"

    resolve_version
    info "Selected version: $VERSION"

    _base_url="https://github.com/${GITHUB_REPO}/releases/download/${VERSION}"
    _checksums="checksums.sha256"
    _tmp_dir=$(mktemp -d)
    trap 'rm -rf "$_tmp_dir"' EXIT

    download "${_base_url}/${_checksums}" "${_tmp_dir}/${_checksums}"
    cd "$_tmp_dir"

    prepare_install_dir
    (umask 022; mkdir -p -m 755 "$BIN_DIR")

    if [ "$RUNTIME" = "wasm" ]; then
        # Exclusive wasm install: fetch standalone msb binary only (skip libkrunfw).
        _msb_asset="msb-${TARGET}"
        info "Downloading msb (${_msb_asset})..."
        download "${_base_url}/${_msb_asset}" "${_tmp_dir}/${_msb_asset}"
        info "Verifying checksum..."
        verify_checksum "$_msb_asset" "$_checksums"
        success "Checksum verified"

        install -m 755 "$_msb_asset" "$BIN_DIR/msb"
        ln -sf msb "$BIN_DIR/microsandbox"
        success "Installed msb to $BIN_DIR/msb"
        success "Linked microsandbox -> msb in $BIN_DIR/"
    else
        _bundle="microsandbox-${TARGET}.tar.gz"
        info "Downloading microsandbox..."
        download "${_base_url}/${_bundle}" "${_tmp_dir}/${_bundle}"

        info "Verifying checksum..."
        verify_checksum "$_bundle" "$_checksums"
        success "Checksum verified"

        info "Extracting..."
        tar -xzf "$_bundle"
        resolve_libkrunfw_artifact

        # Install binaries.
        # install(1) unlinks the target first, so the binary gets a fresh inode
        # even if a previous version is running. Bound newly created bin/lib dirs
        # to 0755 so a permissive umask or inherited ACL cannot make them
        # group-writable inside an existing 0755 install root.
        install -m 755 msb "$BIN_DIR/msb"

        # Also expose the binary as `microsandbox` so users can invoke it under
        # either name (matches the entry point shipped by the SDK packages).
        ln -sf msb "$BIN_DIR/microsandbox"

        # Install libkrunfw. Use install(1) on Linux (handles running binaries).
        # On macOS, cp+mv for a fresh inode — macOS caches code signatures on the
        # vnode, so overwriting a running library in-place can cause issues.
        (umask 022; mkdir -p -m 755 "$LIB_DIR")
        if [ "$OS" = "linux" ]; then
            install -m 644 "$LIBKRUNFW_FILE" "$LIB_DIR/$LIBKRUNFW_FILE"
            ln -sf "$LIBKRUNFW_FILE" "$LIB_DIR/libkrunfw.so.${LIBKRUNFW_ABI}"
            ln -sf "libkrunfw.so.${LIBKRUNFW_ABI}" "$LIB_DIR/libkrunfw.so"
        elif [ "$OS" = "darwin" ]; then
            cp "$LIBKRUNFW_FILE" "$LIB_DIR/${LIBKRUNFW_FILE}.tmp" && mv "$LIB_DIR/${LIBKRUNFW_FILE}.tmp" "$LIB_DIR/$LIBKRUNFW_FILE"
            ln -sf "$LIBKRUNFW_FILE" "$LIB_DIR/libkrunfw.dylib"
        fi

        success "Installed msb to $BIN_DIR/msb"
        success "Linked microsandbox -> msb in $BIN_DIR/"
        success "Installed libkrunfw to $LIB_DIR/"
    fi

    if [ "$RUNTIME" = "wasm" ] || [ "$RUNTIME" = "all" ]; then
        if has_node_24; then
            _wasm_bundle="msb-wasm-bundle.tar.gz"
            info "Node.js >= 24 detected; downloading lean wasm bundle (${_wasm_bundle})..."
        else
            _wasm_bundle="msb-wasm-worker-${TARGET}.tar.gz"
            info "Downloading standalone wasm worker (${_wasm_bundle})..."
        fi
        download "${_base_url}/${_wasm_bundle}" "${_tmp_dir}/${_wasm_bundle}"
        info "Verifying wasm runtime checksum..."
        verify_checksum "$_wasm_bundle" "$_checksums"
        _wasm_dir="$INSTALL_DIR/wasm"
        _wasm_stage=$(mktemp -d "$INSTALL_DIR/.wasm-stage-XXXXXXXX")
        tar -xzf "$_wasm_bundle" -C "$_wasm_stage"
        _wasm_backup=$(mktemp -d "$INSTALL_DIR/.wasm-backup-XXXXXXXX")
        if [ -e "$_wasm_dir" ]; then
            mv "$_wasm_dir" "$_wasm_backup/wasm"
        fi
        if ! mv "$_wasm_stage" "$_wasm_dir"; then
            if [ -e "$_wasm_backup/wasm" ] && ! mv "$_wasm_backup/wasm" "$_wasm_dir"; then
                printf 'Rollback failed. Previous runtime preserved at %s/wasm\n' "$_wasm_backup" >&2
            fi
            return 1
        fi
        rm -rf "$_wasm_backup"
        success "Installed wasm runtime to $_wasm_dir/"
    fi

    link_commands

    success "Installation complete! Run '$COMMAND_HINT --help' to get started."
    printf "\n"
}

main "$@"
