#!/bin/sh
set -eu
umask 022

REPO="egeominotti/haldir"
DOWNLOAD_BASE="${HALDIR_DOWNLOAD_BASE:-https://github.com/$REPO}"
VERSION="${HALDIR_VERSION:-latest}"
BIN_DIR="${HALDIR_INSTALL_DIR:-}"
BIN_DIR_EXPLICIT=0
if [ -n "$BIN_DIR" ]; then
    BIN_DIR_EXPLICIT=1
fi
PROFILE_EXPLICIT=0
if [ -n "${HALDIR_PROFILE:-}" ]; then
    PROFILE="$HALDIR_PROFILE"
    PROFILE_EXPLICIT=1
else
    PROFILE="default"
fi
OFFLINE_DIR="${HALDIR_OFFLINE_DIR:-}"
CONFIG_PATH=""
NO_MODIFY_PATH="${HALDIR_NO_MODIFY_PATH:-0}"
VERIFY_ATTESTATION="${HALDIR_VERIFY_ATTESTATION:-0}"
DO_FROM_SOURCE=0
DO_SYSTEMD=0
DO_UNINSTALL=0
DO_ROLLBACK=0
DO_DOCTOR=0
DRY_RUN=0
JSON_OUTPUT=0
FORCE=0
QUIET=0
ALLOW_HTTP=0
SYSTEMD_USER="haldir"
SYSTEMD_GROUP="haldir"
SYSTEMD_CONFIG_DIR="/etc/haldir"
SYSTEMD_CONFIG="/etc/haldir/haldir.toml"
SYSTEMD_DATA_DIR="/var/lib/haldir"
SYSTEMD_UNIT="/etc/systemd/system/haldir.service"
TMP_DIR=""
TMP_DEST=""
SCRIPT_PATH="$0"
TARGET_OS=""
TARGET_ARCH=""
LIBC_SUFFIX=""
BIN_NAME=""
ARCHIVE_NAME=""
EXTRACTED_NAME=""
INSTALLED_VERSION=""
VERIFIED_SHA256=""
JSON_EMITTED=0
JSON_STATUS="ok"
JSON_ACTION="install"
JSON_VERSION=""
JSON_BINARY=""
JSON_CHECKSUM="none"
JSON_ATTESTATION=0
JSON_ERROR=""

# --- Colors (TTY, NO_COLOR, TERM=dumb aware) ---
C_RESET=""
C_BOLD=""
C_DIM=""
C_ACCENT=""
C_TITLE=""
C_OK=""
C_WARN=""
C_ERR=""
C_ERR_RESET=""
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-}" != "dumb" ]; then
    ESC="$(printf '\033')"
    case "${COLORTERM:-}" in
        truecolor|24bit)
            C_RESET="${ESC}[0m"
            C_BOLD="${ESC}[1m"
            C_DIM="${ESC}[38;2;120;132;156m"
            C_ACCENT="${ESC}[38;2;0;229;255m"
            C_TITLE="${ESC}[38;2;183;132;255m"
            C_OK="${ESC}[38;2;80;250;123m"
            C_WARN="${ESC}[38;2;255;196;61m"
            C_ERR="${ESC}[38;2;255;85;85m"
            ;;
        *)
            C_RESET="${ESC}[0m"
            C_BOLD="${ESC}[1m"
            C_DIM="${ESC}[2m"
            C_ACCENT="${ESC}[36m"
            C_TITLE="${ESC}[35m"
            C_OK="${ESC}[32m"
            C_WARN="${ESC}[33m"
            C_ERR="${ESC}[31m"
            ;;
    esac
fi
if [ -t 2 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-}" != "dumb" ]; then
    ESC="$(printf '\033')"
    C_ERR="${ESC}[31m"
    C_ERR_RESET="${ESC}[0m"
else
    C_ERR=""
    C_ERR_RESET=""
fi

cleanup() {
    if [ -n "$TMP_DEST" ] && [ -f "$TMP_DEST" ]; then
        rm -f "$TMP_DEST"
    fi
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
}
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
trap cleanup EXIT

json_escape() {
    printf '%s' "$1" | awk '
        BEGIN { ORS = "" }
        {
            if (NR > 1) {
                printf "\\n"
            }
            n = length($0)
            for (i = 1; i <= n; i++) {
                c = substr($0, i, 1)
                if (c == "\\") {
                    printf "\\\\"
                } else if (c == "\"") {
                    printf "\\\""
                } else if (c == "\t") {
                    printf "\\t"
                } else if (c == "\r") {
                    printf "\\r"
                } else if (c == "\b") {
                    printf "\\b"
                } else if (c == "\f") {
                    printf "\\f"
                } else {
                    printf "%s", c
                }
            }
        }
    '
}

json_bool() {
    if [ "$1" -eq 1 ]; then
        printf 'true'
    else
        printf 'false'
    fi
}

emit_json() {
    if [ "$JSON_OUTPUT" -ne 1 ] || [ "$JSON_EMITTED" -eq 1 ]; then
        return 0
    fi
    JSON_EMITTED=1
    j_status="$(json_escape "$JSON_STATUS")"
    j_action="$(json_escape "$JSON_ACTION")"
    j_dry_run="$(json_bool "$DRY_RUN")"
    j_target="$(json_escape "$BIN_NAME")"
    j_version="$(json_escape "$JSON_VERSION")"
    j_binary="$(json_escape "$JSON_BINARY")"
    j_profile="$(json_escape "$PROFILE")"
    j_checksum="$(json_escape "$JSON_CHECKSUM")"
    j_attestation="$(json_bool "$JSON_ATTESTATION")"
    j_systemd="$(json_bool "$DO_SYSTEMD")"
    if [ -n "$JSON_ERROR" ]; then
        j_error="$(json_escape "$JSON_ERROR")"
        printf '{"status":"%s","action":"%s","dry_run":%s,"target":"%s","version":"%s","binary":"%s","profile":"%s","checksum":"%s","attestation":%s,"systemd":%s,"error":"%s"}\n' \
            "$j_status" "$j_action" "$j_dry_run" "$j_target" "$j_version" "$j_binary" "$j_profile" "$j_checksum" "$j_attestation" "$j_systemd" "$j_error"
    else
        printf '{"status":"%s","action":"%s","dry_run":%s,"target":"%s","version":"%s","binary":"%s","profile":"%s","checksum":"%s","attestation":%s,"systemd":%s}\n' \
            "$j_status" "$j_action" "$j_dry_run" "$j_target" "$j_version" "$j_binary" "$j_profile" "$j_checksum" "$j_attestation" "$j_systemd"
    fi
}

die() {
    printf '%sError:%s %s\n' "$C_ERR" "$C_ERR_RESET" "$1" >&2
    if [ "$JSON_OUTPUT" -eq 1 ]; then
        JSON_STATUS="error"
        JSON_ERROR="$1"
        emit_json
    fi
    exit 1
}

warn() {
    if [ "$QUIET" -eq 0 ]; then
        printf '  %s!%s %s\n' "$C_WARN" "$C_RESET" "$1" >&2
    fi
}

step() {
    if [ "$QUIET" -eq 0 ]; then
        printf '  %s✓%s %-12s %s\n' "$C_OK" "$C_RESET" "$1" "$2"
    fi
}

print_banner() {
    subtitle="$1"
    if [ "$QUIET" -eq 0 ]; then
        printf '\n%s[>]%s %sHALDIR installer%s  %s%s%s\n' \
            "$C_ACCENT" "$C_RESET" "$C_BOLD$C_TITLE" "$C_RESET" "$C_DIM" "$subtitle" "$C_RESET"
        printf '    %sGuardian of the Perimeter · Trap AI Agents · Drop Wire-Speed%s\n\n' \
            "$C_DIM" "$C_RESET"
    fi
}

usage() {
    cat <<EOF
Usage: install.sh [OPTIONS]

Options:
  --version <ver>       Install specific release version (e.g. 0.1.0 or v0.1.0; default: latest)
  --profile <name>      Starter decoy pack profile: default|wordpress|api|mcp|k8s (default: default)
  --offline-dir <dir>   Air-gapped install from local directory containing archive & SHA256SUMS
  --from-source         Build and install from a local Haldir git checkout (cargo --locked)
  --bin-dir <dir>       Target install directory (default: \$HOME/.haldir/bin, or /usr/local/bin with --systemd)
  --config <path>       Optional haldir.toml path for --doctor validation
  --no-modify-path      Do not edit shell profile files to add bin dir to PATH
  --verify-attestation  Verify GitHub Sigstore build provenance via 'gh attestation verify'
  --systemd             Install and start hardened Linux systemd service (haldir.service)
  --rollback            Atomically restore previous binary from haldir.prev
  --doctor              Run non-destructive preflight, config, key-permission, and XDP checks
  --uninstall           Remove haldir binary (and systemd unit when combined with --systemd)
  --dry-run             Print resolved plan (and unit file for --systemd) without modifying disk
  --json                Emit machine-readable JSON result (suppresses human UI output)
  -f, --force           Reinstall even if requested version is already installed
  -q, --quiet           Suppress non-error output
  -h, --help            Show this help message

Environment variables:
  HALDIR_DOWNLOAD_BASE       Release host base URL (default: https://github.com/$REPO)
  HALDIR_VERSION             Default version (overridden by --version)
  HALDIR_PROFILE             Default init profile (overridden by --profile)
  HALDIR_OFFLINE_DIR         Default air-gapped artifact directory (overridden by --offline-dir)
  HALDIR_INSTALL_DIR         Default install directory (overridden by --bin-dir)
  HALDIR_NO_MODIFY_PATH      Set to 1 to skip PATH modification
  HALDIR_VERIFY_ATTESTATION  Set to 1 to require GitHub attestation verification
  CARGO_TARGET_DIR           Optional Cargo target dir for --from-source
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --version)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--version requires a value"
            VERSION="$2"
            shift 2
            ;;
        --profile)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--profile requires a value (default|wordpress|api|mcp|k8s)"
            PROFILE="$2"
            PROFILE_EXPLICIT=1
            shift 2
            ;;
        --offline-dir)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--offline-dir requires a directory path"
            OFFLINE_DIR="$2"
            shift 2
            ;;
        --from-source)
            DO_FROM_SOURCE=1
            shift
            ;;
        --bin-dir)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--bin-dir requires a directory path"
            BIN_DIR="$2"
            BIN_DIR_EXPLICIT=1
            shift 2
            ;;
        --config)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--config requires a file path"
            CONFIG_PATH="$2"
            shift 2
            ;;
        --no-modify-path)
            NO_MODIFY_PATH=1
            shift
            ;;
        --verify-attestation)
            VERIFY_ATTESTATION=1
            shift
            ;;
        --systemd)
            DO_SYSTEMD=1
            shift
            ;;
        --rollback)
            DO_ROLLBACK=1
            shift
            ;;
        --doctor)
            DO_DOCTOR=1
            shift
            ;;
        --uninstall)
            DO_UNINSTALL=1
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --json)
            JSON_OUTPUT=1
            QUIET=1
            shift
            ;;
        -f|--force)
            FORCE=1
            shift
            ;;
        -q|--quiet)
            QUIET=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "unknown option '$1' (run with --help)"
            ;;
    esac
done

if [ -z "$BIN_DIR" ]; then
    if [ "$DO_SYSTEMD" -eq 1 ]; then
        BIN_DIR="/usr/local/bin"
    else
        [ -n "${HOME:-}" ] || die "HOME is unset; pass --bin-dir <dir>"
        BIN_DIR="${HOME}/.haldir/bin"
    fi
fi
TARGET_BIN="${BIN_DIR%/}/haldir"
PREV_BIN="${TARGET_BIN}.prev"
JSON_BINARY="$TARGET_BIN"

validate_profile() {
    case "$PROFILE" in
        default|wordpress|api|mcp|k8s)
            return 0
            ;;
        *)
            die "invalid profile '$PROFILE' (expected: default, wordpress, api, mcp, or k8s)"
            ;;
    esac
}

validate_base_url() {
    case "$DOWNLOAD_BASE" in
        https://*)
            ALLOW_HTTP=0
            ;;
        http://*@*)
            die "insecure or unsupported HALDIR_DOWNLOAD_BASE '$DOWNLOAD_BASE' (userinfo in http:// URL is forbidden)"
            ;;
        http://*)
            if printf '%s\n' "$DOWNLOAD_BASE" | grep -Eq '^http://(127\.0\.0\.1|localhost)(:[0-9]+)?(/.*)?$'; then
                ALLOW_HTTP=1
            else
                die "insecure or unsupported HALDIR_DOWNLOAD_BASE '$DOWNLOAD_BASE' (use https://, or http://127.0.0.1/localhost for local tests)"
            fi
            ;;
        *)
            die "insecure or unsupported HALDIR_DOWNLOAD_BASE '$DOWNLOAD_BASE' (use https://, or http://127.0.0.1/localhost for local tests)"
            ;;
    esac
}

normalize_version() {
    raw="$1"
    if [ "$raw" = "latest" ]; then
        printf '%s\n' "latest"
        return 0
    fi
    stripped="${raw#v}"
    if ! printf '%s\n' "$stripped" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
        die "invalid version '$raw' (expected 'latest' or semver X.Y.Z[-pre])"
    fi
    printf 'v%s\n' "$stripped"
}

detect_platform() {
    os="$(uname -s)"
    arch="$(uname -m)"
    LIBC_SUFFIX=""
    case "$os" in
        Darwin)
            TARGET_OS="darwin"
            case "$arch" in
                arm64|aarch64)
                    TARGET_ARCH="arm64"
                    ;;
                x86_64)
                    if [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || printf '0')" = "1" ]; then
                        TARGET_ARCH="arm64"
                    else
                        TARGET_ARCH="x64"
                    fi
                    ;;
                *)
                    die "unsupported macOS architecture '$arch'"
                    ;;
            esac
            ;;
        Linux)
            TARGET_OS="linux"
            case "$arch" in
                x86_64|amd64) TARGET_ARCH="x64" ;;
                aarch64|arm64) TARGET_ARCH="arm64" ;;
                *) die "unsupported Linux architecture '$arch'" ;;
            esac
            is_musl=0
            ldd_out="$(ldd --version 2>&1 || true)"
            if [ -f /etc/alpine-release ]; then
                is_musl=1
            elif printf '%s\n' "$ldd_out" | grep -qi musl; then
                is_musl=1
            elif printf '%s\n' "$ldd_out" | grep -Eqi 'glibc|gnu libc'; then
                is_musl=0
            else
                has_glibc_ld=0
                for glibc_ld in /lib64/ld-linux-*.so.* /lib/ld-linux-*.so.* /lib/*/ld-linux-*.so.*; do
                    if [ -e "$glibc_ld" ]; then
                        has_glibc_ld=1
                        break
                    fi
                done
                if [ "$has_glibc_ld" -eq 0 ]; then
                    for musl_ld in /lib/ld-musl-*.so.1; do
                        if [ -e "$musl_ld" ]; then
                            is_musl=1
                            break
                        fi
                    done
                fi
            fi
            if [ "$is_musl" -eq 1 ]; then
                LIBC_SUFFIX="-musl"
            fi
            ;;
        *)
            die "unsupported operating system '$os' (supported: macOS, Linux)"
            ;;
    esac
    BIN_NAME="haldir-${TARGET_OS}-${TARGET_ARCH}${LIBC_SUFFIX}"
    ARCHIVE_NAME="${BIN_NAME}.tar.gz"
}

fetch_file() {
    url="$1"
    dest="$2"
    if command -v curl >/dev/null 2>&1; then
        if [ "$ALLOW_HTTP" -eq 1 ]; then
            curl -fsSL --proto '=http' --proto-redir '=http' --retry 3 --max-time 120 -o "$dest" "$url"
        else
            curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 --max-time 120 -o "$dest" "$url"
        fi
    elif command -v wget >/dev/null 2>&1; then
        if [ "$ALLOW_HTTP" -eq 1 ]; then
            wget -q -T 120 -O "$dest" "$url"
        else
            wget -q --https-only -T 120 -O "$dest" "$url"
        fi
    else
        die "neither 'curl' nor 'wget' found"
    fi
}

resolve_tag() {
    normalized="$1"
    if [ "$normalized" != "latest" ]; then
        printf '%s\n' "$normalized"
        return 0
    fi
    latest_url="${DOWNLOAD_BASE%/}/releases/latest"
    eff_url=""
    if command -v curl >/dev/null 2>&1; then
        if [ "$ALLOW_HTTP" -eq 1 ]; then
            eff_url="$(curl -fsSIL --proto '=http' --proto-redir '=http' --max-time 30 -o /dev/null -w '%{url_effective}' "$latest_url" 2>/dev/null || true)"
        else
            eff_url="$(curl -fsSIL --proto '=https' --proto-redir '=https' --tlsv1.2 --max-time 30 -o /dev/null -w '%{url_effective}' "$latest_url" 2>/dev/null || true)"
        fi
    elif command -v wget >/dev/null 2>&1; then
        loc_line="$(wget --max-redirect=0 -S --spider "$latest_url" 2>&1 | awk '/^[[:space:]]*[Ll]ocation:/ { print $2 }' | tr -d '\r' | tail -n 1 || true)"
        eff_url="$loc_line"
    else
        die "neither 'curl' nor 'wget' found"
    fi
    tag="${eff_url##*/}"
    case "$tag" in
        v[0-9]*.[0-9]*.[0-9]*)
            normalize_version "$tag"
            ;;
        *)
            die "failed to resolve latest release tag from '$latest_url' (got '${eff_url:-empty}')"
            ;;
    esac
}

compute_sha256() {
    file_path="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file_path" | awk '{ print tolower($1) }'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file_path" | awk '{ print tolower($1) }'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$file_path" | awk '{ print tolower($NF) }'
    else
        die "no SHA-256 tool found (install sha256sum, shasum, or openssl)"
    fi
}

verify_checksum() {
    archive_path="$1"
    sums_path="$2"
    expected="$(awk -v target="$ARCHIVE_NAME" '$2 == target || $2 == ("*" target) { print tolower($1); exit }' "$sums_path")"
    if [ -z "$expected" ]; then
        die "SHA256SUMS has no entry for '$ARCHIVE_NAME'"
    fi
    if ! printf '%s\n' "$expected" | grep -Eq '^[0-9a-f]{64}$'; then
        die "malformed SHA-256 digest in SHA256SUMS for '$ARCHIVE_NAME'"
    fi
    actual="$(compute_sha256 "$archive_path")"
    if [ "$actual" != "$expected" ]; then
        die "SHA-256 mismatch for '$ARCHIVE_NAME' (expected $expected, got $actual)"
    fi
    VERIFIED_SHA256="$actual"
}

verify_tar_entries() {
    archive_path="$1"
    list_file="$TMP_DIR/tar.list"
    verbose_file="$TMP_DIR/tar.verbose"
    tar -tzf "$archive_path" > "$list_file" 2>/dev/null || die "failed to list archive '$ARCHIVE_NAME'"
    tar -tvzf "$archive_path" > "$verbose_file" 2>/dev/null || die "failed to inspect archive '$ARCHIVE_NAME'"

    # Pure POSIX line-by-line check (zero pipe SIGPIPE): require exactly 1 flat binary entry.
    count=0
    found_entry=""
    while IFS= read -r entry; do
        case "$entry" in
            "") die "archive contains empty entry" ;;
            /*) die "refusing archive containing absolute path '$entry'" ;;
            *..*) die "refusing archive containing parent traversal '$entry'" ;;
            */*) die "refusing archive containing nested path '$entry'" ;;
        esac
        if [ "$entry" != "$BIN_NAME" ] && [ "$entry" != "haldir" ]; then
            die "refusing archive containing unexpected entry '$entry'"
        fi
        count=$((count + 1))
        found_entry="$entry"
    done < "$list_file"
    if [ "$count" -ne 1 ]; then
        die "refusing archive: expected exactly 1 entry ('$BIN_NAME' or 'haldir'), found $count"
    fi

    while IFS= read -r line; do
        case "$line" in
            -*) ;;
            *) die "refusing archive containing non-regular entry" ;;
        esac
    done < "$verbose_file"

    EXTRACTED_NAME="$found_entry"
}

render_systemd_unit() {
    cat <<EOF
[Unit]
Description=Haldir Active Deception Perimeter & Anti-AI Honeypot
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$SYSTEMD_USER
Group=$SYSTEMD_GROUP
ExecStart=$TARGET_BIN run --config $SYSTEMD_CONFIG
ExecReload=/bin/kill -HUP \$MAINPID
Restart=on-failure
RestartSec=3
LimitNOFILE=65536
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$SYSTEMD_DATA_DIR
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
ProtectProc=invisible
ProcSubset=pid
PrivateUsers=true
RestrictSUIDSGID=true
RestrictNamespaces=true
RestrictRealtime=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources @mount @raw-io @reboot @swap @clock @module @debug @obsolete
LockPersonality=true
MemoryDenyWriteExecute=true
CapabilityBoundingSet=
MemoryMax=256M
TasksMax=256

[Install]
WantedBy=multi-user.target
EOF
}

parse_admin_metrics_url() {
    cfg_path="$1"
    addr=""
    if [ -n "$cfg_path" ] && [ -f "$cfg_path" ]; then
        addr="$(awk '
            /^\[http\][[:space:]]*$/ { in_http=1; next }
            /^\[/ { in_http=0 }
            in_http && /^[[:space:]]*admin_listen_addr[[:space:]]*=/ {
                sub(/^[^=]*=/, "")
                sub(/#.*$/, "")
                gsub(/[[:space:]"]/, "")
                print
                exit
            }
        ' "$cfg_path")"
    fi
    if [ -z "$addr" ]; then
        addr="127.0.0.1:9090"
    fi
    case "$addr" in
        \[*\]:*)
            host="${addr#\[}"
            host="${host%%\]*}"
            port="${addr##*:}"
            if [ "$host" = "::" ]; then
                host="::1"
            fi
            printf 'http://[%s]:%s/metrics\n' "$host" "$port"
            ;;
        *:*)
            host="${addr%:*}"
            port="${addr##*:}"
            if [ "$host" = "0.0.0.0" ]; then
                host="127.0.0.1"
            fi
            printf 'http://%s:%s/metrics\n' "$host" "$port"
            ;;
        *)
            printf 'http://127.0.0.1:9090/metrics\n'
            ;;
    esac
}

parse_storage_data_dir() {
    cfg_path="$1"
    sqlite_val=""
    if [ -n "$cfg_path" ] && [ -f "$cfg_path" ]; then
        sqlite_val="$(awk '
            /^\[storage\][[:space:]]*$/ { in_storage=1; next }
            /^\[/ { in_storage=0 }
            in_storage && /^[[:space:]]*sqlite_path[[:space:]]*=/ {
                sub(/^[^=]*=/, "")
                sub(/#.*$/, "")
                gsub(/^[[:space:]]*"|"[[:space:]]*$/, "")
                gsub(/^[[:space:]]+|[[:space:]]+$/, "")
                print
                exit
            }
        ' "$cfg_path")"
    fi
    if [ -n "$sqlite_val" ]; then
        sqlite_dir="$(dirname "$sqlite_val")"
        case "$sqlite_dir" in
            /*) printf '%s\n' "$sqlite_dir" ;;
            *)
                cfg_dir="$(dirname "$cfg_path")"
                if [ -d "${cfg_dir}/${sqlite_dir}" ]; then
                    printf '%s\n' "${cfg_dir}/${sqlite_dir}"
                else
                    printf '%s\n' "$sqlite_dir"
                fi
                ;;
        esac
    fi
}

ensure_systemd_user() {
    if id "$SYSTEMD_USER" >/dev/null 2>&1; then
        return 0
    fi
    if command -v groupadd >/dev/null 2>&1 && command -v useradd >/dev/null 2>&1; then
        if ! getent group "$SYSTEMD_GROUP" >/dev/null 2>&1; then
            groupadd --system "$SYSTEMD_GROUP"
        fi
        nologin="/usr/sbin/nologin"
        [ -x "$nologin" ] || nologin="/sbin/nologin"
        [ -x "$nologin" ] || nologin="/bin/false"
        useradd --system --no-create-home --shell "$nologin" --gid "$SYSTEMD_GROUP" "$SYSTEMD_USER"
    elif command -v addgroup >/dev/null 2>&1 && command -v adduser >/dev/null 2>&1; then
        addgroup -S "$SYSTEMD_GROUP" 2>/dev/null || true
        adduser -S -D -H -G "$SYSTEMD_GROUP" -s /sbin/nologin "$SYSTEMD_USER"
    else
        die "cannot create system user '$SYSTEMD_USER' (missing useradd/adduser)"
    fi
}

guard_systemd_existing_keys() {
    data_dir="$1"
    for secret_file in haldir-node.key haldir-mldsa65.sk ssh_host_ed25519_key; do
        if [ -e "${data_dir}/${secret_file}" ] && [ "$FORCE" -eq 0 ]; then
            die "refusing to overwrite existing key '${data_dir}/${secret_file}' while initializing missing ${SYSTEMD_CONFIG}; restore ${SYSTEMD_CONFIG} or re-run with --force"
        fi
    done
}

check_systemd_health() {
    cfg_path="$1"
    health_url="$(parse_admin_metrics_url "$cfg_path")"
    healthy=0
    attempt=1
    while [ "$attempt" -le 5 ]; do
        if command -v curl >/dev/null 2>&1 && curl -fsS --max-time 2 "$health_url" >/dev/null 2>&1; then
            healthy=1
            break
        elif command -v wget >/dev/null 2>&1 && wget -q -T 2 -O /dev/null "$health_url" >/dev/null 2>&1; then
            healthy=1
            break
        fi
        sleep 1
        attempt=$((attempt + 1))
    done
    if [ "$healthy" -eq 1 ]; then
        step "Systemd" "haldir.service active ($health_url)"
    else
        warn "haldir.service started but healthcheck did not answer at $health_url after 5 retries"
    fi
}

provision_systemd() {
    [ "$TARGET_OS" = "linux" ] || die "--systemd is supported only on Linux"
    [ "$(id -u)" -eq 0 ] || die "--systemd requires root privileges (re-run with sudo)"
    command -v systemctl >/dev/null 2>&1 || die "systemctl not found"

    ensure_systemd_user
    install -d -m 0750 -o "$SYSTEMD_USER" -g "$SYSTEMD_GROUP" "$SYSTEMD_DATA_DIR"
    install -d -m 0750 -o root -g "$SYSTEMD_GROUP" "$SYSTEMD_CONFIG_DIR"

    if [ ! -f "$SYSTEMD_CONFIG" ]; then
        guard_systemd_existing_keys "$SYSTEMD_DATA_DIR"
        # Pass --profile and --data-dir so haldir init writes /var/lib/haldir/{haldir.db,ssh_host_ed25519_key,haldir-node.key,haldir-mldsa65.{pk,sk},audit.jsonl}
        if [ "$FORCE" -eq 1 ]; then
            "$TARGET_BIN" init --profile "$PROFILE" --output "$SYSTEMD_CONFIG" --data-dir "$SYSTEMD_DATA_DIR" --force >/dev/null
        else
            "$TARGET_BIN" init --profile "$PROFILE" --output "$SYSTEMD_CONFIG" --data-dir "$SYSTEMD_DATA_DIR" >/dev/null
        fi
        chown "root:${SYSTEMD_GROUP}" "$SYSTEMD_CONFIG"
        chmod 0640 "$SYSTEMD_CONFIG"
        chown -R "${SYSTEMD_USER}:${SYSTEMD_GROUP}" "$SYSTEMD_DATA_DIR"
        for secret_file in haldir-node.key haldir-mldsa65.sk ssh_host_ed25519_key; do
            if [ -f "${SYSTEMD_DATA_DIR}/${secret_file}" ]; then
                chmod 0600 "${SYSTEMD_DATA_DIR}/${secret_file}"
            fi
        done
        step "Profile" "$PROFILE ($SYSTEMD_CONFIG)"
    else
        warn "Preserving existing $SYSTEMD_CONFIG"
    fi

    render_systemd_unit > "$SYSTEMD_UNIT"
    chmod 0644 "$SYSTEMD_UNIT"
    systemctl daemon-reload >/dev/null
    systemctl enable haldir.service >/dev/null
    systemctl restart haldir.service >/dev/null

    check_systemd_health "$SYSTEMD_CONFIG"
}

update_shell_path() {
    if [ "$DO_SYSTEMD" -eq 1 ] || [ "$NO_MODIFY_PATH" -eq 1 ]; then
        return 0
    fi
    case ":${PATH:-}:" in
        *":${BIN_DIR}:"*)
            step "PATH" "already contains $BIN_DIR"
            return 0
            ;;
    esac
    [ -n "${HOME:-}" ] || return 0
    shell_name="$(basename "${SHELL:-sh}")"
    case "$shell_name" in
        zsh)
            rc_file="${HOME}/.zshrc"
            line="export PATH=\"${BIN_DIR}:\$PATH\" # haldir"
            reload_cmd="source ~/.zshrc"
            ;;
        bash)
            rc_file="${HOME}/.bashrc"
            line="export PATH=\"${BIN_DIR}:\$PATH\" # haldir"
            reload_cmd="source ~/.bashrc"
            ;;
        fish)
            rc_file="${HOME}/.config/fish/config.fish"
            line="fish_add_path \"${BIN_DIR}\" # haldir"
            reload_cmd="source ~/.config/fish/config.fish"
            ;;
        *)
            rc_file="${HOME}/.profile"
            line="export PATH=\"${BIN_DIR}:\$PATH\" # haldir"
            reload_cmd=". ~/.profile"
            ;;
    esac
    rc_dir="$(dirname "$rc_file")"
    mkdir -p "$rc_dir"
    if [ -f "$rc_file" ] && grep -qF "# haldir" "$rc_file"; then
        step "PATH" "already configured in $rc_file"
    else
        printf '\n%s\n' "$line" >> "$rc_file"
        step "PATH" "updated $rc_file (run: $reload_cmd)"
    fi
}

find_repo_root() {
    if [ -f "$PWD/Cargo.toml" ] && [ -f "$PWD/crates/haldir-cli/Cargo.toml" ]; then
        printf '%s\n' "$PWD"
        return 0
    fi
    if [ -f "$SCRIPT_PATH" ]; then
        script_dir="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
        candidate="$(cd "$script_dir/.." && pwd)"
        if [ -f "$candidate/Cargo.toml" ] && [ -f "$candidate/crates/haldir-cli/Cargo.toml" ]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    fi
    die "--from-source must be run inside a Haldir git checkout"
}

atomic_install_with_rollback() {
    staged_bin="$1"
    # Pre-install smoke check prevents replacing a working binary with a broken one.
    if ! "$staged_bin" --version >/dev/null 2>&1; then
        die "pre-install smoke check failed: staged binary returned non-zero for --version"
    fi
    mkdir -p "$BIN_DIR"
    TMP_DEST="$(mktemp "${BIN_DIR%/}/.haldir.tmp.XXXXXX")"
    cp "$staged_bin" "$TMP_DEST"
    chmod 0755 "$TMP_DEST"

    had_prev=0
    if [ -f "$TARGET_BIN" ]; then
        cp -p "$TARGET_BIN" "$PREV_BIN"
        had_prev=1
    fi
    if ! mv "$TMP_DEST" "$TARGET_BIN"; then
        rm -f "$TMP_DEST"
        TMP_DEST=""
        die "failed to move binary into '$TARGET_BIN'"
    fi
    TMP_DEST=""
    if ! post_ver="$("$TARGET_BIN" --version 2>/dev/null)"; then
        if [ "$had_prev" -eq 1 ] && [ -f "$PREV_BIN" ]; then
            mv -f "$PREV_BIN" "$TARGET_BIN"
            die "post-install smoke check failed; rolled back '$TARGET_BIN' to previous version"
        fi
        rm -f "$TARGET_BIN"
        die "post-install smoke check failed; removed '$TARGET_BIN'"
    fi
    INSTALLED_VERSION="$post_ver"
}

install_verified_archive() {
    arch_path="$1"
    sum_path="$2"

    verify_checksum "$arch_path" "$sum_path"
    JSON_CHECKSUM="sha256:${VERIFIED_SHA256}"
    step "Checksum" "SHA-256 verified"

    if [ "$VERIFY_ATTESTATION" -eq 1 ]; then
        command -v gh >/dev/null 2>&1 || die "--verify-attestation requires GitHub CLI ('gh')"
        gh attestation verify "$arch_path" --repo "$REPO" >/dev/null || die "GitHub attestation verification failed"
        JSON_ATTESTATION=1
        step "Provenance" "Sigstore attestation verified ($REPO)"
    fi

    verify_tar_entries "$arch_path"
    extract_dir="${TMP_DIR}/extract"
    mkdir -p "$extract_dir"
    tar -xzf "$arch_path" -C "$extract_dir"
    staged_bin="${extract_dir}/${EXTRACTED_NAME}"
    [ -f "$staged_bin" ] || die "extracted binary not found at '$staged_bin'"

    atomic_install_with_rollback "$staged_bin"
    JSON_VERSION="$INSTALLED_VERSION"
    step "Installed" "$INSTALLED_VERSION -> $TARGET_BIN"
}

print_next_steps() {
    if [ "$QUIET" -ne 0 ]; then
        return 0
    fi
    printf '\n%sNext steps:%s\n' "$C_BOLD" "$C_RESET"
    if [ "$DO_SYSTEMD" -eq 1 ]; then
        printf '  sudo systemctl status haldir\n'
        printf '  sudo systemctl reload haldir   # zero-downtime SIGHUP\n'
        printf '  haldir top\n'
        printf '  haldir report\n\n'
    else
        printf '  haldir top --demo\n'
        printf '  haldir init --profile %s && haldir run --config haldir.toml\n' "$PROFILE"
        printf '  haldir top\n'
        printf '  haldir report\n\n'
    fi
}

do_uninstall() {
    JSON_ACTION="uninstall"
    JSON_CHECKSUM="none"
    print_banner "uninstall"
    if [ -x "$TARGET_BIN" ]; then
        JSON_VERSION="$("$TARGET_BIN" --version 2>/dev/null || true)"
    fi
    if [ "$DO_SYSTEMD" -eq 1 ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
            step "Systemd" "[dry-run] would stop/disable/remove $SYSTEMD_UNIT (preserving $SYSTEMD_DATA_DIR and $SYSTEMD_CONFIG_DIR)"
        else
            [ "$(id -u)" -eq 0 ] || die "--uninstall --systemd requires root privileges (re-run with sudo)"
            if command -v systemctl >/dev/null 2>&1; then
                systemctl stop haldir.service >/dev/null 2>&1 || true
                systemctl disable haldir.service >/dev/null 2>&1 || true
            fi
            rm -f "$SYSTEMD_UNIT"
            if command -v systemctl >/dev/null 2>&1; then
                systemctl daemon-reload >/dev/null 2>&1 || true
            fi
            step "Systemd" "removed $SYSTEMD_UNIT (preserved $SYSTEMD_DATA_DIR & $SYSTEMD_CONFIG_DIR)"
        fi
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
        step "Uninstall" "[dry-run] would remove $TARGET_BIN and $PREV_BIN"
        emit_json
        return 0
    fi
    rm -f "$TARGET_BIN" "$PREV_BIN"
    step "Uninstall" "removed $TARGET_BIN (and .prev if present)"
    emit_json
}

do_rollback() {
    JSON_ACTION="rollback"
    JSON_CHECKSUM="none"
    print_banner "rollback"
    step "Target" "$BIN_NAME"

    [ -f "$PREV_BIN" ] || die "rollback failed: previous binary not found at '$PREV_BIN'"
    [ -x "$PREV_BIN" ] || die "rollback failed: previous binary '$PREV_BIN' is not executable"
    if ! prev_ver="$("$PREV_BIN" --version 2>/dev/null)" || [ -z "$prev_ver" ]; then
        die "rollback failed: previous binary '$PREV_BIN' failed --version smoke check; active binary untouched"
    fi
    step "Previous" "$prev_ver ($PREV_BIN)"

    if [ "$DRY_RUN" -eq 1 ]; then
        if [ -x "$TARGET_BIN" ]; then
            cur_ver="$("$TARGET_BIN" --version 2>/dev/null || true)"
            if [ -n "$cur_ver" ]; then
                step "Current" "$cur_ver ($TARGET_BIN)"
            fi
        fi
        step "Rollback" "[dry-run] would atomically restore $PREV_BIN -> $TARGET_BIN"
        if [ "$DO_SYSTEMD" -eq 1 ]; then
            step "Systemd" "[dry-run] would restart haldir.service and run healthcheck"
        fi
        JSON_VERSION="$prev_ver"
        emit_json
        return 0
    fi

    mkdir -p "$BIN_DIR"
    TMP_DEST="$(mktemp "${BIN_DIR%/}/.haldir.rollback.XXXXXX")"
    cp -p "$PREV_BIN" "$TMP_DEST"
    chmod 0755 "$TMP_DEST"

    if ! mv -f "$TMP_DEST" "$TARGET_BIN"; then
        rm -f "$TMP_DEST"
        TMP_DEST=""
        die "rollback failed: could not move restored binary into '$TARGET_BIN'"
    fi
    TMP_DEST=""

    if ! post_ver="$("$TARGET_BIN" --version 2>/dev/null)" || [ -z "$post_ver" ]; then
        die "post-rollback smoke check failed for '$TARGET_BIN'"
    fi
    INSTALLED_VERSION="$post_ver"
    JSON_VERSION="$post_ver"
    step "Rollback" "$post_ver -> $TARGET_BIN"

    if [ "$DO_SYSTEMD" -eq 1 ]; then
        if [ "$TARGET_OS" != "linux" ]; then
            warn "--systemd ignored on non-Linux platform during rollback"
        elif [ "$(id -u)" -ne 0 ]; then
            warn "--systemd restart skipped during rollback (requires root privileges)"
        elif ! command -v systemctl >/dev/null 2>&1; then
            warn "systemctl not found; skipped haldir.service restart"
        else
            systemctl restart haldir.service >/dev/null
            check_systemd_health "$SYSTEMD_CONFIG"
        fi
    fi

    emit_json
}

do_doctor() {
    JSON_ACTION="doctor"
    JSON_CHECKSUM="none"
    print_banner "doctor"
    step "Target" "$BIN_NAME"

    doctor_ok=1
    doctor_err=""
    doctor_bin=""
    doctor_ver=""

    if [ -x "$TARGET_BIN" ]; then
        doctor_bin="$TARGET_BIN"
    elif [ "$BIN_DIR_EXPLICIT" -eq 0 ]; then
        doctor_bin="$(command -v haldir 2>/dev/null || true)"
    fi

    if [ -z "$doctor_bin" ] || [ ! -x "$doctor_bin" ]; then
        doctor_ok=0
        doctor_err="haldir binary not found at '$TARGET_BIN'"
        JSON_BINARY="$TARGET_BIN"
        printf '%sError:%s %s\n' "$C_ERR" "$C_ERR_RESET" "$doctor_err" >&2
    else
        JSON_BINARY="$doctor_bin"
        if doctor_ver="$("$doctor_bin" --version 2>/dev/null)" && [ -n "$doctor_ver" ]; then
            JSON_VERSION="$doctor_ver"
            step "Binary" "$doctor_ver ($doctor_bin)"
        else
            doctor_ok=0
            doctor_err="haldir binary '$doctor_bin' failed --version check"
            printf '%sError:%s %s\n' "$C_ERR" "$C_ERR_RESET" "$doctor_err" >&2
        fi
    fi

    found_cfg=""
    if [ -n "$CONFIG_PATH" ]; then
        if [ -f "$CONFIG_PATH" ]; then
            found_cfg="$CONFIG_PATH"
        else
            doctor_ok=0
            cfg_err="specified config not found: '$CONFIG_PATH'"
            [ -n "$doctor_err" ] || doctor_err="$cfg_err"
            printf '%sError:%s %s\n' "$C_ERR" "$C_ERR_RESET" "$cfg_err" >&2
        fi
    elif [ "$DO_SYSTEMD" -eq 1 ]; then
        if [ -f "$SYSTEMD_CONFIG" ]; then
            found_cfg="$SYSTEMD_CONFIG"
        elif [ -f "./haldir.toml" ]; then
            found_cfg="./haldir.toml"
        fi
    else
        if [ -f "./haldir.toml" ]; then
            found_cfg="./haldir.toml"
        elif [ -f "$SYSTEMD_CONFIG" ]; then
            found_cfg="$SYSTEMD_CONFIG"
        fi
    fi

    if [ -n "$found_cfg" ]; then
        if [ -n "$doctor_bin" ] && [ -x "$doctor_bin" ] && [ -n "$doctor_ver" ]; then
            if "$doctor_bin" validate-config --config "$found_cfg" >/dev/null 2>&1; then
                step "Config" "valid ($found_cfg)"
            else
                doctor_ok=0
                cfg_err="config validation failed: '$found_cfg'"
                [ -n "$doctor_err" ] || doctor_err="$cfg_err"
                printf '%sError:%s %s\n' "$C_ERR" "$C_ERR_RESET" "$cfg_err" >&2
            fi
        else
            warn "Config found ($found_cfg) but skipped validate-config (binary unavailable)"
        fi
    else
        step "Config" "none found (checked ./haldir.toml and $SYSTEMD_CONFIG)"
    fi

    doctor_data_dir=""
    if [ -n "$found_cfg" ]; then
        doctor_data_dir="$(parse_storage_data_dir "$found_cfg")"
    fi
    if [ -z "$doctor_data_dir" ] || [ ! -d "$doctor_data_dir" ]; then
        if [ "$DO_SYSTEMD" -eq 1 ] && [ -d "$SYSTEMD_DATA_DIR" ]; then
            doctor_data_dir="$SYSTEMD_DATA_DIR"
        elif [ -d "./haldir-data" ]; then
            doctor_data_dir="./haldir-data"
        elif [ -d "$SYSTEMD_DATA_DIR" ]; then
            doctor_data_dir="$SYSTEMD_DATA_DIR"
        else
            doctor_data_dir=""
        fi
    fi

    if [ -n "$doctor_data_dir" ] && [ -d "$doctor_data_dir" ]; then
        keys_checked=0
        keys_insecure=0
        for secret_file in haldir-node.key haldir-mldsa65.sk ssh_host_ed25519_key; do
            key_path="${doctor_data_dir%/}/${secret_file}"
            if [ -e "$key_path" ]; then
                keys_checked=$((keys_checked + 1))
                mode_str="$(ls -ld "$key_path" 2>/dev/null | awk '{ print $1 }')"
                group_other="$(printf '%s\n' "$mode_str" | awk '{ print substr($1, 5, 6) }')"
                if [ "$group_other" != "------" ]; then
                    keys_insecure=$((keys_insecure + 1))
                    warn "Insecure key permissions on $key_path ($mode_str); run: chmod 0600 $key_path"
                fi
            fi
        done
        if [ "$keys_checked" -eq 0 ]; then
            step "Keys" "no private key files found in $doctor_data_dir"
        elif [ "$keys_insecure" -eq 0 ]; then
            step "Keys" "$keys_checked private key(s) mode-0600 safe in $doctor_data_dir"
        fi
    else
        step "Keys" "data directory not present (skipped)"
    fi

    kernel_rel="$(uname -r)"
    if [ "$TARGET_OS" = "linux" ]; then
        if [ -r /proc/mounts ] && grep -q ' /sys/fs/bpf ' /proc/mounts 2>/dev/null; then
            step "Kernel" "Linux $kernel_rel (/sys/fs/bpf mounted; XDP ready)"
        elif [ -d /sys/fs/bpf ]; then
            step "Kernel" "Linux $kernel_rel (/sys/fs/bpf exists but not mounted)"
        else
            step "Kernel" "Linux $kernel_rel (/sys/fs/bpf unavailable; XDP pinning disabled)"
        fi
    else
        step "Kernel" "$TARGET_OS $kernel_rel (XDP requires Linux + /sys/fs/bpf)"
    fi

    metrics_url="$(parse_admin_metrics_url "$found_cfg")"
    metrics_up=0
    if command -v curl >/dev/null 2>&1; then
        if curl -fsS --connect-timeout 1 --max-time 2 "$metrics_url" >/dev/null 2>&1; then
            metrics_up=1
        fi
    elif command -v wget >/dev/null 2>&1; then
        if wget -q -T 2 -O /dev/null "$metrics_url" >/dev/null 2>&1; then
            metrics_up=1
        fi
    fi
    if [ "$metrics_up" -eq 1 ]; then
        step "Metrics" "reachable ($metrics_url)"
    else
        step "Metrics" "not reachable ($metrics_url)"
    fi

    if command -v systemctl >/dev/null 2>&1; then
        svc_state="$(systemctl is-active haldir.service 2>/dev/null || true)"
        [ -n "$svc_state" ] || svc_state="inactive"
        step "Systemd" "haldir.service ($svc_state)"
    fi

    if [ "$doctor_ok" -eq 1 ]; then
        JSON_STATUS="ok"
        emit_json
        return 0
    fi
    JSON_STATUS="error"
    JSON_ERROR="$doctor_err"
    emit_json
    return 1
}

main() {
    detect_platform

    if [ "$DO_UNINSTALL" -eq 1 ]; then
        JSON_ACTION="uninstall"
    elif [ "$DO_ROLLBACK" -eq 1 ]; then
        JSON_ACTION="rollback"
    elif [ "$DO_DOCTOR" -eq 1 ]; then
        JSON_ACTION="doctor"
    elif [ "$DO_FROM_SOURCE" -eq 1 ]; then
        JSON_ACTION="source_install"
    elif [ -n "$OFFLINE_DIR" ]; then
        JSON_ACTION="offline_install"
    else
        JSON_ACTION="install"
    fi

    validate_profile

    action_modes=$((DO_UNINSTALL + DO_ROLLBACK + DO_DOCTOR))
    if [ "$action_modes" -gt 1 ]; then
        die "--uninstall, --rollback, and --doctor are mutually exclusive"
    fi
    if [ -n "$OFFLINE_DIR" ] && [ "$DO_FROM_SOURCE" -eq 1 ]; then
        die "--offline-dir cannot be combined with --from-source"
    fi
    if [ "$DO_ROLLBACK" -eq 1 ] && [ "$DO_FROM_SOURCE" -eq 1 ]; then
        die "--rollback cannot be combined with --from-source"
    fi

    if [ "$DO_UNINSTALL" -eq 1 ]; then
        do_uninstall
        return 0
    fi
    if [ "$DO_ROLLBACK" -eq 1 ]; then
        do_rollback
        return 0
    fi
    if [ "$DO_DOCTOR" -eq 1 ]; then
        do_doctor
        return $?
    fi

    if [ "$DO_FROM_SOURCE" -eq 1 ]; then
        JSON_ACTION="source_install"
        JSON_CHECKSUM="none"
        REPO_ROOT="$(find_repo_root)"
        print_banner "source build"
        step "Target" "${BIN_NAME} (from source)"
        step "Version" "source checkout ($REPO_ROOT)"
        if [ "$DO_SYSTEMD" -eq 1 ] || [ "$PROFILE_EXPLICIT" -eq 1 ]; then
            step "Profile" "$PROFILE"
        fi
        if [ "$DRY_RUN" -eq 1 ]; then
            step "Installed" "[dry-run] would build & install -> $TARGET_BIN"
            if [ "$DO_SYSTEMD" -eq 1 ] && [ "$JSON_OUTPUT" -eq 0 ]; then
                printf '\n# Rendered systemd unit (%s)\n' "$SYSTEMD_UNIT"
                render_systemd_unit
            fi
            JSON_VERSION="source"
            emit_json
            return 0
        fi
        command -v cargo >/dev/null 2>&1 || die "cargo not found; install Rust 1.98+ or omit --from-source"
        if [ "$JSON_OUTPUT" -eq 1 ]; then
            (
                cd "$REPO_ROOT"
                cargo build --release --locked -p haldir-cli >&2
            )
        else
            (
                cd "$REPO_ROOT"
                cargo build --release --locked -p haldir-cli
            )
        fi
        cargo_target="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
        case "$cargo_target" in
            /*) ;;
            *) cargo_target="${REPO_ROOT}/${cargo_target}" ;;
        esac
        built_bin="${cargo_target}/release/haldir"
        [ -f "$built_bin" ] || die "expected built binary at '$built_bin'"
        atomic_install_with_rollback "$built_bin"
        JSON_VERSION="$INSTALLED_VERSION"
        step "Installed" "$INSTALLED_VERSION -> $TARGET_BIN"
        if [ "$DO_SYSTEMD" -eq 1 ]; then
            provision_systemd
        else
            update_shell_path
        fi
    elif [ -n "$OFFLINE_DIR" ]; then
        JSON_ACTION="offline_install"
        [ -d "$OFFLINE_DIR" ] || die "offline directory not found: '$OFFLINE_DIR'"
        offline_archive="${OFFLINE_DIR%/}/${ARCHIVE_NAME}"
        offline_sums="${OFFLINE_DIR%/}/SHA256SUMS"
        [ -f "$offline_archive" ] || die "offline archive not found: '$offline_archive'"
        [ -f "$offline_sums" ] || die "offline SHA256SUMS not found: '$offline_sums'"

        print_banner "offline install"
        step "Target" "$BIN_NAME"
        step "OfflineDir" "$OFFLINE_DIR"
        if [ "$DO_SYSTEMD" -eq 1 ] || [ "$PROFILE_EXPLICIT" -eq 1 ]; then
            step "Profile" "$PROFILE"
        fi
        if [ "$DRY_RUN" -eq 1 ]; then
            step "Archive" "$offline_archive"
            step "Checksum" "$offline_sums"
            step "Installed" "[dry-run] -> $TARGET_BIN"
            if [ "$DO_SYSTEMD" -eq 1 ] && [ "$JSON_OUTPUT" -eq 0 ]; then
                printf '\n# Rendered systemd unit (%s)\n' "$SYSTEMD_UNIT"
                render_systemd_unit
            fi
            JSON_VERSION="offline"
            JSON_CHECKSUM="dry_run"
            JSON_ATTESTATION="$VERIFY_ATTESTATION"
            emit_json
            return 0
        fi

        TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/haldir-install.XXXXXX")"
        install_verified_archive "$offline_archive" "$offline_sums"
        if [ "$DO_SYSTEMD" -eq 1 ]; then
            provision_systemd
        else
            update_shell_path
        fi
    else
        JSON_ACTION="install"
        validate_base_url
        NORMALIZED_VER="$(normalize_version "$VERSION")"
        print_banner "release install"
        step "Target" "$BIN_NAME"
        if [ "$DRY_RUN" -eq 1 ]; then
            if [ "$NORMALIZED_VER" = "latest" ]; then
                tag_display="latest (${DOWNLOAD_BASE%/}/releases/latest)"
                archive_url="${DOWNLOAD_BASE%/}/releases/download/<tag>/${ARCHIVE_NAME}"
                sums_url="${DOWNLOAD_BASE%/}/releases/download/<tag>/SHA256SUMS"
            else
                tag_display="$NORMALIZED_VER"
                archive_url="${DOWNLOAD_BASE%/}/releases/download/${NORMALIZED_VER}/${ARCHIVE_NAME}"
                sums_url="${DOWNLOAD_BASE%/}/releases/download/${NORMALIZED_VER}/SHA256SUMS"
            fi
            step "Version" "$tag_display"
            if [ "$DO_SYSTEMD" -eq 1 ] || [ "$PROFILE_EXPLICIT" -eq 1 ]; then
                step "Profile" "$PROFILE"
            fi
            step "Download" "$archive_url"
            step "Checksum" "$sums_url"
            step "Installed" "[dry-run] -> $TARGET_BIN"
            if [ "$DO_SYSTEMD" -eq 1 ] && [ "$JSON_OUTPUT" -eq 0 ]; then
                printf '\n# Rendered systemd unit (%s)\n' "$SYSTEMD_UNIT"
                render_systemd_unit
            fi
            JSON_VERSION="$NORMALIZED_VER"
            JSON_CHECKSUM="dry_run"
            JSON_ATTESTATION="$VERIFY_ATTESTATION"
            emit_json
            return 0
        fi

        TAG="$(resolve_tag "$NORMALIZED_VER")"
        VER_NO_V="${TAG#v}"
        step "Version" "$TAG"
        if [ "$DO_SYSTEMD" -eq 1 ] || [ "$PROFILE_EXPLICIT" -eq 1 ]; then
            step "Profile" "$PROFILE"
        fi

        need_binary=1
        if [ "$FORCE" -eq 0 ] && [ -x "$TARGET_BIN" ]; then
            current_ver="$("$TARGET_BIN" --version 2>/dev/null || true)"
            if [ "$current_ver" = "haldir ${VER_NO_V}" ]; then
                need_binary=0
                INSTALLED_VERSION="$current_ver"
                JSON_VERSION="$current_ver"
                JSON_CHECKSUM="skipped"
                step "Installed" "Already up to date ($current_ver)"
            fi
        fi

        if [ "$need_binary" -eq 1 ]; then
            TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/haldir-install.XXXXXX")"
            archive_url="${DOWNLOAD_BASE%/}/releases/download/${TAG}/${ARCHIVE_NAME}"
            sums_url="${DOWNLOAD_BASE%/}/releases/download/${TAG}/SHA256SUMS"
            archive_path="${TMP_DIR}/${ARCHIVE_NAME}"
            sums_path="${TMP_DIR}/SHA256SUMS"

            fetch_file "$archive_url" "$archive_path"
            step "Download" "$archive_url"

            fetch_file "$sums_url" "$sums_path"
            install_verified_archive "$archive_path" "$sums_path"
        fi

        if [ "$DO_SYSTEMD" -eq 1 ]; then
            provision_systemd
        else
            update_shell_path
        fi
    fi

    print_next_steps
    emit_json
}

main
