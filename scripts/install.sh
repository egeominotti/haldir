#!/bin/sh
set -eu
umask 022

REPO="egeominotti/haldir"
DOWNLOAD_BASE="${HALDIR_DOWNLOAD_BASE:-https://github.com/$REPO}"
VERSION="${HALDIR_VERSION:-latest}"
BIN_DIR="${HALDIR_INSTALL_DIR:-}"
NO_MODIFY_PATH="${HALDIR_NO_MODIFY_PATH:-0}"
VERIFY_ATTESTATION="${HALDIR_VERIFY_ATTESTATION:-0}"
DO_FROM_SOURCE=0
DO_SYSTEMD=0
DO_UNINSTALL=0
DRY_RUN=0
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

die() {
    printf '%sError:%s %s\n' "$C_ERR" "$C_ERR_RESET" "$1" >&2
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
  --from-source         Build and install from a local Haldir git checkout (cargo --locked)
  --bin-dir <dir>       Target install directory (default: \$HOME/.haldir/bin, or /usr/local/bin with --systemd)
  --no-modify-path      Do not edit shell profile files to add bin dir to PATH
  --verify-attestation  Verify GitHub Sigstore build provenance via 'gh attestation verify'
  --systemd             Install and start hardened Linux systemd service (haldir.service)
  --uninstall           Remove haldir binary (and systemd unit when combined with --systemd)
  --dry-run             Print resolved plan (and unit file for --systemd) without modifying disk
  -f, --force           Reinstall even if requested version is already installed
  -q, --quiet           Suppress non-error output
  -h, --help            Show this help message

Environment variables:
  HALDIR_DOWNLOAD_BASE       Release host base URL (default: https://github.com/$REPO)
  HALDIR_VERSION             Default version (overridden by --version)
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
        --from-source)
            DO_FROM_SOURCE=1
            shift
            ;;
        --bin-dir)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--bin-dir requires a directory path"
            BIN_DIR="$2"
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
        --uninstall)
            DO_UNINSTALL=1
            shift
            ;;
        --dry-run)
            DRY_RUN=1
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
    if [ -f "$cfg_path" ]; then
        addr="$(awk '
            /^\[http\][[:space:]]*$/ { in_http=1; next }
            /^\[/ { in_http=0 }
            in_http && /^[[:space:]]*admin_listen_addr[[:space:]]*=/ {
                sub(/^[^=]*=/, "")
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

provision_systemd() {
    [ "$TARGET_OS" = "linux" ] || die "--systemd is supported only on Linux"
    [ "$(id -u)" -eq 0 ] || die "--systemd requires root privileges (re-run with sudo)"
    command -v systemctl >/dev/null 2>&1 || die "systemctl not found"

    ensure_systemd_user
    install -d -m 0750 -o "$SYSTEMD_USER" -g "$SYSTEMD_GROUP" "$SYSTEMD_DATA_DIR"
    install -d -m 0750 -o root -g "$SYSTEMD_GROUP" "$SYSTEMD_CONFIG_DIR"

    if [ ! -f "$SYSTEMD_CONFIG" ]; then
        guard_systemd_existing_keys "$SYSTEMD_DATA_DIR"
        # Pass --data-dir so haldir init writes /var/lib/haldir/{haldir.db,ssh_host_ed25519_key,haldir-node.key,haldir-mldsa65.{pk,sk},audit.jsonl}
        if [ "$FORCE" -eq 1 ]; then
            "$TARGET_BIN" init --output "$SYSTEMD_CONFIG" --data-dir "$SYSTEMD_DATA_DIR" --force >/dev/null
        else
            "$TARGET_BIN" init --output "$SYSTEMD_CONFIG" --data-dir "$SYSTEMD_DATA_DIR" >/dev/null
        fi
        chown "root:${SYSTEMD_GROUP}" "$SYSTEMD_CONFIG"
        chmod 0640 "$SYSTEMD_CONFIG"
        chown -R "${SYSTEMD_USER}:${SYSTEMD_GROUP}" "$SYSTEMD_DATA_DIR"
        for secret_file in haldir-node.key haldir-mldsa65.sk ssh_host_ed25519_key; do
            if [ -f "${SYSTEMD_DATA_DIR}/${secret_file}" ]; then
                chmod 0600 "${SYSTEMD_DATA_DIR}/${secret_file}"
            fi
        done
    else
        warn "Preserving existing $SYSTEMD_CONFIG"
    fi

    render_systemd_unit > "$SYSTEMD_UNIT"
    chmod 0644 "$SYSTEMD_UNIT"
    systemctl daemon-reload
    systemctl enable haldir.service >/dev/null
    systemctl restart haldir.service

    health_url="$(parse_admin_metrics_url "$SYSTEMD_CONFIG")"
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

do_uninstall() {
    print_banner "uninstall"
    if [ "$DO_SYSTEMD" -eq 1 ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
            step "Systemd" "[dry-run] would stop/disable/remove $SYSTEMD_UNIT (preserving $SYSTEMD_DATA_DIR and $SYSTEMD_CONFIG_DIR)"
        else
            [ "$(id -u)" -eq 0 ] || die "--uninstall --systemd requires root privileges (re-run with sudo)"
            if command -v systemctl >/dev/null 2>&1; then
                systemctl stop haldir.service 2>/dev/null || true
                systemctl disable haldir.service 2>/dev/null || true
            fi
            rm -f "$SYSTEMD_UNIT"
            if command -v systemctl >/dev/null 2>&1; then
                systemctl daemon-reload 2>/dev/null || true
            fi
            step "Systemd" "removed $SYSTEMD_UNIT (preserved $SYSTEMD_DATA_DIR & $SYSTEMD_CONFIG_DIR)"
        fi
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
        step "Uninstall" "[dry-run] would remove $TARGET_BIN and $PREV_BIN"
        return 0
    fi
    rm -f "$TARGET_BIN" "$PREV_BIN"
    step "Uninstall" "removed $TARGET_BIN (and .prev if present)"
}

main() {
    detect_platform
    if [ "$DO_UNINSTALL" -eq 1 ]; then
        do_uninstall
        return 0
    fi

    if [ "$DO_FROM_SOURCE" -eq 1 ]; then
        REPO_ROOT="$(find_repo_root)"
        print_banner "source build"
        step "Target" "${BIN_NAME} (from source)"
        step "Version" "source checkout ($REPO_ROOT)"
        if [ "$DRY_RUN" -eq 1 ]; then
            step "Installed" "[dry-run] would build & install -> $TARGET_BIN"
            if [ "$DO_SYSTEMD" -eq 1 ]; then
                printf '\n# Rendered systemd unit (%s)\n' "$SYSTEMD_UNIT"
                render_systemd_unit
            fi
            return 0
        fi
        command -v cargo >/dev/null 2>&1 || die "cargo not found; install Rust 1.98+ or omit --from-source"
        (
            cd "$REPO_ROOT"
            cargo build --release --locked -p haldir-cli
        )
        cargo_target="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
        case "$cargo_target" in
            /*) ;;
            *) cargo_target="${REPO_ROOT}/${cargo_target}" ;;
        esac
        built_bin="${cargo_target}/release/haldir"
        [ -f "$built_bin" ] || die "expected built binary at '$built_bin'"
        atomic_install_with_rollback "$built_bin"
        step "Installed" "$INSTALLED_VERSION -> $TARGET_BIN"
        if [ "$DO_SYSTEMD" -eq 1 ]; then
            provision_systemd
        else
            update_shell_path
        fi
    else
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
            step "Download" "$archive_url"
            step "Checksum" "$sums_url"
            step "Installed" "[dry-run] -> $TARGET_BIN"
            if [ "$DO_SYSTEMD" -eq 1 ]; then
                printf '\n# Rendered systemd unit (%s)\n' "$SYSTEMD_UNIT"
                render_systemd_unit
            fi
            return 0
        fi

        TAG="$(resolve_tag "$NORMALIZED_VER")"
        VER_NO_V="${TAG#v}"
        step "Version" "$TAG"

        need_binary=1
        if [ "$FORCE" -eq 0 ] && [ -x "$TARGET_BIN" ]; then
            current_ver="$("$TARGET_BIN" --version 2>/dev/null || true)"
            if [ "$current_ver" = "haldir ${VER_NO_V}" ]; then
                need_binary=0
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
            verify_checksum "$archive_path" "$sums_path"
            step "Checksum" "SHA-256 verified"

            if [ "$VERIFY_ATTESTATION" -eq 1 ]; then
                command -v gh >/dev/null 2>&1 || die "--verify-attestation requires GitHub CLI ('gh')"
                gh attestation verify "$archive_path" --repo "$REPO" >/dev/null || die "GitHub attestation verification failed"
                step "Provenance" "Sigstore attestation verified ($REPO)"
            fi

            verify_tar_entries "$archive_path"
            extract_dir="${TMP_DIR}/extract"
            mkdir -p "$extract_dir"
            tar -xzf "$archive_path" -C "$extract_dir"
            staged_bin="${extract_dir}/${EXTRACTED_NAME}"
            [ -f "$staged_bin" ] || die "extracted binary not found at '$staged_bin'"

            atomic_install_with_rollback "$staged_bin"
            step "Installed" "$INSTALLED_VERSION -> $TARGET_BIN"
        fi

        if [ "$DO_SYSTEMD" -eq 1 ]; then
            provision_systemd
        else
            update_shell_path
        fi
    fi

    if [ "$QUIET" -eq 0 ]; then
        printf '\n%sNext steps:%s\n' "$C_BOLD" "$C_RESET"
        printf '  haldir init\n'
        printf '  haldir run --config haldir.toml\n'
        printf '  haldir sim --seeds 100\n\n'
    fi
}

main
