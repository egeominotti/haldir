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
PROFILE_AUTO=0
if [ -n "${HALDIR_PROFILE:-}" ]; then
    PROFILE="$HALDIR_PROFILE"
    PROFILE_EXPLICIT=1
else
    PROFILE="default"
fi
PROXY_MODE="${HALDIR_PROXY:-auto}"
PROXY_EXPLICIT=0
if [ -n "${HALDIR_PROXY:-}" ]; then
    PROXY_EXPLICIT=1
fi
PRINT_PROXY=""
PROXY_OUT_DIR=""
PROXY_WRITTEN_DIR=""
PROXY_WRITTEN_LIST=""
PROXY_WRITTEN_COUNT=0
OFFLINE_DIR="${HALDIR_OFFLINE_DIR:-}"
LIBC_MODE="${HALDIR_LIBC:-auto}"
CONFIG_PATH=""
NO_MODIFY_PATH="${HALDIR_NO_MODIFY_PATH:-0}"
VERIFY_ATTESTATION="${HALDIR_VERIFY_ATTESTATION:-0}"
DO_FROM_SOURCE=0
DO_SYSTEMD=0
DO_AUTO=0
PEER_BUNDLE=""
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
SYSTEMD_NFT_DROPIN="${SYSTEMD_UNIT}.d/40-nftables.conf"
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
SERVICE_UNHEALTHY=0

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
            C_DIM="${ESC}[38;2;139;148;158m"
            C_ACCENT="${ESC}[38;2;230;237;243m"
            C_TITLE="${ESC}[38;2;230;237;243m"
            C_OK="${ESC}[38;2;63;185;80m"
            C_WARN="${ESC}[38;2;240;180;41m"
            C_ERR="${ESC}[38;2;248;81;73m"
            ;;
        *)
            C_RESET="${ESC}[0m"
            C_BOLD="${ESC}[1m"
            C_DIM="${ESC}[2m"
            C_ACCENT="${ESC}[1;37m"
            C_TITLE="${ESC}[1;37m"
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
# `set -e` also stops on commands that never reach die (a 404, systemctl): --json promises a result.
on_exit() {
    exit_code=$?
    cleanup
    if [ "$exit_code" -ne 0 ] && [ "$JSON_OUTPUT" -eq 1 ] && [ "$JSON_EMITTED" -eq 0 ]; then
        JSON_STATUS="error"
        JSON_ERROR="installer stopped with exit code $exit_code; see stderr"
        emit_json
    fi
}
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
trap on_exit EXIT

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

# In `var="$(f)"` a die inside f writes its JSON into var: pass it on to the real stdout.
fail_from_sub() {
    if [ "$JSON_OUTPUT" -eq 1 ] && [ -n "$1" ]; then
        printf '%s\n' "$1"
        JSON_EMITTED=1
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
        printf '\n%s╔═══════════════════════════════════════════════════════════════════════════╗%s\n' "$C_ACCENT" "$C_RESET"
        printf '%s║%s  %s[>] HALDIR%s  %s// %s%s\n' "$C_ACCENT" "$C_RESET" "$C_BOLD$C_TITLE" "$C_RESET" "$C_DIM" "$subtitle" "$C_RESET"
        printf '%s║%s  %sGUARDIAN OF THE PERIMETER  ::  TRAP AI AGENTS  ::  DROP WIRE-SPEED%s       %s║%s\n' "$C_ACCENT" "$C_RESET" "$C_DIM" "$C_RESET" "$C_ACCENT" "$C_RESET"
        printf '%s╚═══════════════════════════════════════════════════════════════════════════╝%s\n\n' "$C_ACCENT" "$C_RESET"
    fi
}

usage() {
    cat <<EOF
Usage: install.sh [OPTIONS]

Options:
  --version <ver>       Install specific release version (e.g. 0.1.0 or v0.1.0; default: latest)
  --auto                Zero-touch universal setup (auto-detects proxy & stack; enables hardened init)
  --profile <name>      Starter decoy pack profile: auto|default|wordpress|api|mcp|k8s (default: default)
  --proxy <name>        Reverse-proxy snippet for --systemd/--proxy-out:
                        auto|nginx|caddy|apache|traefik|envoy|haproxy|k8s|all|none (default: auto)
  --print-proxy <name>  Print hardened reverse-proxy config (nginx|caddy|apache|traefik|envoy|haproxy|k8s) and exit
  --proxy-out <dir>     Write resolved reverse-proxy snippet(s) into <dir> (works without root or with --dry-run)
  --peer-bundle <file>  Apply a PQ-mTLS enrollment bundle ('haldir peer pack') automatically under --systemd
  --offline-dir <dir>   Air-gapped install from local directory containing archive & SHA256SUMS
  --libc <mode>         Linux C library target: auto|musl|glibc (default: auto -> static musl)
  --from-source         Build and install from a local Haldir git checkout (cargo --locked)
  --bin-dir <dir>       Target install directory (default: /usr/local/bin as root or --systemd, else \$HOME/.haldir/bin)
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
  HALDIR_PROXY               Default reverse-proxy mode (overridden by --proxy)
  HALDIR_OFFLINE_DIR         Default air-gapped artifact directory (overridden by --offline-dir)
  HALDIR_LIBC                Linux C library target: auto|musl|glibc (overridden by --libc)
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
        --auto)
            DO_AUTO=1
            if [ "$PROFILE_EXPLICIT" -eq 0 ]; then
                PROFILE="auto"
            fi
            if [ "$PROXY_EXPLICIT" -eq 0 ]; then
                PROXY_MODE="auto"
                PROXY_EXPLICIT=1
            fi
            shift
            ;;
        --peer-bundle)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--peer-bundle requires a file path"
            PEER_BUNDLE="$2"
            shift 2
            ;;
        --profile)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--profile requires a value (auto|default|wordpress|api|mcp|k8s)"
            PROFILE="$2"
            PROFILE_EXPLICIT=1
            shift 2
            ;;
        --proxy)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--proxy requires a value (auto|nginx|caddy|apache|traefik|envoy|haproxy|k8s|all|none)"
            PROXY_MODE="$2"
            PROXY_EXPLICIT=1
            shift 2
            ;;
        --print-proxy)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--print-proxy requires a proxy name (nginx|caddy|apache|traefik|envoy|haproxy|k8s)"
            PRINT_PROXY="$2"
            shift 2
            ;;
        --proxy-out)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--proxy-out requires a directory path"
            PROXY_OUT_DIR="$2"
            shift 2
            ;;
        --offline-dir)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--offline-dir requires a directory path"
            OFFLINE_DIR="$2"
            shift 2
            ;;
        --libc)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--libc requires a value (auto|musl|glibc)"
            LIBC_MODE="$2"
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

if [ -z "$PRINT_PROXY" ] && [ -z "$BIN_DIR" ]; then
    if [ "$DO_SYSTEMD" -eq 1 ] || [ "$(id -u)" -eq 0 ]; then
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
        auto|default|wordpress|api|mcp|k8s)
            return 0
            ;;
        *)
            die "invalid profile '$PROFILE' (expected: auto, default, wordpress, api, mcp, or k8s)"
            ;;
    esac
}

resolve_profile() {
    if [ "$PROFILE" != "auto" ]; then
        return 0
    fi
    PROFILE_AUTO=1
    detect_root="${HALDIR_DETECT_ROOT:-}"
    for wp_cfg in \
        "${detect_root}/var/www/html/wp-config.php" \
        "${detect_root}/var/www/html"/*/wp-config.php \
        "${detect_root}/var/www"/*/wp-config.php \
        "${detect_root}/srv"/*/wp-config.php
    do
        if [ -f "$wp_cfg" ]; then
            PROFILE="wordpress"
            return 0
        fi
    done
    if command -v kubelet >/dev/null 2>&1 || [ -d "${detect_root}/etc/kubernetes" ]; then
        PROFILE="k8s"
        return 0
    fi
    for app_marker in \
        "${detect_root}/var/www"/*/artisan \
        "${detect_root}/var/www/html/artisan" \
        "${detect_root}/srv"/*/package.json \
        "${detect_root}/var/www"/*/package.json \
        "${detect_root}/opt"/*/pyproject.toml \
        "${detect_root}/srv"/*/pyproject.toml \
        "${detect_root}/opt"/*/pom.xml \
        "${detect_root}/srv"/*/Gemfile \
        "${detect_root}/srv"/*/go.mod
    do
        if [ -f "$app_marker" ]; then
            PROFILE="api"
            return 0
        fi
    done
    PROFILE="default"
}

profile_display() {
    if [ "$PROFILE_AUTO" -eq 1 ]; then
        printf '%s (auto-detected)' "$PROFILE"
    else
        printf '%s' "$PROFILE"
    fi
}

validate_proxy_mode() {
    case "$PROXY_MODE" in
        auto|nginx|caddy|apache|traefik|envoy|haproxy|k8s|all|none)
            return 0
            ;;
        *)
            die "invalid proxy '$PROXY_MODE' (expected: auto, nginx, caddy, apache, traefik, envoy, haproxy, k8s, all, or none)"
            ;;
    esac
}

validate_libc_mode() {
    case "$LIBC_MODE" in
        auto|musl|glibc)
            return 0
            ;;
        *)
            die "invalid libc '$LIBC_MODE' (expected: auto, musl, or glibc)"
            ;;
    esac
}

validate_proxy_name() {
    case "$1" in
        nginx|caddy|apache|traefik|envoy|haproxy|k8s)
            return 0
            ;;
        *)
            die "invalid proxy name '$1' (expected: nginx, caddy, apache, traefik, envoy, haproxy, or k8s)"
            ;;
    esac
}

detect_proxy() {
    detect_root="${HALDIR_DETECT_ROOT:-}"
    if command -v caddy >/dev/null 2>&1 || [ -f "${detect_root}/etc/caddy/Caddyfile" ]; then
        printf '%s\n' "caddy"
    elif command -v nginx >/dev/null 2>&1 || [ -f "${detect_root}/etc/nginx/nginx.conf" ]; then
        printf '%s\n' "nginx"
    elif command -v apache2 >/dev/null 2>&1 || command -v httpd >/dev/null 2>&1 \
        || [ -f "${detect_root}/etc/apache2/apache2.conf" ] \
        || [ -f "${detect_root}/etc/httpd/conf/httpd.conf" ]; then
        printf '%s\n' "apache"
    elif command -v traefik >/dev/null 2>&1 || [ -d "${detect_root}/etc/traefik" ]; then
        printf '%s\n' "traefik"
    elif command -v haproxy >/dev/null 2>&1 || [ -f "${detect_root}/etc/haproxy/haproxy.cfg" ]; then
        printf '%s\n' "haproxy"
    elif command -v envoy >/dev/null 2>&1 || [ -d "${detect_root}/etc/envoy" ]; then
        printf '%s\n' "envoy"
    elif command -v kubectl >/dev/null 2>&1 || command -v kubelet >/dev/null 2>&1 \
        || [ -d "${detect_root}/etc/kubernetes" ]; then
        printf '%s\n' "k8s"
    else
        printf '%s\n' "none"
    fi
}

resolve_proxy_list() {
    case "$PROXY_MODE" in
        none)
            return 0
            ;;
        all)
            printf '%s\n' "nginx caddy apache traefik envoy haproxy k8s"
            ;;
        auto)
            detected_proxy="$(detect_proxy)"
            if [ "$detected_proxy" != "none" ]; then
                printf '%s\n' "$detected_proxy"
            fi
            ;;
        nginx|caddy|apache|traefik|envoy|haproxy|k8s)
            printf '%s\n' "$PROXY_MODE"
            ;;
    esac
}

render_proxy_snippet() {
    proxy_name="$1"
    validate_proxy_name "$proxy_name"
    case "$proxy_name" in
        nginx)
            cat <<'EOF'
# Haldir universal auth_request integration for Nginx
# Note: ngx_http_auth_request_module accepts only 2xx/401/403 (mapping 418 to HTTP 500),
# so we keep default status 403 from /_haldir/check, keep proxy_intercept_errors off so
# real upstream 403s pass through untouched, and capture Haldir's response header via
# auth_request_set ($upstream_http_x_haldir_action, NEVER client-spoofable request headers).
# Assumes:
#   - Real upstream app listens on 127.0.0.1:3000
#   - Haldir data-plane check listener (/_haldir/check ONLY) listens on 127.0.0.1:9091
#   - Haldir control-plane admin listener (/metrics, /_haldir/ingest/canary-trip) stays on 127.0.0.1:9090
#   - Haldir tarpit/standalone listener listens on 127.0.0.1:8080

upstream real_app {
    server 127.0.0.1:3000;
    keepalive 64;
}

upstream haldir_check {
    server 127.0.0.1:9091;
    # Or bypass TCP loopback for lowest latency (requires http.check_unix_socket = "/run/haldir/check.sock"
    # and nginx worker group membership in `haldir`):
    # server unix:/run/haldir/check.sock;
    keepalive 32;
}

upstream haldir_tarpit {
    server 127.0.0.1:8080;
    keepalive 32;
}

# Only a WebSocket may switch protocols, and only with these fixed values. The visitor's own
# `Connection` could name headers to remove, and another `Upgrade`, such as h2c, would open a tunnel
# to the app that Haldir does not see.
map $http_upgrade $haldir_upgrade {
    default "";
    ~*^websocket$ websocket;
}

map $haldir_upgrade $haldir_connection {
    default "";
    websocket upgrade;
}

server {
    listen 80;
    server_name example.internal;

    location = /_haldir/check {
        internal;
        proxy_pass http://haldir_check/_haldir/check;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_pass_request_body off;
        # Without this, an upload over 1 MB is a 500: nginx applies its own limit to this request too.
        client_max_body_size 0;
        proxy_set_header Content-Length "";
        proxy_set_header X-Original-URI $request_uri;
        proxy_set_header X-Forwarded-Uri $request_uri;
        proxy_set_header X-Forwarded-Method $request_method;
        proxy_set_header X-Original-Method $request_method;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Haldir-Client-IP $remote_addr;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        # Strip client-supplied X-JA4 unless overwritten by a trusted proxy JA4 module.
        proxy_set_header X-JA4 "";
        proxy_set_header X-Haldir-Decision "";
        proxy_set_header X-Haldir-Action "";
        # Upper bound on what a stopped or stuck Haldir can add to a request.
        proxy_connect_timeout 50ms;
        proxy_send_timeout 250ms;
        proxy_read_timeout 250ms;
        # Fail open: without these two lines auth_request turns a refused, closed or late check into
        # a 500 for every visitor. Haldir never answers 5xx on purpose; its 403 (block and tarpit)
        # is not listed here and still denies. Only this bodyless subrequest is affected, so the
        # app gets each request once.
        proxy_intercept_errors on;
        error_page 500 502 503 504 = @haldir_no_answer;
    }

    location @haldir_no_answer {
        return 204;
    }

    location @haldir_denied {
        if ($haldir_action != "tarpit") {
            return 403 "Forbidden\n";
        }
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $host;
        proxy_set_header X-Haldir-Client-IP $remote_addr;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-JA4 "";
        proxy_set_header X-Haldir-Decision "";
        proxy_set_header X-Haldir-Action "";
        proxy_buffering off;
        proxy_pass http://haldir_tarpit;
    }

    location / {
        auth_request /_haldir/check;
        auth_request_set $haldir_decision $upstream_http_x_haldir_decision;
        auth_request_set $haldir_action $upstream_http_x_haldir_action;
        auth_request_set $haldir_link $upstream_http_link;
        auth_request_set $haldir_req_id $upstream_http_x_request_id;
        add_header Link $haldir_link always;
        add_header X-Request-Id $haldir_req_id always;
        proxy_intercept_errors off;
        error_page 403 = @haldir_denied;

        proxy_http_version 1.1;
        proxy_set_header Upgrade $haldir_upgrade;
        proxy_set_header Connection $haldir_connection;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-JA4 "";
        proxy_set_header X-Haldir-Client-IP "";
        proxy_set_header X-Haldir-Decision "";
        proxy_set_header X-Haldir-Action "";
        proxy_buffering off;
        proxy_pass http://real_app;
    }
}
EOF
            ;;
        caddy)
            cat <<'EOF'
# Haldir universal forward_auth integration for Caddy 2.10.2+
# (Older ones do not work with this file: 2.6 to 2.9 crash while loading it. The package of Debian 13
# is 2.6.2, so install Caddy from its own package repository.)
# Uses {client_ip} so Caddy honors trusted_proxies (e.g. Cloudflare / LB headers),
# strips untrusted client headers (including hop-by-hop Connection) inside a literal-order
# `route` block BEFORE forward_auth, and inspects ALL proxied requests.
# Note: Static assets should only skip forward_auth if served by a dedicated local
# `file_server` prefix without PHP/app fallback.
# Assumes:
#   - Real upstream app listens on 127.0.0.1:3000
#   - Haldir data-plane check listener (/_haldir/check ONLY) listens on 127.0.0.1:9091
#   - Haldir control-plane admin listener (/metrics, /_haldir/ingest/canary-trip) stays on 127.0.0.1:9090
#   - Haldir tarpit/standalone listener listens on 127.0.0.1:8080

example.internal {
	# Check ALL proxied requests so blocked actors cannot bypass Haldir via path-info
	# suffixes like /wp-login.php/x.css or skip .map/.svg decoys. Haldir's AdaptiveRateGuard
	# natively exempts clean GET/HEAD static assets (so e-commerce galleries never false-positive).
	# If you ALSO skip static assets in Caddy for raw throughput, use `not path_regexp` — never
	# `not path /wp-content/*.jpg` (Caddy v2 `path` wildcards do not match across `/`).
	@haldir_check path *
	@has_haldir_link header Link *
	@has_haldir_req_id header X-Request-Id *

	# Only a WebSocket may switch protocols, and only with the fixed values set below. The visitor's
	# own `Connection` could name headers to remove, and another `Upgrade`, such as h2c, would open
	# a tunnel to the app that Haldir does not see.
	@haldir_ws {
		header_regexp Connection (?i)upgrade
		header_regexp Upgrade (?i)^websocket$
	}
	@haldir_not_ws not {
		header_regexp Connection (?i)upgrade
		header_regexp Upgrade (?i)^websocket$
	}

	# `route` preserves literal top-to-bottom order so untrusted client headers
	# are stripped BEFORE forward_auth executes (default order runs forward_auth first).
	route {
		request_header @haldir_ws Connection Upgrade
		request_header @haldir_ws Upgrade websocket
		request_header @haldir_not_ws -Connection
		request_header @haldir_not_ws -Upgrade
		request_header -X-Haldir-Client-IP
		request_header -X-Haldir-Decision
		request_header -X-Haldir-Action
		request_header -Link
		request_header -X-Request-Id
		request_header -X-JA4

		# Marks the time between asking Haldir and getting its answer, for `handle_errors` below.
		vars haldir_state asking

		forward_auth @haldir_check 127.0.0.1:9091 {
			uri /_haldir/check
			copy_headers Link X-Request-Id
			header_up -Connection
			header_up X-Original-URI {uri}
			header_up X-Forwarded-Uri {uri}
			header_up X-Forwarded-Method {method}
			header_up X-Original-Method {method}
			header_up X-Forwarded-Host {host}
			header_up X-Haldir-Client-IP {client_ip}
			header_up X-Real-IP {client_ip}
			header_up X-Forwarded-For {client_ip}
			@tarpit header X-Haldir-Action tarpit
			handle_response @tarpit {
				vars haldir_state answered
				reverse_proxy 127.0.0.1:8080 {
					flush_interval -1
					header_up -Connection
					header_up X-Haldir-Client-IP {client_ip}
					header_up X-Real-IP {client_ip}
					header_up X-Forwarded-For {client_ip}
				}
			}
			@blocked header X-Haldir-Decision block
			handle_response @blocked {
				respond "Forbidden" 403
			}
			# Haldir never answers 5xx on purpose, so a 5xx is a fault and not a verdict.
			@fault status 5xx
			handle_response @fault {
				error 503
			}
			# Upper bound on what a stopped or stuck Haldir can add to a request.
			transport http {
				dial_timeout 50ms
				response_header_timeout 250ms
			}
		}
		vars haldir_state answered

		# Deferred emission appends Link and sets X-Request-Id only when Haldir populated them above.
		header @has_haldir_link {
			defer
			+Link {http.request.header.Link}
		}
		header @has_haldir_req_id {
			defer
			?X-Request-Id {http.request.header.X-Request-Id}
		}

		reverse_proxy 127.0.0.1:3000 {
			flush_interval -1
		}
	}

	# Fail open: Haldir refused the connection, closed it or did not answer in time, so the request
	# goes to the app without a verdict. It has not been sent there yet: only the bodyless check ran,
	# and an error from the app itself or from the tarpit happens after `answered` and is never
	# retried here. Untrusted headers were already stripped above. Keep this address and its options
	# in step with the `reverse_proxy` above. If the site already has a `handle_errors`, put the
	# matcher and the `handle` first inside it.
	handle_errors {
		@haldir_no_answer {
			vars haldir_state asking
			expression `{err.status_code} in [502, 503, 504]`
		}
		handle @haldir_no_answer {
			reverse_proxy 127.0.0.1:3000 {
				flush_interval -1
			}
		}
	}
}
EOF
            ;;
        apache)
            cat <<'EOF'
# Haldir universal reverse-proxy integration for Apache HTTP Server 2.4.47+
# (2.4.40 to 2.4.46 do not know `upgrade=websocket`: remove it there and do without WebSockets.)
# Uses standard built-in Apache modules (`mod_proxy`, `mod_proxy_http`, `mod_proxy_balancer`,
# `mod_lbmethod_byrequests`, `mod_headers`) with ZERO third-party modules required. Strips untrusted client headers (including hop-by-hop
# Connection, X-JA4, and X-Haldir-*), stamps the authoritative client IP, and forwards traffic
# through Haldir's inline listener (`mode = "inline"` on 127.0.0.1:8080 -> upstream 127.0.0.1:3000).
# Enable modules once:
#   sudo a2enmod proxy proxy_http proxy_balancer lbmethod_byrequests headers && sudo systemctl reload apache2
# Assumes:
#   - Haldir runs with `mode = "inline"`, `[http] listen_addr = "127.0.0.1:8080"`,
#     and `[http] upstream_url = "http://127.0.0.1:3000"`
#   - Haldir control-plane admin listener (/metrics, /_haldir/ingest/canary-trip) stays on 127.0.0.1:9090

<VirtualHost *:80>
    ServerName example.internal

    ProxyPreserveHost On
    ProxyRequests Off
    # With `nocanon` below: the app gets each path as the visitor sent it. By default Apache answers
    # every path with an encoded slash (`%2F`) with a 404 of its own.
    AllowEncodedSlashes NoDecode
    ProxyTimeout 30
    # Required for the failover below: with a forwarded `Expect: 100-continue`, Apache would take a
    # stuck Haldir for a refused connection and send the request a second time.
    Proxy100Continue Off

    # Strip client-spoofable internal headers and hop-by-hop Connection before Haldir. For a
    # WebSocket, `upgrade=websocket` below makes Apache write its own `Connection: Upgrade`.
    RequestHeader unset Connection
    RequestHeader unset X-JA4
    RequestHeader unset X-Haldir-Client-IP
    RequestHeader unset X-Haldir-Decision
    RequestHeader unset X-Haldir-Action
    # `expr=` works without mod_ssl; the shorter `%{REMOTE_ADDR}s` form sends "(null)" on plain HTTP.
    RequestHeader set X-Haldir-Client-IP "expr=%{REMOTE_ADDR}"
    RequestHeader set X-Real-IP "expr=%{REMOTE_ADDR}"

    # Forward all requests through Haldir inline (clean traffic proxies to upstream;
    # confirmed attackers/scrapers/WAF hits are silently tarpitted or blocked).
    # Fail open: when the connection to Haldir is refused, nothing has been sent yet, so the same
    # request goes once to the app, the hot standby (`status=+H`), and Haldir is tried again one
    # second later (`retry=1`; with `retry=0` Apache would never reach the standby).
    # Limit: once Haldir has accepted a request it may already have passed it to the app, so Apache
    # cannot safely send it again. If Haldir accepts connections but hangs, visitors get an error
    # after `ProxyTimeout`; a request in flight while Haldir stops gets a 502. Do not add
    # `failonstatus` or `failontimeout`: a slow or failing page would then bypass Haldir.
    <Proxy "balancer://haldir">
        BalancerMember "http://127.0.0.1:8080" connectiontimeout=250ms retry=1 flushpackets=on upgrade=websocket
        BalancerMember "http://127.0.0.1:3000" status=+H retry=0 flushpackets=on upgrade=websocket
    </Proxy>
    ProxyPass / balancer://haldir/ nocanon
    ProxyPassReverse / http://127.0.0.1:8080/
    ProxyPassReverse / http://127.0.0.1:3000/
</VirtualHost>
EOF
            ;;
        traefik)
            cat <<'EOF'
# Haldir universal forwardAuth integration for Traefik v3
# Uses ?tarpit_status=418 so the errors middleware catches ONLY Haldir tarpit decisions
# without ever hijacking legitimate upstream 403 or Haldir hard-block 403 responses.
# Assumes:
#   - Real upstream app listens on 127.0.0.1:3000
#   - Haldir data-plane check listener (/_haldir/check ONLY) listens on 127.0.0.1:9091
#   - Haldir control-plane admin listener (/metrics, /_haldir/ingest/canary-trip) stays on 127.0.0.1:9090
#   - Haldir tarpit/standalone listener listens on 127.0.0.1:8080
#
# WARNING: this setup does NOT fail open. Traefik's forwardAuth has no such option and no timeout
# setting (checked with v3.8.3): while Haldir is stopped every visitor gets a 500, and while it
# accepts connections but hangs every visitor waits 30 s for that 500. Do not work around it with
# the `errors` or `retry` middleware: `errors` turns a POST into a GET without its body and also
# catches the app's own errors, and `retry` can send a request to the app twice.
# To survive a stopped Haldir, run it with `mode = "inline"` (listen_addr 127.0.0.1:8080,
# upstream_url http://127.0.0.1:3000) and use Traefik's health-checked failover instead of
# forwardAuth. Visitors then see errors (502) only until a health check has failed, about 2 s after
# Haldir stops, and no request is sent twice:
#   routers:
#     app-router: { rule: "Host(`example.internal`)", entryPoints: [websecure],
#                   middlewares: [haldir-strip-untrusted], service: haldir-or-app-svc }
#     (for WebSockets add `app-websocket-router` from below with the middlewares
#     [haldir-strip-untrusted, haldir-websocket] and the same service)
#   services:
#     haldir-or-app-svc: { failover: { service: haldir-inline-svc, fallback: real-app-svc } }
#     haldir-inline-svc:
#       loadBalancer:
#         servers: [{ url: "http://127.0.0.1:8080" }]
#         healthCheck: { path: /healthz, port: 9091, interval: 1s, timeout: 250ms }

http:
  middlewares:
    # Strip client-supplied hop-by-hop Connection, JA4, and internal Haldir headers
    # BEFORE forwardAuth runs. Traefik sets only X-Forwarded-Uri/-Method itself, so without the two
    # X-Original-* lines a visitor could tell Haldir about another request than the one sent to the app.
    haldir-strip-untrusted:
      headers:
        customRequestHeaders:
          Connection: ""
          X-JA4: ""
          X-Haldir-Client-IP: ""
          X-Real-IP: ""
          X-Haldir-Decision: ""
          X-Haldir-Action: ""
          X-Original-URI: ""
          X-Original-Method: ""
        # Traefik hands a refusal of Haldir to the visitor with all its headers. These two would say whose it is.
        customResponseHeaders:
          X-Haldir-Decision: ""
          X-Haldir-Action: ""
    # Gives a WebSocket its two headers back, with fixed values, after the check.
    haldir-websocket:
      headers:
        customRequestHeaders:
          Connection: "Upgrade"
          Upgrade: "websocket"
    haldir-check:
      forwardAuth:
        address: "http://127.0.0.1:9091/_haldir/check?tarpit_status=418"
        # Keep false unless EntryPoint forwardedHeaders.trustedIPs is explicitly locked
        # to a trusted upstream LB/CDN; otherwise clients can spoof X-Forwarded-* headers.
        trustForwardHeader: false
        # Traefik copies authResponseHeaders onto the upstream request, not the client response.
        # Keep X-Request-Id for backend request tracing; omit Link (use `mode = "inline"` failover
        # above or `haldir emit-bait` if you want visitor responses to carry decoy Link headers).
        authResponseHeaders:
          - "X-Request-Id"
    haldir-tarpit-errors:
      errors:
        status:
          - "418"
        service: haldir-tarpit-svc
        query: "/{url}"

  routers:
    app-router:
      rule: "Host(`example.internal`)"
      entryPoints:
        - websecure
      middlewares:
        - haldir-strip-untrusted
        - haldir-tarpit-errors
        - haldir-check
      service: real-app-svc
    # Same as above, for WebSockets only. Its longer rule makes Traefik try it first.
    app-websocket-router:
      rule: "Host(`example.internal`) && HeaderRegexp(`Upgrade`, `(?i)^websocket$`)"
      entryPoints:
        - websecure
      middlewares:
        - haldir-strip-untrusted
        - haldir-tarpit-errors
        - haldir-check
        - haldir-websocket
      service: real-app-svc

  services:
    real-app-svc:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:3000"
    haldir-tarpit-svc:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:8080"
EOF
            ;;
        envoy)
            cat <<'EOF'
# Haldir ext_authz HTTP integration for Envoy Proxy (v3)
# Assumes:
#   - Real upstream app listens on 127.0.0.1:3000
#   - Haldir data-plane check listener (/_haldir/check and /_haldir/check/{*suffix} ONLY) listens on 127.0.0.1:9091
#   - Haldir control-plane admin listener (/metrics, /_haldir/ingest/canary-trip) stays on 127.0.0.1:9090
#   - Haldir tarpit/standalone listener listens on 127.0.0.1:8080
# Note: Envoy ext_authz v3 returns denied responses (plain 403, omitting internal X-Haldir-* headers
# so external clients see zero Haldir wire fingerprints) directly to the client. To transparently
# reroute tarpit decisions to Haldir's tarpit listener (haldir_tarpit / 127.0.0.1:8080), use
# Caddy/Nginx/Traefik or add an Envoy Lua/Wasm filter.

static_resources:
  listeners:
    - name: ingress_http
      address:
        socket_address: { address: 0.0.0.0, port_value: 8000 }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                # Append the real downstream TCP address to X-Forwarded-For so clients cannot
                # spoof XFF. When behind N trusted upstream LBs/CDNs, set xff_num_trusted_hops: N.
                use_remote_address: true
                # Let WebSockets through, and no other protocol switch.
                upgrade_configs:
                  - upgrade_type: websocket
                route_config:
                  name: local_route
                  # Strip client-spoofable JA4 / Haldir headers. Envoy handles hop-by-hop `Connection`
                  # itself; removing it here would break WebSockets.
                  request_headers_to_remove:
                    - x-ja4
                    - x-haldir-client-ip
                    - x-haldir-decision
                    - x-haldir-action
                  virtual_hosts:
                    - name: backend
                      domains: ["*"]
                      routes:
                        # A WebSocket gets a fixed `Connection`: the visitor's own could name headers
                        # that the app should then ignore.
                        - match:
                            prefix: "/"
                            headers:
                              - { name: upgrade, string_match: { exact: websocket, ignore_case: true } }
                          route: { cluster: real_app }
                          request_headers_to_add:
                            - header: { key: connection, value: Upgrade }
                              append_action: OVERWRITE_IF_EXISTS_OR_ADD
                        - match: { prefix: "/" }
                          route: { cluster: real_app }
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      transport_api_version: V3
                      # Fail open: a refused, closed, late (0.25s below) or 5xx check lets the request
                      # through to the app, once. Haldir's 403 still denies.
                      failure_mode_allow: true
                      http_service:
                        server_uri:
                          uri: http://127.0.0.1:9091
                          cluster: haldir_check
                          timeout: 0.25s
                        path_prefix: /_haldir/check
                        authorization_request:
                          # Explicit allowlist: intentionally omits x-forwarded-uri, x-original-uri,
                          # connection, and x-ja4 so Haldir inspects Envoy's authoritative path_prefix
                          # suffix_uri and cannot be bypassed via spoofed URI, JA4, or hop-by-hop headers.
                          allowed_headers:
                            patterns:
                              - exact: authorization
                              - exact: x-api-key
                              - exact: cookie
                              - exact: x-forwarded-for
                              - exact: user-agent
                              - exact: accept
                              - exact: accept-language
                              - exact: content-encoding
                              - exact: content-type
                              - exact: origin
                              - exact: referer
                              - exact: x-api-version
                              - exact: x-requested-with
                              - prefix: sec-ch-ua
                              - prefix: sec-fetch-
                        authorization_response:
                          allowed_upstream_headers:
                            patterns:
                              - exact: link
                              - exact: x-request-id
                          allowed_client_headers_on_success:
                            patterns:
                              - exact: link
                              - exact: x-request-id
                  - name: envoy.filters.http.router
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router

  clusters:
    - name: real_app
      type: STATIC
      connect_timeout: 1s
      load_assignment:
        cluster_name: real_app
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address: { address: 127.0.0.1, port_value: 3000 }
    - name: haldir_check
      type: STATIC
      connect_timeout: 0.05s
      load_assignment:
        cluster_name: haldir_check
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address: { address: 127.0.0.1, port_value: 9091 }
    - name: haldir_tarpit
      type: STATIC
      connect_timeout: 1s
      load_assignment:
        cluster_name: haldir_tarpit
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address: { address: 127.0.0.1, port_value: 8080 }
EOF
            ;;
        haproxy)
            cat <<'EOF'
# Haldir integration for HAProxy (PROXY protocol v2 + /_haldir/check routing)
# Assumes:
#   - Real upstream app listens on 127.0.0.1:3000
#   - Haldir inline/tarpit listener (with proxy_protocol_v2 = true) listens on 127.0.0.1:8080
#   - Haldir data-plane check listener (/_haldir/check ONLY) listens on 127.0.0.1:9091
#   - Haldir control-plane admin listener (/metrics, /_haldir/ingest/canary-trip) stays on 127.0.0.1:9090
#
# HAProxy has no built-in auth subrequest, so the check is a small Lua action (needs a build with
# USE_LUA, see `haproxy -vv`). HAProxy does not start until that file exists. Extract it once from
# the `#lua` lines below, from wherever you saved this file:
#   sed -n 's/^#lua \{0,1\}//p' haproxy.cfg | sudo tee /etc/haproxy/haldir_check.lua >/dev/null
# Fail open: when Haldir refuses the connection, closes it, answers 5xx or takes longer than 250 ms,
# the action sets no variable and the request goes on to the app, once. The exception is a request
# with more than 80 headers or 12 kB of headers and URI, which is then refused. The numbers assume
# HAProxy's default `tune.bufsize` (16384) and `tune.http.maxhdr` (101): do not lower those. If you
# write your own action, keep that contract and keep both `httpclient` limits in `global`.
#
#lua local skip = { ["content-length"] = true, ["transfer-encoding"] = true, expect = true, upgrade = true }
#lua core.register_action("haldir_check", { "http-req" }, function(txn)
#lua   local uri, src = txn.sf:pathq(), txn.sf:src()
#lua   local headers, count, bytes = {}, 0, #uri
#lua   for name, values in pairs(txn.http:req_get_headers()) do
#lua     if not skip[name] then
#lua       headers[name] = {}
#lua       for _, value in pairs(values) do
#lua         table.insert(headers[name], value)
#lua         count, bytes = count + 1, bytes + #name + #value + 4
#lua       end
#lua     end
#lua   end
#lua   headers["x-original-uri"], headers["x-forwarded-uri"] = { uri }, nil
#lua   headers["x-forwarded-method"] = { txn.sf:method() }
#lua   headers["x-original-method"] = { txn.sf:method() }
#lua   headers["x-forwarded-host"] = { txn.sf:req_hdr("host") }
#lua   headers["x-forwarded-for"], headers["x-real-ip"] = { src }, { src }
#lua   headers["x-haldir-client-ip"] = { src }
#lua   -- A request near HAProxy's own buffer or header limits cannot be checked, and the call below may
#lua   -- even raise an error. It is refused unless Haldir answers; otherwise a visitor could pad a
#lua   -- request to skip the check.
#lua   if count > 80 or bytes > 12000 then txn:set_var("txn.haldir_decision", "block") end
#lua   local res = core.httpclient():get({
#lua     url = "http://127.0.0.1:9091/_haldir/check", headers = headers, timeout = 250,
#lua   })
#lua   local status = res and res.status or 0
#lua   if status < 200 or status >= 500 then return end -- no verdict: fail open
#lua   txn:unset_var("txn.haldir_decision")
#lua   local function set(var, header)
#lua     local value = res.headers and res.headers[header]
#lua     if value then txn:set_var("txn." .. var, value[0]) end
#lua   end
#lua   set("haldir_action", "x-haldir-action")
#lua   set("haldir_decision", "x-haldir-decision")
#lua   set("haldir_link", "link")
#lua   set("haldir_req_id", "x-request-id")
#lua   if status >= 300 and not txn:get_var("txn.haldir_decision") then
#lua     txn:set_var("txn.haldir_decision", "block") -- refused without a verdict, e.g. 400 or 431
#lua   end
#lua end)

global
    log stdout format raw local0
    maxconn 4096
    lua-load /etc/haproxy/haldir_check.lua
    httpclient.timeout.connect 50ms
    httpclient.retries 0

defaults
    mode http
    timeout connect 500ms
    timeout client  30s
    timeout server  30s
    # For an open WebSocket: without this line it is cut after 30 s without a message.
    timeout tunnel  1h

frontend http_ingress
    bind *:443 ssl crt /etc/ssl/certs/site.pem
    option forwardfor

    # Strip hop-by-hop Connection, client-supplied X-JA4 (unless overwritten by a
    # trusted JA4 module), and internal Haldir headers before consulting Haldir,
    # and stamp the authoritative client IP.
    http-request del-header Connection
    http-request del-header X-JA4
    http-request del-header X-Haldir-Action
    http-request del-header X-Haldir-Decision
    http-request set-header X-Haldir-Client-IP %[src]

    # Ask Haldir. The action sets `txn.haldir_action`, `txn.haldir_decision`, `txn.haldir_link`
    # (`Link`) and `txn.haldir_req_id` (`X-Request-Id`), or nothing when Haldir gave no answer.
    http-request lua.haldir_check if { path_beg / }
    http-request deny deny_status 403 if { var(txn.haldir_decision) -m str block }
    use_backend haldir_tarpit if { var(txn.haldir_action) -m str tarpit }

    # Forward RFC 8288 Link (append) and X-Request-Id captured from /_haldir/check.
    http-response add-header Link %[var(txn.haldir_link)] if { var(txn.haldir_link) -m found }
    http-response set-header X-Request-Id %[var(txn.haldir_req_id)] if { var(txn.haldir_req_id) -m found } !{ res.hdr(X-Request-Id) -m found }

    default_backend real_app

backend real_app
    option http-keep-alive
    # With a reused connection that dies, HAProxy tells an HTTP/2 client to send the request again,
    # even a POST the app has already received.
    http-reuse never
    # The frontend removed `Connection`. A WebSocket needs it, so it gets a fixed value here.
    http-request set-header Connection Upgrade if { req.hdr(Upgrade) -i websocket }
    http-request set-header Upgrade websocket if { req.hdr(Upgrade) -i websocket }
    server app1 127.0.0.1:3000 check

backend haldir_tarpit
    # Forward true client IP via binary PROXY protocol v2
    server tarpit1 127.0.0.1:8080 send-proxy-v2 check check-send-proxy
EOF
            ;;
        k8s)
            cat <<'EOF'
# Haldir external auth integration for Kubernetes NGINX Ingress Controller
# Uses auth_request_set $haldir_action $upstream_http_x_haldir_action (from Haldir's auth
# subrequest response, NEVER client-spoofable request headers) with
# proxy_intercept_errors off so legitimate upstream 403 responses pass straight through.
# (ngx_http_auth_request_module accepts only 2xx/401/403 and converts 418 to HTTP 500.)
#
# Haldir must trust the ingress controller. Add its pod addresses (its node addresses if it uses
# hostNetwork) above the first [section] of haldir.toml, for example:
#   trusted_proxies = ["127.0.0.1/8", "::1/128", "10.244.0.0/16"]
# Without that, Haldir ignores the headers set below: attacks in the URL pass, all visitors count as
# one address, and a ban for one of them hits everyone. Whoever is in this range can name any visitor
# address, so let only the ingress controller reach ports 9091 and 8080 (NetworkPolicy).
#
# The controller must see the address of each visitor. By default Kubernetes replaces it with one of the
# cluster, and the first ban hits everyone. Set this in the Service of the controller:
#   externalTrafficPolicy: Local
# If a load balancer in front hides the address, the controller needs `use-proxy-protocol` or
# `use-forwarded-headers`. Haldir warns in its log when it bans an address of trusted_proxies.
#
# The controller refuses this file unless its ConfigMap (`ingress-nginx-controller`) allows snippets:
#   allow-snippet-annotations: "true"
#   annotations-risk-level: "Critical"
# Whoever may create an Ingress can then change the configuration of the controller for the whole cluster.
# Haldir in front of the app with mode = "inline" needs neither.
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: protected-app
  namespace: production
  annotations:
    # Haldir is asked by the snippets, not by `auth-url`. Into a check of its own the controller writes
    # `proxy_intercept_errors off` (since 1.13.9, 1.14.3 and 1.15.0), and each visitor would get a 500 while
    # Haldir does not answer. Not to be combined with `auth-url` or the `global-auth-url` of the controller.
    #
    # Not in a snippet: nginx refuses a second `proxy_buffering`, and with it all changes in the cluster.
    nginx.ingress.kubernetes.io/proxy-buffering: "off"
    nginx.ingress.kubernetes.io/configuration-snippet: |
      auth_request /_haldir/check;
      auth_request_set $haldir_action $upstream_http_x_haldir_action;
      auth_request_set $haldir_link $upstream_http_link;
      auth_request_set $haldir_req_id $upstream_http_x_request_id;
      add_header Link $haldir_link always;
      add_header X-Request-Id $haldir_req_id always;
      proxy_set_header X-JA4 "";
      proxy_set_header X-Haldir-Client-IP "";
      proxy_set_header X-Haldir-Decision "";
      proxy_set_header X-Haldir-Action "";
      proxy_intercept_errors off;
      error_page 403 = @haldir_denied;
    nginx.ingress.kubernetes.io/server-snippet: |
      location = /_haldir/check {
        internal;
        # With variables, the controller also starts while these Services do not exist.
        set $haldir_check "http://haldir-check.haldir.svc.cluster.local:9091/_haldir/check";
        proxy_pass $haldir_check;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_pass_request_body off;
        # Without this, an upload over 1 MB is a 500: nginx applies its own limit to this request too.
        client_max_body_size 0;
        proxy_set_header Content-Length "";
        proxy_set_header X-Original-URI $request_uri;
        proxy_set_header X-Forwarded-Uri $request_uri;
        proxy_set_header X-Forwarded-Method $request_method;
        proxy_set_header X-Original-Method $request_method;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Haldir-Client-IP $remote_addr;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        # Strip client-supplied X-JA4 unless overwritten by a trusted proxy JA4 module.
        proxy_set_header X-JA4 "";
        proxy_set_header X-Haldir-Decision "";
        proxy_set_header X-Haldir-Action "";
        # Upper bound on what a stopped or stuck Haldir can add to a request.
        proxy_connect_timeout 50ms;
        proxy_send_timeout 250ms;
        proxy_read_timeout 250ms;
        # Fail open: without these two lines a refused, closed or late check is a 500 for every
        # visitor. Haldir never answers 5xx on purpose; its 403 (block and tarpit) still denies.
        proxy_intercept_errors on;
        error_page 500 502 503 504 = @haldir_no_answer;
      }
      location @haldir_no_answer {
        return 204;
      }
      location @haldir_denied {
        if ($haldir_action != "tarpit") {
          return 403 "Forbidden\n";
        }
        set $haldir_tarpit "http://haldir-tarpit.haldir.svc.cluster.local:8080";
        proxy_pass $haldir_tarpit;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $host;
        proxy_set_header X-Haldir-Client-IP $remote_addr;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-JA4 "";
        proxy_set_header X-Haldir-Decision "";
        proxy_set_header X-Haldir-Action "";
        proxy_buffering off;
      }
spec:
  ingressClassName: nginx
  rules:
    - host: app.example.internal
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: real-app
                port:
                  number: 3000
EOF
            ;;
    esac
}

write_proxy_snippets() {
    out_dir="$1"
    apply_owner="${2:-0}"
    PROXY_WRITTEN_DIR=""
    PROXY_WRITTEN_LIST=""
    PROXY_WRITTEN_COUNT=0

    proxy_list="$(resolve_proxy_list)"
    if [ "$PROXY_MODE" = "none" ]; then
        if [ "$PROXY_EXPLICIT" -eq 1 ] || [ "$DO_SYSTEMD" -eq 1 ] || [ -n "$PROXY_OUT_DIR" ]; then
            step "Proxy" "disabled (--proxy none)"
        fi
        return 0
    fi
    if [ -z "$proxy_list" ]; then
        step "Proxy" "none detected (run: install.sh --print-proxy nginx|caddy|apache|traefik|envoy|haproxy|k8s)"
        return 0
    fi

    if [ "$apply_owner" -eq 1 ]; then
        install -d -m 0755 -o root -g "$SYSTEMD_GROUP" "$out_dir"
    else
        mkdir -p "$out_dir"
    fi

    for p_name in $proxy_list; do
        dest_file="${out_dir%/}/${p_name}.conf"
        # The file may be in use, with the names and addresses of the site in it.
        if [ -e "$dest_file" ] && ! render_proxy_snippet "$p_name" | cmp -s - "$dest_file"; then
            dest_file="${dest_file}.new"
            warn "Kept ${dest_file%.new}, which differs from the snippet of this version; the snippet is in $dest_file"
        fi
        render_proxy_snippet "$p_name" > "$dest_file"
        chmod 0644 "$dest_file"
        if [ "$apply_owner" -eq 1 ]; then
            chown "root:${SYSTEMD_GROUP}" "$dest_file"
        fi
        if [ -z "$PROXY_WRITTEN_LIST" ]; then
            PROXY_WRITTEN_LIST="$p_name"
        else
            PROXY_WRITTEN_LIST="${PROXY_WRITTEN_LIST} ${p_name}"
        fi
        PROXY_WRITTEN_COUNT=$((PROXY_WRITTEN_COUNT + 1))
    done
    PROXY_WRITTEN_DIR="${out_dir%/}"

    if [ "$PROXY_WRITTEN_COUNT" -eq 1 ]; then
        if [ "$PROXY_MODE" = "auto" ]; then
            step "Proxy" "${PROXY_WRITTEN_LIST} (auto-detected) -> ${PROXY_WRITTEN_DIR}/${PROXY_WRITTEN_LIST}.conf"
        else
            step "Proxy" "${PROXY_WRITTEN_LIST} -> ${PROXY_WRITTEN_DIR}/${PROXY_WRITTEN_LIST}.conf"
        fi
    else
        step "Proxy" "${PROXY_WRITTEN_COUNT} snippets -> ${PROXY_WRITTEN_DIR} (${PROXY_WRITTEN_LIST})"
    fi
}

handle_dry_run_proxy() {
    if [ -n "$PROXY_OUT_DIR" ]; then
        write_proxy_snippets "$PROXY_OUT_DIR" 0
    elif [ "$DO_SYSTEMD" -eq 1 ] || [ "$PROXY_EXPLICIT" -eq 1 ]; then
        proxy_list="$(resolve_proxy_list)"
        proxy_target_dir="${SYSTEMD_CONFIG_DIR}/proxies"
        if [ "$PROXY_MODE" = "none" ]; then
            step "Proxy" "[dry-run] disabled (--proxy none)"
        elif [ -z "$proxy_list" ]; then
            step "Proxy" "[dry-run] none detected (use --proxy <name> or --print-proxy <name>)"
        else
            p_count=0
            p_single=""
            for p_item in $proxy_list; do
                p_count=$((p_count + 1))
                p_single="$p_item"
            done
            if [ "$p_count" -eq 1 ]; then
                step "Proxy" "[dry-run] ${p_single} -> ${proxy_target_dir}/${p_single}.conf"
            else
                step "Proxy" "[dry-run] ${p_count} snippets -> ${proxy_target_dir} (${proxy_list})"
            fi
        fi
    fi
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
            validate_libc_mode
            case "$LIBC_MODE" in
                musl)
                    LIBC_SUFFIX="-musl"
                    ;;
                glibc)
                    LIBC_SUFFIX=""
                    ;;
                auto)
                    # Default to static musl on Linux so prebuilt binaries run across all
                    # Linux distributions without GLIBC version mismatch (Debian 11/12/13,
                    # Ubuntu 20.04-24.04, RHEL/Rocky 8/9, Alpine, distroless, ARM64 IoT).
                    LIBC_SUFFIX="-musl"
                    if [ -n "$OFFLINE_DIR" ] \
                        && [ ! -f "${OFFLINE_DIR%/}/haldir-${TARGET_OS}-${TARGET_ARCH}-musl.tar.gz" ] \
                        && [ -f "${OFFLINE_DIR%/}/haldir-${TARGET_OS}-${TARGET_ARCH}.tar.gz" ]; then
                        LIBC_SUFFIX=""
                    fi
                    ;;
            esac
            ;;
        *)
            die "unsupported operating system '$os' (supported: macOS, Linux)"
            ;;
    esac
    BIN_NAME="haldir-${TARGET_OS}-${TARGET_ARCH}${LIBC_SUFFIX}"
    ARCHIVE_NAME="${BIN_NAME}.tar.gz"
}

is_gnu_wget() {
    command -v wget >/dev/null 2>&1 && wget --version 2>&1 | grep -qi 'GNU Wget'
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
        elif is_gnu_wget; then
            wget -q --https-only -T 120 -O "$dest" "$url"
        else
            die "curl or GNU wget is required for HTTPS-only release downloads"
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
        if ! is_gnu_wget; then
            die "curl or GNU wget is required for HTTPS-only release downloads"
        fi
        if [ "$ALLOW_HTTP" -eq 1 ]; then
            loc_line="$(wget --max-redirect=0 -S --spider "$latest_url" 2>&1 | awk '/^[ \t\r]*[Ll]ocation:/ { print $2 }' | tr -d '\r' | tail -n 1 || true)"
        else
            loc_line="$(wget --https-only --max-redirect=0 -S --spider "$latest_url" 2>&1 | awk '/^[ \t\r]*[Ll]ocation:/ { print $2 }' | tr -d '\r' | tail -n 1 || true)"
        fi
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
    actual="$(compute_sha256 "$archive_path")" || fail_from_sub "$actual"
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

# Half of the memory. In a container (LXC, as on Proxmox) systemd takes that from the host: 32 GB in one that had 1 GB.
# There /proc/meminfo says what the container has, so half of that is written down, and the service must see that file.
service_memory() {
    SERVICE_MEMORY="50%"
    SERVICE_PROC="pid"
    systemd-detect-virt --container --quiet 2>/dev/null || return 0
    SERVICE_MEMORY="512M"
    SERVICE_PROC="all"
    has="$(awk '/^MemTotal:/ { print int($2 / 1024) }' /proc/meminfo 2>/dev/null || true)"
    limit="$(awk '/^[0-9]+$/ { print int($1 / 1048576) }' /sys/fs/cgroup/memory.max 2>/dev/null || true)"
    if [ -n "$limit" ] && [ "$limit" -lt "${has:-0}" ]; then has="$limit"; fi
    if [ "${has:-0}" -ge 128 ]; then SERVICE_MEMORY="$((has / 2))M"; fi
}

render_systemd_unit() {
    service_memory
    cat <<EOF
[Unit]
Description=Haldir Active Deception Perimeter & Anti-AI Honeypot
After=network-online.target
Wants=network-online.target

[Service]
# With exec, a reload right after a restart waits until the program runs (systemd 240; older ones
# say so in their log and use simple).
Type=exec
User=$SYSTEMD_USER
Group=$SYSTEMD_GROUP
ExecStart=$TARGET_BIN run --config $SYSTEMD_CONFIG
# Not kill: that says nothing when the daemon refuses the new configuration or certificate and keeps the old one.
ExecReload=$TARGET_BIN reload --config $SYSTEMD_CONFIG --pid \$MAINPID
# Not on-failure: that takes the end by a signal from another program for a wanted one.
Restart=always
RestartSec=3
LimitNOFILE=65536
RuntimeDirectory=haldir
RuntimeDirectoryMode=0750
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
ProcSubset=$SERVICE_PROC
PrivateUsers=true
RestrictSUIDSGID=true
RestrictNamespaces=true
RestrictRealtime=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallArchitectures=native
SystemCallErrorNumber=EPERM
SystemCallFilter=@system-service landlock_create_ruleset landlock_add_rule landlock_restrict_self
SystemCallFilter=~@privileged @resources @mount @raw-io @reboot @swap @clock @module @debug @obsolete
LockPersonality=true
MemoryDenyWriteExecute=true
RemoveIPC=true
CapabilityBoundingSet=
MemoryMax=$SERVICE_MEMORY
TasksMax=256

[Install]
WantedBy=multi-user.target
EOF
}

# What somebody changed in the unit itself is not in the new one, and the service may not start
# without it, so the old file stays beside it.
write_systemd_unit() {
    old_unit="$(cat "$SYSTEMD_UNIT" 2>/dev/null || true)"
    if [ -n "$old_unit" ] && [ "$old_unit" != "$(render_systemd_unit)" ]; then
        cp -p "$SYSTEMD_UNIT" "$SYSTEMD_UNIT.prev"
        warn "Replaced $SYSTEMD_UNIT (old file: $SYSTEMD_UNIT.prev). Changes of your own belong into 'systemctl edit haldir', which the installer leaves alone"
    fi
    render_systemd_unit > "$SYSTEMD_UNIT"
    chmod 0644 "$SYSTEMD_UNIT"
}

# The service gets a privilege for firewall_backend = "nftables" only. Everything else in the unit
# stays as it is.
render_nftables_dropin() {
    cat <<EOF
# Written by the Haldir installer for enforce.firewall_backend = "nftables".
[Service]
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
RestrictAddressFamilies=AF_NETLINK
# In a user namespace the capability does not reach the firewall of the host.
PrivateUsers=false
EOF
}

# A dry run is the default.
nftables_backend_active() {
    [ -r "$1" ] || return 1
    active="$(awk '
        /^\[enforce\][ \t\r]*(#.*)?$/ { in_enforce=1; next }
        /^\[/ { in_enforce=0 }
        in_enforce {
            sub(/#.*$/, "")
            gsub(/[ \t\r"\047]/, "")
            if ($0 == "firewall_backend=nftables") nft=1
            if ($0 == "firewall_dry_run=false") live=1
        }
        END { if (nft && live) print "1" }
    ' "$1")"
    [ -n "$active" ]
}

sync_nftables_dropin() {
    if nftables_backend_active "$1"; then
        install -d -m 0755 "$(dirname "$SYSTEMD_NFT_DROPIN")"
        render_nftables_dropin > "$SYSTEMD_NFT_DROPIN"
        chmod 0644 "$SYSTEMD_NFT_DROPIN"
        step "Firewall" "nftables backend: CAP_NET_ADMIN granted by $SYSTEMD_NFT_DROPIN"
    else
        rm -f "$SYSTEMD_NFT_DROPIN"
    fi
}

# The kernel keeps the bans in this table when Haldir stops. Without the service, or with another
# backend, nothing can lift them any more.
remove_nftables_table() {
    nft list table inet haldir >/dev/null 2>&1 || return 0
    if nft delete table inet haldir 2>/dev/null; then
        step "Firewall" "removed the nftables table inet haldir and the bans in it"
    else
        warn "the kernel still drops banned addresses; end that with: nft delete table inet haldir"
    fi
}

show_rendered_units() {
    printf '\n# Rendered systemd unit (%s)\n' "$SYSTEMD_UNIT"
    render_systemd_unit
    if nftables_backend_active "$SYSTEMD_CONFIG"; then
        printf '\n# Rendered systemd drop-in (%s)\n' "$SYSTEMD_NFT_DROPIN"
        render_nftables_dropin
    fi
}

parse_admin_metrics_url() {
    cfg_path="$1"
    addr=""
    if [ -n "$cfg_path" ] && [ -f "$cfg_path" ]; then
        addr="$(awk '
            /^\[http\][ \t\r]*(#.*)?$/ { in_http=1; next }
            /^\[/ { in_http=0 }
            in_http && /^[ \t\r]*admin_listen_addr[ \t\r]*=/ {
                sub(/^[^=]*=/, "")
                sub(/#.*$/, "")
                gsub(/[ \t\r"\047]/, "")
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

parse_storage_sqlite_path() {
    cfg_path="$1"
    sqlite_val=""
    if [ -n "$cfg_path" ] && [ -f "$cfg_path" ]; then
        sqlite_val="$(awk '
            /^\[storage\][ \t\r]*(#.*)?$/ { in_storage=1; next }
            /^\[/ { in_storage=0 }
            in_storage && /^[ \t\r]*sqlite_path[ \t\r]*=/ {
                sub(/^[^=]*=/, "")
                sub(/#.*$/, "")
                gsub(/^[ \t\r]+|[ \t\r]+$/, "")
                if ((substr($0, 1, 1) == "\"" && substr($0, length($0), 1) == "\"") ||
                    (substr($0, 1, 1) == "\047" && substr($0, length($0), 1) == "\047")) {
                    $0 = substr($0, 2, length($0) - 2)
                }
                print
                exit
            }
        ' "$cfg_path")"
    fi
    if [ -n "$sqlite_val" ]; then
        case "$sqlite_val" in
            /*) printf '%s\n' "$sqlite_val" ;;
            *)
                cfg_dir="$(dirname "$cfg_path")"
                if [ -e "${cfg_dir}/${sqlite_val}" ] || [ -d "${cfg_dir}/$(dirname "$sqlite_val")" ]; then
                    printf '%s\n' "${cfg_dir}/${sqlite_val}"
                else
                    printf '%s\n' "$sqlite_val"
                fi
                ;;
        esac
    fi
}

parse_storage_data_dir() {
    cfg_path="$1"
    sqlite_path="$(parse_storage_sqlite_path "$cfg_path")"
    if [ -n "$sqlite_path" ]; then
        dirname "$sqlite_path"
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

# Succeeds when the answer contains $2: another service on the same port also answers 200.
# The listener is local, so an http_proxy from the environment must not carry the request.
probe_http_ok() {
    probe_url="$1"
    if command -v curl >/dev/null 2>&1; then
        curl -fsS --noproxy '*' --connect-timeout 1 --max-time 2 "$probe_url" 2>/dev/null | grep -qF "$2"
    elif command -v wget >/dev/null 2>&1; then
        http_proxy='' wget -q -T 2 -O - "$probe_url" 2>/dev/null | grep -qF "$2"
    else
        return 1
    fi
}

# An SSH-only configuration has no admin listener, and a host may have neither curl nor wget.
admin_probe_possible() {
    command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 || return 1
    http_off="$(awk '
        /^\[http\][ \t\r]*(#.*)?$/ { in_http=1; next }
        /^\[/ { in_http=0 }
        in_http && /^[ \t\r]*enabled[ \t\r]*=[ \t\r]*false/ { print "1"; exit }
    ' "$1")"
    [ -z "$http_off" ]
}

# A crash loop is active between two restarts (RestartSec=3), so one look is not enough.
unit_stays_active() {
    attempt=1
    while [ "$attempt" -le 5 ]; do
        systemctl is-active --quiet haldir.service || return 1
        sleep 1
        attempt=$((attempt + 1))
    done
}

# The proxies fail open: an install whose service is down must not look successful to automation.
service_unhealthy() {
    SERVICE_UNHEALTHY=1
    JSON_STATUS="error"
    JSON_ERROR="$1; see journalctl -u haldir"
    printf '%sError:%s %s\n' "$C_ERR" "$C_ERR_RESET" "$JSON_ERROR" >&2
}

check_systemd_health() {
    cfg_path="$1"
    if ! admin_probe_possible "$cfg_path"; then
        if unit_stays_active; then
            step "Systemd" "haldir.service active"
        else
            service_unhealthy "haldir.service did not stay active"
        fi
        return 0
    fi
    metrics_url="$(parse_admin_metrics_url "$cfg_path")"
    healthz_url="${metrics_url%/metrics}/healthz"
    active_url=""
    healthy=0
    attempt=1
    while [ "$attempt" -le 5 ]; do
        if probe_http_ok "$healthz_url" '"status":"ok"'; then
            healthy=1
            active_url="$healthz_url"
            break
        elif probe_http_ok "$metrics_url" haldir_runtime_up; then
            healthy=1
            active_url="$metrics_url"
            break
        fi
        sleep 1
        attempt=$((attempt + 1))
    done
    if [ "$healthy" -eq 1 ]; then
        step "Systemd" "haldir.service active ($active_url)"
    else
        service_unhealthy "haldir.service did not answer at $healthz_url or $metrics_url after 5 attempts"
    fi
}

harden_systemd_data_dir() {
    data_dir="$1"
    chown "${SYSTEMD_USER}:${SYSTEMD_GROUP}" "$data_dir"
    chmod 0700 "$data_dir"
    for sensitive_file in \
        "${data_dir%/}/haldir-node.key" \
        "${data_dir%/}/haldir-peer.key" \
        "${data_dir%/}/haldir-mldsa65.sk" \
        "${data_dir%/}/ssh_host_ed25519_key" \
        "${data_dir%/}/ssh_host_ecdsa_key" \
        "${data_dir%/}/ssh_host_rsa_key" \
        "${data_dir%/}/haldir.db" \
        "${data_dir%/}/haldir.db-wal" \
        "${data_dir%/}/haldir.db-shm" \
        "${data_dir%/}"/audit.jsonl*
    do
        if [ -f "$sensitive_file" ] && [ ! -L "$sensitive_file" ]; then
            chown "${SYSTEMD_USER}:${SYSTEMD_GROUP}" "$sensitive_file"
            chmod 0600 "$sensitive_file"
        fi
    done
}

provision_systemd() {
    [ "$TARGET_OS" = "linux" ] || die "--systemd is supported only on Linux"
    [ "$(id -u)" -eq 0 ] || die "--systemd requires root privileges (re-run with sudo)"
    command -v systemctl >/dev/null 2>&1 || die "systemctl not found"
    # The unit of a masked service is a link to /dev/null, and writing it would change that device.
    [ "$(readlink "$SYSTEMD_UNIT" 2>/dev/null || true)" != /dev/null ] \
        || die "haldir.service is masked; run 'systemctl unmask haldir.service' and install again"

    ensure_systemd_user
    install -d -m 0700 -o "$SYSTEMD_USER" -g "$SYSTEMD_GROUP" "$SYSTEMD_DATA_DIR"
    install -d -m 0750 -o root -g "$SYSTEMD_GROUP" "$SYSTEMD_CONFIG_DIR"

    if [ ! -f "$SYSTEMD_CONFIG" ]; then
        guard_systemd_existing_keys "$SYSTEMD_DATA_DIR"
        # Pass optional --auto, --profile (only when explicitly chosen so `haldir init --auto`
        # uses full host stack discovery), and --data-dir so haldir init writes
        # /var/lib/haldir/{haldir.db,ssh_host_ed25519_key,haldir-node.key,haldir-mldsa65.{pk,sk},audit.jsonl}
        if [ "$DO_AUTO" -eq 1 ] && { [ "$PROFILE_EXPLICIT" -eq 0 ] || [ "$PROFILE_AUTO" -eq 1 ]; }; then
            if [ "$FORCE" -eq 1 ]; then
                "$TARGET_BIN" init --auto --output "$SYSTEMD_CONFIG" --data-dir "$SYSTEMD_DATA_DIR" --force >/dev/null
            else
                "$TARGET_BIN" init --auto --output "$SYSTEMD_CONFIG" --data-dir "$SYSTEMD_DATA_DIR" >/dev/null
            fi
        elif [ "$DO_AUTO" -eq 1 ]; then
            if [ "$FORCE" -eq 1 ]; then
                "$TARGET_BIN" init --auto --profile "$PROFILE" --output "$SYSTEMD_CONFIG" --data-dir "$SYSTEMD_DATA_DIR" --force >/dev/null
            else
                "$TARGET_BIN" init --auto --profile "$PROFILE" --output "$SYSTEMD_CONFIG" --data-dir "$SYSTEMD_DATA_DIR" >/dev/null
            fi
        elif [ "$FORCE" -eq 1 ]; then
            "$TARGET_BIN" init --profile "$PROFILE" --output "$SYSTEMD_CONFIG" --data-dir "$SYSTEMD_DATA_DIR" --force >/dev/null
        else
            "$TARGET_BIN" init --profile "$PROFILE" --output "$SYSTEMD_CONFIG" --data-dir "$SYSTEMD_DATA_DIR" >/dev/null
        fi
        chown "root:${SYSTEMD_GROUP}" "$SYSTEMD_CONFIG"
        chmod 0640 "$SYSTEMD_CONFIG"
        chown -R "${SYSTEMD_USER}:${SYSTEMD_GROUP}" "$SYSTEMD_DATA_DIR"
        step "Profile" "$(profile_display) ($SYSTEMD_CONFIG)"
    else
        warn "Preserving existing $SYSTEMD_CONFIG"
    fi

    if [ -n "$PEER_BUNDLE" ]; then
        [ -f "$PEER_BUNDLE" ] || die "--peer-bundle file not found: '$PEER_BUNDLE'"
        "$TARGET_BIN" peer apply --bundle "$PEER_BUNDLE" --config "$SYSTEMD_CONFIG" \
            --pki-dir "${SYSTEMD_CONFIG_DIR}/peer-pki" \
            --nft-out "${SYSTEMD_CONFIG_DIR}/haldir-peer-stealth.nft" \
            --install-systemd-dropin >/dev/null
        chown "root:${SYSTEMD_GROUP}" "$SYSTEMD_CONFIG" "${SYSTEMD_CONFIG_DIR}/peer-pki"
        chmod 0640 "$SYSTEMD_CONFIG"
        chmod 0750 "${SYSTEMD_CONFIG_DIR}/peer-pki"
        for pub_f in "${SYSTEMD_CONFIG_DIR}/peer-pki"/*.crt; do
            if [ -f "$pub_f" ] && [ ! -L "$pub_f" ]; then
                chown "root:${SYSTEMD_GROUP}" "$pub_f"
                chmod 0640 "$pub_f"
            fi
        done
        for priv_f in "${SYSTEMD_CONFIG_DIR}/peer-pki"/*.key; do
            if [ -f "$priv_f" ] && [ ! -L "$priv_f" ]; then
                chown "${SYSTEMD_USER}:${SYSTEMD_GROUP}" "$priv_f"
                chmod 0600 "$priv_f"
            fi
        done
        step "PeerMesh" "applied PQ-mTLS bundle (${SYSTEMD_CONFIG_DIR}/peer-pki)"
    fi

    harden_systemd_data_dir "$SYSTEMD_DATA_DIR"

    if [ -n "$PROXY_OUT_DIR" ]; then
        write_proxy_snippets "$PROXY_OUT_DIR" 0
    else
        write_proxy_snippets "${SYSTEMD_CONFIG_DIR}/proxies" 1
    fi

    write_systemd_unit
    sync_nftables_dropin "$SYSTEMD_CONFIG"
    systemctl daemon-reload >/dev/null
    systemctl enable --quiet haldir.service >/dev/null
    systemctl restart haldir.service >/dev/null
    nftables_backend_active "$SYSTEMD_CONFIG" || remove_nftables_table

    check_systemd_health "$SYSTEMD_CONFIG"
}

sh_single_quote_escape() {
    printf '%s' "$1" | awk '
        BEGIN { ORS = "" }
        {
            n = length($0)
            for (i = 1; i <= n; i++) {
                c = substr($0, i, 1)
                if (c == "\047") {
                    printf "\047\\\047\047"
                } else {
                    printf "%s", c
                }
            }
        }
    '
}

fish_double_quote_escape() {
    printf '%s' "$1" | awk '
        BEGIN { ORS = "" }
        {
            n = length($0)
            for (i = 1; i <= n; i++) {
                c = substr($0, i, 1)
                if (c == "\\" || c == "\"" || c == "$") {
                    printf "\\%s", c
                } else {
                    printf "%s", c
                }
            }
        }
    '
}

canonical_file_path() {
    p="$1"
    [ -e "$p" ] || return 1
    d="$(dirname "$p")"
    b="$(basename "$p")"
    phys_d="$(cd "$d" 2>/dev/null && pwd -P)" || return 1
    printf '%s/%s\n' "${phys_d%/}" "$b"
}

update_shell_path() {
    if [ "$DO_SYSTEMD" -eq 1 ] || [ "$NO_MODIFY_PATH" -eq 1 ]; then
        return 0
    fi
    bin_dir_sanitized="$(printf '%sx' "$BIN_DIR" | LC_ALL=C tr -d '\001-\037\177')"
    if [ "$bin_dir_sanitized" != "${BIN_DIR}x" ]; then
        die "refusing to modify shell PATH: --bin-dir contains control or newline characters"
    fi
    bin_dir_clean="$BIN_DIR"
    while [ "$bin_dir_clean" != "/" ]; do
        case "$bin_dir_clean" in
            */) bin_dir_clean="${bin_dir_clean%/}" ;;
            *) break ;;
        esac
    done
    case ":${PATH:-}:" in
        *":${bin_dir_clean}:"*|*":${bin_dir_clean}/:"*)
            # An older install in an earlier directory would still be the one that runs.
            found_bin="$(command -v haldir 2>/dev/null || true)"
            case "$found_bin" in
                /*)
                    found_canon="$(canonical_file_path "$found_bin" || true)"
                    target_canon="$(canonical_file_path "$TARGET_BIN" || true)"
                    if [ -n "$found_canon" ] && [ "$found_canon" = "$target_canon" ]; then
                        step "PATH" "already contains $bin_dir_clean"
                        return 0
                    fi
                    ;;
            esac
            ;;
    esac
    [ -n "${HOME:-}" ] || return 0
    shell_name="$(basename "${SHELL:-sh}")"
    sh_quoted="$(sh_single_quote_escape "$bin_dir_clean")"
    case "$shell_name" in
        zsh)
            rc_file="${HOME}/.zshrc"
            line="export PATH='${sh_quoted}':\"\$PATH\" # haldir"
            reload_cmd="source ~/.zshrc"
            ;;
        bash)
            rc_file="${HOME}/.bashrc"
            line="export PATH='${sh_quoted}':\"\$PATH\" # haldir"
            reload_cmd="source ~/.bashrc"
            ;;
        fish)
            rc_file="${HOME}/.config/fish/config.fish"
            fish_escaped="$(fish_double_quote_escape "$bin_dir_clean")"
            line="fish_add_path --move \"${fish_escaped}\" # haldir"
            reload_cmd="source ~/.config/fish/config.fish"
            ;;
        *)
            rc_file="${HOME}/.profile"
            line="export PATH='${sh_quoted}':\"\$PATH\" # haldir"
            reload_cmd=". ~/.profile"
            ;;
    esac
    rc_dir="$(dirname "$rc_file")"
    mkdir -p "$rc_dir"
    # Later lines win, so only the last one tells which directory is on PATH.
    if [ -f "$rc_file" ] && [ "$(grep -F "# haldir" "$rc_file" | tail -n 1)" = "$line" ]; then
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
    mkdir -p "$BIN_DIR"
    TMP_DEST="$(mktemp "${BIN_DIR%/}/.haldir.tmp.XXXXXX")"
    cp "$staged_bin" "$TMP_DEST"
    chmod 0755 "$TMP_DEST"

    # Run pre-install smoke check inside BIN_DIR (works even when /tmp is mounted noexec)
    # and surface the real OS/loader diagnostic if execution fails.
    if ! smoke_out="$("$TMP_DEST" --version 2>&1)"; then
        rm -f "$TMP_DEST"
        TMP_DEST=""
        smoke_detail="$(printf '%s' "$smoke_out" | tr '\r\n' ' ' | awk '{ $1=$1; print substr($0, 1, 220) }')"
        if [ -n "$smoke_detail" ]; then
            die "pre-install smoke check failed: staged binary returned non-zero for --version ($smoke_detail)"
        fi
        die "pre-install smoke check failed: staged binary returned non-zero for --version"
    fi

    had_prev=0
    if [ -f "$TARGET_BIN" ]; then
        # A binary that does not run must not replace the copy `--rollback` needs, nor may the one
        # that is being installed again: nothing would be left to go back to.
        if [ ! -f "$PREV_BIN" ]; then
            cp -p "$TARGET_BIN" "$PREV_BIN"
        elif cur_target_ver="$("$TARGET_BIN" --version 2>/dev/null)" && [ -n "$cur_target_ver" ] \
            && ! cmp -s "$TARGET_BIN" "$staged_bin"; then
            cp -p "$TARGET_BIN" "$PREV_BIN"
        fi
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
        if [ "$PROXY_WRITTEN_COUNT" -eq 1 ]; then
            printf '  # Reverse proxy snippet: %s/%s.conf\n' "${PROXY_WRITTEN_DIR%/}" "$PROXY_WRITTEN_LIST"
        elif [ "$PROXY_WRITTEN_COUNT" -gt 1 ]; then
            printf '  # Reverse proxy snippets: %s/*.conf (%s)\n' "${PROXY_WRITTEN_DIR%/}" "$PROXY_WRITTEN_LIST"
        fi
        printf '  sudo systemctl status haldir\n'
        printf '  sudo systemctl reload haldir   # zero-downtime SIGHUP\n'
        printf '  haldir top\n'
        printf '  haldir report\n\n'
    else
        in_path=0
        case ":${PATH:-}:" in
            *":${BIN_DIR%/}:"*|*":${BIN_DIR}:"*)
                in_path=1
                ;;
        esac
        if [ "$in_path" -eq 0 ]; then
            if [ -n "${HOME:-}" ] && [ "${BIN_DIR%/}" = "${HOME%/}/.haldir/bin" ]; then
                printf '  export PATH="$HOME/.haldir/bin:$PATH"   # or open a new shell\n'
            else
                printf '  export PATH="%s:$PATH"   # or open a new shell\n' "${BIN_DIR%/}"
            fi
        fi
        printf '  haldir top --demo\n'
        printf '  haldir init --profile %s && haldir run --config haldir.toml   # then: haldir top | haldir report\n' "$PROFILE"
        if [ "$PROXY_WRITTEN_COUNT" -eq 1 ]; then
            printf '  # Reverse proxy snippet: %s/%s.conf\n' "${PROXY_WRITTEN_DIR%/}" "$PROXY_WRITTEN_LIST"
        elif [ "$PROXY_WRITTEN_COUNT" -gt 1 ]; then
            printf '  # Reverse proxy snippets: %s/*.conf (%s)\n' "${PROXY_WRITTEN_DIR%/}" "$PROXY_WRITTEN_LIST"
        fi
        printf '\n'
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
            remove_nftables_table
            rm -f "$SYSTEMD_UNIT" "$SYSTEMD_UNIT.prev" "$SYSTEMD_NFT_DROPIN"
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
    if [ "$DO_SYSTEMD" -eq 0 ] && grep -qsF "ExecStart=$TARGET_BIN " "$SYSTEMD_UNIT"; then
        warn "haldir.service is still installed and cannot start without $TARGET_BIN; remove it with: --uninstall --systemd"
    fi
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
    [ "$SERVICE_UNHEALTHY" -eq 0 ] || exit 1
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
        for secret_file in haldir-node.key haldir-peer.key haldir-sentinel.key haldir-mldsa65.sk ssh_host_ed25519_key ssh_host_ecdsa_key ssh_host_rsa_key; do
            key_path="${doctor_data_dir%/}/${secret_file}"
            if [ -e "$key_path" ]; then
                keys_checked=$((keys_checked + 1))
                mode_str="$(ls -ld "$key_path" 2>/dev/null | awk '{ print $1 }')"
                owner_exec="$(printf '%s\n' "$mode_str" | awk '{ print substr($1, 4, 1) }')"
                group_other="$(printf '%s\n' "$mode_str" | awk '{ print substr($1, 5, 6) }')"
                if [ "$secret_file" = "haldir-sentinel.key" ]; then
                    if { [ "$group_other" != "------" ] && [ "$group_other" != "r-----" ]; } || [ "$owner_exec" != "-" ]; then
                        keys_insecure=$((keys_insecure + 1))
                        warn "Insecure key permissions on $key_path ($mode_str); run: chmod 0600 $key_path (or 0640 for shared haldir-sentinel group)"
                    fi
                elif [ "$group_other" != "------" ] || [ "$owner_exec" != "-" ]; then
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

        doctor_db_base="${doctor_data_dir%/}/haldir.db"
        if [ -n "$found_cfg" ]; then
            cfg_sqlite_path="$(parse_storage_sqlite_path "$found_cfg")"
            if [ -n "$cfg_sqlite_path" ]; then
                doctor_db_base="$cfg_sqlite_path"
            fi
        fi
        db_checked=0
        db_insecure=0
        for db_path in "$doctor_db_base" "${doctor_db_base}-wal" "${doctor_db_base}-shm"; do
            if [ -e "$db_path" ]; then
                db_checked=$((db_checked + 1))
                mode_str="$(ls -ld "$db_path" 2>/dev/null | awk '{ print $1 }')"
                owner_exec="$(printf '%s\n' "$mode_str" | awk '{ print substr($1, 4, 1) }')"
                group_other="$(printf '%s\n' "$mode_str" | awk '{ print substr($1, 5, 6) }')"
                if [ "$group_other" != "------" ] || [ "$owner_exec" != "-" ]; then
                    db_insecure=$((db_insecure + 1))
                    warn "Insecure SQLite permissions on $db_path ($mode_str); run: chmod 0600 $db_path"
                fi
            fi
        done
        if [ "$db_checked" -gt 0 ] && [ "$db_insecure" -eq 0 ]; then
            step "Database" "$db_checked SQLite file(s) mode-0600 safe in $doctor_data_dir"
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
    if probe_http_ok "$metrics_url" haldir_runtime_up; then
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
    if [ -n "$PRINT_PROXY" ]; then
        validate_proxy_name "$PRINT_PROXY"
        render_proxy_snippet "$PRINT_PROXY"
        return 0
    fi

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
    resolve_profile
    validate_proxy_mode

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
        REPO_ROOT="$(find_repo_root)" || fail_from_sub "$REPO_ROOT"
        print_banner "source build"
        step "Target" "${BIN_NAME} (from source)"
        step "Version" "source checkout ($REPO_ROOT)"
        if [ "$DO_SYSTEMD" -eq 1 ] || [ "$PROFILE_EXPLICIT" -eq 1 ] || [ "$DO_AUTO" -eq 1 ]; then
            step "Profile" "$(profile_display)"
        fi
        if [ "$DRY_RUN" -eq 1 ]; then
            step "Installed" "[dry-run] would build & install -> $TARGET_BIN"
            handle_dry_run_proxy
            if [ "$DO_SYSTEMD" -eq 1 ] && [ "$JSON_OUTPUT" -eq 0 ]; then
                show_rendered_units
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
            if [ -n "$PROXY_OUT_DIR" ]; then
                write_proxy_snippets "$PROXY_OUT_DIR" 0
            fi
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
        if [ "$DO_SYSTEMD" -eq 1 ] || [ "$PROFILE_EXPLICIT" -eq 1 ] || [ "$DO_AUTO" -eq 1 ]; then
            step "Profile" "$(profile_display)"
        fi
        if [ "$DRY_RUN" -eq 1 ]; then
            step "Archive" "$offline_archive"
            step "Checksum" "$offline_sums"
            step "Installed" "[dry-run] -> $TARGET_BIN"
            handle_dry_run_proxy
            if [ "$DO_SYSTEMD" -eq 1 ] && [ "$JSON_OUTPUT" -eq 0 ]; then
                show_rendered_units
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
            if [ -n "$PROXY_OUT_DIR" ]; then
                write_proxy_snippets "$PROXY_OUT_DIR" 0
            fi
        fi
    else
        JSON_ACTION="install"
        validate_base_url
        NORMALIZED_VER="$(normalize_version "$VERSION")" || fail_from_sub "$NORMALIZED_VER"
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
            if [ "$DO_SYSTEMD" -eq 1 ] || [ "$PROFILE_EXPLICIT" -eq 1 ] || [ "$DO_AUTO" -eq 1 ]; then
                step "Profile" "$(profile_display)"
            fi
            step "Download" "$archive_url"
            step "Checksum" "$sums_url"
            step "Installed" "[dry-run] -> $TARGET_BIN"
            handle_dry_run_proxy
            if [ "$DO_SYSTEMD" -eq 1 ] && [ "$JSON_OUTPUT" -eq 0 ]; then
                show_rendered_units
            fi
            JSON_VERSION="$NORMALIZED_VER"
            JSON_CHECKSUM="dry_run"
            JSON_ATTESTATION="$VERIFY_ATTESTATION"
            emit_json
            return 0
        fi

        if [ "$TARGET_OS" = "darwin" ] && [ -z "${HALDIR_DOWNLOAD_BASE:-}" ]; then
            die "prebuilt GitHub Releases target Linux only (no macOS binary is published); on macOS re-run with --from-source or install via 'cargo install --locked --git https://github.com/${REPO}.git haldir-cli'"
        fi

        TAG="$(resolve_tag "$NORMALIZED_VER")" || fail_from_sub "$TAG"
        VER_NO_V="${TAG#v}"
        step "Version" "$TAG"
        if [ "$DO_SYSTEMD" -eq 1 ] || [ "$PROFILE_EXPLICIT" -eq 1 ] || [ "$DO_AUTO" -eq 1 ]; then
            step "Profile" "$(profile_display)"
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
            if [ -n "$PROXY_OUT_DIR" ]; then
                write_proxy_snippets "$PROXY_OUT_DIR" 0
            fi
        fi
    fi

    print_next_steps
    emit_json
    [ "$SERVICE_UNHEALTHY" -eq 0 ] || exit 1
}

main
