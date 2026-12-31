#!/usr/bin/env bash
# Representative workload driver for Profile-Guided Optimization (PGO) of `haldir`.
# Exercises the real `/_haldir/check` hot path over both TCP loopback and Unix Domain Socket
# (with WAF, exploit traps, and polymorphic web canaries enabled), attack/tarpit paths,
# BanTable hits, SQLite WAL persistence, `haldir sim`, and `haldir eval`.
set -euo pipefail

if [ "$#" -lt 2 ]; then
    echo "usage: $0 <haldir-bin> <profraw-dir> [llvm-profdata-bin]" >&2
    exit 2
fi

BIN="$1"
PROF_DIR="$2"
LLVM_PROFDATA="${3:-}"

mkdir -p "$PROF_DIR"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/haldir-pgo-work.XXXXXX")"
HPID=""
cleanup() {
    if [ -n "$HPID" ] && kill -0 "$HPID" 2>/dev/null; then
        kill -TERM "$HPID" 2>/dev/null || true
        wait "$HPID" 2>/dev/null || true
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT

# Pick 3 free local TCP ports atomically via Python to avoid runner port collisions.
read -r PORT_HTTP PORT_ADMIN PORT_CHECK < <(python3 -c '
import socket
socks = []
ports = []
for _ in range(3):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    ports.append(str(s.getsockname()[1]))
    socks.append(s)
for s in socks:
    s.close()
print(" ".join(ports))
')

SOCK_PATH="$WORK/check.sock"
cat > "$WORK/haldir.toml" <<TOML
mode = "forward_auth"
shadow_mode = false
allowlist_cidrs = ["127.0.0.1/32", "::1/128"]
trusted_proxies = ["127.0.0.1/8"]
nat_safe_inline_blocking = true
blocked_ai_sink = "tarpit"

[http]
enabled = true
listen_addr = "127.0.0.1:${PORT_HTTP}"
admin_listen_addr = "127.0.0.1:${PORT_ADMIN}"
check_listen_addr = "127.0.0.1:${PORT_CHECK}"
check_unix_socket = "${SOCK_PATH}"
inject_web_canaries = true
exploit_traps = true
wp_users_decoy = true

[waf]
enabled = true
mode = "tarpit"
rate_limit_rpm = 0
script_probe_threshold = 0

[ssh]
enabled = false

[storage]
sqlite_path = "${WORK}/haldir.db"

[llm]
enabled = false

[canary]
active_key_version = 1
secret_env = "HALDIR_CANARY_SECRET"
ingest_secret_env = "HALDIR_INGEST_SECRET"

[enforce]
firewall_backend = "none"
ebpf_enabled = false
TOML

HALDIR_CANARY_SECRET="$(printf 'a%.0s' $(seq 1 64))" \
HALDIR_INGEST_SECRET="$(printf 'b%.0s' $(seq 1 64))" \
LLVM_PROFILE_FILE="${PROF_DIR}/daemon-%p-%m.profraw" \
    "$BIN" run --config "$WORK/haldir.toml" >/dev/null 2>&1 &
HPID=$!

for _ in $(seq 1 100); do
    if curl -fsS "http://127.0.0.1:${PORT_ADMIN}/healthz" >/dev/null 2>&1 && [ -S "$SOCK_PATH" ]; then
        break
    fi
    sleep 0.1
done
curl -fsS "http://127.0.0.1:${PORT_ADMIN}/healthz" >/dev/null

python3 - "$PORT_CHECK" "$SOCK_PATH" <<'PY'
import concurrent.futures
import socket
import sys

port = int(sys.argv[1])
sock_path = sys.argv[2]

CLEAN_REQS = [
    (
        b"GET /_haldir/check HTTP/1.1\r\nHost: localhost\r\n"
        b"X-Real-IP: 83.99.206.161\r\nX-Forwarded-For: 83.99.206.161\r\n"
        b"X-Original-URI: /shop/women/bags/?page=2&sort=price\r\nX-Forwarded-Method: GET\r\n"
        b"User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Chrome/131.0.0.0 Safari/537.36\r\n"
        b"Cookie: woocommerce_cart_hash=abc123; wp_woocommerce_session=def456; _ga=GA1.2.123456.789\r\n"
        b"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzIn0.signature\r\n"
        b"Referer: https://example.com/\r\nAccept: text/html,application/xhtml+xml\r\n\r\n"
    ),
    (
        b"GET /_haldir/check HTTP/1.1\r\nHost: localhost\r\n"
        b"X-Real-IP: 198.51.100.12\r\nX-Forwarded-For: 198.51.100.12\r\n"
        b"X-Original-URI: /api/v1/products/42/reviews?limit=20&offset=0\r\nX-Forwarded-Method: GET\r\n"
        b"User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0\r\n"
        b"Cookie: session=0123456789abcdef\r\nReferer: https://example.com/shop\r\n\r\n"
    ),
]

ATTACK_URIS = [
    b"/shop/items?id=1%20UNION%20SELECT%201,2,3--",
    b"/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
    b"/api?cmd=%3Bcat%20/etc/passwd",
    b"/tpl?x={{7*7}}",
    b"/api?user[$ne]=1",
    b"/.env",
    b"/.git/config",
    b"/wp-json/wp/v2/users",
    b"/vendor/phpunit/phpunit/src/util/php/eval-stdin.php",
]

def run_keepalive(use_unix: bool, count: int) -> int:
    if use_unix:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(sock_path)
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.connect(("127.0.0.1", port))
    ok = 0
    try:
        for i in range(count):
            s.sendall(CLEAN_REQS[i & 1])
            data = s.recv(4096)
            if data.startswith(b"HTTP/1.1 200"):
                ok += 1
    finally:
        s.close()
    return ok

def run_attacks() -> int:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock_path)
    hits = 0
    try:
        for idx, uri in enumerate(ATTACK_URIS):
            ip = f"198.51.100.{50 + idx}".encode()
            for _ in range(4):  # initial detection + banned-actor BanTable fast-path hits
                req = (
                    b"GET /_haldir/check HTTP/1.1\r\nHost: localhost\r\n"
                    b"X-Real-IP: " + ip + b"\r\nX-Forwarded-For: " + ip + b"\r\n"
                    b"X-Original-URI: " + uri + b"\r\nX-Forwarded-Method: GET\r\n"
                    b"User-Agent: Mozilla/5.0\r\n\r\n"
                )
                s.sendall(req)
                data = s.recv(4096)
                if data.startswith(b"HTTP/1.1 403"):
                    hits += 1
    finally:
        s.close()
    return hits

with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
    futs = [pool.submit(run_keepalive, False, 2500) for _ in range(4)]
    futs += [pool.submit(run_keepalive, True, 2000) for _ in range(4)]
    futs.append(pool.submit(run_attacks))
    results = [f.result() for f in futs]

clean_ok = sum(results[:-1])
attack_hits = results[-1]
assert clean_ok == 18000, f"expected 18000 clean 200s, got {clean_ok}"
assert attack_hits >= len(ATTACK_URIS), f"expected >= {len(ATTACK_URIS)} attack 403s, got {attack_hits}"
print(f"pgo-train: clean_200={clean_ok} attack_403={attack_hits}")
PY

# Graceful SIGTERM so LLVM profiler_builtins flushes daemon .profraw cleanly.
kill -TERM "$HPID"
wait "$HPID" || true
HPID=""

# Also exercise core state machine, sanitizer, and WAF corpus via sim/eval.
LLVM_PROFILE_FILE="${PROF_DIR}/sim-%p-%m.profraw" "$BIN" sim --seeds 10 --ticks 200 >/dev/null
LLVM_PROFILE_FILE="${PROF_DIR}/eval-%p-%m.profraw" "$BIN" eval >/dev/null

if [ -n "$LLVM_PROFDATA" ]; then
    shopt -s nullglob
    profraws=("$PROF_DIR"/*.profraw)
    if [ "${#profraws[@]}" -eq 0 ]; then
        echo "error: no .profraw files produced in $PROF_DIR" >&2
        exit 1
    fi
    "$LLVM_PROFDATA" merge -o "$PROF_DIR/merged.profdata" "${profraws[@]}"
    ls -lh "$PROF_DIR/merged.profdata"
fi
