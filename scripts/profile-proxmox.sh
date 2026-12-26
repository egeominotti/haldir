#!/usr/bin/env bash
# Haldir Proxmox KVM Function-Level Profiling Sandbox
# Provisions an isolated ephemeral Debian 13 KVM VM (--cpu host --balloon 0) with vPMU,
# ASLR disabled, and core pinning, then captures 4 profiling pillars:
#   1. Per-function micro-harness latency (ns/op, JSON)
#   2. Hardware vPMU `perf stat` + `perf record --call-graph fp` + `perf report`
#   3. Deterministic instruction counts (`valgrind --tool=callgrind`)
#   4. Per-function heap allocations (`heaptrack` + `heaptrack_print`)
#   5. Live HTTP `/_haldir/check` load RPS/p99 + live `perf report` + release binary size
#
# Always destroys the ephemeral VM with `qm stop && qm destroy --purge` unless `--keep-vm`
# is explicitly requested for an immediate BEFORE/AFTER A/B pair.

set -euo pipefail

PROXMOX_HOST="${HALDIR_PROXMOX_HOST:-root@100.101.56.81}"
VMID="${HALDIR_PROFILE_VMID:-906}"
VM_IP="${HALDIR_PROFILE_VM_IP:-192.168.8.206}"
VM_GW="${HALDIR_PROFILE_VM_GW:-192.168.8.1}"
QCOW2="${HALDIR_PROFILE_QCOW2:-/var/lib/vz/template/cache/debian-13-generic-amd64.qcow2}"
STORAGE="${HALDIR_PROFILE_STORAGE:-local-zfs}"
CORES="${HALDIR_PROFILE_CORES:-16}"
MEMORY="${HALDIR_PROFILE_MEMORY:-16384}"
LABEL="run-$(date +%Y%m%d-%H%M%S)"
KEEP_VM=0
REUSE_VM=0
DESTROY_ONLY=0
ITERS=100000
COMPARE_A=""
COMPARE_B=""

usage() {
  cat <<'EOF'
Usage: bash scripts/profile-proxmox.sh [OPTIONS]

Options:
  --label <name>              Output directory name under tmp/profiles/<name>
  --vmid <id>                 Proxmox VMID (default: 906)
  --ip <ipv4>                 Static IP on vmbr0 (default: 192.168.8.206)
  --iters <N>                 Micro-harness base iterations (default: 100000)
  --keep-vm                   Keep VM alive after run for immediate AFTER A/B comparison
  --reuse-vm                  Reuse already-running profiling VM and destroy on exit (unless --keep-vm)
  --destroy-only              Destroy profiling VM (--purge) and exit
  --compare <dirA> <dirB>     Print Markdown BEFORE vs AFTER delta report and exit
  -h, --help                  Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --label) LABEL="$2"; shift 2 ;;
    --vmid) VMID="$2"; shift 2 ;;
    --ip) VM_IP="$2"; shift 2 ;;
    --iters) ITERS="$2"; shift 2 ;;
    --keep-vm) KEEP_VM=1; shift ;;
    --reuse-vm) REUSE_VM=1; shift ;;
    --destroy-only) DESTROY_ONLY=1; shift ;;
    --compare) COMPARE_A="$2"; COMPARE_B="$3"; shift 3 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

if [ -n "$COMPARE_A" ] && [ -n "$COMPARE_B" ]; then
  python3 - "$COMPARE_A" "$COMPARE_B" <<'PY'
import json, re, sys
from pathlib import Path

dir_a, dir_b = Path(sys.argv[1]), Path(sys.argv[2])

def load_benches(d):
    out = {}
    for fname in ("micro_harness.json", "micro_tetragon.json"):
        p = d / fname
        if p.exists():
            for row in json.loads(p.read_text()).get("results", []):
                out[row["name"]] = row["ns_per_op"]
    return out

def parse_heaptrack(p):
    if not p.exists():
        return {}
    txt = p.read_text(errors="replace")
    res = {}
    for key, pat in [
        ("allocs", r"calls to allocation functions:\s*([0-9]+)"),
        ("temp_allocs", r"temporary memory allocations:\s*([0-9]+)"),
        ("peak_heap", r"peak heap memory consumption:\s*([0-9.]+[A-Za-z]+)"),
    ]:
        m = re.search(pat, txt)
        if m:
            res[key] = m.group(1)
    return res

def parse_callgrind_total(p):
    if not p.exists():
        return None
    m = re.search(r"([0-9,]+)\s*\(100\.0%\)\s+PROGRAM TOTALS", p.read_text(errors="replace"))
    return int(m.group(1).replace(",", "")) if m else None

ba, bb = load_benches(dir_a), load_benches(dir_b)
print(f"## Haldir Proxmox Profiling Comparison: `{dir_a.name}` -> `{dir_b.name}`\n")
print("### 1. Per-Function Micro-Harness Latency (`ns/op`, ASLR off, pinned core 0)\n")
print("| Function | Before (ns/op) | After (ns/op) | Delta |")
print("| --- | ---: | ---: | ---: |")
for name in ba:
    if name in bb:
        a, b = ba[name], bb[name]
        pct = ((b - a) / a * 100.0) if a > 0 else 0.0
        speedup = (a / b) if b > 0 else 0.0
        print(f"| `{name}` | {a:,.1f} | {b:,.1f} | **{pct:+.1f}%** ({speedup:.2f}x) |")

ha, hb = parse_heaptrack(dir_a / "heaptrack_summary.txt"), parse_heaptrack(dir_b / "heaptrack_summary.txt")
if ha and hb:
    print("\n### 2. Heap Allocations (`heaptrack`)\n")
    print("| Metric | Before | After | Delta |")
    print("| --- | ---: | ---: | ---: |")
    for k in ("allocs", "temp_allocs"):
        if k in ha and k in hb:
            va, vb = int(ha[k]), int(hb[k])
            pct = ((vb - va) / va * 100.0) if va > 0 else 0.0
            print(f"| `{k}` | {va:,} | {vb:,} | **{pct:+.1f}%** |")

ca, cb = parse_callgrind_total(dir_a / "callgrind_annotate.txt"), parse_callgrind_total(dir_b / "callgrind_annotate.txt")
if ca and cb:
    pct = (cb - ca) / ca * 100.0
    print(f"\n### 3. Deterministic CPU Instructions (`valgrind --tool=callgrind`)\n")
    print(f"- **Before:** `{ca:,}` Ir\n- **After:** `{cb:,}` Ir\n- **Delta:** **{pct:+.1f}%** ({ca/cb:.2f}x fewer instructions)")

http_a, http_b = dir_a / "http_load.json", dir_b / "http_load.json"
if http_a.exists() and http_b.exists():
    ja, jb = json.loads(http_a.read_text()), json.loads(http_b.read_text())
    print("\n### 4. Live HTTP `/_haldir/check` Load (Haldir cores 0-1, Client cores 2-3)\n")
    print("| Metric | Before | After | Delta |")
    print("| --- | ---: | ---: | ---: |")
    for key in ("rps", "p50_ms", "p99_ms", "rss_kib", "release_binary_bytes"):
        if key in ja and key in jb and ja[key]:
            a, b = ja[key], jb[key]
            pct = (b - a) / a * 100.0
            print(f"| `{key}` | {a:,.2f} | {b:,.2f} | **{pct:+.1f}%** |")
PY
  exit 0
fi

destroy_vm() {
  echo "[proxmox-sandbox] Destroying ephemeral VM ${VMID} (--purge)..."
  ssh -o ConnectTimeout=10 "$PROXMOX_HOST" "qm stop ${VMID} >/dev/null 2>&1 || true; qm destroy ${VMID} --purge >/dev/null 2>&1 || true; qm list"
}

if [ "$DESTROY_ONLY" = "1" ]; then
  destroy_vm
  exit 0
fi

TARBALL=""
on_exit() {
  [ -z "$TARBALL" ] || rm -f "$TARBALL"
  [ "$KEEP_VM" != "0" ] || destroy_vm
}
trap on_exit EXIT

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/tmp/profiles/${LABEL}"
mkdir -p "$OUT_DIR"

if [ "$REUSE_VM" = "0" ]; then
  echo "[proxmox-sandbox] Provisioning VM ${VMID} (${VM_IP}, ${CORES} vCPU host/vPMU, ${MEMORY}MB, balloon=0)..."
  ssh -o ConnectTimeout=10 "$PROXMOX_HOST" bash -s -- "$VMID" "$VM_IP" "$VM_GW" "$QCOW2" "$STORAGE" "$CORES" "$MEMORY" <<'PROX_EOF'
set -euo pipefail
VMID="$1"; VM_IP="$2"; VM_GW="$3"; QCOW2="$4"; STORAGE="$5"; CORES="$6"; MEMORY="$7"
if qm status "$VMID" >/dev/null 2>&1; then
  qm stop "$VMID" || true
  qm destroy "$VMID" --purge
fi
qm create "$VMID" \
  --name "haldir-profile-${VMID}" \
  --memory "$MEMORY" \
  --balloon 0 \
  --cores "$CORES" \
  --cpu host \
  --net0 virtio,bridge=vmbr0 \
  --scsihw virtio-scsi-pci \
  --ostype l26 \
  --serial0 socket \
  --vga serial0
qm importdisk "$VMID" "$QCOW2" "$STORAGE" --format raw >/dev/null
qm set "$VMID" --scsi0 "${STORAGE}:vm-${VMID}-disk-0,discard=on,ssd=1"
qm resize "$VMID" scsi0 +16G
qm set "$VMID" --boot order=scsi0
qm set "$VMID" --ide2 "${STORAGE}:cloudinit"
qm set "$VMID" --ciuser root --sshkeys /root/.ssh/id_rsa.pub
qm set "$VMID" --ipconfig0 "ip=${VM_IP}/24,gw=${VM_GW}" --nameserver 1.1.1.1
qm start "$VMID"

READY=0
for i in $(seq 1 60); do
  if ssh -n -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=2 "root@${VM_IP}" 'echo READY' 2>/dev/null | grep -q READY; then
    READY=1
    break
  fi
  sleep 2
done
[ "$READY" = "1" ] || { echo "VM SSH timeout"; exit 1; }

ssh -n -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "root@${VM_IP}" '
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
cloud-init status --wait >/dev/null 2>&1 || true
apt-get -o DPkg::Lock::Timeout=120 update -qq
apt-get -o DPkg::Lock::Timeout=120 install -y -qq --no-install-recommends \
  build-essential cmake pkg-config curl jq python3 linux-perf valgrind heaptrack ca-certificates git
sysctl -w kernel.perf_event_paranoid=-1 kernel.kptr_restrict=0 kernel.randomize_va_space=0 >/dev/null
if ! command -v cargo >/dev/null 2>&1; then
  curl -fsSL https://sh.rustup.rs | sh -s -- -y --default-toolchain 1.98 --profile minimal
fi
source "$HOME/.cargo/env"
rustc --version
perf --version
valgrind --version
heaptrack --version
'
PROX_EOF
fi

echo "[proxmox-sandbox] Syncing workspace snapshot (label=${LABEL}) into VM ${VMID}..."
TARBALL="$(mktemp /tmp/haldir-src.XXXXXX)"
COPYFILE_DISABLE=1 tar -C "$ROOT_DIR" --exclude='./target' --exclude='./.git' --exclude='./docs-site/node_modules' --exclude='./tmp' -czf "$TARBALL" .
scp -q -o ConnectTimeout=10 "$TARBALL" "${PROXMOX_HOST}:/tmp/haldir-profile-src.tar.gz"
rm -f "$TARBALL"

ssh -o ConnectTimeout=10 "$PROXMOX_HOST" bash -s -- "$VM_IP" "$ITERS" <<'RUN_EOF'
set -euo pipefail
VM_IP="$1"; ITERS="$2"
scp -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null /tmp/haldir-profile-src.tar.gz "root@${VM_IP}:/tmp/haldir-src.tar.gz"
rm -f /tmp/haldir-profile-src.tar.gz

ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "root@${VM_IP}" bash -s -- "$ITERS" <<'GUEST_EOF'
set -euo pipefail
ITERS="$1"
source "$HOME/.cargo/env"
export CARGO_TARGET_DIR="/root/haldir-target"

mkdir -p /root/haldir-src /root/profile-out
rm -rf /root/haldir-src/* /root/profile-out/*
tar -xzf /tmp/haldir-src.tar.gz -C /root/haldir-src
rm -f /tmp/haldir-src.tar.gz
cd /root/haldir-src

# Ensure deterministic guest kernel knobs
sysctl -w kernel.perf_event_paranoid=-1 kernel.kptr_restrict=0 kernel.randomize_va_space=0 >/dev/null

echo "[guest] Building profiling profile (-C force-frame-pointers=yes)..."
RUSTFLAGS="-C force-frame-pointers=yes" cargo build --profile profiling --locked \
  -p haldir-sim --example profile_harness \
  -p haldir-tetragon --example profile_tetragon \
  -p haldir-cli --bin haldir

echo "[guest] Building release binary for size check..."
cargo build --release --locked -p haldir-cli --bin haldir
REL_SIZE="$(stat -c %s "$CARGO_TARGET_DIR/release/haldir")"
echo "Release binary size: ${REL_SIZE} bytes"

HARNESS="$CARGO_TARGET_DIR/profiling/examples/profile_harness"
TET_HARNESS="$CARGO_TARGET_DIR/profiling/examples/profile_tetragon"
HALDIR_BIN="$CARGO_TARGET_DIR/profiling/haldir"

echo "[guest] Pillar 1: Per-function micro-harness (pinned core 0, ASLR off)..."
setarch "$(uname -m)" -R taskset -c 0 "$HARNESS" --iters "$ITERS" > /root/profile-out/micro_harness.json
setarch "$(uname -m)" -R taskset -c 0 "$TET_HARNESS" --iters "$ITERS" > /root/profile-out/micro_tetragon.json
cat /root/profile-out/micro_harness.json
cat /root/profile-out/micro_tetragon.json

echo "[guest] Pillar 2: Hardware vPMU perf stat + perf record/report..."
setarch "$(uname -m)" -R taskset -c 0 perf stat -e cycles,instructions,cache-references,cache-misses,branches,branch-misses \
  "$HARNESS" --iters "$ITERS" >/dev/null 2> /root/profile-out/perf_stat.txt || true
setarch "$(uname -m)" -R taskset -c 0 perf record --call-graph fp -F 999 -o /root/profile-out/perf.data -- \
  "$HARNESS" --iters "$((ITERS * 2))" >/dev/null 2>&1 || true
perf report -i /root/profile-out/perf.data --stdio --no-children --percent-limit 0.5 2>/dev/null > /tmp/perf_rep.txt || true
head -n 60 /tmp/perf_rep.txt > /root/profile-out/perf_report.txt || true

echo "[guest] Pillar 3: Deterministic instruction count (valgrind --tool=callgrind)..."
setarch "$(uname -m)" -R taskset -c 0 valgrind --tool=callgrind --callgrind-out-file=/root/profile-out/callgrind.out \
  "$HARNESS" --iters 5000 >/dev/null 2>&1
callgrind_annotate --inclusive=yes /root/profile-out/callgrind.out > /tmp/cg_ann.txt
head -n 65 /tmp/cg_ann.txt > /root/profile-out/callgrind_annotate.txt

echo "[guest] Pillar 4: Per-function heap allocations (heaptrack)..."
rm -f /root/profile-out/heaptrack.*
setarch "$(uname -m)" -R taskset -c 0 heaptrack -o /root/profile-out/heaptrack.out \
  "$HARNESS" --iters 20000 >/dev/null 2>&1
HT_FILE="$(ls /root/profile-out/heaptrack.out.* | head -n 1)"
heaptrack_print --print-peaks=yes --print-allocators=yes --print-temporary=yes "$HT_FILE" 2>/dev/null > /tmp/ht_sum.txt || true
head -n 120 /tmp/ht_sum.txt > /root/profile-out/heaptrack_summary.txt || true

echo "[guest] Pillar 5: Live HTTP /_haldir/check concurrent load + live perf PID profile..."
python3 - "$HALDIR_BIN" "$REL_SIZE" <<'PY' > /root/profile-out/http_load.json
import concurrent.futures, http.client, json, os, shutil, statistics, subprocess, sys, time
from pathlib import Path

haldir_bin, rel_size = sys.argv[1], int(sys.argv[2])
d = Path("/tmp/haldir-http-prof")
shutil.rmtree(d, ignore_errors=True)
d.mkdir(parents=True)
cfg = d / "haldir.toml"
cfg.write_text(f"""
mode = "forward_auth"
shadow_mode = false
allowlist_cidrs = ["127.0.0.1/32", "::1/128"]
trusted_proxies = ["127.0.0.1/8"]
nat_safe_inline_blocking = true
blocked_ai_sink = "tarpit"

[http]
enabled = true
listen_addr = "127.0.0.1:28080"
admin_listen_addr = "127.0.0.1:29090"
check_listen_addr = "127.0.0.1:29091"
inject_web_canaries = true
exploit_traps = true

[ssh]
enabled = false

[storage]
sqlite_path = "{d}/haldir.db"

[llm]
enabled = false

[canary]
active_key_version = 1
secret_env = "HALDIR_CANARY_SECRET"
ingest_secret_env = "HALDIR_INGEST_SECRET"

[enforce]
firewall_backend = "none"
ebpf_enabled = false
""")
env = {**os.environ, "HALDIR_CANARY_SECRET": "a" * 64, "HALDIR_INGEST_SECRET": "b" * 64}
proc = subprocess.Popen(
    ["setarch", os.uname().machine, "-R", "taskset", "-c", "0,1", haldir_bin, "run", "--config", str(cfg)],
    env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
)
try:
    for _ in range(100):
        try:
            c = http.client.HTTPConnection("127.0.0.1", 29090, timeout=1)
            c.request("GET", "/healthz")
            if c.getresponse().status == 200:
                c.close()
                break
        except Exception:
            pass
        time.sleep(0.1)

    hdrs = {
        "X-Real-IP": "83.99.206.161",
        "X-Forwarded-For": "83.99.206.161",
        "X-Original-URI": "/shop/women/bags/?page=2&sort=price",
        "X-Forwarded-Method": "GET",
        "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Chrome/131.0.0.0 Safari/537.36",
        "Cookie": "woocommerce_cart_hash=abc123; wp_woocommerce_session=def456; _ga=GA1.2.123456.789",
        "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzIn0.signature",
        "Referer": "https://dmluxurybrands.com/",
        "Accept": "text/html,application/xhtml+xml",
    }

    # Pin current load generator onto cores 2,3
    os.sched_setaffinity(0, {2, 3})

    def worker(n_reqs):
        c = http.client.HTTPConnection("127.0.0.1", 29091, timeout=5)
        lats = []
        for _ in range(n_reqs):
            t0 = time.perf_counter()
            c.request("GET", "/_haldir/check", headers=hdrs)
            r = c.getresponse()
            r.read()
            lats.append((time.perf_counter() - t0) * 1000.0)
        c.close()
        return lats

    # Warmup
    worker(300)

    # Attach perf to live haldir PID during sustained load
    perf_p = subprocess.Popen(
        ["perf", "record", "--call-graph", "fp", "-F", "999", "-p", str(proc.pid),
         "-o", "/root/profile-out/http_perf.data", "--", "sleep", "5"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    t_start = time.perf_counter()
    all_lats = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        futs = [ex.submit(worker, 2000) for _ in range(16)]
        for f in futs:
            all_lats.extend(f.result())
    elapsed = time.perf_counter() - t_start
    perf_p.wait(timeout=10)
    subprocess.run(
        "perf report -i /root/profile-out/http_perf.data --stdio --no-children --percent-limit 0.5 2>/dev/null > /tmp/http_perf_rep.txt || true; head -n 60 /tmp/http_perf_rep.txt > /root/profile-out/http_perf_report.txt || true",
        shell=True,
    )

    rss_kib = 0
    for ln in Path(f"/proc/{proc.pid}/status").read_text().splitlines():
        if ln.startswith("VmRSS:"):
            rss_kib = int(ln.split()[1])

    all_lats.sort()
    n = len(all_lats)
    print(json.dumps({
        "total_requests": n,
        "elapsed_secs": round(elapsed, 3),
        "rps": round(n / elapsed, 1),
        "p50_ms": round(all_lats[int(n * 0.50)], 3),
        "p95_ms": round(all_lats[int(n * 0.95)], 3),
        "p99_ms": round(all_lats[int(n * 0.99)], 3),
        "rss_kib": rss_kib,
        "release_binary_bytes": rel_size,
    }, indent=2))
finally:
    proc.terminate()
    try:
        proc.wait(timeout=3)
    except Exception:
        proc.kill()
    shutil.rmtree(d, ignore_errors=True)
PY

tar -czf /tmp/profile-out.tar.gz -C /root/profile-out \
  micro_harness.json micro_tetragon.json perf_stat.txt perf_report.txt \
  callgrind_annotate.txt heaptrack_summary.txt http_load.json http_perf_report.txt
GUEST_EOF

scp -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "root@${VM_IP}:/tmp/profile-out.tar.gz" /tmp/haldir-profile-out.tar.gz
RUN_EOF

scp -q -o ConnectTimeout=10 "${PROXMOX_HOST}:/tmp/haldir-profile-out.tar.gz" "${OUT_DIR}/profile-out.tar.gz"
ssh -o ConnectTimeout=10 "$PROXMOX_HOST" "rm -f /tmp/haldir-profile-out.tar.gz"
tar -xzf "${OUT_DIR}/profile-out.tar.gz" -C "$OUT_DIR"
rm -f "${OUT_DIR}/profile-out.tar.gz"

echo "[proxmox-sandbox] Artifacts saved to ${OUT_DIR}:"
ls -lh "$OUT_DIR"
