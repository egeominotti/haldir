#!/usr/bin/env bash
# Haldir Reproducible 19-Domain End-to-End & Functional Matrix Framework (Proxmox KVM)
#
# Provisions a clean ephemeral Debian 13 KVM VM (--cpu host --balloon 0), installs Haldir +
# haldir-sentinel + haldir-sentinel-train + XDP eBPF ELF + Cilium Tetragon v1.8.0 (from a
# release tag or `--local-source`), and executes real zero-mock end-to-end, adversarial,
# protocol, ML sidecar, cognitive tarpit, kernel, PQ-mesh, and chaos tests across ALL 19
# Haldir functional domains (D01..D19).
#
# Produces machine-readable `report.json` and human-readable `report.md` under `tmp/e2e/<label>/`
# and ALWAYS destroys the ephemeral VM (`qm stop && qm destroy --purge`) unless `--keep-vm` is set.

set -euo pipefail

PROXMOX_HOST="${HALDIR_PROXMOX_HOST:-root@100.101.56.81}"
VMID="${HALDIR_E2E_VMID:-907}"
VM_IP="${HALDIR_E2E_VM_IP:-192.168.8.207}"
VM_GW="${HALDIR_E2E_VM_GW:-192.168.8.1}"
QCOW2="${HALDIR_E2E_QCOW2:-/var/lib/vz/template/cache/debian-13-generic-amd64.qcow2}"
STORAGE="${HALDIR_E2E_STORAGE:-local-zfs}"
CORES="${HALDIR_E2E_CORES:-8}"
MEMORY="${HALDIR_E2E_MEMORY:-8192}"
VERSION="latest"
LOCAL_SOURCE=0
DOMAINS="all"
LABEL="e2e-$(date +%Y%m%d-%H%M%S)"
KEEP_VM=0
REUSE_VM=0
DESTROY_ONLY=0
REPO="egeominotti/haldir"

usage() {
  cat <<'EOF'
Usage: bash scripts/e2e-proxmox.sh [OPTIONS]

Options:
  --version <tag|latest>   Haldir GitHub release tag to test (default: latest)
  --local-source           Build haldir, haldir-sentinel, haldir-sentinel-train & haldir-ebpf.o
                           directly from the local workspace (works on private repos & branches)
  --domains <csv|all>      Comma-separated domains D01..D19 or 'all' (default: all)
  --label <name>           Output folder under tmp/e2e/<name>
  --vmid <id>              Proxmox VMID (default: 907)
  --ip <ipv4>              Static IP on vmbr0 (default: 192.168.8.207)
  --keep-vm                Keep VM alive after run for debugging
  --reuse-vm               Reuse running VM and destroy on exit (unless --keep-vm)
  --destroy-only           Destroy E2E VM (--purge) and exit
  -h, --help               Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --local-source) LOCAL_SOURCE=1; shift ;;
    --domains) DOMAINS="$2"; shift 2 ;;
    --label) LABEL="$2"; shift 2 ;;
    --vmid) VMID="$2"; shift 2 ;;
    --ip) VM_IP="$2"; shift 2 ;;
    --keep-vm) KEEP_VM=1; shift ;;
    --reuse-vm) REUSE_VM=1; shift ;;
    --destroy-only) DESTROY_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

# runner.py rejects a mistyped domain too, but only after a VM has been built for it.
DOMAINS="$(printf '%s' "$DOMAINS" | tr '[:lower:]' '[:upper:]')"
if [[ ! "$DOMAINS" =~ ^(ALL|(D0[1-9]|D1[0-9])(,(D0[1-9]|D1[0-9]))*)$ ]]; then
  echo "Invalid --domains '${DOMAINS}' (expected a comma-separated list of D01..D19, or 'all')" >&2
  exit 2
fi

destroy_vm() {
  echo "[haldir-e2e] Destroying ephemeral Proxmox VM ${VMID} (--purge)..."
  ssh -o BatchMode=yes -o ConnectTimeout=10 "$PROXMOX_HOST" \
    "qm stop ${VMID} >/dev/null 2>&1 || true; qm destroy ${VMID} --purge >/dev/null 2>&1 || true; qm list"
}

if [ "$DESTROY_ONLY" = "1" ]; then
  destroy_vm
  exit 0
fi

SRC_TAR=""
on_exit() {
  [ -z "$SRC_TAR" ] || rm -f "$SRC_TAR"
  [ "$KEEP_VM" != "0" ] || destroy_vm
}
trap on_exit EXIT

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/tmp/e2e/${LABEL}"
mkdir -p "$OUT_DIR"

if [ "$REUSE_VM" = "0" ]; then
  echo "[haldir-e2e] Provisioning Debian 13 KVM VM ${VMID} (${VM_IP}, ${CORES} vCPU, ${MEMORY}MB)..."
  ssh -o BatchMode=yes -o ConnectTimeout=10 "$PROXMOX_HOST" \
    bash -s -- "$VMID" "$VM_IP" "$VM_GW" "$QCOW2" "$STORAGE" "$CORES" "$MEMORY" <<'PROX_EOF'
set -euo pipefail
VMID="$1"; VM_IP="$2"; VM_GW="$3"; QCOW2="$4"; STORAGE="$5"; CORES="$6"; MEMORY="$7"
if qm status "$VMID" >/dev/null 2>&1; then
  qm stop "$VMID" || true
  qm destroy "$VMID" --purge
fi
qm create "$VMID" \
  --name "haldir-e2e-${VMID}" \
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
qm resize "$VMID" scsi0 +12G
qm set "$VMID" --boot order=scsi0
qm set "$VMID" --ide2 "${STORAGE}:cloudinit"
qm set "$VMID" --ciuser root --sshkeys /root/.ssh/id_rsa.pub
qm set "$VMID" --ipconfig0 "ip=${VM_IP}/24,gw=${VM_GW}" --nameserver 1.1.1.1
qm start "$VMID"
for i in $(seq 1 60); do
  if ssh -n -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=2 "root@${VM_IP}" 'echo READY' 2>/dev/null | grep -q READY; then
    exit 0
  fi
  sleep 2
done
echo "VM SSH timeout" >&2
exit 1
PROX_EOF
fi

echo "[haldir-e2e] Uploading suite to VM ${VMID} (${VM_IP})..."
# D19 checks the shipped Caddyfile, and D16 reads the words of a node from the source.
COPYFILE_DISABLE=1 tar -czf - -C "${ROOT_DIR}/scripts" e2e_suite -C "$ROOT_DIR" deploy/proxies crates/haldir-core/src/tarpit/sink_words.rs | ssh -o BatchMode=yes -o ConnectTimeout=10 "$PROXMOX_HOST" \
  "ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@${VM_IP} 'rm -rf /opt/haldir-e2e/e2e_suite && mkdir -p /opt/haldir-e2e && tar -xzf - -C /opt/haldir-e2e'"

if [ "$LOCAL_SOURCE" = "1" ]; then
  echo "[haldir-e2e] Uploading local workspace snapshot to VM ${VMID} (${VM_IP})..."
  SRC_TAR="$(mktemp /tmp/haldir-e2e-src.XXXXXX)"
  COPYFILE_DISABLE=1 tar -C "$ROOT_DIR" --exclude='./target' --exclude='./.git' --exclude='./docs-site/node_modules' --exclude='./tmp' -czf "$SRC_TAR" .
  scp -q -o BatchMode=yes -o ConnectTimeout=10 "$SRC_TAR" "${PROXMOX_HOST}:/tmp/haldir-e2e-src.tar.gz"
  rm -f "$SRC_TAR"
  ssh -o BatchMode=yes -o ConnectTimeout=10 "$PROXMOX_HOST" \
    "scp -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null /tmp/haldir-e2e-src.tar.gz root@${VM_IP}:/tmp/haldir-e2e-src.tar.gz && rm -f /tmp/haldir-e2e-src.tar.gz"
fi

echo "[haldir-e2e] Bootstrapping tools & executing 19-domain E2E functional matrix (local=${LOCAL_SOURCE}, version=${VERSION}, domains=${DOMAINS})..."
set +e
ssh -o BatchMode=yes -o ConnectTimeout=10 "$PROXMOX_HOST" \
  "ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@${VM_IP} bash -s -- '${VERSION}' '${DOMAINS}' '${REPO}' '${LOCAL_SOURCE}'" <<'GUEST_EOF'
set -euo pipefail
VERSION="$1"; DOMAINS="$2"; REPO="$3"; LOCAL_SOURCE="$4"
export DEBIAN_FRONTEND=noninteractive

echo "[guest] Kernel: $(uname -a)"
echo "[guest] LSMs:   $(cat /sys/kernel/security/lsm)"

# On first boot cloud-init runs its own apt-get. DPkg::Lock::Timeout does not cover the lock on
# /var/lib/apt/lists, so `apt-get update` below would fail at once instead of waiting.
if command -v cloud-init >/dev/null 2>&1; then
  timeout 300 cloud-init status --wait >/dev/null 2>&1 || true
fi

# Ensure openssl, curl, iproute2, openssh-client, zstd are present
MISSING=""
for bin in curl openssl ip ssh zstd; do
  command -v "$bin" >/dev/null 2>&1 || MISSING="$MISSING $bin"
done
if [ -n "$MISSING" ]; then
  apt-get -o DPkg::Lock::Timeout=120 update -qq
  apt-get -o DPkg::Lock::Timeout=120 install -y -qq --no-install-recommends curl openssl iproute2 openssh-client ca-certificates zstd
fi

mkdir -p /opt/haldir-e2e/artifacts

if [ "$LOCAL_SOURCE" = "1" ]; then
  if ! command -v cargo >/dev/null 2>&1 && [ ! -x "$HOME/.cargo/bin/cargo" ]; then
    apt-get -o DPkg::Lock::Timeout=120 update -qq
    apt-get -o DPkg::Lock::Timeout=120 install -y -qq --no-install-recommends build-essential cmake pkg-config git
    curl -fsSL https://sh.rustup.rs | sh -s -- -y --default-toolchain 1.98 --profile minimal
  fi
  [ -f "$HOME/.cargo/env" ] && source "$HOME/.cargo/env"
  export CARGO_TARGET_DIR="/root/haldir-target"
  mkdir -p /root/haldir-src
  rm -rf /root/haldir-src/*
  tar -xzf /tmp/haldir-e2e-src.tar.gz -C /root/haldir-src
  rm -f /tmp/haldir-e2e-src.tar.gz
  cd /root/haldir-src

  echo "[guest] Building release binaries (haldir+ebpf, haldir-sentinel, haldir-sentinel-train)..."
  cargo build --release --locked -p haldir-cli --features ebpf --bin haldir
  cargo build --release --locked \
    -p haldir-sentinel --bin haldir-sentinel \
    -p haldir-sentinel-train --bin haldir-sentinel-train
  install -m 0755 "$CARGO_TARGET_DIR/release/haldir" /usr/local/bin/haldir
  install -m 0755 "$CARGO_TARGET_DIR/release/haldir-sentinel" /usr/local/bin/haldir-sentinel
  install -m 0755 "$CARGO_TARGET_DIR/release/haldir-sentinel-train" /usr/local/bin/haldir-sentinel-train

  echo "[guest] Building haldir-ebpf.o XDP ELF (bpfel-unknown-none)..."
  if [ ! -x "$HOME/.cargo/bin/bpf-linker" ]; then
    mkdir -p "$HOME/.cargo/bin"
    curl -fsSL https://github.com/aya-rs/bpf-linker/releases/download/v0.13.0/bpf-linker-x86_64-unknown-linux-musl.tar.zst \
      | tar --zstd -xf - -C "$HOME/.cargo/bin" bpf-linker
    chmod 0755 "$HOME/.cargo/bin/bpf-linker"
  fi
  if ! rustup toolchain list | grep -q '^nightly'; then
    rustup toolchain install nightly --profile minimal --component rust-src,llvm-tools
  else
    rustup component add --toolchain nightly rust-src llvm-tools >/dev/null 2>&1 || true
  fi
  (
    cd /root/haldir-src/crates/haldir-ebpf
    CARGO_TARGET_DIR="/root/haldir-ebpf-target" cargo +nightly build --target bpfel-unknown-none -Z build-std=core --release
    LLVM_STRIP="$(find "$(rustc +nightly --print sysroot)" -name llvm-strip -type f | head -n1 || true)"
    [ -n "$LLVM_STRIP" ] && "$LLVM_STRIP" -g /root/haldir-ebpf-target/bpfel-unknown-none/release/haldir-ebpf
    cp /root/haldir-ebpf-target/bpfel-unknown-none/release/haldir-ebpf /opt/haldir-e2e/artifacts/haldir-ebpf.o
  )
  echo "[guest] Built haldir-ebpf.o ($(stat -c%s /opt/haldir-e2e/artifacts/haldir-ebpf.o) bytes)"
else
  # Install Haldir via official SHA-256 verified release installer
  if [ "$VERSION" = "latest" ]; then
    BASE="https://github.com/${REPO}/releases/latest/download"
    curl -fsSL "${BASE}/install.sh" | sh -s -- --no-modify-path
  else
    BASE="https://github.com/${REPO}/releases/download/${VERSION}"
    curl -fsSL "${BASE}/install.sh" | sh -s -- --version "$VERSION" --no-modify-path
  fi
  if curl -fsSL "${BASE}/haldir-ebpf.o" -o /opt/haldir-e2e/artifacts/haldir-ebpf.o 2>/dev/null; then
    echo "[guest] Downloaded haldir-ebpf.o ($(stat -c%s /opt/haldir-e2e/artifacts/haldir-ebpf.o) bytes)"
  else
    echo "[guest] Note: haldir-ebpf.o not found at ${BASE}/haldir-ebpf.o"
  fi
  # D17 runs the sidecar and its trainer; install.sh installs only `haldir`.
  curl -fsSL "${BASE}/SHA256SUMS" -o /opt/haldir-e2e/artifacts/SHA256SUMS
  for name in haldir-sentinel haldir-sentinel-train; do
    tarball="${name}-linux-x64-musl.tar.gz"
    curl -fsSL "${BASE}/${tarball}" -o "/opt/haldir-e2e/artifacts/${tarball}"
    (cd /opt/haldir-e2e/artifacts && grep " [*]\{0,1\}${tarball}\$" SHA256SUMS | sha256sum -c -)
    tar -xzf "/opt/haldir-e2e/artifacts/${tarball}" -C /opt/haldir-e2e/artifacts "$name"
    install -m 0755 "/opt/haldir-e2e/artifacts/${name}" "/usr/local/bin/${name}"
  done
fi

/usr/local/bin/haldir --version
[ -x /usr/local/bin/haldir-sentinel ] && /usr/local/bin/haldir-sentinel --version || true

# Ensure bpffs is mounted for XDP tests
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf || true

rm -rf /opt/haldir-e2e/out && mkdir -p /opt/haldir-e2e/out

# Run the modular Python E2E suite
python3 /opt/haldir-e2e/e2e_suite/runner.py \
  --domains "$DOMAINS" \
  --out-dir /opt/haldir-e2e/out \
  --ebpf-obj /opt/haldir-e2e/artifacts/haldir-ebpf.o
GUEST_EOF
SUITE_RC=$?
set -e

echo "[haldir-e2e] Collecting report artifacts into ${OUT_DIR}..."
ssh -o BatchMode=yes -o ConnectTimeout=10 "$PROXMOX_HOST" \
  "ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@${VM_IP} 'tar -C /opt/haldir-e2e/out -czf - . 2>/dev/null || true'" \
  | tar -xzf - -C "$OUT_DIR" 2>/dev/null || true

if [ -f "${OUT_DIR}/report.md" ]; then
  echo ""
  cat "${OUT_DIR}/report.md"
fi

echo "[haldir-e2e] Artifacts saved under: ${OUT_DIR}"
exit "$SUITE_RC"
