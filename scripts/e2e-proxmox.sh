#!/usr/bin/env bash
# Haldir Reproducible 14-Domain End-to-End & Chaos Torture Framework (Proxmox KVM)
#
# Provisions a clean ephemeral Debian 13 KVM VM (--cpu host --balloon 0), installs the
# SHA-256 verified Haldir release binary + XDP eBPF ELF + Cilium Tetragon v1.8.0, and
# executes real zero-mock end-to-end, adversarial, protocol, kernel, and chaos stress tests
# across all 14 Haldir functional domains (D01..D14).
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
  --domains <csv|all>      Comma-separated domains D01..D14 or 'all' (default: all)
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

destroy_vm() {
  echo "[haldir-e2e] Destroying ephemeral Proxmox VM ${VMID} (--purge)..."
  ssh -o BatchMode=yes -o ConnectTimeout=10 "$PROXMOX_HOST" \
    "qm stop ${VMID} >/dev/null 2>&1 || true; qm destroy ${VMID} --purge >/dev/null 2>&1 || true; qm list"
}

if [ "$DESTROY_ONLY" = "1" ]; then
  destroy_vm
  exit 0
fi

if [ "$KEEP_VM" = "0" ]; then
  trap destroy_vm EXIT
fi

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
tar -C "${ROOT_DIR}/scripts" -czf - e2e_suite | ssh -o BatchMode=yes -o ConnectTimeout=10 "$PROXMOX_HOST" \
  "ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@${VM_IP} 'mkdir -p /opt/haldir-e2e && tar -xzf - -C /opt/haldir-e2e'"

echo "[haldir-e2e] Bootstrapping tools & executing 14-domain E2E torture matrix (version=${VERSION}, domains=${DOMAINS})..."
set +e
ssh -o BatchMode=yes -o ConnectTimeout=10 "$PROXMOX_HOST" \
  "ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@${VM_IP} bash -s -- '${VERSION}' '${DOMAINS}' '${REPO}'" <<'GUEST_EOF'
set -euo pipefail
VERSION="$1"; DOMAINS="$2"; REPO="$3"
export DEBIAN_FRONTEND=noninteractive

echo "[guest] Kernel: $(uname -a)"
echo "[guest] LSMs:   $(cat /sys/kernel/security/lsm)"

# Ensure openssl, curl, iproute2, openssh-client are present (Debian 13 cloud image has most already)
MISSING=""
for bin in curl openssl ip ssh; do
  command -v "$bin" >/dev/null 2>&1 || MISSING="$MISSING $bin"
done
if [ -n "$MISSING" ]; then
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends curl openssl iproute2 openssh-client ca-certificates
fi

# Install Haldir via official SHA-256 verified release installer
if [ "$VERSION" = "latest" ]; then
  BASE="https://github.com/${REPO}/releases/latest/download"
  curl -fsSL "${BASE}/install.sh" | sh -s -- --no-modify-path
else
  BASE="https://github.com/${REPO}/releases/download/${VERSION}"
  curl -fsSL "${BASE}/install.sh" | sh -s -- --version "$VERSION" --no-modify-path
fi
/usr/local/bin/haldir --version

# Fetch matching haldir-ebpf.o XDP ELF artifact from the same release for D12 (XDP tests)
mkdir -p /opt/haldir-e2e/artifacts
if curl -fsSL "${BASE}/haldir-ebpf.o" -o /opt/haldir-e2e/artifacts/haldir-ebpf.o 2>/dev/null; then
  echo "[guest] Downloaded haldir-ebpf.o ($(stat -c%s /opt/haldir-e2e/artifacts/haldir-ebpf.o) bytes)"
else
  echo "[guest] Note: haldir-ebpf.o not found at ${BASE}/haldir-ebpf.o"
fi

# Ensure bpffs is mounted for XDP tests
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf || true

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
