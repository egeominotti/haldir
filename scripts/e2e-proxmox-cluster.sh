#!/usr/bin/env bash
# Haldir Multi-VM 6-Node Proxmox KVM E2E & Full Post-Quantum K_6 Mesh Soak Orchestrator
#
# Provisions 6 ephemeral Debian 13 KVM VMs (VMIDs 901..906 -> 192.168.8.231..236, 4vCPU/4GiB each):
#   Phase 1: Runs the full 15-domain E2E torture suite (D01..D15, incl. real PHP-FPM 8.4 Tetragon
#            enforce & XDP eBPF) on node1 (VM 901 / 192.168.8.231).
#   Phase 2: Bootstraps an offline Ed25519 Mesh CA on the Proxmox host (peer-ca.key NEVER copied to
#            any VM), distributes per-VM certs + all 5 peers' NIST FIPS 204 ML-DSA-65 public keys +
#            stealth nftables firewalls, starts 6 real Haldir daemons (with live PHP-FPM 8.4 +
#            Tetragon enforce on BOTH node1 and node5), and runs the 7-stage K_6 (30-link) cluster
#            soak & chaos suite (C01..C07).
# ALWAYS destroys VMs 901..906 (--purge) on EXIT unless --keep-vms is specified.

set -euo pipefail

PROXMOX_HOST="${HALDIR_PROXMOX_HOST:-root@100.101.56.81}"
VMIDS=(901 902 903 904 905 906)
VM_IPS=(192.168.8.231 192.168.8.232 192.168.8.233 192.168.8.234 192.168.8.235 192.168.8.236)
VM_NAMES=(node1 node2 node3 node4 node5 node6)
VM_GW="${HALDIR_E2E_VM_GW:-192.168.8.1}"
QCOW2="${HALDIR_E2E_QCOW2:-/var/lib/vz/template/cache/debian-13-generic-amd64.qcow2}"
STORAGE="${HALDIR_E2E_STORAGE:-local-zfs}"
CORES="${HALDIR_CLUSTER_CORES:-4}"
MEMORY="${HALDIR_CLUSTER_MEMORY:-4096}"
VERSION="latest"
SOAK_SECS=60
RUN_SINGLE_DOMAINS="all"
LABEL="cluster6-$(date +%Y%m%d-%H%M%S)"
KEEP_VMS=0
REPO="egeominotti/haldir"

while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --soak-secs) SOAK_SECS="$2"; shift 2 ;;
    --domains) RUN_SINGLE_DOMAINS="$2"; shift 2 ;;
    --label) LABEL="$2"; shift 2 ;;
    --keep-vms) KEEP_VMS=1; shift ;;
    -h|--help)
      echo "Usage: bash scripts/e2e-proxmox-cluster.sh [--version v0.2.19] [--soak-secs 60] [--domains all|skip] [--label name] [--keep-vms]"
      exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

destroy_vms() {
  echo "[haldir-cluster] Purging ephemeral Proxmox VMs ${VMIDS[*]} and temp PKI..."
  ssh -o BatchMode=yes -o ConnectTimeout=10 "$PROXMOX_HOST" \
    "for id in ${VMIDS[*]}; do qm stop \$id >/dev/null 2>&1 || true; qm destroy \$id --purge >/dev/null 2>&1 || true; done; rm -rf /tmp/haldir-cluster-run; qm list" || true
}

if [ "$KEEP_VMS" = "0" ]; then
  trap destroy_vms EXIT
fi

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/tmp/e2e/${LABEL}"
mkdir -p "$OUT_DIR"

echo "[haldir-cluster] Provisioning 6 Debian 13 KVM VMs (${VMIDS[*]} -> ${VM_IPS[*]}, ${CORES}vCPU/${MEMORY}MB each)..."
ssh -o BatchMode=yes -o ConnectTimeout=10 "$PROXMOX_HOST" \
  bash -s -- "$VM_GW" "$QCOW2" "$STORAGE" "$CORES" "$MEMORY" <<'PROX_PROV'
set -euo pipefail
VM_GW="$1"; QCOW2="$2"; STORAGE="$3"; CORES="$4"; MEMORY="$5"
IDS=(901 902 903 904 905 906)
IPS=(192.168.8.231 192.168.8.232 192.168.8.233 192.168.8.234 192.168.8.235 192.168.8.236)
NAMES=(node1 node2 node3 node4 node5 node6)

for i in 0 1 2 3 4 5; do
  VMID="${IDS[$i]}"; IP="${IPS[$i]}"; NM="${NAMES[$i]}"
  if qm status "$VMID" >/dev/null 2>&1; then
    qm stop "$VMID" || true
    qm destroy "$VMID" --purge
  fi
  qm create "$VMID" --name "haldir-${NM}-${VMID}" --memory "$MEMORY" --balloon 0 --cores "$CORES" --cpu host \
    --net0 virtio,bridge=vmbr0 --scsihw virtio-scsi-pci --ostype l26 --serial0 socket --vga serial0
  qm importdisk "$VMID" "$QCOW2" "$STORAGE" --format raw >/dev/null
  qm set "$VMID" --scsi0 "${STORAGE}:vm-${VMID}-disk-0,discard=on,ssd=1"
  qm resize "$VMID" scsi0 +12G >/dev/null
  qm set "$VMID" --boot order=scsi0 --ide2 "${STORAGE}:cloudinit" \
    --ciuser root --sshkeys /root/.ssh/id_rsa.pub \
    --ipconfig0 "ip=${IP}/24,gw=${VM_GW}" --nameserver 1.1.1.1 >/dev/null
  qm start "$VMID" >/dev/null
done

for IP in "${IPS[@]}"; do
  ok=0
  for _ in $(seq 1 60); do
    if ssh -n -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=2 "root@${IP}" 'echo READY' 2>/dev/null | grep -q READY; then
      ok=1; break
    fi
    sleep 2
  done
  [ "$ok" = "1" ] || { echo "SSH timeout for $IP" >&2; exit 1; }
  echo "[proxmox] VM $IP READY"
done
PROX_PROV

echo "[haldir-cluster] Uploading E2E + 6-VM cluster soak suite to Proxmox host & node1..."
tar -czf - -C "${ROOT_DIR}/scripts" e2e_suite -C "$ROOT_DIR" crates/haldir-core/src/tarpit/sink_words.rs | ssh -o BatchMode=yes -o ConnectTimeout=10 "$PROXMOX_HOST" \
  "rm -rf /tmp/haldir-cluster-run && mkdir -p /tmp/haldir-cluster-run/out && tar -xzf - -C /tmp/haldir-cluster-run && \
   ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@192.168.8.231 'mkdir -p /opt/haldir-e2e' && \
   tar -C /tmp/haldir-cluster-run -czf - e2e_suite crates | ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@192.168.8.231 'tar -xzf - -C /opt/haldir-e2e'"

echo "[haldir-cluster] Installing Haldir ${VERSION} + prerequisites on Proxmox host & all 6 VMs in parallel..."
ssh -o BatchMode=yes -o ConnectTimeout=10 "$PROXMOX_HOST" \
  bash -s -- "$VERSION" "$REPO" <<'PROX_INST'
set -euo pipefail
VERSION="$1"; REPO="$2"
if [ "$VERSION" = "latest" ]; then
  BASE="https://github.com/${REPO}/releases/latest/download"
  INST_ARGS="--no-modify-path"
else
  BASE="https://github.com/${REPO}/releases/download/${VERSION}"
  INST_ARGS="--version ${VERSION} --no-modify-path"
fi

# Install haldir on Proxmox host solely as offline PKI generator (peer-ca.key stays ONLY here!)
curl -fsSL "${BASE}/install.sh" | sh -s -- $INST_ARGS --force >/dev/null
/usr/local/bin/haldir --version

pids=()
for IP in 192.168.8.231 192.168.8.232 192.168.8.233 192.168.8.234 192.168.8.235 192.168.8.236; do
  (
    ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "root@${IP}" bash -s -- "$BASE" "$VERSION" <<'VM_BOOT'
set -euo pipefail
BASE="$1"; VERSION="$2"
export DEBIAN_FRONTEND=noninteractive
cloud-init status --wait >/dev/null 2>&1 || true
for _ in $(seq 1 30); do
  apt-get -o DPkg::Lock::Timeout=120 update -qq && break
  sleep 2
done
apt-get -o DPkg::Lock::Timeout=120 install -y -qq --no-install-recommends curl openssl iproute2 openssh-client ca-certificates nftables >/dev/null
if [ "$VERSION" = "latest" ]; then
  curl -fsSL "${BASE}/install.sh" | sh -s -- --no-modify-path --systemd --force >/dev/null
else
  curl -fsSL "${BASE}/install.sh" | sh -s -- --version "$VERSION" --no-modify-path --systemd --force >/dev/null
fi
mkdir -p /opt/haldir-e2e/artifacts
curl -fsSL "${BASE}/haldir-ebpf.o" -o /opt/haldir-e2e/artifacts/haldir-ebpf.o 2>/dev/null || true
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf || true
systemctl stop haldir >/dev/null 2>&1 || true
echo "[$(hostname -I | awk '{print $1}')] installed $(/usr/local/bin/haldir --version) kernel=$(uname -r)"
VM_BOOT
  ) &
  pids+=($!)
done
for p in "${pids[@]}"; do wait "$p"; done
PROX_INST

SINGLE_RC=0
if [ "$RUN_SINGLE_DOMAINS" != "skip" ]; then
  echo "[haldir-cluster] Phase 1: Running 15-domain E2E torture matrix (${RUN_SINGLE_DOMAINS}) on node1 (192.168.8.231)..."
  set +e
  ssh -o BatchMode=yes -o ConnectTimeout=10 "$PROXMOX_HOST" \
    "ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@192.168.8.231 \
      'python3 /opt/haldir-e2e/e2e_suite/runner.py --domains ${RUN_SINGLE_DOMAINS} --out-dir /opt/haldir-e2e/out --ebpf-obj /opt/haldir-e2e/artifacts/haldir-ebpf.o'"
  SINGLE_RC=$?
  set -e
  ssh -o BatchMode=yes -o ConnectTimeout=10 "$PROXMOX_HOST" \
    "ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@192.168.8.231 'tar -C /opt/haldir-e2e/out -czf - . 2>/dev/null || true'" \
    | tar -xzf - -C "$OUT_DIR" 2>/dev/null || true
fi

echo "[haldir-cluster] Phase 2: Configuring 6-VM Full Post-Quantum K_6 Mesh (30 PQ-mTLS + ML-DSA-65 links + 6 stealth nftables + dual PHP-FPM 8.4 Tetragon enforce)..."
set +e
ssh -o BatchMode=yes -o ConnectTimeout=10 "$PROXMOX_HOST" \
  bash -s -- "$SOAK_SECS" <<'PROX_CLUSTER'
set -euo pipefail
SOAK_SECS="$1"
PKI=/tmp/haldir-cluster-run/pki
ROGUE=/tmp/haldir-cluster-run/rogue
mkdir -p "$PKI" "$ROGUE"

NAMES=(node1 node2 node3 node4 node5 node6)
IPS=(192.168.8.231 192.168.8.232 192.168.8.233 192.168.8.234 192.168.8.235 192.168.8.236)

# 1. Generate OFFLINE Mesh CA + 6 node certs + shared 0600 HMAC secret (peer-ca.key stays ONLY on Proxmox host!)
/usr/local/bin/haldir peer init-tls --out-dir "$PKI" \
  --node node1=192.168.8.231 --node node2=192.168.8.232 --node node3=192.168.8.233 \
  --node node4=192.168.8.234 --node node5=192.168.8.235 --node node6=192.168.8.236 --force >/dev/null
/usr/local/bin/haldir peer init-tls --out-dir "$ROGUE" \
  --node rogue=192.168.8.233 --with-secret false --force >/dev/null

# 2. Ensure all 6 VMs have NIST FIPS 204 ML-DSA-65 keypairs and collect all 6 .pk files
for i in 0 1 2 3 4 5; do
  NM="${NAMES[$i]}"; IP="${IPS[$i]}"
  ssh -n -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "root@${IP}" \
    "mkdir -p /var/lib/haldir /etc/haldir /etc/systemd/system/haldir.service.d && \
     [ -f /var/lib/haldir/haldir-mldsa65.pk ] || /usr/local/bin/haldir init --output /etc/haldir/haldir.toml --data-dir /var/lib/haldir --force >/dev/null && \
     chown -R haldir:haldir /var/lib/haldir"
  scp -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "root@${IP}:/var/lib/haldir/haldir-mldsa65.pk" "${PKI}/${NM}-mldsa65.pk"
done

# 3. Configure all 6 VMs in parallel!
configure_vm() {
  local IDX="$1"
  local NM="${NAMES[$IDX]}" IP="${IPS[$IDX]}"
  local ALLOWLIST="" WITH_PHP="0"
  [ "$NM" = "node2" ] && ALLOWLIST='"203.0.113.250/32"'
  if [ "$NM" = "node1" ] || [ "$NM" = "node5" ]; then WITH_PHP="1"; fi

  local PEER_CIDRS="" PEER_URLS="" PEER_PKS="" NFT_IPS="127.0.0.1" PK_FILES=()
  for j in 0 1 2 3 4 5; do
    [ "$j" = "$IDX" ] && continue
    local PNM="${NAMES[$j]}" PIP="${IPS[$j]}"
    [ -n "$PEER_CIDRS" ] && PEER_CIDRS="${PEER_CIDRS}, "
    [ -n "$PEER_URLS" ] && PEER_URLS="${PEER_URLS}, "
    [ -n "$PEER_PKS" ] && PEER_PKS="${PEER_PKS}, "
    PEER_CIDRS="${PEER_CIDRS}\"${PIP}/32\""
    PEER_URLS="${PEER_URLS}\"https://${PIP}:9092/_haldir/ingest/peer-sync\""
    PEER_PKS="${PEER_PKS}\"/var/lib/haldir/peer-${PNM}-mldsa65.pk\""
    NFT_IPS="${NFT_IPS}, ${PIP}"
    PK_FILES+=("${PKI}/${PNM}-mldsa65.pk")
  done

  # Generate haldir.toml and nftables rules locally on Proxmox host (eliminates all SSH arg-splitting!)
  cat >"${PKI}/${NM}.toml" <<TOML
mode = "inline"
shadow_mode = false
nat_safe_inline_blocking = true
trusted_proxies = ["127.0.0.1/8", "192.168.8.0/24"]
allowlist_cidrs = [${ALLOWLIST}]

[http]
enabled = true
listen_addr = "0.0.0.0:8080"
admin_listen_addr = "127.0.0.1:9090"
upstream_url = "http://127.0.0.1:8081"
exploit_traps = true
peer_listen_addr = "${IP}:9092"
peer_allowed_cidrs = [${PEER_CIDRS}]
peer_tls_cert_path = "/etc/haldir/${NM}.crt"
peer_tls_key_path = "/etc/haldir/${NM}.key"
peer_tls_client_ca_path = "/etc/haldir/peer-ca.crt"
peer_ml_dsa_verify_keys = [${PEER_PKS}]

[classifier]
nat_escalation_sessions = 3

[waf]
enabled = true
mode = "tarpit"
script_probe_threshold = 6
response_dlp_enabled = true
response_dlp_mode = "block"

[ssh]
enabled = false

[storage]
sqlite_path = "/var/lib/haldir/haldir.db"

[enforce]
ipv6_prefix_ban_len = 64
peer_urls = [${PEER_URLS}]
peer_secret_env = "HALDIR_PEER_SECRET"
peer_ca_cert_path = "/etc/haldir/peer-ca.crt"
peer_client_cert_path = "/etc/haldir/${NM}.crt"
peer_client_key_path = "/etc/haldir/${NM}.key"
peer_timeout_ms = 5000
TOML

  cat >"${PKI}/${NM}.nft" <<NFT
table inet haldir_peer_stealth {
  chain input {
    type filter hook input priority -20; policy accept;
    tcp dport 9092 ip saddr { ${NFT_IPS} } accept
    tcp dport 9092 drop
  }
}
NFT

  scp -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    "${PKI}/peer-ca.crt" "${PKI}/${NM}.crt" "${PKI}/${NM}.key" "${PKI}/haldir-peer.key" \
    "${PKI}/${NM}.toml" "${PKI}/${NM}.nft" "${PK_FILES[@]}" "root@${IP}:/etc/haldir/"
  if [ "$NM" = "node3" ]; then
    scp -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      "${ROGUE}/rogue.crt" "${ROGUE}/rogue.key" "root@${IP}:/tmp/"
  fi

  ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "root@${IP}" \
    bash -s -- "$NM" "$IP" "$WITH_PHP" <<'VM_CFG'
set -euo pipefail
NM="$1"; IP="$2"; WITH_PHP="$3"

mv "/etc/haldir/${NM}.toml" /etc/haldir/haldir.toml
mv /etc/haldir/haldir-peer.key /var/lib/haldir/haldir-peer.key
for f in /etc/haldir/*-mldsa65.pk; do
  [ -f "$f" ] || continue
  base=$(basename "$f")
  mv "$f" "/var/lib/haldir/peer-${base}"
  chown root:haldir "/var/lib/haldir/peer-${base}"
  chmod 0640 "/var/lib/haldir/peer-${base}"
done
chown haldir:haldir "/etc/haldir/${NM}.key" /var/lib/haldir/haldir-peer.key
chmod 0600 "/etc/haldir/${NM}.key" /var/lib/haldir/haldir-peer.key
chown root:haldir /etc/haldir/peer-ca.crt "/etc/haldir/${NM}.crt" /etc/haldir/haldir.toml
chmod 0640 /etc/haldir/peer-ca.crt "/etc/haldir/${NM}.crt" /etc/haldir/haldir.toml

nft delete table inet haldir_peer_stealth >/dev/null 2>&1 || true
nft -f "/etc/haldir/${NM}.nft"
rm -f "/etc/haldir/${NM}.nft"

cat >/opt/haldir-origin.py <<'ORIG'
import http.server, socket, struct, sys
WITH_PHP = len(sys.argv) > 1 and sys.argv[1] == "1"
def rec(t, c):
    p = (8 - (len(c) % 8)) % 8
    return struct.pack("!BBHHBB", 1, t, 1, len(c), p, 0) + c + b"\x00" * p
def nv(k, v):
    kb, vb = k.encode(), v.encode()
    el = lambda n: bytes([n]) if n < 128 else struct.pack("!I", n | 0x80000000)
    return el(len(kb)) + el(len(vb)) + kb + vb
def call_php(script):
    params = b"".join([nv("SCRIPT_FILENAME", script), nv("REQUEST_METHOD", "GET"), nv("SERVER_PROTOCOL", "HTTP/1.1"), nv("GATEWAY_INTERFACE", "CGI/1.1")])
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(6.0); s.connect("/run/php/php8.4-fpm.sock")
        s.sendall(rec(1, struct.pack("!HBBBBBB", 1, 0, 0, 0, 0, 0, 0)) + rec(4, params) + rec(4, b"") + rec(5, b""))
        buf = bytearray(); out = bytearray()
        while True:
            ch = s.recv(4096)
            if not ch: break
            buf.extend(ch)
            while len(buf) >= 8:
                _, rt, _, cl, pl, _ = struct.unpack("!BBHHBB", buf[:8])
                if len(buf) < 8 + cl + pl: break
                if rt == 6: out.extend(buf[8:8+cl])
                del buf[:8+cl+pl]
                if rt == 3: return bytes(out)
        return bytes(out)
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if WITH_PHP and self.path == "/slow":
            body = call_php("/tmp/haldir-cluster-slow.php")
            self.send_response(200); self.send_header("Content-Type", "text/plain"); self.end_headers(); self.wfile.write(body)
        elif WITH_PHP and self.path in ("/rce-sh", "/rce-py", "/rce-ws"):
            body = call_php(f"/tmp/haldir-cluster-{self.path.lstrip('/')}.php")
            self.send_response(200); self.send_header("Content-Type", "text/plain"); self.end_headers(); self.wfile.write(body)
        elif self.path == "/leak":
            body = b"root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
            self.send_response(200); self.send_header("Content-Type", "text/plain"); self.end_headers(); self.wfile.write(body)
        else:
            body = b"<html><title>Haldir Cluster Shop</title><body>HALDIR_CLUSTER_ORIGIN_OK</body></html>"
            self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", 8081), H).serve_forever()
ORIG
systemctl stop haldir-origin >/dev/null 2>&1 || true
systemctl reset-failed haldir-origin >/dev/null 2>&1 || true
if [ "$WITH_PHP" = "1" ]; then
  if ! [ -x /usr/sbin/php-fpm8.4 ]; then
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 install -y -qq --no-install-recommends php-fpm >/dev/null
  fi
  if ! [ -S /var/run/tetragon/tetragon.sock ] || ! tetra status >/dev/null 2>&1; then
    curl -fsSL https://github.com/cilium/tetragon/releases/download/v1.8.0/tetragon-v1.8.0-amd64.tar.gz -o /tmp/tet.tgz
    rm -rf /tmp/tet-x && mkdir -p /tmp/tet-x && tar -xzf /tmp/tet.tgz -C /tmp/tet-x
    (cd /tmp/tet-x/tetragon-v1.8.0-amd64 && ./install.sh >/dev/null)
    mkdir -p /etc/tetragon/tetragon.tp.d /var/run/tetragon
    printf 'tracing-policy-dir: /etc/tetragon/tetragon.tp.d\nserver-address: unix:///var/run/tetragon/tetragon.sock\n' >/etc/tetragon/tetragon.yaml
    systemctl daemon-reload && systemctl enable --now tetragon
    for _ in $(seq 1 30); do [ -S /var/run/tetragon/tetragon.sock ] && tetra status >/dev/null 2>&1 && break; sleep 1; done
  fi
  mkdir -p /tmp/haldir-cluster-uploads && chmod 0777 /tmp/haldir-cluster-uploads
  printf '<?php usleep(1300000); echo "PHP_SLOW_OK"; ?>' >/tmp/haldir-cluster-slow.php
  printf '<?php $rc=0; system("/bin/sh -c '\''echo PWNED_SH'\''", $rc); echo "SH_RC=" . $rc; ?>' >/tmp/haldir-cluster-rce-sh.php
  printf '<?php $p=proc_open(["/usr/bin/python3","-c","print(\"PWNED_PY\")"],[1=>["pipe","w"]],$pipes); $o=""; $rc=-99; if($p){$o=stream_get_contents($pipes[1]); $rc=proc_close($p);} echo "PY_OUT=".trim($o).";PY_RC=".$rc; ?>' >/tmp/haldir-cluster-rce-py.php
  printf '<?php file_put_contents("/tmp/haldir-cluster-uploads/shell.php","<?php ?>"); echo "SURVIVED_WS"; ?>' >/tmp/haldir-cluster-rce-ws.php
  grep -q "request_slowlog_timeout = 1s" /etc/php/8.4/fpm/pool.d/www.conf || \
    printf '\nrequest_slowlog_timeout = 1s\nslowlog = /tmp/haldir-cluster-php-slow.log\n' >>/etc/php/8.4/fpm/pool.d/www.conf
  systemctl restart php8.4-fpm
  tetra tracingpolicy delete haldir-anti-rce >/dev/null 2>&1 || true
  tetra tracingpolicy delete haldir-anti-rce-enforce >/dev/null 2>&1 || true
  /usr/local/bin/haldir tetragon emit-rce-policy --mode enforce --app-dir /tmp/haldir-cluster-uploads --output /tmp/haldir-cluster-enforce.yaml >/dev/null
  tetra tracingpolicy add /tmp/haldir-cluster-enforce.yaml >/dev/null
fi
systemd-run --unit=haldir-origin --description="Haldir E2E Origin" /usr/bin/python3 /opt/haldir-origin.py "$WITH_PHP" >/dev/null 2>&1

cat >/etc/systemd/system/haldir.service.d/30-peer.conf <<DROPIN
[Service]
Environment="HALDIR_PEER_SECRET_FILE=/var/lib/haldir/haldir-peer.key"
DROPIN
systemctl daemon-reload
su -s /bin/sh haldir -c "/usr/local/bin/haldir validate-config --config /etc/haldir/haldir.toml" >/dev/null
systemctl restart haldir
for _ in $(seq 1 30); do
  curl -fsS --max-time 1 http://127.0.0.1:9090/healthz >/dev/null 2>&1 && break
  sleep 0.3
done
echo "[${NM}/${IP}] Haldir 6-node cluster member UP (with_php=${WITH_PHP})"
VM_CFG
}

cpids=()
for i in 0 1 2 3 4 5; do
  configure_vm "$i" &
  cpids+=($!)
done
for p in "${cpids[@]}"; do wait "$p"; done

python3 /tmp/haldir-cluster-run/e2e_suite/cluster_soak.py \
  --nodes "node1=192.168.8.231,node2=192.168.8.232,node3=192.168.8.233,node4=192.168.8.234,node5=192.168.8.235,node6=192.168.8.236" \
  --php-nodes "node1,node5" \
  --pki-dir "$PKI" --out-dir /tmp/haldir-cluster-run/out --soak-secs "$SOAK_SECS"
PROX_CLUSTER
CLUSTER_RC=$?
set -e

echo "[haldir-cluster] Collecting 6-VM cluster reports into ${OUT_DIR}..."
ssh -o BatchMode=yes -o ConnectTimeout=10 "$PROXMOX_HOST" \
  "tar -C /tmp/haldir-cluster-run/out -czf - . 2>/dev/null || true" | tar -xzf - -C "$OUT_DIR" 2>/dev/null || true

[ -f "${OUT_DIR}/report.md" ] && { echo ""; cat "${OUT_DIR}/report.md"; }
[ -f "${OUT_DIR}/cluster-report.md" ] && { echo ""; cat "${OUT_DIR}/cluster-report.md"; }

echo "[haldir-cluster] Done (single_rc=${SINGLE_RC}, cluster_rc=${CLUSTER_RC}). Artifacts: ${OUT_DIR}"
[ "$SINGLE_RC" = "0" ] && [ "$CLUSTER_RC" = "0" ]
