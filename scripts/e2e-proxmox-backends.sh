#!/usr/bin/env bash
# Haldir 8-Backend Polyglot 6-VM Proxmox KVM Soak & Tetragon Anti-RCE Orchestrator
#
# Provisions 6 ephemeral Debian 13 KVM VMs (901..906 -> 192.168.8.231..236), installs Haldir +
# Cilium Tetragon v1.8.0 `haldir-anti-rce-enforce` on ALL 6 VMs, deploys 8 DIFFERENT REAL BACKENDS:
#   node1 (.231): PHP-FPM 8.4 (slowlog ptrace + startup memfd + RCE)
#   node2 (.232): Node.js V8
#   node3 (.233): Python Gunicorn + Uvicorn
#   node4 (.234): Nginx + Caddy
#   node5 (.235): Apache2
#   node6 (.236): Java OpenJDK JVM + Ruby
# wires all 6 VMs into a K_6 (30-link) PQ-mTLS + ML-DSA-65 + stealth nftables mesh, runs P01..P08,
# and ALWAYS purges VMs 901..906 on EXIT.

set -euo pipefail

PROXMOX_HOST="${HALDIR_PROXMOX_HOST:-root@100.101.56.81}"
VMIDS=(901 902 903 904 905 906)
VM_IPS=(192.168.8.231 192.168.8.232 192.168.8.233 192.168.8.234 192.168.8.235 192.168.8.236)
VM_GW="${HALDIR_E2E_VM_GW:-192.168.8.1}"
QCOW2="${HALDIR_E2E_QCOW2:-/var/lib/vz/template/cache/debian-13-generic-amd64.qcow2}"
STORAGE="${HALDIR_E2E_STORAGE:-local-zfs}"
CORES="${HALDIR_CLUSTER_CORES:-4}"
MEMORY="${HALDIR_CLUSTER_MEMORY:-4096}"
VERSION="latest"
SOAK_SECS=60
MONSTER_SECS=0
LABEL="polyglot-$(date +%Y%m%d-%H%M%S)"
KEEP_VMS=0
REPO="egeominotti/haldir"

while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --soak-secs) SOAK_SECS="$2"; shift 2 ;;
    --monster-secs) MONSTER_SECS="$2"; shift 2 ;;
    --label) LABEL="$2"; shift 2 ;;
    --keep-vms) KEEP_VMS=1; shift ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

destroy_vms() {
  echo "[haldir-polyglot] Purging ephemeral Proxmox VMs ${VMIDS[*]} and temp PKI..."
  ssh -o BatchMode=yes -o ConnectTimeout=10 "$PROXMOX_HOST" \
    "for id in ${VMIDS[*]}; do qm stop \$id >/dev/null 2>&1 || true; qm destroy \$id --purge >/dev/null 2>&1 || true; done; rm -rf /tmp/haldir-polyglot-run; qm list" || true
}
[ "$KEEP_VMS" = "0" ] && trap destroy_vms EXIT

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/tmp/e2e/${LABEL}"
mkdir -p "$OUT_DIR"

echo "[haldir-polyglot] Provisioning 6 Debian 13 KVM VMs (${VMIDS[*]} -> ${VM_IPS[*]})..."
ssh -o BatchMode=yes -o ConnectTimeout=10 "$PROXMOX_HOST" \
  bash -s -- "$VM_GW" "$QCOW2" "$STORAGE" "$CORES" "$MEMORY" <<'PROX_PROV'
set -euo pipefail
VM_GW="$1"; QCOW2="$2"; STORAGE="$3"; CORES="$4"; MEMORY="$5"
IDS=(901 902 903 904 905 906)
IPS=(192.168.8.231 192.168.8.232 192.168.8.233 192.168.8.234 192.168.8.235 192.168.8.236)
NAMES=(php node python ngxcaddy apache jvmruby)
for i in 0 1 2 3 4 5; do
  VMID="${IDS[$i]}"; IP="${IPS[$i]}"; NM="${NAMES[$i]}"
  if qm status "$VMID" >/dev/null 2>&1; then qm stop "$VMID" || true; qm destroy "$VMID" --purge; fi
  qm create "$VMID" --name "haldir-poly-${NM}-${VMID}" --memory "$MEMORY" --balloon 0 --cores "$CORES" --cpu host \
    --net0 virtio,bridge=vmbr0 --scsihw virtio-scsi-pci --ostype l26 --serial0 socket --vga serial0
  qm importdisk "$VMID" "$QCOW2" "$STORAGE" --format raw >/dev/null
  qm set "$VMID" --scsi0 "${STORAGE}:vm-${VMID}-disk-0,discard=on,ssd=1"
  qm resize "$VMID" scsi0 +12G >/dev/null
  qm set "$VMID" --boot order=scsi0 --ide2 "${STORAGE}:cloudinit" \
    --ciuser root --sshkeys /root/.ssh/id_rsa.pub --ipconfig0 "ip=${IP}/24,gw=${VM_GW}" --nameserver 1.1.1.1 >/dev/null
  qm start "$VMID" >/dev/null
done
for IP in "${IPS[@]}"; do
  ok=0
  for _ in $(seq 1 60); do
    if ssh -n -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=2 "root@${IP}" 'echo READY' 2>/dev/null | grep -q READY; then ok=1; break; fi
    sleep 2
  done
  [ "$ok" = "1" ] || { echo "SSH timeout for $IP" >&2; exit 1; }
  echo "[proxmox] VM $IP READY"
done
PROX_PROV

echo "[haldir-polyglot] Uploading polyglot soak suite to Proxmox host..."
tar -C "${ROOT_DIR}/scripts" -czf - e2e_suite | ssh -o BatchMode=yes -o ConnectTimeout=10 "$PROXMOX_HOST" \
  "rm -rf /tmp/haldir-polyglot-run && mkdir -p /tmp/haldir-polyglot-run/out /tmp/haldir-polyglot-run/pki && tar -xzf - -C /tmp/haldir-polyglot-run"

echo "[haldir-polyglot] Installing Haldir ${VERSION} + Tetragon v1.8.0 + 8 real backends in parallel across all 6 VMs..."
set +e
ssh -o BatchMode=yes -o ConnectTimeout=10 "$PROXMOX_HOST" \
  bash -s -- "$VERSION" "$REPO" "$SOAK_SECS" "$MONSTER_SECS" <<'PROX_RUN'
set -euo pipefail
VERSION="$1"; REPO="$2"; SOAK_SECS="$3"; MONSTER_SECS="$4"
PKI=/tmp/haldir-polyglot-run/pki
if [ "$VERSION" = "latest" ]; then
  BASE="https://github.com/${REPO}/releases/latest/download"
  curl -fsSL "${BASE}/install.sh" | sh -s -- --no-modify-path --force >/dev/null
else
  BASE="https://github.com/${REPO}/releases/download/${VERSION}"
  curl -fsSL "${BASE}/install.sh" | sh -s -- --version "$VERSION" --no-modify-path --force >/dev/null
fi

# Download Tetragon v1.8.0 ONCE on Proxmox host and fan out to all 6 VMs (faster & zero GitHub rate-limit!)
curl -fsSL https://github.com/cilium/tetragon/releases/download/v1.8.0/tetragon-v1.8.0-amd64.tar.gz -o /tmp/haldir-polyglot-run/tet.tgz

# Generate OFFLINE Mesh CA + 6 node certs + shared HMAC key
/usr/local/bin/haldir peer init-tls --out-dir "$PKI" \
  --node node1=192.168.8.231 --node node2=192.168.8.232 --node node3=192.168.8.233 \
  --node node4=192.168.8.234 --node node5=192.168.8.235 --node node6=192.168.8.236 --force >/dev/null

NAMES=(node1 node2 node3 node4 node5 node6)
IPS=(192.168.8.231 192.168.8.232 192.168.8.233 192.168.8.234 192.168.8.235 192.168.8.236)
ROLES=(php node python ngxcaddy apache jvmruby)

boot_vm() {
  local IDX="$1"
  local NM="${NAMES[$IDX]}" IP="${IPS[$IDX]}" ROLE="${ROLES[$IDX]}"
  scp -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null /tmp/haldir-polyglot-run/tet.tgz "root@${IP}:/tmp/tet.tgz"
  ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "root@${IP}" bash -s -- "$BASE" "$VERSION" "$ROLE" <<'VM_SETUP'
set -euo pipefail
BASE="$1"; VERSION="$2"; ROLE="$3"
export DEBIAN_FRONTEND=noninteractive
cloud-init status --wait >/dev/null 2>&1 || true
for _ in $(seq 1 30); do apt-get -o DPkg::Lock::Timeout=120 update -qq && break; sleep 2; done

PKGS="curl openssl iproute2 ca-certificates nftables"
case "$ROLE" in
  php)      PKGS="$PKGS php-fpm" ;;
  node)     PKGS="$PKGS nodejs" ;;
  python)   PKGS="$PKGS gunicorn python3-uvicorn" ;;
  ngxcaddy) PKGS="$PKGS nginx caddy" ;;
  apache)   PKGS="$PKGS apache2" ;;
  jvmruby)  PKGS="$PKGS default-jdk-headless ruby" ;;
esac
apt-get -o DPkg::Lock::Timeout=120 install -y -qq --no-install-recommends $PKGS >/dev/null

if [ "$VERSION" = "latest" ]; then
  curl -fsSL "${BASE}/install.sh" | sh -s -- --no-modify-path --systemd --force >/dev/null
else
  curl -fsSL "${BASE}/install.sh" | sh -s -- --version "$VERSION" --no-modify-path --systemd --force >/dev/null
fi
systemctl stop haldir >/dev/null 2>&1 || true
mkdir -p /var/lib/haldir /etc/haldir /etc/systemd/system/haldir.service.d /tmp/haldir-uploads
chmod 0777 /tmp/haldir-uploads
[ -f /var/lib/haldir/haldir-mldsa65.pk ] || /usr/local/bin/haldir init --output /etc/haldir/haldir.toml --data-dir /var/lib/haldir --force >/dev/null
chown -R haldir:haldir /var/lib/haldir

# Install & start Cilium Tetragon v1.8.0
rm -rf /tmp/tet-x && mkdir -p /tmp/tet-x && tar -xzf /tmp/tet.tgz -C /tmp/tet-x
(cd /tmp/tet-x/tetragon-v1.8.0-amd64 && ./install.sh >/dev/null)
mkdir -p /etc/tetragon/tetragon.tp.d /var/run/tetragon
printf 'tracing-policy-dir: /etc/tetragon/tetragon.tp.d\nserver-address: unix:///var/run/tetragon/tetragon.sock\n' >/etc/tetragon/tetragon.yaml
systemctl daemon-reload && systemctl enable --now tetragon
for _ in $(seq 1 30); do [ -S /var/run/tetragon/tetragon.sock ] && tetra status >/dev/null 2>&1 && break; sleep 1; done

# Deploy role-specific REAL backend + collect exact realpath binary for Tetragon check
EXTRA_BINS=""
case "$ROLE" in
  php)
    printf '<?php echo "POLY_OK_PHP"; ?>' >/tmp/poly-benign.php
    printf '<?php usleep(1300000); echo "PHP_SLOW_OK"; ?>' >/tmp/poly-slow.php
    printf '<?php $rc=0; system("/bin/sh -c '\''echo PWNED_PHP'\''", $rc); echo "SH_RC=" . $rc; ?>' >/tmp/poly-rce-sh.php
    printf '<?php file_put_contents("/tmp/haldir-uploads/evil.php","<?php ?>"); echo "WS_OK"; ?>' >/tmp/poly-rce-ws.php
    grep -q "request_slowlog_timeout = 1s" /etc/php/8.4/fpm/pool.d/www.conf || \
      printf '\nrequest_slowlog_timeout = 1s\nslowlog = /tmp/poly-php-slow.log\n' >>/etc/php/8.4/fpm/pool.d/www.conf
    systemctl restart php8.4-fpm
    cat >/opt/poly-bridge.py <<'PY'
import http.server, socket, struct
def rec(t, c):
    p = (8 - (len(c) % 8)) % 8
    return struct.pack("!BBHHBB", 1, t, 1, len(c), p, 0) + c + b"\x00" * p
def nv(k, v):
    kb, vb = k.encode(), v.encode()
    el = lambda n: bytes([n]) if n < 128 else struct.pack("!I", n | 0x80000000)
    return el(len(kb)) + el(len(vb)) + kb + vb
def fcgi(script):
    params = b"".join([nv("SCRIPT_FILENAME", script), nv("REQUEST_METHOD", "GET"), nv("SERVER_PROTOCOL", "HTTP/1.1"), nv("GATEWAY_INTERFACE", "CGI/1.1")])
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(6.0); s.connect("/run/php/php8.4-fpm.sock")
        s.sendall(rec(1, struct.pack("!HBBBBBB", 1, 0, 0, 0, 0, 0, 0)) + rec(4, params) + rec(4, b"") + rec(5, b""))
        buf = bytearray(); out = bytearray()
        while True:
            try: ch = s.recv(4096)
            except Exception: break
            if not ch: break
            buf.extend(ch)
            while len(buf) >= 8:
                _, rt, _, cl, pl, _ = struct.unpack("!BBHHBB", buf[:8])
                if len(buf) < 8 + cl + pl: break
                if rt == 6: out.extend(buf[8:8+cl])
                del buf[:8+cl+pl]
                if rt == 3: return bytes(out)
        return bytes(out)
ROUTES = {"/benign": "/tmp/poly-benign.php", "/slow": "/tmp/poly-slow.php", "/rce-sh": "/tmp/poly-rce-sh.php", "/rce-ws": "/tmp/poly-rce-ws.php"}
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        p = self.path.split("?", 1)[0]
        body = fcgi(ROUTES.get(p, "/tmp/poly-benign.php"))
        self.send_response(200); self.send_header("Content-Type", "text/plain"); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", 8081), H).serve_forever()
PY
    systemd-run --unit=poly-bridge /usr/bin/python3 /opt/poly-bridge.py >/dev/null 2>&1
    ;;

  node)
    cat >/opt/poly-node.js <<'JS'
const http = require("http");
const fs = require("fs");
const cp = require("child_process");
http.createServer((req, res) => {
  const p = (req.url || "/").split("?")[0];
  if (p === "/rce-sh") {
    const r = cp.spawnSync("/bin/sh", ["-c", "echo PWNED_NODE"], { encoding: "utf8" });
    res.end("OUT=" + (r.stdout || "") + ";SH_RC=" + (r.status === null ? r.signal : r.status));
  } else if (p === "/rce-ws") {
    fs.writeFileSync("/tmp/haldir-uploads/evil.js", "console.log(1)");
    res.end("WS_OK");
  } else {
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("POLY_OK_NODE");
  }
}).listen(8081, "127.0.0.1");
JS
    cat >/etc/systemd/system/poly-node.service <<'UNIT'
[Unit]
Description=Polyglot Node.js Backend
StartLimitIntervalSec=0
[Service]
User=www-data
ExecStart=/usr/bin/node /opt/poly-node.js
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload && systemctl enable --now poly-node
    ;;

  python)
    cat >/opt/poly_wsgi.py <<'PY'
import subprocess
def app(environ, start_response):
    p = environ.get("PATH_INFO", "/")
    if p == "/rce-sh":
        r = subprocess.run(["/bin/sh", "-c", "echo PWNED_PY"], capture_output=True, text=True)
        body = f"OUT={r.stdout};SH_RC={r.returncode}".encode()
    elif p == "/rce-ws":
        open("/tmp/haldir-uploads/evil.py", "w").write("print(1)")
        body = b"WS_OK"
    else:
        body = b"POLY_OK_GUNICORN"
    start_response("200 OK", [("Content-Type", "text/plain")])
    return [body]
PY
    cat >/opt/poly_asgi.py <<'PY'
async def app(scope, receive, send):
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
    await send({"type": "http.response.body", "body": b"POLY_OK_UVICORN"})
PY
    cat >/etc/systemd/system/poly-gunicorn.service <<'UNIT'
[Unit]
Description=Polyglot Gunicorn Backend
[Service]
User=www-data
WorkingDirectory=/opt
ExecStart=/usr/bin/gunicorn -w 2 -b 127.0.0.1:8081 poly_wsgi:app
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
    cat >/etc/systemd/system/poly-uvicorn.service <<'UNIT'
[Unit]
Description=Polyglot Uvicorn Backend
[Service]
User=www-data
WorkingDirectory=/opt
ExecStart=/usr/bin/python3 -m uvicorn --host 0.0.0.0 --port 8082 poly_asgi:app
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload && systemctl enable --now poly-gunicorn poly-uvicorn
    ;;

  ngxcaddy)
    cat >/etc/nginx/sites-available/default <<'NGX'
server {
    listen 127.0.0.1:8081 default_server;
    location / { default_type text/plain; return 200 "POLY_OK_NGINX"; }
}
NGX
    systemctl enable --now nginx && systemctl restart nginx
    cat >/etc/caddy/Caddyfile <<'CAD'
{
    auto_https off
    admin off
}
:8082 {
    respond "POLY_OK_CADDY" 200
}
CAD
    systemctl enable --now caddy && systemctl restart caddy
    ;;

  apache)
    sed -i 's/^Listen 80$/Listen 127.0.0.1:8081/' /etc/apache2/ports.conf
    cat >/etc/apache2/sites-available/000-default.conf <<'AP'
<VirtualHost 127.0.0.1:8081>
    DocumentRoot /var/www/poly-apache
    <Directory /var/www/poly-apache>
        Require all granted
    </Directory>
    FallbackResource /index.html
</VirtualHost>
AP
    mkdir -p /var/www/poly-apache
    printf 'POLY_OK_APACHE2' >/var/www/poly-apache/index.html
    systemctl enable --now apache2 && systemctl restart apache2
    ;;

  jvmruby)
    cat >/opt/PolyJava.java <<'JAVA'
import com.sun.net.httpserver.*;
import java.io.*;
import java.net.InetSocketAddress;
public class PolyJava {
  public static void main(String[] args) throws Exception {
    HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 8081), 64);
    s.createContext("/", ex -> {
      String p = ex.getRequestURI().getPath();
      String out = "POLY_OK_JAVA";
      if ("/rce-sh".equals(p)) {
        try {
          Process pr = new ProcessBuilder("/bin/sh", "-c", "echo PWNED_JAVA").start();
          int rc = pr.waitFor();
          byte[] b = pr.getInputStream().readAllBytes();
          out = "OUT=" + new String(b) + ";SH_RC=" + rc;
        } catch (Throwable t) { out = "ERR=" + t; }
      }
      byte[] resp = out.getBytes();
      ex.sendResponseHeaders(200, resp.length);
      try (OutputStream os = ex.getResponseBody()) { os.write(resp); }
    });
    s.setExecutor(java.util.concurrent.Executors.newFixedThreadPool(8));
    s.start();
  }
}
JAVA
    javac /opt/PolyJava.java
    cat >/etc/systemd/system/poly-java.service <<'UNIT'
[Unit]
Description=Polyglot Java OpenJDK Backend
[Service]
User=www-data
WorkingDirectory=/opt
ExecStart=/usr/bin/java -Xmx256m PolyJava
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
    cat >/opt/poly-ruby.rb <<'RB'
require "socket"
srv = TCPServer.new("0.0.0.0", 8082)
loop do
  c = srv.accept
  Thread.new(c) do |s|
    req = s.gets.to_s
    path = req.split[1].to_s.split("?")[0]
    body = if path == "/rce-sh"
      out = `/bin/sh -c "echo PWNED_RUBY" 2>&1`
      "OUT=#{out};SH_RC=#{$?.exitstatus || $?.termsig}"
    else
      "POLY_OK_RUBY"
    end
    s.print "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}"
    s.close
  end
end
RB
    cat >/etc/systemd/system/poly-ruby.service <<'UNIT'
[Unit]
Description=Polyglot Ruby Backend
[Service]
User=www-data
ExecStart=/usr/bin/ruby /opt/poly-ruby.rb
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload && systemctl enable --now poly-java poly-ruby
    ;;
esac

# Emit & load LIVE `haldir-anti-rce-enforce` policy with ZERO manual `--backend-binary` flags!
# `--auto-detect` scans live `/proc/*/exe` + symlinks, auto-pairs OpenJDK `lib/jspawnhelper`,
# and gates shared `/usr/bin/python3.13` workers with `CAP_SYS_ADMIN NotIn` for 0% OS-daemon FP!
sleep 1
/usr/local/bin/haldir tetragon emit-rce-policy --mode enforce --auto-detect --app-dir /tmp/haldir-uploads --output /tmp/poly-enforce.yaml >/dev/null
tetra tracingpolicy add /tmp/poly-enforce.yaml >/dev/null
echo "[${ROLE}] ready (auto-detect policy loaded)"
VM_SETUP
}

bpids=()
for i in 0 1 2 3 4 5; do boot_vm "$i" & bpids+=($!); done
for p in "${bpids[@]}"; do wait "$p"; done

# Collect all 6 ML-DSA-65 public keys
for i in 0 1 2 3 4 5; do
  scp -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "root@${IPS[$i]}:/var/lib/haldir/haldir-mldsa65.pk" "${PKI}/${NAMES[$i]}-mldsa65.pk"
done

# Configure Haldir K_6 PQ-mTLS + ML-DSA-65 + stealth nftables on all 6 VMs in parallel
wire_vm() {
  local IDX="$1"
  local NM="${NAMES[$IDX]}" IP="${IPS[$IDX]}"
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

  cat >"${PKI}/${NM}.toml" <<TOML
mode = "inline"
shadow_mode = false
nat_safe_inline_blocking = true
trusted_proxies = ["127.0.0.1/8", "192.168.8.0/24"]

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

  ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "root@${IP}" bash -s -- "$NM" <<'VM_WIRE'
set -euo pipefail
NM="$1"
mv "/etc/haldir/${NM}.toml" /etc/haldir/haldir.toml
mv /etc/haldir/haldir-peer.key /var/lib/haldir/haldir-peer.key
for f in /etc/haldir/*-mldsa65.pk; do
  [ -f "$f" ] || continue
  base=$(basename "$f")
  mv "$f" "/var/lib/haldir/peer-${base}"
  chown root:haldir "/var/lib/haldir/peer-${base}" && chmod 0640 "/var/lib/haldir/peer-${base}"
done
chown haldir:haldir "/etc/haldir/${NM}.key" /var/lib/haldir/haldir-peer.key
chmod 0600 "/etc/haldir/${NM}.key" /var/lib/haldir/haldir-peer.key
chown root:haldir /etc/haldir/peer-ca.crt "/etc/haldir/${NM}.crt" /etc/haldir/haldir.toml
chmod 0640 /etc/haldir/peer-ca.crt "/etc/haldir/${NM}.crt" /etc/haldir/haldir.toml
nft delete table inet haldir_peer_stealth >/dev/null 2>&1 || true
nft -f "/etc/haldir/${NM}.nft" && rm -f "/etc/haldir/${NM}.nft"
cat >/etc/systemd/system/haldir.service.d/30-peer.conf <<DROPIN
[Service]
Environment="HALDIR_PEER_SECRET_FILE=/var/lib/haldir/haldir-peer.key"
DROPIN
systemctl daemon-reload && systemctl restart haldir
for _ in $(seq 1 30); do curl -fsS --max-time 1 http://127.0.0.1:9090/healthz >/dev/null 2>&1 && break; sleep 0.3; done
VM_WIRE
}

wpids=()
for i in 0 1 2 3 4 5; do wire_vm "$i" & wpids+=($!); done
for p in "${wpids[@]}"; do wait "$p"; done

python3 /tmp/haldir-polyglot-run/e2e_suite/polyglot_soak.py --out-dir /tmp/haldir-polyglot-run/out --soak-secs "$SOAK_SECS"
if [ "$MONSTER_SECS" -gt 0 ]; then
  python3 /tmp/haldir-polyglot-run/e2e_suite/monster_soak.py --pki-dir "$PKI" --out-dir /tmp/haldir-polyglot-run/out --soak-secs "$MONSTER_SECS"
fi
PROX_RUN
POLY_RC=$?
set -e

ssh -o BatchMode=yes -o ConnectTimeout=10 "$PROXMOX_HOST" \
  "tar -C /tmp/haldir-polyglot-run/out -czf - . 2>/dev/null || true" | tar -xzf - -C "$OUT_DIR" 2>/dev/null || true
[ -f "${OUT_DIR}/polyglot-report.md" ] && { echo ""; cat "${OUT_DIR}/polyglot-report.md"; }
[ -f "${OUT_DIR}/monster-report.md" ] && { echo ""; cat "${OUT_DIR}/monster-report.md"; }
echo "[haldir-polyglot] Done (rc=${POLY_RC}). Artifacts: ${OUT_DIR}"
exit "$POLY_RC"
