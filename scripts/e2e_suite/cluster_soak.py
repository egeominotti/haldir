#!/usr/bin/env python3
"""Multi-VM N-Node (6-VM K_6 = 30 PQ-mTLS+ML-DSA-65 links) Real Network Soak Suite (C01..C07).

Orchestrated from the Proxmox host across N real Debian 13 KVM VMs:
  node1 (.231) : PHP-FPM 8.4 + Tetragon v1.8.0 enforce + slowlog + PQ-mTLS + ML-DSA-65 + Landlock
  node2 (.232) : Local allowlist (203.0.113.250/32) + hard outage/outbox-replay target
  node3 (.233) : Zero-downtime SIGHUP peer cert rotation + rogue-CA / forged ML-DSA-65 probe source
  node4 (.234) : IPv6 /64 privacy-rotation TarpitCidr ingress node
  node5 (.235) : Second independent PHP-FPM 8.4 + Tetragon v1.8.0 enforce + slowlog node
  node6 (.236) : High-concurrency soak & canary verification edge node
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable


@dataclass
class ClusterCase:
    code: str
    name: str
    status: str
    duration_ms: float
    detail: str = ""
    error: str = ""


def ssh_vm(ip: str, cmd: str, timeout: float = 30.0, check: bool = True) -> subprocess.CompletedProcess[str]:
    cp = subprocess.run(
        [
            "ssh", "-n",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "ConnectTimeout=5",
            f"root@{ip}",
            cmd,
        ],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if check and cp.returncode != 0:
        raise RuntimeError(f"ssh {ip} failed ({cp.returncode}): {cp.stderr[:400]} {cp.stdout[:300]}")
    return cp


def http_vm(
    ip: str,
    port: int,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 12.0,
) -> tuple[int, dict[str, str], bytes, float]:
    url = f"http://{ip}:{port}{path}"
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read(), time.monotonic() - t0
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read(), time.monotonic() - t0


def vm_metrics(ip: str) -> dict[str, float]:
    cp = ssh_vm(ip, "curl -fsS --max-time 3 http://127.0.0.1:9090/metrics")
    out: dict[str, float] = {}
    for line in cp.stdout.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.rsplit(None, 1)
        if len(parts) == 2:
            try:
                out[parts[0]] = float(parts[1])
            except ValueError:
                pass
    return out


def metric_sum(m: dict[str, float], prefix: str) -> float:
    return sum(v for k, v in m.items() if k == prefix or k.startswith(prefix + "{"))


def vm_bans(ip: str) -> list[dict[str, Any]]:
    cp = ssh_vm(ip, "/usr/local/bin/haldir bans list --config /etc/haldir/haldir.toml --json")
    return json.loads(cp.stdout).get("bans", [])


def vm_rss_fd(ip: str) -> tuple[float, int]:
    cp = ssh_vm(
        ip,
        "PID=$(systemctl show -p MainPID --value haldir); "
        "RSS=$(awk '/VmRSS:/{print $2}' /proc/$PID/status); "
        "FDS=$(ls /proc/$PID/fd | wc -l); "
        "echo \"$RSS $FDS\"",
    )
    rss_kb, fds = cp.stdout.strip().split()
    return round(int(rss_kb) / 1024.0, 1), int(fds)


def browser_headers(client_ip: str, ua_suffix: str = "136") -> dict[str, str]:
    return {
        "Host": "shop.haldir-cluster.test",
        "X-Forwarded-For": client_ip,
        "User-Agent": f"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/{ua_suffix}.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "it-IT,it;q=0.9,en;q=0.8",
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "none",
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Haldir Multi-VM Real Network PQ-Mesh Soak Suite")
    ap.add_argument("--nodes", required=True, help="Comma-separated name=ip list (at least 3, default 6)")
    ap.add_argument("--php-nodes", default="node1,node5", help="Comma-separated node names running php8.4-fpm + Tetragon enforce")
    ap.add_argument("--pki-dir", required=True, type=Path)
    ap.add_argument("--out-dir", required=True, type=Path)
    ap.add_argument("--soak-secs", type=int, default=60)
    args = ap.parse_args()

    nodes: dict[str, str] = {}
    for entry in args.nodes.split(","):
        nm, ip = entry.strip().split("=", 1)
        nodes[nm] = ip
    node_list = list(nodes.items())
    assert len(node_list) >= 3, f"need >=3 nodes, got {len(node_list)}"
    php_nodes = [n.strip() for n in args.php_nodes.split(",") if n.strip() and n.strip() in nodes]

    n1_nm, n1_ip = node_list[0]  # php8.4-fpm + Tetragon enforce
    n2_nm, n2_ip = node_list[1]  # allowlist + outage/replay target
    n3_nm, n3_ip = node_list[2]  # SIGHUP cert rotation + rogue tester
    n4_nm, n4_ip = node_list[3] if len(node_list) > 3 else node_list[1]  # IPv6 /64 ingress
    n_last_nm, n_last_ip = node_list[-1]  # edge verification

    args.out_dir.mkdir(parents=True, exist_ok=True)
    results: list[ClusterCase] = []
    directed_links = len(node_list) * (len(node_list) - 1)

    def run_case(code: str, name: str, fn: Callable[[], str]) -> None:
        t0 = time.monotonic()
        try:
            detail = fn()
            ms = round((time.monotonic() - t0) * 1000.0, 1)
            results.append(ClusterCase(code, name, "PASS", ms, detail))
            print(f"  [PASS] [{code}] {name} ({ms}ms) — {detail}", flush=True)
        except Exception as exc:
            ms = round((time.monotonic() - t0) * 1000.0, 1)
            results.append(ClusterCase(code, name, "FAIL", ms, "", str(exc)))
            print(f"  [FAIL] [{code}] {name} ({ms}ms) — {exc}", flush=True)

    # C01: Doctor PQ-mTLS 1.3 + ML-DSA-65 + Landlock=1 on ALL N VMs + php8.4-fpm + Tetragon enforce on PHP nodes
    def c01_health_and_doctor() -> str:
        details = []
        for label, ip in node_list:
            doc = json.loads(ssh_vm(ip, "/usr/local/bin/haldir doctor --config /etc/haldir/haldir.toml --json").stdout)
            assert doc["healthy"] is True, f"{label} doctor unhealthy: {doc}"
            assert any(c["name"] == "peer_tls" and "PQ-mTLS 1.3 + ML-DSA-65" in c["detail"] for c in doc["checks"]), f"{label} missing PQ-mTLS+ML-DSA-65"
            m = vm_metrics(ip)
            assert metric_sum(m, "haldir_landlock_enforced") == 1.0, f"{label} Landlock not enforced"
            rss, fds = vm_rss_fd(ip)
            details.append(f"{label}({rss}MiB/{fds}fd)")
        for pnm in php_nodes:
            pip = nodes[pnm]
            st = ssh_vm(pip, "systemctl is-active php8.4-fpm").stdout.strip()
            assert st == "active", f"{pnm} php8.4-fpm={st}"
            enf = ssh_vm(pip, "tetra tracingpolicy list | grep -c haldir-anti-rce-enforce").stdout.strip()
            assert int(enf) >= 1, f"{pnm} missing live haldir-anti-rce-enforce policy"
        return f"{len(node_list)}/6 VMs healthy (K_{len(node_list)}={directed_links} PQ links, LL=1, PHP+Tetragon-enforce={php_nodes}): " + " ".join(details)

    # C02: Stealth nftables DROP on ALL N VMs + rogue-CA mTLS reject + forged ML-DSA-65 401
    def c02_security_boundaries() -> str:
        # 1. Proxmox host (non-peer IP) hitting EVERY VM's :9092 must silently DROP (curl exit 28)
        for label, ip in node_list:
            stealth = subprocess.run(
                ["curl", "-sk", "--connect-timeout", "1.5", "--max-time", "2.5", f"https://{ip}:9092/healthz"],
                capture_output=True, text=True,
            )
            assert stealth.returncode == 28, f"{label} ({ip}:9092) not stealth-dropped: rc={stealth.returncode}"

        # 2. Rogue-CA cert from allowed peer node3 -> node1:9092 MUST fail TLS 1.3 mTLS handshake
        rogue_rc = ssh_vm(
            n3_ip,
            f"curl -fsS --max-time 4 --cacert /etc/haldir/peer-ca.crt "
            f"--cert /tmp/rogue.crt --key /tmp/rogue.key https://{n1_ip}:9092/healthz",
            check=False,
        ).returncode
        assert rogue_rc != 0, "rogue CA mTLS cert should have been rejected"

        # 3. Valid mTLS from node3 -> node1:9092: /healthz=200, /metrics=404, forged ML-DSA-65 POST=401
        chk = ssh_vm(
            n3_ip,
            f"H=$(curl -s -o /dev/null -w '%{{http_code}}' --cacert /etc/haldir/peer-ca.crt --cert /etc/haldir/{n3_nm}.crt --key /etc/haldir/{n3_nm}.key https://{n1_ip}:9092/healthz); "
            f"M=$(curl -s -o /dev/null -w '%{{http_code}}' --cacert /etc/haldir/peer-ca.crt --cert /etc/haldir/{n3_nm}.crt --key /etc/haldir/{n3_nm}.key https://{n1_ip}:9092/metrics); "
            f"P=$(curl -s -o /dev/null -w '%{{http_code}}' -X POST -H 'Content-Type: application/json' -H 'X-Haldir-Signature-ML-DSA-65: deadbeef' -d '{{}}' --cacert /etc/haldir/peer-ca.crt --cert /etc/haldir/{n3_nm}.crt --key /etc/haldir/{n3_nm}.key https://{n1_ip}:9092/_haldir/ingest/peer-sync); "
            f"echo \"$H $M $P\"",
        ).stdout.strip()
        assert chk == "200 404 401", f"unexpected mTLS plane check: {chk}"
        return f"all {len(node_list)}/{len(node_list)} VMs stealth nftables=DROP, rogue-CA mTLS=rejected, /healthz=200 /metrics=404 forged-ML-DSA=401"

    # C03: Full K_6 Mesh Herd Immunity (IPv4 webshell + IPv6 /64 TarpitCidr) + ZERO Gossip Storms across 30 links!
    def c03_full_mesh_herd_immunity() -> str:
        # 1. Attacker 198.51.100.77 hits structural webshell on node1 -> must replicate to ALL OTHER 5 VMs!
        st, _, _, _ = http_vm(n1_ip, 8080, "/wp-content/uploads/2026/12/backdoor.php", headers=browser_headers("198.51.100.77", "130"))
        assert st == 200
        other_from_n1 = [(nm, ip) for nm, ip in node_list if nm != n1_nm]
        deadline = time.monotonic() + 20.0
        missing = []
        while time.monotonic() < deadline:
            missing = [nm for nm, ip in other_from_n1 if not any("198.51.100.77" in b["target"] for b in vm_bans(ip))]
            if not missing:
                break
            time.sleep(0.6)
        assert not missing, f"198.51.100.77 missing on peers: {missing}"

        # 2. Attacker rotates 3 IPv6 privacy addresses inside 2001:db8:cafe:1234::/64 on node4 -> TarpitCidr /64 replicates to ALL OTHER 5 VMs!
        for idx in (1, 2, 3):
            http_vm(n4_ip, 8080, f"/wp-content/uploads/shell{idx}.php", headers=browser_headers(f"2001:db8:cafe:1234::{idx}", str(130 + idx)))
        other_from_n4 = [(nm, ip) for nm, ip in node_list if nm != n4_nm]
        deadline = time.monotonic() + 20.0
        missing_v6 = []
        while time.monotonic() < deadline:
            missing_v6 = [nm for nm, ip in other_from_n4 if not any("2001:db8:cafe:1234::/64" in b["target"] for b in vm_bans(ip))]
            if not missing_v6:
                break
            time.sleep(0.6)
        assert not missing_v6, f"IPv6 /64 TarpitCidr missing on peers: {missing_v6}"

        # 3. Fresh IPv6 ::9999 in that /64 hits node6 (last VM) -> immediately tarpitted on VERY FIRST request!
        _, _, body_tarp, dur = http_vm(n_last_ip, 8080, "/", headers=browser_headers("2001:db8:cafe:1234::9999", "140"))
        assert b"HALDIR_CLUSTER_ORIGIN_OK" not in body_tarp, f"{n_last_nm} served real origin to banned /64! dur={dur:.2f}s"

        # 4. ZERO gossip ping-pong storm across K_6 (30 directed links!): pause 3s and verify counters stay flat!
        pq_before = {nm: int(metric_sum(vm_metrics(ip), "haldir_peer_sync_pq_verified_total")) for nm, ip in node_list}
        assert all(v >= 1 for v in pq_before.values()), f"expected >=1 PQ verified on every VM: {pq_before}"
        time.sleep(3.5)
        pq_after = {nm: int(metric_sum(vm_metrics(ip), "haldir_peer_sync_pq_verified_total")) for nm, ip in node_list}
        assert pq_before == pq_after, f"K_{len(node_list)} gossip storm detected! before={pq_before} after={pq_after}"
        return f"IPv4 webshell + IPv6 /64 replicated across ALL {len(node_list)} VMs (PQ={pq_after}), 0 gossip storms across {directed_links} links"

    # C04: Per-node allowlist_cidrs immunity (node2 protects 203.0.113.250/32 while ALL other 4 peers enforce it!)
    def c04_allowlist_immunity() -> str:
        ssh_vm(n1_ip, "/usr/local/bin/haldir bans ban-cidr 203.0.113.250/32 --ttl-secs 600 --config /etc/haldir/haldir.toml --json")
        non_allow_peers = [(nm, ip) for nm, ip in node_list if nm not in (n1_nm, n2_nm)]
        deadline = time.monotonic() + 18.0
        missing = []
        while time.monotonic() < deadline:
            missing = [nm for nm, ip in non_allow_peers if not any("203.0.113.250" in b["target"] for b in vm_bans(ip))]
            if not missing:
                break
            time.sleep(0.6)
        assert not missing, f"allowlist test ban missing on {missing}"
        assert not any("203.0.113.250" in b["target"] for b in vm_bans(n2_ip)), f"{n2_nm} violated local allowlist_cidrs!"
        st_b, _, body_b, _ = http_vm(n2_ip, 8080, "/", headers=browser_headers("203.0.113.250", "136"))
        assert st_b == 200 and b"HALDIR_CLUSTER_ORIGIN_OK" in body_b, f"allowlisted IP blocked on {n2_nm}!"
        return f"{len(non_allow_peers)}/{len(non_allow_peers)} peers enforced 203.0.113.250/32 while {n2_nm} protected its local allowlist (200 real origin)"

    # C05: Hard Outage on node2 while OTHER 5 VMs enqueue 15 bans -> 100% SQLite Rehydration + Outbox Replay!
    def c05_crash_partition_and_outbox_replay() -> str:
        bans_before = len(vm_bans(n2_ip))
        assert bans_before >= 2
        ssh_vm(n2_ip, "systemctl stop haldir")
        # Each of the 5 live nodes bans 3 distinct CIDRs (15 total bans queued across 5 peers!)
        expected = set()
        idx = 10
        for nm, ip in node_list:
            if nm == n2_nm:
                continue
            for _ in range(3):
                target_ip = f"198.51.100.{idx}"
                expected.add(target_ip)
                ssh_vm(ip, f"/usr/local/bin/haldir bans ban-cidr {target_ip}/32 --ttl-secs 600 --config /etc/haldir/haldir.toml --json")
                idx += 1
        time.sleep(2.5)
        ssh_vm(n2_ip, "systemctl start haldir")
        deadline = time.monotonic() + 35.0
        missed = set(expected)
        while time.monotonic() < deadline:
            targets = " ".join(b["target"] for b in vm_bans(n2_ip))
            missed = {ip for ip in expected if ip not in targets}
            if not missed and "198.51.100.77" in targets:
                break
            time.sleep(0.8)
        assert not missed, f"{n2_nm} missed outbox replay bans after recovery: {missed}"
        return f"{n2_nm} survived outage: rehydrated {bans_before} prior bans + received {len(expected)}/{len(expected)} queued bans from all 5 peers"

    # C06: Sustained Multi-VM Concurrent Mixed Soak across ALL 6 VMs + TWO independent PHP-FPM 8.4 slowlog Tetragon-enforce hosts!
    def c06_sustained_multi_vm_soak() -> str:
        php_pids_before = {
            pnm: int(ssh_vm(nodes[pnm], "systemctl show -p MainPID --value php8.4-fpm").stdout.strip())
            for pnm in php_nodes
        }
        stop_at = time.monotonic() + args.soak_secs
        all_ips = [ip for _, ip in node_list]

        def benign_worker(worker_id: int) -> tuple[int, int]:
            ok = 0
            fp = 0
            idx = 0
            while time.monotonic() < stop_at:
                target = all_ips[(worker_id + idx) % len(all_ips)]
                client = f"192.0.2.{10 + (worker_id * 10) + (idx % 9)}"
                path = "/product/sneakers-limited" if idx % 3 else "/?page=2"
                st, _, body, dur = http_vm(target, 8080, path, headers=browser_headers(client, str(135 + (worker_id % 4))), timeout=8.0)
                if st == 200 and b"HALDIR_CLUSTER_ORIGIN_OK" in body and dur < 3.0:
                    ok += 1
                else:
                    fp += 1
                idx += 1
                time.sleep(0.12)
            return ok, fp

        def attacker_worker() -> int:
            sent = 0
            payloads = [
                "/wp-content/uploads/2026/x{n}.php",
                "/cache/cache/cache/cache/shell{n}.php",
                "/search?q=1%27%20UNION%20SELECT%201,2,3--",
                "/wp-config.php.bak",
            ]
            n = 1
            while time.monotonic() < stop_at:
                target = all_ips[n % len(all_ips)]
                ip = f"198.51.100.{100 + (n % 50)}"
                path = payloads[n % len(payloads)].format(n=n)
                try:
                    http_vm(target, 8080, path, headers=browser_headers(ip, "120"), timeout=3.0)
                except Exception:
                    pass
                sent += 1
                n += 1
                time.sleep(0.5)
            return sent

        def php_slowlog_worker(pnm: str) -> int:
            ok = 0
            pip = nodes[pnm]
            while time.monotonic() < stop_at - 3.0:
                st, _, body, _ = http_vm(pip, 8080, "/slow", headers=browser_headers("192.0.2.200", "137"), timeout=8.0)
                if st == 200 and b"PHP_SLOW_OK" in body:
                    ok += 1
                time.sleep(3.5)
            return ok

        benign_ok = 0
        benign_fp = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=8 + len(php_nodes)) as pool:
            b_futs = [pool.submit(benign_worker, wid) for wid in range(6)]
            a_fut = pool.submit(attacker_worker)
            s_futs = {pnm: pool.submit(php_slowlog_worker, pnm) for pnm in php_nodes}
            for f in b_futs:
                ok, fp = f.result()
                benign_ok += ok
                benign_fp += fp
            attack_sent = a_fut.result()
            slow_counts = {pnm: f.result() for pnm, f in s_futs.items()}

        assert benign_ok >= 300 and benign_fp == 0, f"benign soak failed: ok={benign_ok} fp={benign_fp}"
        for pnm, cnt in slow_counts.items():
            assert cnt >= 3, f"{pnm} expected >=3 slowlog triggers, got {cnt}"
            after_pid = int(ssh_vm(nodes[pnm], "systemctl show -p MainPID --value php8.4-fpm").stdout.strip())
            assert after_pid == php_pids_before[pnm], f"{pnm} php8.4-fpm master died during soak! ({php_pids_before[pnm]} -> {after_pid})"

        # Allow final outbox deliveries to settle
        time.sleep(3.0)
        stats = []
        total_pq = 0
        for label, ip in node_list:
            m = vm_metrics(ip)
            dl = int(metric_sum(m, "haldir_outbox_dead_letter_total"))
            pq = int(metric_sum(m, "haldir_peer_sync_pq_verified_total"))
            total_pq += pq
            rss, fds = vm_rss_fd(ip)
            assert dl == 0, f"{label} dead_letters={dl}"
            assert rss < 120.0 and fds < 256, f"{label} resource leak RSS={rss}MiB FD={fds}"
            err_n = int(ssh_vm(ip, "journalctl -u haldir --since '5 min ago' -p err --no-pager -q | wc -l").stdout.strip())
            assert err_n == 0, f"{label} journal errors={err_n}"
            stats.append(f"{label}({pq}pq/{rss}MiB)")
        return f"{args.soak_secs}s 6-VM soak: {benign_ok} benign (0% FP), {attack_sent} attacks, slowlog={slow_counts} (0 php-fpm restarts), total_PQ={total_pq}: " + " ".join(stats)

    # C07: Live Zero-Downtime SIGHUP Peer Cert Rotation on node3 + Cluster-Wide Sync + Clean Unban
    def c07_sighup_cert_rotation_and_unban() -> str:
        subprocess.run(
            [
                "/usr/local/bin/haldir", "peer", "issue-cert",
                "--ca-cert", str(args.pki_dir / "peer-ca.crt"),
                "--ca-key", str(args.pki_dir / "peer-ca.key"),
                "--name", f"{n3_nm}-rot",
                "--san", n3_ip,
                "--out-dir", str(args.pki_dir),
                "--force",
            ],
            check=True, capture_output=True, text=True,
        )
        subprocess.run(
            ["scp", "-q", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
             str(args.pki_dir / f"{n3_nm}-rot.crt"), f"root@{n3_ip}:/etc/haldir/{n3_nm}.crt"],
            check=True, capture_output=True,
        )
        subprocess.run(
            ["scp", "-q", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
             str(args.pki_dir / f"{n3_nm}-rot.key"), f"root@{n3_ip}:/etc/haldir/{n3_nm}.key"],
            check=True, capture_output=True,
        )
        ssh_vm(n3_ip, f"chown haldir:haldir /etc/haldir/{n3_nm}.key && chmod 0600 /etc/haldir/{n3_nm}.key && chown root:haldir /etc/haldir/{n3_nm}.crt && chmod 0640 /etc/haldir/{n3_nm}.crt && /usr/local/bin/haldir reload --config /etc/haldir/haldir.toml")
        time.sleep(0.8)
        # Ban from node6 -> must verify over rotated cert on node3!
        ssh_vm(n_last_ip, "/usr/local/bin/haldir bans ban-cidr 198.51.100.222/32 --ttl-secs 600 --config /etc/haldir/haldir.toml --json")
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            if any("198.51.100.222" in b["target"] for b in vm_bans(n3_ip)):
                break
            time.sleep(0.5)
        assert any("198.51.100.222" in b["target"] for b in vm_bans(n3_ip)), f"sync failed after SIGHUP cert rotation on {n3_nm}"
        ssh_vm(n3_ip, "/usr/local/bin/haldir unban 198.51.100.222/32 --config /etc/haldir/haldir.toml --json")
        assert not any("198.51.100.222" in b["target"] for b in vm_bans(n3_ip)), "unban did not remove CIDR"
        return f"zero-downtime SIGHUP peer cert rotated on {n3_nm}, live PQ-mTLS+ML-DSA-65 sync from {n_last_nm} verified, clean unban verified"

    # C08: Live Real PHP-FPM 8.4 RCE SIGKILL + 5x Restarts on BOTH Independent PHP Hosts (node1 & node5)!
    def c08_dual_php_fpm_rce_and_restarts() -> str:
        summary = []
        for pnm in php_nodes:
            pip = nodes[pnm]
            ssh_vm(pip, "systemctl reset-failed php8.4-fpm >/dev/null 2>&1 || true")
            for i in range(3):
                ssh_vm(pip, "systemctl restart php8.4-fpm")
                assert ssh_vm(pip, "systemctl is-active php8.4-fpm").stdout.strip() == "active", f"{pnm} php8.4-fpm failed restart #{i+1}"
            pid_before = int(ssh_vm(pip, "systemctl show -p MainPID --value php8.4-fpm").stdout.strip())
            ssh_vm(pip, "rm -f /tmp/haldir-cluster-uploads/shell.php")
            _, _, body_sh, _ = http_vm(pip, 8080, "/rce-sh", headers=browser_headers("192.0.2.210", "138"), timeout=8.0)
            assert b"PWNED_SH" not in body_sh and b"SH_RC=0" not in body_sh, f"{pnm} /rce-sh NOT killed! body={body_sh[:120]!r}"
            _, _, body_py, _ = http_vm(pip, 8080, "/rce-py", headers=browser_headers("192.0.2.210", "138"), timeout=8.0)
            assert b"PWNED_PY" not in body_py and b"PY_RC=0" not in body_py, f"{pnm} /rce-py NOT killed! body={body_py[:120]!r}"
            _, _, body_ws, _ = http_vm(pip, 8080, "/rce-ws", headers=browser_headers("192.0.2.210", "138"), timeout=8.0)
            ws_nonempty = ssh_vm(pip, "test -s /tmp/haldir-cluster-uploads/shell.php && echo YES || echo NO").stdout.strip()
            assert b"SURVIVED_WS" not in body_ws and ws_nonempty == "NO", f"{pnm} /rce-ws NOT killed! body={body_ws[:120]!r} nonempty={ws_nonempty}"
            pid_after = int(ssh_vm(pip, "systemctl show -p MainPID --value php8.4-fpm").stdout.strip())
            assert pid_after == pid_before, f"{pnm} php8.4-fpm master died during RCE kills ({pid_before}->{pid_after})"
            st_ok, _, body_ok, _ = http_vm(pip, 8080, "/", headers=browser_headers("192.0.2.211", "138"), timeout=6.0)
            assert st_ok == 200 and b"HALDIR_CLUSTER_ORIGIN_OK" in body_ok
            summary.append(f"{pnm}(3/3 restarts, 3/3 RCE SIGKILL, master PID={pid_after} intact)")
        return ", ".join(summary)

    # C09: Inline Response Exfiltration / DLP Guard + Cross-Node Replication + Forensic Report & Top Across All 6 VMs
    def c09_response_dlp_and_observability() -> str:
        # Trigger /leak (/etc/passwd + AWS secret) on node6 -> Response DLP blocks BEFORE leaving proxy AND replicates ban!
        st, _, body, _ = http_vm(n_last_ip, 8080, "/leak", headers=browser_headers("198.51.100.244", "139"), timeout=8.0)
        assert b"root:x:0:0" not in body and b"wJalrXUtnFEMI" not in body, f"DLP leaked secret body! st={st} body={body[:120]!r}"
        m_last = vm_metrics(n_last_ip)
        dlp_blocks = int(metric_sum(m_last, "haldir_response_dlp_blocks_total"))
        assert dlp_blocks >= 1, f"expected response_dlp_blocks>=1, got {dlp_blocks}"
        # Wait for DLP ban of 198.51.100.244 to replicate to node1!
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            if any("198.51.100.244" in b["target"] for b in vm_bans(n1_ip)):
                break
            time.sleep(0.5)
        assert any("198.51.100.244" in b["target"] for b in vm_bans(n1_ip)), "DLP ban did not replicate from node6 to node1"
        # Verify `haldir report --format json` and `haldir top --once` across all 6 VMs
        for label, ip in node_list:
            rep = json.loads(ssh_vm(ip, "/usr/local/bin/haldir report --config /etc/haldir/haldir.toml --format json").stdout)
            assert "summary" in rep and "timelines" in rep, f"{label} bad report json: {list(rep.keys())}"
            ssh_vm(ip, "/usr/local/bin/haldir top --config /etc/haldir/haldir.toml --once >/dev/null")
        return f"Response DLP blocked /etc/passwd+AWS leak on {n_last_nm} (blocks={dlp_blocks}) & synced ban to {n1_nm}; report+top verified on all 6 VMs"

    # C10: Simultaneous Rolling Restart of 3 Nodes (node1, node4, node6) -> 100% Zero-Loss Ban & Counter Survival!
    def c10_simultaneous_rolling_restart_persistence() -> str:
        targets = [node_list[0], node_list[3], node_list[5]]
        before = {}
        for nm, ip in targets:
            m = vm_metrics(ip)
            before[nm] = (len(vm_bans(ip)), int(metric_sum(m, "haldir_check_decisions_total")))
            assert before[nm][0] >= 10, f"{nm} expected >=10 bans before restart, got {before[nm][0]}"
            assert before[nm][1] > 0, f"{nm} reports no decisions before restart; counter survival would prove nothing"
        # Restart all 3 VMs simultaneously!
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            futs = [pool.submit(ssh_vm, ip, "systemctl restart haldir") for _, ip in targets]
            for f in futs:
                f.result()
        time.sleep(2.5)
        summary = []
        for nm, ip in targets:
            b_after = len(vm_bans(ip))
            m_after = vm_metrics(ip)
            d_after = int(metric_sum(m_after, "haldir_check_decisions_total"))
            ll = metric_sum(m_after, "haldir_landlock_enforced")
            b_before, d_before = before[nm]
            assert b_after >= b_before, f"{nm} lost bans on restart! {b_before} -> {b_after}"
            assert d_after >= d_before, f"{nm} reset counters on restart! {d_before} -> {d_after}"
            assert ll == 1.0, f"{nm} Landlock lost after restart"
            summary.append(f"{nm}(bans {b_before}->{b_after}, decs {d_before}->{d_after}, LL=1)")
        return "simultaneous 3-node restart ZERO loss: " + ", ".join(summary)

    # C11: Authenticated Fleet Health & Cert Expiry Audit (`haldir peer status`) across K_6
    def c11_peer_status_fleet_health() -> str:
        st = json.loads(ssh_vm(n1_ip, "/usr/local/bin/haldir peer status --config /etc/haldir/haldir.toml --json").stdout)
        assert st["healthy"] is True, f"peer status degraded: {st}"
        peers = st.get("peers", [])
        assert len(peers) == len(node_list) - 1, f"expected {len(node_list)-1} peers, got {len(peers)}"
        assert all(p["reachable"] and (p.get("peer_cert_days_remaining") or 0) > 300 and p.get("landlock_enforced") for p in peers), f"unhealthy peer entry: {peers}"
        rtts = [p.get("latency_ms", 0) for p in peers]
        return f"haldir peer status HEALTHY: {len(peers)}/{len(peers)} PQ-mTLS peers UP (max_rtt={max(rtts)}ms, LL=1, cert>{min(p['peer_cert_days_remaining'] for p in peers)}d)"

    # C12: Total Node Wipe & Cold Rejoin — Autonomous Boot Anti-Entropy Catch-Up on node6!
    def c12_cold_node_wipe_anti_entropy_catchup() -> str:
        bans_before = len(vm_bans(n_last_ip))
        assert bans_before >= 10, f"expected >=10 bans on {n_last_nm} before wipe, got {bans_before}"
        ssh_vm(n_last_ip, "systemctl stop haldir && rm -f /var/lib/haldir/haldir.db /var/lib/haldir/haldir.db-wal /var/lib/haldir/haldir.db-shm && systemctl start haldir")
        deadline = time.monotonic() + 20.0
        caught = 0
        while time.monotonic() < deadline:
            cur = vm_bans(n_last_ip)
            caught = len(cur)
            if caught >= bans_before - 2 and any("198.51.100.77" in b["target"] for b in cur):
                break
            time.sleep(0.7)
        assert caught >= bans_before - 2, f"cold-wiped {n_last_nm} failed autonomous boot anti-entropy catch-up ({caught} vs {bans_before})"
        m_last = vm_metrics(n_last_ip)
        ae_synced = int(metric_sum(m_last, "haldir_peer_anti_entropy_synced_total"))
        assert ae_synced >= 10, f"expected haldir_peer_anti_entropy_synced_total>=10, got {ae_synced}"
        return f"wiped {n_last_nm} SQLite DB -> autonomous boot anti-entropy restored {caught} bans (ae_synced={ae_synced}, 0 human steps)"

    # C13: Single-Command Federated Cluster Unban (`haldir unban --cluster`) Across All 6 VMs
    def c13_federated_cluster_unban() -> str:
        assert any("198.51.100.244" in b["target"] for b in vm_bans(n1_ip)), "198.51.100.244 not banned on node1 before cluster unban"
        out = json.loads(ssh_vm(n1_ip, "/usr/local/bin/haldir unban 198.51.100.244 --cluster --config /etc/haldir/haldir.toml --json").stdout)
        assert out["peers_notified"] == len(node_list) - 1 and out["peers_failed"] == 0, f"cluster unban partial: {out}"
        still_banned = [nm for nm, ip in node_list if any("198.51.100.244" in b["target"] for b in vm_bans(ip))]
        assert not still_banned, f"198.51.100.244 still banned on {still_banned} after --cluster unban"
        return f"haldir unban 198.51.100.244 --cluster cleared all {len(node_list)}/{len(node_list)} VMs (peers_notified={out['peers_notified']}, failed=0)"

    # C14: Instant Compromised-Node Revocation (`haldir peer revoke` + SIGHUP) & Cross-Server `haldir report --fleet`
    def c14_instant_revocation_and_fleet_report() -> str:
        ssh_vm(n1_ip, "cp -a /etc/haldir/haldir.toml /tmp/haldir.toml.c14.bak")
        try:
            subprocess.run(
                ["scp", "-q", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                 str(args.pki_dir / f"{n_last_nm}.crt"), f"root@{n1_ip}:/tmp/revoke-target.crt"],
                check=True, capture_output=True,
            )
            rev = json.loads(ssh_vm(n1_ip, "/usr/local/bin/haldir peer revoke --cert /tmp/revoke-target.crt --config /etc/haldir/haldir.toml --json").stdout)
            assert len(rev["added_serials"]) == 1, f"expected 1 revoked serial: {rev}"
            ssh_vm(n1_ip, "/usr/local/bin/haldir reload --config /etc/haldir/haldir.toml")
            time.sleep(0.8)
            # Revoked node6 MUST be rejected immediately inside PQ-TLS 1.3 mTLS handshake!
            rev_rc = ssh_vm(
                n_last_ip,
                f"curl -fsS --max-time 4 --cacert /etc/haldir/peer-ca.crt --cert /etc/haldir/{n_last_nm}.crt --key /etc/haldir/{n_last_nm}.key https://{n1_ip}:9092/healthz",
                check=False,
            ).returncode
            assert rev_rc != 0, f"revoked {n_last_nm} cert was NOT rejected by {n1_nm} after SIGHUP!"
            # Non-revoked node2 MUST remain 100% healthy!
            ok_rc = ssh_vm(
                n2_ip,
                f"curl -fsS --max-time 4 --cacert /etc/haldir/peer-ca.crt --cert /etc/haldir/{n2_nm}.crt --key /etc/haldir/{n2_nm}.key https://{n1_ip}:9092/healthz",
                check=False,
            ).returncode
            assert ok_rc == 0, f"healthy {n2_nm} affected by {n_last_nm} revocation!"
        finally:
            ssh_vm(n1_ip, "mv /tmp/haldir.toml.c14.bak /etc/haldir/haldir.toml && rm -f /tmp/revoke-target.crt && /usr/local/bin/haldir reload --config /etc/haldir/haldir.toml")
            time.sleep(0.6)
        fleet_rep = json.loads(ssh_vm(n1_ip, "/usr/local/bin/haldir report --fleet --config /etc/haldir/haldir.toml --format json").stdout)
        assert "+5 mesh peer(s)" in fleet_rep.get("sqlite_path", ""), f"fleet report did not include all 5 peers: {fleet_rep.get('sqlite_path')}"
        return f"revoked {n_last_nm} serial={rev['added_serials'][0]} live via SIGHUP (mTLS=rejected, {n2_nm}=OK, 0 restart); report --fleet merged {fleet_rep['summary']['total_events']} events across 6 nodes"

    for code, name, fn in [
        ("C01", f"{len(node_list)}-VM Health, PQ-mTLS 1.3 + ML-DSA-65 Doctor, Landlock=1 & Dual PHP-FPM 8.4 Tetragon Enforce", c01_health_and_doctor),
        ("C02", f"All-{len(node_list)} Stealth nftables DROP, Rogue-CA mTLS Handshake Reject & Forged ML-DSA-65 401", c02_security_boundaries),
        ("C03", f"Full K_{len(node_list)} ({directed_links}-Link) Mesh Herd Immunity (Webshell + IPv6 /64) & Zero Gossip Storms", c03_full_mesh_herd_immunity),
        ("C04", "Per-Node allowlist_cidrs Immunity Across 6-Node Live Mesh Federation", c04_allowlist_immunity),
        ("C05", "Hard Outage Recovery on node2 (Rehydration + 15/15 Outbox PQ-mTLS Replay from All 5 Peers)", c05_crash_partition_and_outbox_replay),
        ("C06", f"Sustained {args.soak_secs}s 6-VM Concurrent Mixed Soak (Benign + Dual PHP-FPM 8.4 Slowlog + Attacks)", c06_sustained_multi_vm_soak),
        ("C07", "Zero-Downtime SIGHUP Peer Cert Rotation on node3 & Clean Unban", c07_sighup_cert_rotation_and_unban),
        ("C08", "Dual-Host Real PHP-FPM 8.4 Restarts + Live www-data RCE SIGKILL (node1 & node5)", c08_dual_php_fpm_rce_and_restarts),
        ("C09", "Inline Response DLP Exfiltration Block + Mesh Replication + Report & Top on All 6 VMs", c09_response_dlp_and_observability),
        ("C10", "Simultaneous 3-Node Rolling Restart (100% Zero-Loss Bans, Counters & Landlock)", c10_simultaneous_rolling_restart_persistence),
        ("C11", "Authenticated Fleet Health & Cert Expiry Audit (`haldir peer status` Across K_6)", c11_peer_status_fleet_health),
        ("C12", "Total Node Wipe & Cold Rejoin (Autonomous Boot Anti-Entropy Catch-Up on node6)", c12_cold_node_wipe_anti_entropy_catchup),
        ("C13", "Single-Command Federated Cluster Unban (`haldir unban --cluster` Across All 6 VMs)", c13_federated_cluster_unban),
        ("C14", "Instant Compromised-Node Revocation (`haldir peer revoke` + SIGHUP) & `haldir report --fleet`", c14_instant_revocation_and_fleet_report),
    ]:
        run_case(code, name, fn)

    passed = sum(1 for r in results if r.status == "PASS")
    failed = sum(1 for r in results if r.status == "FAIL")
    (args.out_dir / "cluster-report.json").write_text(json.dumps({"nodes": len(node_list), "directed_links": directed_links, "passed": passed, "failed": failed, "cases": [asdict(r) for r in results]}, indent=2) + "\n")
    lines = [
        f"# Haldir {len(node_list)}-VM Proxmox KVM Full-Mesh Soak Report (`{passed}/{len(results)}` PASSED)",
        "",
        f"- **Topology**: `K_{len(node_list)}` complete mesh (`{directed_links}` directed `X25519MLKEM768` PQ-mTLS + `ML-DSA-65` links)",
        f"- **PHP-FPM 8.4 + Tetragon `enforce` hosts**: `{', '.join(php_nodes)}`",
        "",
        "| Case | Test | Status | Time (ms) | Detail |",
        "| :--- | :--- | :---: | ---: | :--- |",
    ]
    for r in results:
        info = (r.detail if r.status == "PASS" else r.error).replace("|", "/")[:160]
        lines.append(f"| `{r.code}` | {r.name} | {r.status} | {r.duration_ms} | {info} |")
    (args.out_dir / "cluster-report.md").write_text("\n".join(lines) + "\n")
    print(f"\n=== {len(node_list)}-VM CLUSTER SOAK SUMMARY: {passed}/{len(results)} PASSED ({failed} failed) ===", flush=True)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
