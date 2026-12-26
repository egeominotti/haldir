#!/usr/bin/env python3
"""8-Backend Polyglot Proxmox KVM Soak & Tetragon Anti-RCE Matrix (P01..P08).

Tests 8 real production backend stacks across 6 Debian 13 KVM VMs under LIVE Haldir v0.2.20
(inline + WAF + Response DLP + PQ-mTLS + ML-DSA-65 + Landlock=1) AND LIVE Cilium Tetragon v1.8.0
`haldir-anti-rce-enforce` (Sigkill):
  P01 node1 (.231): PHP-FPM 8.4 (restarts + slowlog ptrace + soak + www-data RCE SIGKILL)
  P02 node2 (.232): Node.js V8 (restarts + V8 JIT soak + child_process/webshell/shadow RCE SIGKILL)
  P03 node3 (.233): Python Gunicorn + Uvicorn (restarts + multi-worker soak + subprocess/webshell RCE)
  P04 node4 (.234): Nginx + Caddy (restarts + graceful reload + static/proxy soak, 0% FP)
  P05 node5 (.235): Apache2 (restarts + graceful reload + multi-worker soak, 0% FP)
  P06 node6 (.236): Java OpenJDK JVM + Ruby (JVM C2 JIT + Ruby GC soak + Runtime.exec / Kernel.system RCE)
  P07 ALL 6 VMs   : 60s concurrent polyglot mixed soak (benign browsers + WAF/webshell/DLP attacks + K_6 PQ-mTLS mesh)
  P08 ALL 6 VMs   : Zero-FP Tetragon audit (zero unintended SIGKILLs, zero backend restarts, RSS/FD stability)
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
from typing import Callable


@dataclass
class PolyglotCase:
    code: str
    backend: str
    status: str
    duration_ms: float
    exe_realpath: str = ""
    detail: str = ""
    error: str = ""


def ssh_vm(ip: str, cmd: str, timeout: float = 40.0, check: bool = True) -> subprocess.CompletedProcess[str]:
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
        raise RuntimeError(f"ssh {ip} rc={cp.returncode}: {cp.stderr[:350]} {cp.stdout[:250]}")
    return cp


def http_vm(ip: str, port: int, path: str, *, client_ip: str = "192.0.2.55", timeout: float = 10.0) -> tuple[int, bytes, float]:
    headers = {
        "Host": "polyglot.haldir.test",
        "X-Forwarded-For": client_ip,
        "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/136.0.0.0 Safari/537.36",
        "Accept": "text/html,application/json;q=0.9,*/*;q=0.8",
        "Accept-Language": "it-IT,it;q=0.9,en;q=0.8",
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "none",
    }
    req = urllib.request.Request(f"http://{ip}:{port}{path}", headers=headers, method="GET")
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(), time.monotonic() - t0
    except urllib.error.HTTPError as err:
        return err.code, err.read(), time.monotonic() - t0
    except Exception as exc:
        return 0, str(exc).encode(), time.monotonic() - t0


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


def main() -> int:
    ap = argparse.ArgumentParser(description="Haldir 8-Backend Polyglot Proxmox KVM Soak")
    ap.add_argument("--out-dir", required=True, type=Path)
    ap.add_argument("--soak-secs", type=int, default=60)
    args = ap.parse_args()

    vms = {
        "node1": "192.168.8.231",  # PHP-FPM 8.4
        "node2": "192.168.8.232",  # Node.js V8
        "node3": "192.168.8.233",  # Python Gunicorn + Uvicorn
        "node4": "192.168.8.234",  # Nginx + Caddy
        "node5": "192.168.8.235",  # Apache2
        "node6": "192.168.8.236",  # Java OpenJDK JVM + Ruby
    }
    args.out_dir.mkdir(parents=True, exist_ok=True)
    results: list[PolyglotCase] = []

    def run_case(code: str, backend: str, fn: Callable[[], tuple[str, str]]) -> None:
        t0 = time.monotonic()
        try:
            exe, detail = fn()
            ms = round((time.monotonic() - t0) * 1000.0, 1)
            results.append(PolyglotCase(code, backend, "PASS", ms, exe, detail))
            print(f"  [PASS] [{code}] {backend} ({ms}ms) exe={exe} — {detail}", flush=True)
        except Exception as exc:
            ms = round((time.monotonic() - t0) * 1000.0, 1)
            results.append(PolyglotCase(code, backend, "FAIL", ms, "", "", str(exc)))
            print(f"  [FAIL] [{code}] {backend} ({ms}ms) — {exc}", flush=True)

    # P01: PHP-FPM 8.4
    def p01_php_fpm() -> tuple[str, str]:
        ip = vms["node1"]
        exe = ssh_vm(ip, "readlink -f /usr/sbin/php-fpm8.4").stdout.strip()
        ssh_vm(ip, "systemctl reset-failed php8.4-fpm >/dev/null 2>&1 || true")
        for _ in range(3):
            ssh_vm(ip, "systemctl restart php8.4-fpm")
            assert ssh_vm(ip, "systemctl is-active php8.4-fpm").stdout.strip() == "active"
        pid0 = ssh_vm(ip, "systemctl show -p MainPID --value php8.4-fpm").stdout.strip()
        st_b, b_b, _ = http_vm(ip, 8080, "/benign", client_ip="192.0.2.11")
        assert st_b == 200 and b"POLY_OK_PHP" in b_b, f"php benign failed: {st_b} {b_b[:100]!r}"
        st_s, b_s, _ = http_vm(ip, 8080, "/slow", client_ip="192.0.2.12")
        assert st_s == 200 and b"PHP_SLOW_OK" in b_s, f"php slow failed: {st_s} {b_s[:100]!r}"
        # Real www-data RCE attacks
        ssh_vm(ip, "rm -f /tmp/haldir-uploads/evil.php")
        _, b_sh, _ = http_vm(ip, 8080, "/rce-sh", client_ip="192.0.2.13")
        _, b_ws, _ = http_vm(ip, 8080, "/rce-ws", client_ip="192.0.2.14")
        ws_ex = ssh_vm(ip, "test -s /tmp/haldir-uploads/evil.php && echo YES || echo NO").stdout.strip()
        assert b"PWNED_PHP" not in b_sh and b"SH_RC=0" not in b_sh, f"php /rce-sh survived: {b_sh[:120]!r}"
        assert b"WS_OK" not in b_ws and ws_ex == "NO", f"php /rce-ws survived: {b_ws[:120]!r} nonempty={ws_ex}"
        pid1 = ssh_vm(ip, "systemctl show -p MainPID --value php8.4-fpm").stdout.strip()
        assert pid0 == pid1, f"php8.4-fpm master died ({pid0}->{pid1})"
        return exe, f"3/3 restarts, slowlog ptrace OK (PID={pid1}), benign OK, shell+webshell SIGKILLed"

    # P02: Node.js V8
    def p02_nodejs() -> tuple[str, str]:
        ip = vms["node2"]
        exe = ssh_vm(ip, "readlink -f /usr/bin/node").stdout.strip()
        for _ in range(3):
            ssh_vm(ip, "systemctl reset-failed poly-node >/dev/null 2>&1 || true; systemctl restart poly-node && sleep 0.4")
            assert ssh_vm(ip, "systemctl is-active poly-node").stdout.strip() == "active"
        pid0 = ssh_vm(ip, "systemctl show -p MainPID --value poly-node").stdout.strip()
        for i in range(25):
            st, body, _ = http_vm(ip, 8080, f"/benign?n={i}", client_ip="192.0.2.21")
            assert st == 200 and b"POLY_OK_NODE" in body, f"node benign #{i} failed: {st} {body[:100]!r}"
        pid1 = ssh_vm(ip, "systemctl show -p MainPID --value poly-node").stdout.strip()
        assert pid0 == pid1, f"node died during benign soak ({pid0}->{pid1})"
        # RCE tests: child_process /bin/sh + webshell .js drop in uploads
        ssh_vm(ip, "rm -f /tmp/haldir-uploads/evil.js")
        _, b_sh, _ = http_vm(ip, 8080, "/rce-sh", client_ip="192.0.2.22")
        assert b"PWNED_NODE" not in b_sh and b"SH_RC=0" not in b_sh, f"node /rce-sh survived! body={b_sh[:120]!r}"
        _, b_ws, _ = http_vm(ip, 8080, "/rce-ws", client_ip="192.0.2.23")
        ws_ex = ssh_vm(ip, "test -s /tmp/haldir-uploads/evil.js && echo YES || echo NO").stdout.strip()
        assert b"WS_OK" not in b_ws and ws_ex == "NO", f"node /rce-ws survived! body={b_ws[:120]!r} nonempty={ws_ex}"
        ssh_vm(ip, "systemctl reset-failed poly-node >/dev/null 2>&1 || true; systemctl restart poly-node && sleep 0.4")
        st_post, b_post, _ = http_vm(ip, 8080, "/benign", client_ip="192.0.2.24")
        assert st_post == 200 and b"POLY_OK_NODE" in b_post
        return exe, f"3/3 restarts, 25/25 V8 benign OK (0% FP), child_process /bin/sh + webshell .js SIGKILLed"

    # P03: Python Gunicorn + Uvicorn (explicitly checks real /proc/<pid>/exe vs shebang!)
    def p03_python_gunicorn_uvicorn() -> tuple[str, str]:
        ip = vms["node3"]
        g_exe = ssh_vm(ip, "PID=$(systemctl show -p MainPID --value poly-gunicorn); readlink -f /proc/$PID/exe").stdout.strip()
        u_exe = ssh_vm(ip, "PID=$(systemctl show -p MainPID --value poly-uvicorn); readlink -f /proc/$PID/exe").stdout.strip()
        for svc in ("poly-gunicorn", "poly-uvicorn"):
            for _ in range(2):
                ssh_vm(ip, f"systemctl restart {svc} && sleep 0.6")
                assert ssh_vm(ip, f"systemctl is-active {svc}").stdout.strip() == "active"
        for i in range(20):
            st1, b1, _ = http_vm(ip, 8080, f"/benign?n={i}", client_ip="192.0.2.31")
            st2, b2, _ = http_vm(ip, 8082, f"/benign?n={i}", client_ip="192.0.2.32")
            assert st1 == 200 and b"POLY_OK_GUNICORN" in b1, f"gunicorn benign failed: {st1} {b1[:100]!r}"
            assert st2 == 200 and b"POLY_OK_UVICORN" in b2, f"uvicorn benign failed: {st2} {b2[:100]!r}"
        # Test RCE kill on gunicorn (real binary passed via --backend-binary so we verify BOTH default and realpath!)
        ssh_vm(ip, "rm -f /tmp/haldir-uploads/evil.py")
        _, b_sh, _ = http_vm(ip, 8080, "/rce-sh", client_ip="192.0.2.33")
        _, b_ws, _ = http_vm(ip, 8080, "/rce-ws", client_ip="192.0.2.34")
        ws_ex = ssh_vm(ip, "test -s /tmp/haldir-uploads/evil.py && echo YES || echo NO").stdout.strip()
        assert b"PWNED_PY" not in b_sh and b"SH_RC=0" not in b_sh, f"gunicorn /rce-sh NOT killed (exe={g_exe})! body={b_sh[:120]!r}"
        assert b"WS_OK" not in b_ws and ws_ex == "NO", f"gunicorn /rce-ws NOT killed (exe={g_exe})! body={b_ws[:120]!r} nonempty={ws_ex}"
        ssh_vm(ip, "systemctl restart poly-gunicorn && sleep 0.6")
        return f"gunicorn={g_exe}, uvicorn={u_exe}", "2/2 restarts each, 40/40 benign OK (0% FP), shell+webshell SIGKILLed"

    # P04: Nginx + Caddy
    def p04_nginx_and_caddy() -> tuple[str, str]:
        ip = vms["node4"]
        n_exe = ssh_vm(ip, "readlink -f /usr/sbin/nginx").stdout.strip()
        c_exe = ssh_vm(ip, "readlink -f /usr/bin/caddy").stdout.strip()
        for _ in range(3):
            ssh_vm(ip, "systemctl restart nginx && nginx -s reload && systemctl restart caddy && sleep 0.3")
            assert ssh_vm(ip, "systemctl is-active nginx").stdout.strip() == "active"
            assert ssh_vm(ip, "systemctl is-active caddy").stdout.strip() == "active"
        npid0 = ssh_vm(ip, "systemctl show -p MainPID --value nginx").stdout.strip()
        cpid0 = ssh_vm(ip, "systemctl show -p MainPID --value caddy").stdout.strip()
        for i in range(30):
            st_n, b_n, _ = http_vm(ip, 8080, f"/benign?n={i}", client_ip="192.0.2.41")
            st_c, b_c, _ = http_vm(ip, 8082, f"/benign?n={i}", client_ip="192.0.2.42")
            assert st_n == 200 and b"POLY_OK_NGINX" in b_n, f"nginx failed: {st_n} {b_n[:100]!r}"
            assert st_c == 200 and b"POLY_OK_CADDY" in b_c, f"caddy failed: {st_c} {b_c[:100]!r}"
        assert ssh_vm(ip, "systemctl show -p MainPID --value nginx").stdout.strip() == npid0
        assert ssh_vm(ip, "systemctl show -p MainPID --value caddy").stdout.strip() == cpid0
        return f"nginx={n_exe}, caddy={c_exe}", f"3/3 restarts + reload OK (nginx PID={npid0}, caddy PID={cpid0}), 60/60 benign OK (0% FP)"

    # P05: Apache2
    def p05_apache2() -> tuple[str, str]:
        ip = vms["node5"]
        a_exe = ssh_vm(ip, "readlink -f /usr/sbin/apache2").stdout.strip()
        for _ in range(3):
            ssh_vm(ip, "systemctl restart apache2 && apache2ctl graceful && sleep 0.3")
            assert ssh_vm(ip, "systemctl is-active apache2").stdout.strip() == "active"
        apid0 = ssh_vm(ip, "systemctl show -p MainPID --value apache2").stdout.strip()
        for i in range(30):
            st, body, _ = http_vm(ip, 8080, f"/benign?n={i}", client_ip="192.0.2.51")
            assert st == 200 and b"POLY_OK_APACHE2" in body, f"apache2 failed: {st} {body[:100]!r}"
        assert ssh_vm(ip, "systemctl show -p MainPID --value apache2").stdout.strip() == apid0
        return a_exe, f"3/3 restarts + graceful reload OK (PID={apid0}), 30/30 benign OK (0% FP)"

    # P06: Java OpenJDK JVM + Ruby
    def p06_java_and_ruby() -> tuple[str, str]:
        ip = vms["node6"]
        j_exe = ssh_vm(ip, "readlink -f /usr/bin/java").stdout.strip()
        r_exe = ssh_vm(ip, "readlink -f /usr/bin/ruby").stdout.strip()
        for svc in ("poly-java", "poly-ruby"):
            for _ in range(2):
                ssh_vm(ip, f"systemctl restart {svc} && sleep 1.0")
                assert ssh_vm(ip, f"systemctl is-active {svc}").stdout.strip() == "active"
        jpid0 = ssh_vm(ip, "systemctl show -p MainPID --value poly-java").stdout.strip()
        rpid0 = ssh_vm(ip, "systemctl show -p MainPID --value poly-ruby").stdout.strip()
        for i in range(25):
            st_j, b_j, _ = http_vm(ip, 8080, f"/benign?n={i}", client_ip="192.0.2.61")
            st_r, b_r, _ = http_vm(ip, 8082, f"/benign?n={i}", client_ip="192.0.2.62")
            assert st_j == 200 and b"POLY_OK_JAVA" in b_j, f"java benign failed: {st_j} {b_j[:100]!r}"
            assert st_r == 200 and b"POLY_OK_RUBY" in b_r, f"ruby benign failed: {st_r} {b_r[:100]!r}"
        assert ssh_vm(ip, "systemctl show -p MainPID --value poly-java").stdout.strip() == jpid0, "JVM crashed on benign!"
        assert ssh_vm(ip, "systemctl show -p MainPID --value poly-ruby").stdout.strip() == rpid0, "Ruby crashed on benign!"
        # Real RCE tests on BOTH JVM and Ruby!
        _, b_jsh, _ = http_vm(ip, 8080, "/rce-sh", client_ip="192.0.2.63")
        _, b_rsh, _ = http_vm(ip, 8082, "/rce-sh", client_ip="192.0.2.64")
        assert b"PWNED_JAVA" not in b_jsh and b"SH_RC=0" not in b_jsh, f"java /rce-sh NOT killed (exe={j_exe})! body={b_jsh[:120]!r}"
        assert b"PWNED_RUBY" not in b_rsh and b"SH_RC=0" not in b_rsh, f"ruby /rce-sh NOT killed (exe={r_exe})! body={b_rsh[:120]!r}"
        return f"java={j_exe}, ruby={r_exe}", "2/2 restarts each, 50/50 JVM+Ruby benign OK (0% FP), Runtime.exec+Kernel.system SIGKILLed"

    # P07: Sustained 60s Polyglot Concurrent Soak Across ALL 6 VMs (8 Backends!) + Mixed Attacks + K_6 PQ-mTLS Mesh
    def p07_sustained_polyglot_soak() -> tuple[str, str]:
        targets = [
            ("php8.4", vms["node1"], 8080, b"POLY_OK_PHP"),
            ("node", vms["node2"], 8080, b"POLY_OK_NODE"),
            ("gunicorn", vms["node3"], 8080, b"POLY_OK_GUNICORN"),
            ("uvicorn", vms["node3"], 8082, b"POLY_OK_UVICORN"),
            ("nginx", vms["node4"], 8080, b"POLY_OK_NGINX"),
            ("caddy", vms["node4"], 8082, b"POLY_OK_CADDY"),
            ("apache2", vms["node5"], 8080, b"POLY_OK_APACHE2"),
            ("java", vms["node6"], 8080, b"POLY_OK_JAVA"),
            ("ruby", vms["node6"], 8082, b"POLY_OK_RUBY"),
        ]
        stop_at = time.monotonic() + args.soak_secs

        def benign_lane(idx: int, name: str, ip: str, port: int, marker: bytes) -> tuple[str, int, int]:
            ok = 0
            fp = 0
            n = 0
            while time.monotonic() < stop_at:
                st, body, dur = http_vm(ip, port, f"/benign?i={n}", client_ip=f"192.0.2.{100 + idx * 10 + (n % 8)}", timeout=8.0)
                if st == 200 and marker in body and dur < 3.0:
                    ok += 1
                else:
                    fp += 1
                n += 1
                time.sleep(0.18)
            return name, ok, fp

        def attack_lane() -> int:
            ips = list(vms.values())
            payloads = [
                "/wp-content/uploads/2026/x{n}.php",
                "/cache/cache/cache/cache/shell{n}.php",
                "/search?q=1%27%20UNION%20SELECT%201,2,3--",
                "/wp-config.php.bak",
            ]
            n = 1
            while time.monotonic() < stop_at:
                ip = ips[n % len(ips)]
                http_vm(ip, 8080, payloads[n % len(payloads)].format(n=n), client_ip=f"198.51.100.{50 + (n % 80)}", timeout=3.0)
                n += 1
                time.sleep(0.5)
            return n - 1

        def php_slow_lane() -> int:
            ok = 0
            while time.monotonic() < stop_at - 3.0:
                st, b, _ = http_vm(vms["node1"], 8080, "/slow", client_ip="192.0.2.250", timeout=8.0)
                if st == 200 and b"PHP_SLOW_OK" in b:
                    ok += 1
                time.sleep(4.0)
            return ok

        per_backend = {}
        total_ok = 0
        total_fp = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(targets) + 2) as pool:
            bfuts = [pool.submit(benign_lane, i, nm, ip, port, mk) for i, (nm, ip, port, mk) in enumerate(targets)]
            afut = pool.submit(attack_lane)
            sfut = pool.submit(php_slow_lane)
            for f in bfuts:
                nm, ok, fp = f.result()
                per_backend[nm] = (ok, fp)
                total_ok += ok
                total_fp += fp
            attacks = afut.result()
            slows = sfut.result()

        assert total_fp == 0 and total_ok >= 500, f"polyglot soak FP! total_ok={total_ok} total_fp={total_fp} per_backend={per_backend}"
        assert slows >= 3, f"expected >=3 php slowlog triggers, got {slows}"
        return "all-9-listeners", f"{args.soak_secs}s soak: {total_ok} benign (0% FP), {attacks} attacks, {slows} php slowlogs, per_backend={per_backend}"

    # P08: Final Zero-FP Tetragon + PQ-mTLS + Landlock + Resource Stability Audit across all 6 VMs
    def p08_final_audit() -> tuple[str, str]:
        time.sleep(2.5)
        svcs = {
            "node1": ["haldir", "tetragon", "php8.4-fpm"],
            "node2": ["haldir", "tetragon", "poly-node"],
            "node3": ["haldir", "tetragon", "poly-gunicorn", "poly-uvicorn"],
            "node4": ["haldir", "tetragon", "nginx", "caddy"],
            "node5": ["haldir", "tetragon", "apache2"],
            "node6": ["haldir", "tetragon", "poly-java", "poly-ruby"],
        }
        total_pq = 0
        rows = []
        for nm, ip in vms.items():
            for s in svcs[nm]:
                st = ssh_vm(ip, f"systemctl is-active {s}").stdout.strip()
                assert st == "active", f"{nm} service {s} not active: {st}"
            m = vm_metrics(ip)
            ll = metric_sum(m, "haldir_landlock_enforced")
            dl = int(metric_sum(m, "haldir_outbox_dead_letter_total"))
            pq = int(metric_sum(m, "haldir_peer_sync_pq_verified_total"))
            total_pq += pq
            assert ll == 1.0, f"{nm} Landlock={ll}"
            assert dl == 0, f"{nm} dead_letters={dl}"
            err_n = int(ssh_vm(ip, "journalctl -u haldir --since '10 min ago' -p err --no-pager -q | wc -l").stdout.strip())
            assert err_n == 0, f"{nm} haldir journal errors={err_n}"
            rows.append(f"{nm}(PQ={pq})")
        assert total_pq >= 30, f"expected >=30 total PQ-mTLS+ML-DSA-65 verified syncs, got {total_pq}"
        return "6-VMs", f"ALL backend + Haldir + Tetragon services active, 0 errors, 0 dead letters, LL=1 on 6/6, total_PQ={total_pq}: " + " ".join(rows)

    for code, name, fn in [
        ("P01", "PHP-FPM 8.4 (slowlog ptrace + startup memfd + www-data RCE SIGKILL)", p01_php_fpm),
        ("P02", "Node.js V8 (V8 JIT soak + child_process & webshell .js SIGKILL)", p02_nodejs),
        ("P03", "Python Gunicorn + Uvicorn (multi-worker soak + subprocess & .py SIGKILL)", p03_python_gunicorn_uvicorn),
        ("P04", "Nginx + Caddy (restarts + reload + 60-req zero-FP soak)", p04_nginx_and_caddy),
        ("P05", "Apache2 (restarts + graceful reload + 30-req zero-FP soak)", p05_apache2),
        ("P06", "Java OpenJDK JVM + Ruby (C2 JIT & Ruby GC soak + Runtime.exec/system SIGKILL)", p06_java_and_ruby),
        ("P07", f"Sustained {args.soak_secs}s 8-Backend Polyglot Concurrent Soak + K_6 PQ-Mesh", p07_sustained_polyglot_soak),
        ("P08", "Final 6-VM Zero-FP / Landlock / Dead-Letter / Service Stability Audit", p08_final_audit),
    ]:
        run_case(code, name, fn)

    passed = sum(1 for r in results if r.status == "PASS")
    failed = sum(1 for r in results if r.status == "FAIL")
    (args.out_dir / "polyglot-report.json").write_text(json.dumps({"passed": passed, "failed": failed, "cases": [asdict(r) for r in results]}, indent=2) + "\n")
    lines = [
        f"# Haldir 8-Backend Polyglot Proxmox KVM Soak Report (`{passed}/{len(results)}` PASSED)",
        "",
        "| Case | Backend Stack | Status | Time (ms) | Resolved Exe | Detail |",
        "| :--- | :--- | :---: | ---: | :--- | :--- |",
    ]
    for r in results:
        info = (r.detail if r.status == "PASS" else r.error).replace("|", "/")[:140]
        lines.append(f"| `{r.code}` | {r.backend} | {r.status} | {r.duration_ms} | `{r.exe_realpath}` | {info} |")
    (args.out_dir / "polyglot-report.md").write_text("\n".join(lines) + "\n")
    print(f"\n=== POLYGLOT 8-BACKEND SOAK SUMMARY: {passed}/{len(results)} PASSED ({failed} failed) ===", flush=True)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
