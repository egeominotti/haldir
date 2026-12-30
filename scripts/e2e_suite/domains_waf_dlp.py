"""E2E Domains D06..D08: Zero-Rule WAF + Zero-FP Static Burst, NAT Escalation + Allowlist, Response DLP."""
from __future__ import annotations

import http.server
import json
import sqlite3
import tempfile
import time
from pathlib import Path

from harness import (
    HALDIR_BIN,
    HaldirDaemon,
    SuiteRunner,
    http_req,
    run_cmd,
    start_threaded_http_server,
)


class _SimpleShopBackend(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_a): pass

    def _reply(self, code: int, ct: str, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path
        if p == "/api/catalog?item=large":
            self._reply(200, "text/plain", b"CLEAN-SHOP-DATA-" * 12000)
        elif p == "/api/catalog?item=0day-passwd":
            self._reply(200, "text/plain", Path("/etc/passwd").read_bytes())
        elif p == "/api/catalog?item=0day-shadow":
            self._reply(200, "text/plain", b"root:$6$rounds=5000$saltsalt1234$AbCdEfGhIjKlMnOpQrStUvWxYz0123456789:19900:0:99999:7:::\n")
        elif p == "/api/catalog?item=0day-pem":
            self._reply(200, "text/plain", b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZWQyNTUxOQAAACBTestKeyBody1234567890\n")
        elif p == "/api/catalog?item=0day-wpconfig":
            self._reply(200, "text/plain", b"<?php\ndefine('DB_NAME','shop');\ndefine('DB_USER','wp');\ndefine('DB_PASSWORD','Pr0d!S3cr3t99');\n")
        elif p == "/api/catalog?item=0day-env":
            self._reply(200, "text/plain", b"APP_ENV=production\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n")
        elif p == "/api/catalog?item=0day-environ":
            self._reply(200, "text/plain", Path("/proc/self/environ").read_bytes())
        elif p == "/api/catalog?item=0day-rce-id":
            self._reply(200, "text/html", b"<html><body>uid=33(www-data) gid=33(www-data) groups=33(www-data)</body></html>")
        elif p == "/api/catalog?item=0day-oversize":
            self._reply(200, "text/plain", Path("/etc/passwd").read_bytes() + b"Z" * 100000)
        else:
            self._reply(200, "text/html; charset=utf-8", b"<html><body><h1>DM Luxury Shop</h1></body></html>")

    def do_POST(self):
        ln = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(ln)
        self._reply(200, "application/json", b'{"ok":true}')


def run_d06_waf_exploit_traps_and_zero_fp(runner: SuiteRunner) -> None:
    def test_waf_and_static_zero_fp() -> str:
        srv, up_port = start_threaded_http_server(_SimpleShopBackend)
        try:
            with tempfile.TemporaryDirectory() as td:
                d = Path(td)
                cfg = d / "h.toml"
                run_cmd([HALDIR_BIN, "init", "--output", str(cfg), "--data-dir", str(d / "data")])
                cfg.write_text(f"""
mode = "inline"
shadow_mode = false
trusted_proxies = ["127.0.0.1/8"]
[http]
enabled = true
listen_addr = "127.0.0.1:18500"
admin_listen_addr = "127.0.0.1:19500"
upstream_url = "http://127.0.0.1:{up_port}"
exploit_traps = true
[ssh]
enabled = false
[storage]
sqlite_path = "{d}/data/haldir.db"
[waf]
enabled = true
mode = "block"
rate_limit_rpm = 40
""")
                with HaldirDaemon(cfg, admin_port=19500) as daemon:
                    # 1. All 6 syntactic WAF classes + multipart form field + WP recon traps
                    waf_cases = [
                        ("sqli", "GET", "/search?q=1'+UNION+SELECT+username,password+FROM+users--", {}, None, "198.51.100.61"),
                        ("xss", "GET", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", {}, None, "198.51.100.62"),
                        ("shell", "GET", "/run?cmd=$(whoami)", {}, None, "198.51.100.63"),
                        ("xxe", "POST", "/xml", {"Content-Type": "application/xml"}, b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><r>&e;</r>', "198.51.100.64"),
                        ("ssti", "GET", "/tpl?name=%7B%7B9*9%7D%7D", {}, None, "198.51.100.65"),
                        ("nosqli", "POST", "/login", {"Content-Type": "application/json"}, b'{"user":{"$ne":""},"pass":{"$gt":""}}', "198.51.100.66"),
                        (
                            "multipart_sqli", "POST", "/upload",
                            {"Content-Type": "multipart/form-data; boundary=----B1"},
                            b"------B1\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\n1' UNION SELECT 1,2,3--\r\n------B1--\r\n",
                            "198.51.100.67",
                        ),
                    ]
                    for name, method, path, extra_h, body, ip in waf_cases:
                        hdrs = {"X-Forwarded-For": ip, "User-Agent": "Mozilla/5.0", "Accept-Language": "it-IT"}
                        hdrs.update(extra_h)
                        st, _, _ = http_req(f"http://127.0.0.1:18500{path}", method=method, headers=hdrs, body=body)
                        assert st == 403, f"WAF {name} not blocked: HTTP {st}"

                    # 2. Exploit trap SSTI decoy + WP & secret recon traps (v0.2.10) with clean browser headers -> trapped!
                    for idx, rpath in enumerate((
                        "/tpl?name=%7B%7B7*7%7D%7D",
                        "/.env.production",
                        "/wp-content/debug.log",
                        "/wp-content/uploads/wc-logs/fatal.log",
                        "//wp-includes/wlwmanifest.xml",
                        "/.env.old",
                    )):
                        ip = f"198.51.100.{70 + idx}"
                        st, _, body = http_req(
                            f"http://127.0.0.1:18500{rpath}",
                            headers={"X-Forwarded-For": ip, "User-Agent": "Mozilla/5.0 Chrome/136", "Accept-Language": "it-IT"},
                        )
                        assert b"DM Luxury Shop" not in body, f"recon trap {rpath} leaked real upstream!"
                    assert daemon.metric_sum("haldir_exploit_traps_total") >= 1, "exploit_traps counter did not increment!"

                    # 3. ZERO-FP Static Asset Burst: 150 clean .jpg/.css/.js?ver=1.2 > rate_limit_rpm (40) MUST ALL pass 200 OK!
                    shopper_ip = "198.51.100.88"
                    for i in range(150):
                        ext = ("jpg", "css", "js", "webp", "woff2")[i % 5]
                        st, _, body = http_req(
                            f"http://127.0.0.1:18500/wp-content/uploads/2026/img-{i}.{ext}?ver=11.3.2",
                            headers={"X-Forwarded-For": shopper_ip, "User-Agent": "Mozilla/5.0", "Accept-Language": "it-IT"},
                        )
                        assert st == 200 and b"DM Luxury Shop" in body, f"static asset FP at req {i}: HTTP {st}"

                    # 4. PHP PATH_INFO spoof (/wp-login.php/fake.css) MUST still count toward AdaptiveRateGuard!
                    spoof_ip = "198.51.100.89"
                    blocked_spoof = False
                    for i in range(55):
                        st, _, _ = http_req(
                            f"http://127.0.0.1:18500/wp-login.php/fake-{i}.css",
                            headers={"X-Forwarded-For": spoof_ip, "User-Agent": "Mozilla/5.0", "Accept-Language": "it-IT"},
                        )
                        if st == 403:
                            blocked_spoof = True
                            break
                    assert blocked_spoof, "PHP PATH_INFO spoof /wp-login.php/fake.css bypassed rate guard!"

                    # 5. v0.3.5 FP Regression Gate: /xmlrpc.php?rsd & /wp-content/plugins/jetpack/readme.txt MUST PASS 200 OK!
                    for fp_path in ("/xmlrpc.php?rsd", "/wp-content/plugins/jetpack/readme.txt"):
                        st_fp, _, b_fp = http_req(
                            f"http://127.0.0.1:18500{fp_path}",
                            headers={"X-Forwarded-For": "198.51.100.95", "User-Agent": "Jetpack by WordPress.com"},
                        )
                        assert st_fp == 200 and b"DM Luxury Shop" in b_fp, f"v0.3.5 FP regression on {fp_path}: HTTP {st_fp}"

                    # 6. ScriptProbeGuard: 8 distinct random .php probes trip ScriptProbeFlood!
                    probe_ip = "198.51.100.96"
                    probe_tripped = False
                    for i in range(10):
                        st_p, _, _ = http_req(
                            f"http://127.0.0.1:18500/rand-probe-{i}.php",
                            headers={"X-Forwarded-For": probe_ip, "User-Agent": "Mozilla/5.0"},
                        )
                        if st_p == 403:
                            probe_tripped = True
                            break
                    assert probe_tripped, "ScriptProbeGuard did not catch 10 distinct .php script probes!"
                    return f"7/7 WAF classes + 5 WP/env traps + ScriptProbeGuard caught, 150/150 static & v0.3.5 xmlrpc/jetpack 0% FP (waf_total={int(daemon.metric_sum('haldir_waf_detections_total'))})"
        finally:
            srv.shutdown()

    runner.case("D06", "Zero-Rule WAF (6 classes + multipart), WP traps, 150-req static 0% FP & PATH_INFO", test_waf_and_static_zero_fp)


def run_d07_nat_escalation_allowlist_and_bans_cli(runner: SuiteRunner) -> None:
    def test_nat_allowlist_and_bans() -> str:
        srv, up_port = start_threaded_http_server(_SimpleShopBackend)
        try:
            with tempfile.TemporaryDirectory() as td:
                d = Path(td)
                cfg = d / "h.toml"
                run_cmd([HALDIR_BIN, "init", "--output", str(cfg), "--data-dir", str(d / "data")])
                cfg.write_text(f"""
mode = "inline"
shadow_mode = false
nat_safe_inline_blocking = true
trusted_proxies = ["127.0.0.1/8"]
allowlist_cidrs = ["198.51.100.250/32"]
[http]
enabled = true
listen_addr = "127.0.0.1:18600"
admin_listen_addr = "127.0.0.1:19600"
upstream_url = "http://127.0.0.1:{up_port}"
exploit_traps = true
[classifier]
nat_escalation_sessions = 3
[ssh]
enabled = false
[storage]
sqlite_path = "{d}/data/haldir.db"
[enforce]
ipv6_prefix_ban_len = 64
""")
                with HaldirDaemon(cfg, admin_port=19600) as daemon:
                    cgnat_ip = "198.51.100.90"
                    # Trip 2 distinct UAs on shared CGNAT IP -> innocent 3rd UA MUST still get real shop!
                    for ua in ("ScannerA/1.0", "ScannerB/2.0"):
                        http_req(
                            "http://127.0.0.1:18600/wp-content/debug.log",
                            headers={"X-Forwarded-For": cgnat_ip, "User-Agent": ua, "Accept-Language": "en-US"},
                        )
                    st_inn, _, body_inn = http_req(
                        "http://127.0.0.1:18600/",
                        headers={"X-Forwarded-For": cgnat_ip, "User-Agent": "InnocentShopper/1.0", "Accept-Language": "it-IT"},
                    )
                    assert st_inn == 200 and b"DM Luxury Shop" in body_inn, "innocent CGNAT user blocked at 2 sessions!"

                    # 3rd rotating UA trips -> MUST escalate whole IP to IP-level tarpit!
                    http_req(
                        "http://127.0.0.1:18600/wp-content/debug.log",
                        headers={"X-Forwarded-For": cgnat_ip, "User-Agent": "ScannerC/3.0", "Accept-Language": "en-US"},
                    )
                    assert daemon.metric_sum("haldir_nat_session_escalations_total") >= 1
                    st_esc, _, body_esc = http_req(
                        "http://127.0.0.1:18600/",
                        headers={"X-Forwarded-For": cgnat_ip, "User-Agent": "FreshRotatedChrome/199", "Accept-Language": "it-IT"},
                    )
                    assert b"DM Luxury Shop" not in body_esc, "fresh UA bypassed escalated IP tarpit!"

                    # Allowlist precedence (both IPv4 AND IPv4-mapped IPv6 ::ffff:198.51.100.250)
                    for allow_ip in ("198.51.100.250", "::ffff:198.51.100.250"):
                        st_al, _, body_al = http_req(
                            "http://127.0.0.1:18600/wp-content/debug.log",
                            headers={"X-Forwarded-For": allow_ip, "User-Agent": "AuditBot/1.0"},
                        )
                        assert st_al == 200 and b"DM Luxury Shop" in body_al, f"allowlisted {allow_ip} was trapped!"

                    # Live CLI unban restores access immediately!
                    unban_out = json.loads(run_cmd([HALDIR_BIN, "unban", cgnat_ip, "--config", str(cfg), "--json"]).stdout)
                    assert unban_out["live_daemon_notified"] is True
                    st_post, _, body_post = http_req(
                        "http://127.0.0.1:18600/",
                        headers={"X-Forwarded-For": cgnat_ip, "User-Agent": "FreshRotatedChrome/199", "Accept-Language": "it-IT"},
                    )
                    assert st_post == 200 and b"DM Luxury Shop" in body_post, "IP still trapped after haldir unban!"

                    # CIDR ban & unban lifecycle
                    run_cmd([HALDIR_BIN, "bans", "ban-cidr", "2001:db8:cafe::/64", "--ttl-secs", "600", "--config", str(cfg), "--json"])
                    run_cmd([HALDIR_BIN, "unban", "2001:db8:cafe::/64", "--config", str(cfg), "--json"])

                    # v0.3.5 Native IPv6 /128 immediate lock (single exploit hit locks rotated UAs on same /128!)
                    v6_single = "2001:db8:1111:1::10"
                    http_req(
                        "http://127.0.0.1:18600/wp-content/debug.log",
                        headers={"X-Forwarded-For": v6_single, "User-Agent": "V6Scanner/1"},
                    )
                    st_v6, _, b_v6 = http_req(
                        "http://127.0.0.1:18600/",
                        headers={"X-Forwarded-For": v6_single, "User-Agent": "FreshRotatedV6UA/99"},
                    )
                    assert b"DM Luxury Shop" not in b_v6, f"v0.3.5 IPv6 /128 immediate lock failed (st={st_v6})"

                    # IPv6 /64 privacy-address rotation escalation (3 /128s in same /64 -> 4th /128 trapped!)
                    for host_id in (1, 2, 3):
                        http_req(
                            "http://127.0.0.1:18600/wp-content/debug.log",
                            headers={"X-Forwarded-For": f"2001:db8:2222:9::{host_id}", "User-Agent": f"Rot64/{host_id}"},
                        )
                    st_v64, _, b_v64 = http_req(
                        "http://127.0.0.1:18600/",
                        headers={"X-Forwarded-For": "2001:db8:2222:9::99", "User-Agent": "BrandNewV64/1"},
                    )
                    assert b"DM Luxury Shop" not in b_v64, f"IPv6 /64 privacy-rotation escalation failed (st={st_v64})"
                    return "CGNAT isolation + 3-UA IP escalation, IPv4/::ffff: allowlist, IPv6 /128 lock + /64 escalation, live unban & CIDR ok"
        finally:
            srv.shutdown()

    runner.case("D07", "NAT-safe isolation, 3-session->IP escalation, IPv4/IPv6 allowlist, live unban & CIDR", test_nat_allowlist_and_bans)


def run_d08_response_dlp_guard(runner: SuiteRunner) -> None:
    def test_response_dlp() -> str:
        srv, up_port = start_threaded_http_server(_SimpleShopBackend)
        try:
            with tempfile.TemporaryDirectory() as td:
                d = Path(td)
                cfg = d / "h.toml"
                run_cmd([HALDIR_BIN, "init", "--output", str(cfg), "--data-dir", str(d / "data")])
                cfg.write_text(f"""
mode = "inline"
shadow_mode = false
trusted_proxies = ["127.0.0.1/8"]
allowlist_cidrs = ["198.51.100.250/32"]
[http]
enabled = true
listen_addr = "127.0.0.1:18700"
admin_listen_addr = "127.0.0.1:19700"
upstream_url = "http://127.0.0.1:{up_port}"
[ssh]
enabled = false
[storage]
sqlite_path = "{d}/data/haldir.db"
[waf]
enabled = true
mode = "block"
response_dlp_enabled = true
response_dlp_mode = "block"
response_dlp_max_bytes = 65536
""")
                with HaldirDaemon(cfg, admin_port=19700) as daemon:
                    st_b, _, body_b = http_req("http://127.0.0.1:18700/api/catalog?item=large", headers={"X-Forwarded-For": "198.51.100.101"})
                    assert st_b == 200 and len(body_b) == 192000

                    leaks = [
                        ("0day-passwd", "198.51.100.111", b"root:x:0:0:"),
                        ("0day-shadow", "198.51.100.112", b"$6$rounds"),
                        ("0day-pem", "198.51.100.113", b"BEGIN OPENSSH"),
                        ("0day-wpconfig", "198.51.100.114", b"Pr0d!S3cr3t99"),
                        ("0day-env", "198.51.100.115", b"wJalrXUtnFEMI"),
                        ("0day-environ", "198.51.100.116", b"PATH="),
                        ("0day-rce-id", "198.51.100.117", b"www-data"),
                        ("0day-oversize", "198.51.100.118", b"root:x:0:0:"),
                    ]
                    for item, ip, secret in leaks:
                        st, _, body = http_req(f"http://127.0.0.1:18700/api/catalog?item={item}", headers={"X-Forwarded-For": ip})
                        assert st == 502 and secret not in body, f"DLP failed on {item}: HTTP {st}"
                        st2, _, _ = http_req("http://127.0.0.1:18700/", headers={"X-Forwarded-For": ip})
                        assert st2 == 403, f"post-DLP IP ban failed for {ip}: HTTP {st2}"

                    time.sleep(0.3)
                    con = sqlite3.connect(str(d / "data/haldir.db"))
                    audits = con.execute("SELECT COUNT(*) FROM audit_events WHERE reason LIKE 'response_dlp:%'").fetchone()[0]
                    con.close()
                    assert audits >= 8 and daemon.metric_sum("haldir_response_dlp_blocks_total") >= 8

                    chk = json.loads(run_cmd([
                        HALDIR_BIN, "check", "--config", str(cfg), "--uri", "/api/catalog",
                        "--response-body", "uid=0(root) gid=0(root) groups=0(root)", "--json",
                    ]).stdout)
                    assert chk["decision"] == "block" and chk["matched"].startswith("response_dlp:")
                    return f"8/8 0-day exfiltrations blocked (0 leaked bytes), 192 KiB benign intact, SQLite audits={audits}"
        finally:
            srv.shutdown()

    runner.case("D08", "Inline Response DLP (6 leak classes + oversize + SQLite + haldir check)", test_response_dlp)
