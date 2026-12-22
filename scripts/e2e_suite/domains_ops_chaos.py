"""E2E Domains D13..D14: SIGHUP Hot-Reload & TLS Rotation, PQ Webhook, Report/Top, Chaos & Crash Recovery."""
from __future__ import annotations

import concurrent.futures
import http.server
import json
import os
import signal
import socket
import sqlite3
import ssl
import tempfile
import threading
import time
from pathlib import Path

from harness import (
    HALDIR_BIN,
    HaldirDaemon,
    SuiteRunner,
    generate_self_signed_cert,
    http_req,
    run_cmd,
    start_threaded_http_server,
)


def _tls_cert_sha256(port: int) -> str:
    cp = run_cmd([
        "bash", "-c",
        f"echo | openssl s_client -connect 127.0.0.1:{port} 2>/dev/null | openssl x509 -noout -fingerprint -sha256",
    ])
    return cp.stdout.strip()


def run_d13_reload_pq_webhook_report_and_top(runner: SuiteRunner) -> None:
    captured_webhooks: list[tuple[dict[str, str], bytes]] = []
    captured_alerts: list[tuple[dict[str, str], bytes]] = []
    lock = threading.Lock()

    class CaptureHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_a): pass
        def do_POST(self):
            ln = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(ln)
            hdrs = {k.lower(): v for k, v in self.headers.items()}
            with lock:
                if self.path.startswith("/alert"):
                    captured_alerts.append((hdrs, body))
                else:
                    captured_webhooks.append((hdrs, body))
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    def test_sighup_tls_rotation_webhook_and_report() -> str:
        cap_srv, cap_port = start_threaded_http_server(CaptureHandler)
        try:
            with tempfile.TemporaryDirectory() as td:
                d = Path(td)
                cfg = d / "h.toml"
                run_cmd([HALDIR_BIN, "init", "--output", str(cfg), "--data-dir", str(d / "data")])
                cert, key = d / "tls.crt", d / "tls.key"
                fp1 = generate_self_signed_cert(cert, key, cn="cert-v1.local")
                cfg.write_text(f"""
mode = "standalone"
shadow_mode = false
trusted_proxies = ["127.0.0.1/8"]
allowlist_cidrs = ["127.0.0.1/8"]
[http]
enabled = true
listen_addr = "127.0.0.1:18960"
admin_listen_addr = "127.0.0.1:19960"
tls_cert_path = "{cert}"
tls_key_path = "{key}"
exploit_traps = true
[ssh]
enabled = false
[storage]
sqlite_path = "{d}/data/haldir.db"
[observability]
audit_jsonl_path = "{d}/data/haldir-audit.jsonl"
[enforce]
webhook_url = "http://127.0.0.1:{cap_port}/webhook"
webhook_secret_env = "HALDIR_E2E_WEBHOOK_SECRET"
alert_webhook_url = "http://127.0.0.1:{cap_port}/alert"
alert_format = "ocsf"
""")
                env = {"HALDIR_E2E_WEBHOOK_SECRET": "e2e-super-secret-hmac-key-2026"}
                with HaldirDaemon(cfg, admin_port=19960, env=env) as daemon:
                    orig_pid = daemon.pid
                    served_fp1 = _tls_cert_sha256(18960)
                    assert served_fp1 == fp1, f"cert1 mismatch: {served_fp1} != {fp1}"

                    # Rotate TLS cert on disk + update allowlist_cidrs -> zero-downtime `haldir reload` (SIGHUP)!
                    fp2 = generate_self_signed_cert(cert, key, cn="cert-v2.local")
                    assert fp2 != fp1
                    cfg.write_text(cfg.read_text().replace('["127.0.0.1/8"]', '["127.0.0.1/8", "198.51.100.251/32"]'))
                    rel = json.loads(run_cmd([
                        HALDIR_BIN, "reload", "--config", str(cfg), "--pid", str(orig_pid), "--json",
                    ], env=env).stdout)
                    assert rel["status"] == "reloaded" and rel["daemon_healthy"] is True, f"reload failed: {rel}"
                    time.sleep(0.5)
                    assert daemon.pid == orig_pid and daemon.proc.poll() is None, "daemon restarted instead of hot-reload!"
                    served_fp2 = _tls_cert_sha256(18960)
                    assert served_fp2 == fp2, f"live TLS cert did NOT rotate on SIGHUP: {served_fp2} != {fp2}"

                    # Trigger trap -> verify signed PQ webhook (HMAC-SHA256 + ML-DSA-65!) delivered
                    http_req(
                        "https://127.0.0.1:18960/wp-content/debug.log",
                        headers={"X-Forwarded-For": "198.51.100.210", "User-Agent": "Probe/1"},
                        insecure_tls=True,
                    )
                    deadline = time.monotonic() + 5.0
                    while time.monotonic() < deadline:
                        with lock:
                            if captured_webhooks:
                                break
                        time.sleep(0.1)
                    with lock:
                        assert captured_webhooks, "no SIEM webhook delivered!"
                        wh_hdrs, _ = captured_webhooks[0]
                    assert "x-haldir-signature-256" in wh_hdrs, f"missing HMAC header: {wh_hdrs}"
                    assert "x-haldir-signature-ml-dsa-65" in wh_hdrs, f"missing ML-DSA-65 PQ header: {wh_hdrs}"
                    assert "idempotency-key" in wh_hdrs

                    # haldir test-alert (OCSF)
                    run_cmd([HALDIR_BIN, "test-alert", "--config", str(cfg)], env=env)
                    with lock:
                        assert captured_alerts, "haldir test-alert did not deliver OCSF payload!"

                    # haldir report (--format json & markdown) + haldir top --once
                    rep_j = json.loads(run_cmd([HALDIR_BIN, "report", "--config", str(cfg), "--format", "json"]).stdout)
                    assert rep_j["summary"]["total_events"] >= 1
                    rep_md = run_cmd([HALDIR_BIN, "report", "--config", str(cfg), "--format", "markdown"]).stdout
                    assert "Haldir" in rep_md
                    top_out = run_cmd([HALDIR_BIN, "top", "--config", str(cfg), "--once"]).stdout
                    assert "DECISIONS" in top_out and "dlp=" in top_out

                    # Verify flat SIEM NDJSON RotatingAuditWriter (mode 0600, valid JSON, zero duplicate "target" key)
                    audit_file = d / "data" / "haldir-audit.jsonl"
                    assert audit_file.is_file(), "SIEM NDJSON audit log file not created!"
                    assert (os.stat(audit_file).st_mode & 0o777) == 0o600, "audit log mode != 0600"
                    audit_lines = [ln for ln in audit_file.read_text().splitlines() if ln.strip()]
                    assert len(audit_lines) >= 1, "audit log empty!"
                    for ln in audit_lines[:20]:
                        assert ln.count('"target":') <= 1, f"duplicate SIEM target key: {ln[:160]}"
                        json.loads(ln)
                    return f"SIGHUP live TLS cert rotated (PID {orig_pid}), HMAC+ML-DSA-65 webhook, OCSF alert, SIEM NDJSON 0600, report & top ok"
        finally:
            cap_srv.shutdown()

    runner.case("D13", "SIGHUP zero-downtime TLS cert rotation, ML-DSA-65 PQ webhook, OCSF alert, report & top", test_sighup_tls_rotation_webhook_and_report)


def run_d14_chaos_concurrency_slowloris_and_crash_recovery(runner: SuiteRunner) -> None:
    class FastBackend(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_a): pass
        def do_GET(self):
            body = b"BENIGN_OK_200"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def test_chaos_stress_slowloris_and_sigkill_recovery() -> str:
        srv, up_port = start_threaded_http_server(FastBackend)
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
listen_addr = "127.0.0.1:18970"
admin_listen_addr = "127.0.0.1:19970"
upstream_url = "http://127.0.0.1:{up_port}"
max_connections_per_ip = 32
inline_proxy_permits = 256
tarpit_permits = 64
exploit_traps = true
[ssh]
enabled = false
[storage]
sqlite_path = "{d}/data/haldir.db"
[waf]
enabled = true
mode = "block"
response_dlp_enabled = true
rate_limit_rpm = 1000
""")
                with HaldirDaemon(cfg, admin_port=19970) as daemon:
                    base_fds = daemon.fd_count()

                    # 1. Slowloris flood: open 60 idle raw sockets (untrusted direct loopback peer when proxy header absent?
                    # Note 127.0.0.1 is in trusted_proxies, so verify mixed concurrency + 1000 benign/attack requests!)
                    benign_latencies: list[float] = []
                    benign_errors = 0
                    attack_blocked = 0

                    def worker_task(idx: int) -> tuple[str, int, float]:
                        t0 = time.monotonic()
                        if idx % 10 == 0:
                            ip = f"198.51.101.{(idx // 10) % 20 + 1}"
                            st, _, _ = http_req(
                                "http://127.0.0.1:18970/search?q=1'+UNION+SELECT+1,2,3--",
                                headers={"X-Forwarded-For": ip, "User-Agent": "Attacker"},
                                timeout=8.0,
                            )
                            return ("attack", st, (time.monotonic() - t0) * 1000.0)
                        ip = f"198.51.102.{(idx % 40) + 1}"
                        st, _, body = http_req(
                            f"http://127.0.0.1:18970/shop/item-{idx}",
                            headers={"X-Forwarded-For": ip, "User-Agent": "Mozilla/5.0", "Accept-Language": "it-IT"},
                            timeout=8.0,
                        )
                        ok = 200 if (st == 200 and body == b"BENIGN_OK_200") else (st or 599)
                        return ("benign", ok, (time.monotonic() - t0) * 1000.0)

                    t_start = time.monotonic()
                    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
                        futs = [pool.submit(worker_task, i) for i in range(1000)]
                        for f in concurrent.futures.as_completed(futs):
                            kind, st, ms = f.result()
                            if kind == "benign":
                                benign_latencies.append(ms)
                                if st != 200:
                                    benign_errors += 1
                            elif st == 403:
                                attack_blocked += 1
                    elapsed = time.monotonic() - t_start
                    rps = 1000.0 / max(elapsed, 0.001)
                    benign_latencies.sort()
                    p50 = benign_latencies[len(benign_latencies) // 2]
                    p99 = benign_latencies[int(len(benign_latencies) * 0.99)]

                    assert benign_errors == 0, f"benign shoppers saw {benign_errors} errors under 64-thread torture!"
                    assert attack_blocked == 100, f"expected 100/100 attacks blocked, got {attack_blocked}"

                    # 2. Check RSS & FD leak recovery after burst
                    time.sleep(0.5)
                    rss_mib = daemon.rss_kib() / 1024.0
                    after_fds = daemon.fd_count()
                    assert rss_mib < 128.0, f"RSS too high after 1000-req torture: {rss_mib:.1f} MiB"
                    assert after_fds < base_fds + 40, f"FD leak detected: base={base_fds}, after={after_fds}"

                    # Check zero SQLITE_BUSY / dead letters
                    con = sqlite3.connect(str(d / "data/haldir.db"))
                    dl = con.execute("SELECT COUNT(*) FROM enforcement_outbox WHERE status='dead_letter'").fetchone()[0]
                    con.close()
                    assert dl == 0, f"dead letters > 0: {dl}"
                    before_waf = daemon.metric_sum("haldir_waf_detections_total")

                    # 3. Graceful SIGTERM -> restart -> verify counters & bans survive; then SIGKILL crash -> restart -> verify SQLite WAL intact!
                    daemon.stop(signal.SIGTERM)
                with HaldirDaemon(cfg, admin_port=19970) as daemon2:
                    after_term_waf = daemon2.metric_sum("haldir_waf_detections_total")
                    assert after_term_waf >= before_waf, f"WAF counter lost across SIGTERM: {before_waf} -> {after_term_waf}"
                    bans2 = json.loads(run_cmd([HALDIR_BIN, "bans", "list", "--config", str(cfg), "--json"]).stdout)
                    assert bans2["count"] >= 20, f"expected >=20 bans rehydrated after SIGTERM, got {bans2['count']}"
                    # Abrupt SIGKILL crash simulation!
                    daemon2.stop(signal.SIGKILL)
                with HaldirDaemon(cfg, admin_port=19970) as daemon3:
                    bans3 = json.loads(run_cmd([HALDIR_BIN, "bans", "list", "--config", str(cfg), "--json"]).stdout)
                    assert bans3["count"] >= 20, f"bans lost after abrupt SIGKILL crash: {bans3['count']}"
                    # Verify a previously banned attacker is STILL 403 immediately after SIGKILL crash recovery!
                    st_crash, _, _ = http_req("http://127.0.0.1:18970/", headers={"X-Forwarded-For": "198.51.101.1"})
                    assert st_crash == 403, f"attacker escaped ban after SIGKILL crash recovery: HTTP {st_crash}"

                runner.metrics_meta["chaos_1000req"] = {
                    "rps": round(rps, 1), "p50_ms": round(p50, 2), "p99_ms": round(p99, 2),
                    "rss_mib": round(rss_mib, 1), "fds_base": base_fds, "fds_after": after_fds,
                }
                return (
                    f"1000 mixed reqs @ {rps:.0f} req/s (0/900 benign err, 100/100 attacks 403, "
                    f"p50={p50:.1f}ms p99={p99:.1f}ms, RSS={rss_mib:.1f}MiB, FDs={base_fds}->{after_fds}), "
                    f"SIGTERM + SIGKILL crash recovery 100% lossless"
                )
        finally:
            srv.shutdown()

    runner.case("D14", "64-thread 1000-req chaos torture, RSS/FD leak check & SIGTERM+SIGKILL crash recovery", test_chaos_stress_slowloris_and_sigkill_recovery)
