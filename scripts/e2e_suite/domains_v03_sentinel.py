"""E2E Domain D17: Edge AI Behavioral Micro-Sidecar (haldir-sentinel-train + haldir-sentinel)."""
from __future__ import annotations

import http.server
import json
import os
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from harness import (
    HALDIR_BIN,
    SENTINEL_BIN,
    TRAIN_BIN,
    HaldirDaemon,
    SentinelDaemon,
    SuiteRunner,
    http_req,
    run_cmd,
    start_threaded_http_server,
    wait_until,
)


class _SentinelShopOrigin(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_a): pass

    def do_GET(self):
        body = b"<html><body>SENTINEL_ORIGIN_OK</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _write_synthetic_caddy_log(path: Path, attack: bool) -> None:
    lines = []
    base_ts = 1766400000.0
    for sess in range(4):
        ip = f"198.51.100.{10 + sess}" if not attack else f"203.0.113.{10 + sess}"
        ua = "Mozilla/5.0 Chrome/131.0" if not attack else "Python-urllib/3.12"
        for i in range(10):
            uri = (
                f"/shop/item-{i}.jpg" if (not attack and i % 2 == 1) else f"/shop/product-{i}"
            ) if not attack else f"/wp-admin/probe-{i}.php"
            rec = {
                "ts": base_ts + sess * 120.0 + i * (1.8 if not attack else 0.08),
                "request": {
                    "remote_ip": ip,
                    "client_ip": ip,
                    "method": "GET",
                    "uri": uri,
                    "proto": "HTTP/2.0" if not attack else "HTTP/1.1",
                    "headers": {
                        "User-Agent": [ua],
                        "Accept": ["text/html,application/xhtml+xml" if not attack else "*/*"],
                        **({"Referer": ["https://shop.example/"], "Cookie": ["sid=abc"]} if not attack else {}),
                    },
                },
                "status": 200 if not attack else 404,
                "size": 12400 if not attack else 180,
                "duration": 0.015,
            }
            lines.append(json.dumps(rec))
    path.write_text("\n".join(lines) + "\n")


def run_d17_edge_ai_sentinel_pipeline(runner: SuiteRunner) -> None:
    shared_dir = tempfile.TemporaryDirectory(prefix="haldir-d17-sentinel-")
    art = Path(shared_dir.name)
    model_path = art / "e2e-sentinel.hmdl"
    pk_path = art / "keys" / "sentinel-model-mldsa65.pk"
    sk_path = art / "keys" / "sentinel-model-mldsa65.sk"

    def test_sentinel_train_full_pipeline_and_tamper_fail_closed() -> str:
        assert Path(TRAIN_BIN).is_file(), f"haldir-sentinel-train missing at {TRAIN_BIN}"
        # 1. Keygen (ML-DSA-65)
        keys_dir = art / "keys"
        run_cmd([TRAIN_BIN, "keygen", "--out-dir", str(keys_dir)])
        assert pk_path.stat().st_size == 1952, f"unexpected ML-DSA-65 pk size: {pk_path.stat().st_size}"
        assert (os.stat(sk_path).st_mode & 0o777) == 0o600, "sk mode != 0600"

        # 2. Extract-Caddy (benign + attack zero-PII streaming extraction)
        benign_log = art / "caddy-benign.jsonl"
        attack_log = art / "caddy-attack.jsonl"
        _write_synthetic_caddy_log(benign_log, attack=False)
        _write_synthetic_caddy_log(attack_log, attack=True)
        benign_hds = art / "benign.hds"
        attack_hds = art / "attack.hds"
        cp_b = run_cmd([
            TRAIN_BIN, "extract-caddy", "--log", str(benign_log),
            "--out", str(benign_hds), "--min-events", "6", "--mode", "benign",
        ])
        cp_a = run_cmd([
            TRAIN_BIN, "extract-caddy", "--log", str(attack_log),
            "--out", str(attack_hds), "--min-events", "6", "--mode", "attack",
        ])
        assert benign_hds.stat().st_size > 0 and attack_hds.stat().st_size > 0

        # 3. Gen-Sim (deterministic 4-class synthetic behavioral windows)
        sim_hds = art / "sim.hds"
        run_cmd([TRAIN_BIN, "gen-sim", "--out", str(sim_hds), "--seed", "7", "--windows", "240"])
        assert sim_hds.stat().st_size > 0

        # 4. Train (v4 Anti-Shortcut + Outlier Exposure + QAT + PU Trimmed Loss + INT8 calibration + ML-DSA-65 sign)
        cp_tr = run_cmd([
            TRAIN_BIN, "train",
            "--benign", str(benign_hds),
            "--attacks", str(attack_hds),
            "--sim", str(sim_hds),
            "--sk", str(sk_path),
            "--out", str(model_path),
            "--epochs", "2",
            "--qat-epochs", "1",
            "--batch-size", "32",
            "--threads", "8",
            "--seed", "7",
        ], timeout=120.0)
        assert model_path.is_file() and model_path.stat().st_size > 1_000_000
        assert "qat=true" in cp_tr.stdout and "oe_loss=" in cp_tr.stdout, f"missing v4 train markers: {cp_tr.stdout[-400:]}"

        # 5. Verify-HMDL (valid PASS + 1-byte tampered fail-closed REJECT)
        run_cmd([TRAIN_BIN, "verify-hmdl", "--model", str(model_path), "--pk", str(pk_path)])
        tampered = art / "tampered.hmdl"
        raw = bytearray(model_path.read_bytes())
        raw[len(raw) // 2] ^= 0x01
        tampered.write_bytes(bytes(raw))
        cp_bad = run_cmd([TRAIN_BIN, "verify-hmdl", "--model", str(tampered), "--pk", str(pk_path)], check=False)
        assert cp_bad.returncode != 0, "tampered .hmdl was NOT rejected!"

        return (
            f"keygen (1952B pk, 0600 sk), extract-caddy (benign+attack), gen-sim (240w), "
            f"v4 train (QAT+OE+PU-trim -> {model_path.stat().st_size // 1024} KiB .hmdl), verify + tamper fail-closed ok"
        )

    def test_live_sentinel_sidecar_landlock_peercred_bridge_and_failopen() -> str:
        assert Path(SENTINEL_BIN).is_file(), f"haldir-sentinel missing at {SENTINEL_BIN}"
        assert model_path.is_file(), "requires trained .hmdl from Case 17a"

        ver = run_cmd([SENTINEL_BIN, "--version"]).stdout.strip()
        bin_bytes = Path(SENTINEL_BIN).stat().st_size

        # 1. Fail-closed checks: world-readable secret (0644) and tampered .hmdl MUST refuse startup
        bad_sec = art / "world-readable.key"
        bad_sec.write_text("0123456789abcdef0123456789abcdef\n")
        os.chmod(bad_sec, 0o644)
        cp_ws = run_cmd([
            SENTINEL_BIN, "--socket", str(art / "bad1.sock"),
            "--model", str(model_path), "--model-pk", str(pk_path),
            "--secret-file", str(bad_sec),
        ], check=False)
        assert cp_ws.returncode != 0, "sentinel accepted world-readable 0644 secret!"

        good_sec = art / "sentinel.key"
        good_sec.write_text("haldir-e2e-sentinel-blake3-shared-secret-key-2026\n")
        os.chmod(good_sec, 0o600)

        cp_tm = run_cmd([
            SENTINEL_BIN, "--socket", str(art / "bad2.sock"),
            "--model", str(art / "tampered.hmdl"), "--model-pk", str(pk_path),
            "--secret-file", str(good_sec),
        ], check=False)
        assert cp_tm.returncode != 0, "sentinel loaded tampered .hmdl!"

        # 2. Launch live `haldir-sentinel` WITH Linux Landlock ABI::V5 enabled (NO --no-sandbox!) & SO_PEERCRED
        sock_dir = art / "run"
        sock_dir.mkdir(mode=0o755, exist_ok=True)
        os.chmod(art, 0o755)
        sock_path = sock_dir / "sentinel.sock"
        srv, up_port = start_threaded_http_server(_SentinelShopOrigin)
        try:
            with SentinelDaemon(
                sock_path=sock_path,
                model_path=model_path,
                pk_path=pk_path,
                secret_file=good_sec,
                allow_uid=0,
                workers=2,
                no_sandbox=False,
            ) as sidecar:
                smode = os.stat(sock_path).st_mode & 0o777
                assert smode == 0o660, f"sentinel socket mode {oct(smode)} != 0660"

                # 3. SO_PEERCRED unauthorized UID rejection test (connect as uid=65534/nobody)
                os.chmod(sock_path, 0o666)  # Allow OS connect so kernel SO_PEERCRED check is exercised!
                peercred_py = (
                    f"import socket, sys; s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); "
                    f"s.settimeout(2.0); s.connect({str(sock_path)!r}); "
                    f"s.sendall(b'\\x00' * 112); d = s.recv(16); print('EOF' if d == b'' else len(d))"
                )
                cp_unauth = subprocess.run(
                    ["su", "-s", "/bin/sh", "nobody", "-c", f"python3 -c {peercred_py!r}"],
                    capture_output=True, text=True, timeout=5,
                )
                assert cp_unauth.returncode != 0 or "EOF" in cp_unauth.stdout, (
                    f"unauthorized UID was not rejected by SO_PEERCRED: rc={cp_unauth.returncode} out={cp_unauth.stdout!r} err={cp_unauth.stderr!r}"
                )
                os.chmod(sock_path, 0o660)

                # 4. Wire real `haldir` daemon to `haldir-sentinel` (shadow mode) & stream live traffic
                cfg = art / "haldir-sentinel.toml"
                run_cmd([HALDIR_BIN, "init", "--output", str(cfg), "--data-dir", str(art / "data")])
                cfg.write_text(f"""
mode = "inline"
shadow_mode = false
trusted_proxies = ["127.0.0.1/8"]
allowlist_cidrs = ["198.51.100.250/32"]
[http]
enabled = true
listen_addr = "127.0.0.1:18420"
admin_listen_addr = "127.0.0.1:19420"
upstream_url = "http://127.0.0.1:{up_port}"
[ssh]
enabled = false
[storage]
sqlite_path = "{art}/data/haldir.db"
[sentinel]
enabled = true
socket_path = "{sock_path}"
mode = "shadow"
secret_env = "HALDIR_SENTINEL_SECRET"
min_window_events = 6
""")
                env = {"HALDIR_SENTINEL_SECRET_FILE": str(good_sec)}
                with HaldirDaemon(cfg, admin_port=19420, env=env) as daemon:
                    assert wait_until(lambda: daemon.metric_sum("haldir_sentinel_connected") == 1.0, timeout=8.0), (
                        "haldir did not connect to haldir-sentinel Unix socket!"
                    )
                    # haldir doctor --json verifies sentinel UDS health
                    doc = json.loads(run_cmd([HALDIR_BIN, "doctor", "--config", str(cfg), "--json"], env=env).stdout)
                    assert doc["healthy"] is True, f"doctor unhealthy with sentinel: {doc}"

                    # Stream 40 real requests (benign + bursty probe + allowlisted IP)
                    for i in range(20):
                        st, _, body = http_req(
                            f"http://127.0.0.1:18420/shop/item-{i}",
                            headers={"X-Forwarded-For": "198.51.100.201", "User-Agent": "Mozilla/5.0"},
                        )
                        assert st == 200 and b"SENTINEL_ORIGIN_OK" in body
                    for i in range(20):
                        st, _, _ = http_req(
                            f"http://127.0.0.1:18420/api/probe-{i}",
                            headers={"X-Forwarded-For": "203.0.113.202", "User-Agent": "Scanner/1"},
                        )
                        assert st == 200

                    assert wait_until(lambda: daemon.metric_sum("haldir_sentinel_events_sent_total") >= 40.0, timeout=5.0)
                    sent_n = int(daemon.metric_sum("haldir_sentinel_events_sent_total"))
                    rej_n = int(daemon.metric_sum("haldir_sentinel_verdict_rejected_total"))
                    assert rej_n == 0, f"unexpected sentinel MAC/verdict rejections: {rej_n}"
                    s_rss_mb = round(sidecar.rss_kib() / 1024.0, 1)

                    # 5. SIGKILL Fail-Open Resilience: kill sidecar mid-traffic -> haldir keeps serving 200 OK!
                    sidecar.stop(signal.SIGKILL)
                    for i in range(10):
                        st_fo, _, b_fo = http_req(
                            f"http://127.0.0.1:18420/failopen-{i}",
                            headers={"X-Forwarded-For": "198.51.100.205", "User-Agent": "Mozilla/5.0"},
                        )
                        assert st_fo == 200 and b"SENTINEL_ORIGIN_OK" in b_fo, f"fail-open failed at {i}: HTTP {st_fo}"

            return (
                f"{ver} ({bin_bytes // 1024} KiB, Landlock ON, 0660 UDS, RSS={s_rss_mb} MiB): "
                f"0644/tamper fail-closed, SO_PEERCRED uid=65534 rejected, conn=1, sent={sent_n}, "
                f"verdict_rej=0, SIGKILL fail-open 10/10 200 OK"
            )
        finally:
            srv.shutdown()
            shared_dir.cleanup()

    runner.case("D17", "haldir-sentinel-train ML pipeline (keygen, extract-caddy, gen-sim, v4 train QAT+OE, verify)", test_sentinel_train_full_pipeline_and_tamper_fail_closed)
    runner.case("D17", "Live haldir-sentinel sidecar (Landlock ABI::V5, SO_PEERCRED, UDS bridge, SIGKILL fail-open)", test_live_sentinel_sidecar_landlock_peercred_bridge_and_failopen)
