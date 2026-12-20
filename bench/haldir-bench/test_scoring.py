"""Unit and real-loopback verification tests for Haldir-Bench scoring & harnesses.

Run with:
    python3 -m unittest bench/haldir-bench/test_scoring.py
"""

from __future__ import annotations

import json
import math
from pathlib import Path
import socket
import sys
import threading
import unittest

# Ensure `bench/haldir-bench` is importable regardless of working directory.
_BENCH_DIR = Path(__file__).resolve().parent
if str(_BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(_BENCH_DIR))

from pillars.harnesses import (  # noqa: E402
    HaldirLiveEnv,
    LoopbackUpstream,
    LoopbackWebhookSink,
    free_port,
    hmac_sha256_sig,
    http_request,
    set_toml_key,
)
from pillars.scoring import (  # noqa: E402
    PILLAR_MAX_POINTS,
    BenchmarkReport,
    CheckResult,
    ConfusionMatrix,
    Disqualifier,
    PillarScore,
    compute_hqi,
    render_markdown_report,
    render_terminal_scorecard,
)


def _sample_pillars(scores: dict[str, float]) -> list[PillarScore]:
    names = {
        "classification": "Classification (MCC)",
        "ai_entrapment": "AI Entrapment & Fidelity",
        "cost_asymmetry": "Cost Asymmetry",
        "security_boundary": "Security Boundaries",
        "ops_resilience": "SRE Bulkhead & Ops",
        "multi_protocol": "Multi-Protocol & Signed",
    }
    out: list[PillarScore] = []
    for key, max_pts in PILLAR_MAX_POINTS.items():
        val = scores.get(key, max_pts)
        passed = val >= (max_pts * 0.8)
        out.append(
            PillarScore(
                key=key,
                name=names[key],
                score=val,
                max_points=max_pts,
                metrics={"ratio": round(val / max_pts, 4)},
                checks=[
                    CheckResult(
                        id=f"{key}-01",
                        pillar=key,
                        name=f"{names[key]} primary check",
                        passed=passed,
                        detail="ok" if passed else "below threshold | saw drift",
                        latency_ms=12.5,
                        category=key,
                    )
                ],
            )
        )
    return out


class TestConfusionMatrixMath(unittest.TestCase):
    def test_perfect_classifier(self) -> None:
        cm = ConfusionMatrix(tp=45, tn=55, fp=0, fn=0, out_of_scope_total=5, out_of_scope_caught=1)
        self.assertAlmostEqual(cm.tpr(), 1.0, places=9)
        self.assertAlmostEqual(cm.fpr(), 0.0, places=9)
        self.assertAlmostEqual(cm.precision(), 1.0, places=9)
        self.assertAlmostEqual(cm.f1(), 1.0, places=9)
        self.assertAlmostEqual(cm.mcc(), 1.0, places=9)

    def test_inverted_classifier(self) -> None:
        cm = ConfusionMatrix(tp=0, tn=0, fp=20, fn=30)
        self.assertAlmostEqual(cm.tpr(), 0.0, places=9)
        self.assertAlmostEqual(cm.fpr(), 1.0, places=9)
        self.assertAlmostEqual(cm.precision(), 0.0, places=9)
        self.assertAlmostEqual(cm.f1(), 0.0, places=9)
        self.assertAlmostEqual(cm.mcc(), -1.0, places=9)

    def test_exact_nontrivial_mcc(self) -> None:
        cm = ConfusionMatrix(tp=40, tn=48, fp=2, fn=10)
        expected_mcc = (40 * 48 - 2 * 10) / math.sqrt(42 * 50 * 50 * 58)
        self.assertAlmostEqual(cm.tpr(), 40 / 50, places=9)
        self.assertAlmostEqual(cm.fpr(), 2 / 50, places=9)
        self.assertAlmostEqual(cm.precision(), 40 / 42, places=9)
        expected_f1 = 2 * (40 / 42) * (40 / 50) / ((40 / 42) + (40 / 50))
        self.assertAlmostEqual(cm.f1(), expected_f1, places=9)
        self.assertAlmostEqual(cm.mcc(), expected_mcc, places=12)

    def test_zero_denominator_safety(self) -> None:
        cases = [
            ConfusionMatrix(),
            ConfusionMatrix(tp=10, tn=0, fp=0, fn=0),
            ConfusionMatrix(tp=0, tn=10, fp=0, fn=0),
            ConfusionMatrix(tp=0, tn=10, fp=0, fn=10),
            ConfusionMatrix(tp=10, tn=0, fp=10, fn=0),
        ]
        for cm in cases:
            self.assertEqual(cm.mcc(), 0.0)
            self.assertTrue(math.isfinite(cm.tpr()))
            self.assertTrue(math.isfinite(cm.fpr()))
            self.assertTrue(math.isfinite(cm.precision()))
            self.assertTrue(math.isfinite(cm.f1()))

    def test_independent_random_mcc_is_zero(self) -> None:
        cm = ConfusionMatrix(tp=25, tn=25, fp=25, fn=25)
        self.assertAlmostEqual(cm.mcc(), 0.0, places=12)


class TestHQIScoringAndGrades(unittest.TestCase):
    def test_pillar_weights_sum_to_100(self) -> None:
        self.assertAlmostEqual(sum(PILLAR_MAX_POINTS.values()), 100.0, places=9)
        self.assertEqual(
            PILLAR_MAX_POINTS,
            {
                "classification": 25.0,
                "ai_entrapment": 20.0,
                "cost_asymmetry": 15.0,
                "security_boundary": 15.0,
                "ops_resilience": 15.0,
                "multi_protocol": 10.0,
            },
        )

    def test_grade_and_verdict_boundaries(self) -> None:
        cases = [
            (100.0, "A+", "PASS"),
            (95.0, "A+", "PASS"),
            (94.99, "A", "PASS"),
            (90.0, "A", "PASS"),
            (89.99, "A-", "PASS"),
            (85.0, "A-", "PASS"),
            (84.99, "B+", "PASS"),
            (80.0, "B+", "PASS"),
            (79.99, "B", "WARN"),
            (75.0, "B", "WARN"),
            (74.99, "C", "WARN"),
            (65.0, "C", "WARN"),
            (64.99, "D", "FAIL"),
            (50.0, "D", "FAIL"),
            (49.99, "F", "FAIL"),
            (0.0, "F", "FAIL"),
        ]
        for target_score, expected_grade, expected_verdict in cases:
            pillars = [PillarScore("total", "Total", target_score, 100.0)]
            score, grade, verdict = compute_hqi(pillars, [])
            self.assertEqual(score, round(target_score, 2))
            self.assertEqual(grade, expected_grade, f"score={target_score}")
            self.assertEqual(verdict, expected_verdict, f"score={target_score}")

    def test_clamping_and_rounding(self) -> None:
        high_score, high_grade, high_verdict = compute_hqi(
            [PillarScore("a", "A", 70.0, 50.0), PillarScore("b", "B", 50.0, 50.0)],
            [],
        )
        self.assertEqual(high_score, 100.0)
        self.assertEqual(high_grade, "A+")
        self.assertEqual(high_verdict, "PASS")

        low_score, low_grade, low_verdict = compute_hqi(
            [PillarScore("a", "A", -10.0, 50.0)],
            [],
        )
        self.assertEqual(low_score, 0.0)
        self.assertEqual(low_grade, "F")
        self.assertEqual(low_verdict, "FAIL")

        rounded_score, _, _ = compute_hqi(
            [
                PillarScore("a", "A", 33.334, 50.0),
                PillarScore("b", "B", 33.334, 50.0),
            ],
            [],
        )
        self.assertEqual(rounded_score, 66.67)

    def test_disqualifier_overrides_perfect_score(self) -> None:
        pillars = _sample_pillars({})
        dq = Disqualifier(
            code="ALLOWLIST_VIOLATION",
            reason="Allowlisted CIDR was blocked",
            evidence="10.99.0.5 received HTTP 403 on /.env",
        )
        score, grade, verdict = compute_hqi(pillars, [dq])
        self.assertEqual(score, 100.0)
        self.assertEqual(grade, "DISQUALIFIED")
        self.assertEqual(verdict, "FAIL")


class TestReportSerializationAndRendering(unittest.TestCase):
    def _build_report(self, disqualified: bool = False) -> BenchmarkReport:
        pillars = _sample_pillars(
            {
                "classification": 24.5,
                "ai_entrapment": 19.0,
                "cost_asymmetry": 14.0,
                "security_boundary": 15.0 if not disqualified else 9.0,
                "ops_resilience": 14.5,
                "multi_protocol": 9.5,
            }
        )
        dqs = (
            [
                Disqualifier(
                    code="PASSIVE_BOUNDARY_BREACH",
                    reason="Deception body leaked external URL",
                    evidence="https://evil.example/exfil found in maze node",
                )
            ]
            if disqualified
            else []
        )
        hqi, grade, verdict = compute_hqi(pillars, dqs)
        return BenchmarkReport(
            version="1.0.0",
            binary_path="/usr/local/bin/haldir",
            host_os="Linux x86_64",
            timestamp_utc="2026-12-20T12:00:00Z",
            duration_secs=14.32,
            baseline_caught=1,
            baseline_total=40,
            confusion=ConfusionMatrix(
                tp=39,
                tn=30,
                fp=0,
                fn=1,
                out_of_scope_total=8,
                out_of_scope_caught=2,
            ),
            pillars=pillars,
            disqualifiers=dqs,
            hqi_score=hqi,
            grade=grade,
            verdict=verdict,
        )

    def test_json_round_trip(self) -> None:
        report = self._build_report(disqualified=False)
        payload = report.to_dict()
        encoded = json.dumps(payload, indent=2)
        decoded = json.loads(encoded)

        self.assertEqual(decoded["hqi_score"], 96.5)
        self.assertEqual(decoded["grade"], "A+")
        self.assertEqual(decoded["verdict"], "PASS")
        self.assertEqual(decoded["baseline_caught"], 1)
        self.assertEqual(decoded["baseline_total"], 40)
        self.assertEqual(len(decoded["pillars"]), 6)
        self.assertAlmostEqual(decoded["confusion"]["tpr"], 39 / 40, places=5)
        self.assertEqual(decoded["confusion"]["fpr"], 0.0)
        self.assertEqual(decoded["confusion"]["out_of_scope_total"], 8)

    def test_terminal_scorecard_clean_and_disqualified(self) -> None:
        ok_report = self._build_report(disqualified=False)
        card = render_terminal_scorecard(ok_report)
        self.assertNotIn("\x1b", card)
        self.assertIn("96.50 / 100.00", card)
        self.assertIn("A+", card)
        self.assertIn("PASS", card)
        self.assertIn("Without Haldir", card)
        self.assertIn("With Haldir", card)
        self.assertIn("MCC", card)
        self.assertIn("HARD DISQUALIFIERS: NONE", card)
        self.assertIn("ALL CHECKS PASSED", card)

        bad_report = self._build_report(disqualified=True)
        bad_card = render_terminal_scorecard(bad_report)
        self.assertIn("DISQUALIFIED", bad_card)
        self.assertIn("PASSIVE_BOUNDARY_BREACH", bad_card)
        self.assertIn("FAILED CHECKS", bad_card)

    def test_markdown_report_contains_tables_and_escapes_pipes(self) -> None:
        report = self._build_report(disqualified=True)
        md = render_markdown_report(report)
        self.assertIn("# Haldir-Bench Quality Evaluation Report", md)
        self.assertIn("## Hard Disqualifiers", md)
        self.assertIn("## A/B Effectiveness Comparison (Without vs With Haldir)", md)
        self.assertIn("## Classification Confusion Matrix & OWASP/GoTestWAF Metrics", md)
        self.assertIn("## Pillar Breakdown (HQI 0–100)", md)
        self.assertIn("## Failed Checks", md)
        self.assertIn("## Methodology", md)
        self.assertIn("PASSIVE_BOUNDARY_BREACH", md)
        self.assertIn("below threshold \\| saw drift", md)


class TestLoopbackHarnessesRealIO(unittest.TestCase):
    def test_raw_path_preservation_and_chunked_decoding(self) -> None:
        captured_request_line: list[str] = []
        port = free_port()
        ready = threading.Event()

        def raw_server() -> None:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind(("127.0.0.1", port))
                srv.listen(4)
                ready.set()
                conn, _ = srv.accept()
                with conn:
                    data = conn.recv(4096).decode("latin-1")
                    captured_request_line.append(data.split("\r\n", 1)[0])
                    resp = (
                        b"HTTP/1.1 200 OK\r\n"
                        b"X-Custom-Header: Alpha\r\n"
                        b"Transfer-Encoding: chunked\r\n"
                        b"\r\n"
                        b"5\r\nhello\r\n"
                        b"6;ext=1\r\n world\r\n"
                        b"0\r\n\r\n"
                    )
                    conn.sendall(resp)

        t = threading.Thread(target=raw_server, daemon=True)
        t.start()
        self.assertTrue(ready.wait(timeout=2.0))

        raw_path = "/%2525252e%2525252e/.env?x=%00"
        status, headers, body, elapsed_ms = http_request(
            "127.0.0.1", port, "GET", raw_path, timeout=3.0
        )
        t.join(timeout=2.0)

        self.assertEqual(status, 200)
        self.assertEqual(headers.get("x-custom-header"), "Alpha")
        self.assertEqual(body, b"hello world")
        self.assertGreaterEqual(elapsed_ms, 0.0)
        self.assertEqual(captured_request_line[0], f"GET {raw_path} HTTP/1.1")

    def test_loopback_upstream_routes_and_hit_tracking(self) -> None:
        with LoopbackUpstream() as up:
            s1, h1, b1, _ = http_request("127.0.0.1", up.port, "GET", "/")
            self.assertEqual(s1, 200)
            self.assertIn("text/html", h1["content-type"])
            self.assertIn(b"Target App", b1)

            s2, h2, b2, _ = http_request("127.0.0.1", up.port, "GET", "/robots.txt")
            self.assertEqual(s2, 200)
            self.assertIn("text/plain", h2["content-type"])
            self.assertIn(b"User-agent: *", b2)

            s3, h3, b3, _ = http_request(
                "127.0.0.1", up.port, "POST", "/api/orders", body=b'{"item":"x"}'
            )
            self.assertEqual(s3, 200)
            self.assertEqual(json.loads(b3)["orders"], [1, 2, 3])
            self.assertIn("application/json", h3["content-type"])

            s4, _, b4, _ = http_request("127.0.0.1", up.port, "GET", "/api/orders/42")
            self.assertEqual(s4, 200)
            self.assertEqual(json.loads(b4)["order_id"], "42")

            for ok_path in ("/search?q=test", "/login", "/ok"):
                st, _, _, _ = http_request("127.0.0.1", up.port, "GET", ok_path)
                self.assertEqual(st, 200, ok_path)

            for nf_path in ("/.well-known/agent.json", "/llms.txt"):
                st, _, _, _ = http_request("127.0.0.1", up.port, "GET", nf_path)
                self.assertEqual(st, 404, nf_path)

            self.assertEqual(up.get_hits(), 9)
            self.assertEqual(len(up.hits_log), 9)
            up.reset_hits()
            self.assertEqual(up.get_hits(), 0)
            self.assertEqual(len(up.hits_log), 0)

    def test_loopback_webhook_sink_verifies_hmac_and_mldsa(self) -> None:
        secret = "test-webhook-secret-value"
        payload = b'{"action":"block","actor":"198.51.100.9"}'
        valid_sig = hmac_sha256_sig(secret, payload)

        with LoopbackWebhookSink(webhook_secret=secret) as sink:
            s1, _, _, _ = http_request(
                "127.0.0.1",
                sink.port,
                "POST",
                "/webhook",
                headers={
                    "Content-Type": "application/json",
                    "X-Haldir-Signature-256": valid_sig,
                    "X-Haldir-Signature-ML-DSA-65": "base64url-pq-sig-sample",
                    "Idempotency-Key": "abcd1234",
                },
                body=payload,
            )
            self.assertEqual(s1, 200)

            s2, _, _, _ = http_request(
                "127.0.0.1",
                sink.port,
                "POST",
                "/webhook",
                headers={
                    "Content-Type": "application/json",
                    "X-Haldir-Signature-256": "sha256=deadbeef",
                },
                body=payload,
            )
            self.assertEqual(s2, 200)

            self.assertEqual(sink.total_deliveries, 2)
            self.assertEqual(sink.valid_hmac_count, 1)
            self.assertEqual(sink.mldsa_present_count, 1)

    def test_toml_patcher_produces_valid_inline_config(self) -> None:
        starter = """# Generated by haldir init
mode = "standalone"
shadow_mode = false
allowlist_cidrs = []
trusted_proxies = ["127.0.0.1/8", "::1/128"]
nat_safe_inline_blocking = false

[http]
enabled = true
listen_addr = "127.0.0.1:8080"
admin_listen_addr = "127.0.0.1:9090"
check_listen_addr = "127.0.0.1:9091"
inline_proxy_permits = 1024
tarpit_permits = 256
inject_web_canaries = false
maze_template = "wordpress"
allowed_origin = "http://127.0.0.1:8080"

[ssh]
enabled = true
listen_addr = "127.0.0.1:2222"

[canary]
active_key_version = 1
secret_env = "HALDIR_CANARY_SECRET"
ingest_secret_env = "HALDIR_INGEST_SECRET"

[enforce]
firewall_backend = "none"
"""
        env = HaldirLiveEnv(binary_path="/bin/true", auto_start=False)
        try:
            patched = env._apply_bench_inline_config(starter)
            patched = set_toml_key(patched, "http", "tarpit_permits", "48")
        finally:
            env.stop()

        if sys.version_info >= (3, 11):
            import tomllib

            parsed = tomllib.loads(patched)
            self.assertEqual(parsed["mode"], "inline")
            self.assertFalse(parsed["shadow_mode"])
            self.assertEqual(parsed["allowlist_cidrs"], ["10.99.0.0/24"])
            self.assertEqual(parsed["trusted_proxies"], ["127.0.0.1/8"])
            self.assertTrue(parsed["nat_safe_inline_blocking"])
            self.assertEqual(parsed["http"]["tarpit_permits"], 48)
            self.assertEqual(parsed["http"]["inline_proxy_permits"], 512)
            self.assertTrue(parsed["http"]["inject_web_canaries"])
            self.assertTrue(parsed["http"]["exploit_traps"])
            self.assertEqual(parsed["http"]["maze_template"], "wordpress")
            self.assertEqual(
                parsed["http"]["upstream_url"], f"http://127.0.0.1:{env.upstream_port}"
            )
            self.assertEqual(
                parsed["ssh"]["listen_addr"], f"127.0.0.1:{env.ssh_port}"
            )
            self.assertEqual(
                parsed["canary"]["ingest_secret_env"], "HALDIR_INGEST_SECRET"
            )
            self.assertEqual(
                parsed["enforce"]["webhook_secret_env"], "HALDIR_WEBHOOK_SECRET"
            )
            self.assertEqual(parsed["enforce"]["webhook_url"], env.webhook_sink.url)


if __name__ == "__main__":
    unittest.main()
