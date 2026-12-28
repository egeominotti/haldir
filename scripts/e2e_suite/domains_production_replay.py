"""E2E Domain D19: replay of defects first seen on live v0.3.6 servers."""
from __future__ import annotations

import http.server
import json
import os
import sqlite3
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from domains_deception_kernel import _ensure_tetragon_running
from harness import (
    HALDIR_BIN, HaldirDaemon, SuiteRunner, WebSocketEchoServer, http_req, raw_http, run_cmd, start_threaded_http_server, wait_until,
)

CHECK_PORT, ADMIN_PORT, TARPIT_PORT = 18791, 19790, 18780
CADDY_VERSION = "2.11.4"
BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"

SECRET_PATHS = [
    "/.env", "/api/.env", "/backend/.env", "/httpdocs/.env", "/.env.aws", "/sftp-config.json",
    "/public/sftp-config.json", "/.vscode/sftp.json", "/.ftpconfig", "/.git/HEAD", "/.npmrc",
]
CLEAN_PATHS = [
    "/", "/shop/", "/product/blue-shirt/", "/cart/", "/checkout/", "/my-account/", "/blog/how-to-backup-your-photos/",
    "/downloads/backup-guide.zip", "/files/catalogue.zip", "/docs/environment/", "/.well-known/openid-configuration",
    "/.well-known/apple-app-site-association", "/robots.txt", "/sitemap.xml", "/wp-content/uploads/2026/01/photo.jpg",
    "/assets/app.js.map", "/wp-json/wp/v2/posts?page=2", "/?s=env+jacket", "/api/products?sort=price",
]


def _config(d: Path, *, rpm: int = 120, tarpit_ttl: int = 1800, waf_mode: str = "tarpit",
            nat_safe: bool = True, extra: str = "") -> Path:
    cfg = d / "h.toml"
    run_cmd([HALDIR_BIN, "init", "--output", str(cfg), "--data-dir", str(d / "data")])
    cfg.write_text(f"""
mode = "forward_auth"
shadow_mode = false
trusted_proxies = ["127.0.0.1/8"]
nat_safe_inline_blocking = {str(nat_safe).lower()}
[http]
enabled = true
listen_addr = "127.0.0.1:{TARPIT_PORT}"
admin_listen_addr = "127.0.0.1:{ADMIN_PORT}"
check_listen_addr = "127.0.0.1:{CHECK_PORT}"
exploit_traps = true
[ssh]
enabled = false
[storage]
sqlite_path = "{d}/data/haldir.db"
[classifier]
tarpit_ttl_secs = {tarpit_ttl}
[observability]
audit_jsonl_path = "{d}/data/audit.jsonl"
[waf]
enabled = true
mode = "{waf_mode}"
rate_limit_rpm = {rpm}
{extra}
""")
    return cfg


def _check(ip: str, uri: str, method: str = "GET", ua: str = BROWSER) -> str:
    """Asks the real data-plane listener like a reverse proxy does; returns allow | tarpit | block."""
    _, hdrs, _ = http_req(f"http://127.0.0.1:{CHECK_PORT}/_haldir/check", timeout=10.0, headers={
        "X-Original-URI": uri, "X-Forwarded-Uri": uri, "X-Forwarded-Method": method, "X-Forwarded-Host": "example.com",
        "X-Haldir-Client-IP": ip, "X-Real-IP": ip, "X-Forwarded-For": ip, "User-Agent": ua,
        "Accept": "text/html,application/xhtml+xml", "Accept-Language": "en-US,en;q=0.9",
    })
    if hdrs.get("x-haldir-action") == "tarpit":
        return "tarpit"
    return hdrs.get("x-haldir-decision", "allow")


def _audit(d: Path) -> list[dict]:
    rows = []
    for line in (d / "data/audit.jsonl").read_text(errors="replace").splitlines():
        if line.startswith("{"):
            rows.append(json.loads(line))
    return rows


def run_d19_production_replay(runner: SuiteRunner) -> None:
    def _ban_lengths(offence: str, nat_safe: bool) -> list[float]:
        """Offends three times, each time with a new User-Agent and only after the last ban ended."""
        ip, lengths = "198.51.100.40", []
        with tempfile.TemporaryDirectory() as td:
            # rpm=0 switches the rate limit off, so that polling for the end of a ban is no offence itself.
            with HaldirDaemon(_config(Path(td), tarpit_ttl=3, rpm=0, nat_safe=nat_safe), admin_port=ADMIN_PORT):
                for i in range(3):
                    ua = f"{BROWSER} v{i}"
                    assert _check(ip, offence, ua=ua) != "allow", "the offence did not contain the visitor"
                    t0 = time.monotonic()
                    assert wait_until(lambda: _check(ip, "/", ua=ua) == "allow", timeout=60, interval=0.2), "ban never ended"
                    lengths.append(round(time.monotonic() - t0, 1))
        assert lengths[2] >= 1.8 * lengths[0], f"a repeat offender with a new User-Agent gets the same ban again (nat_safe={nat_safe}): {lengths}s"
        return lengths

    def _both_modes(offence: str) -> str:
        # The live servers ban sessions (nat_safe_inline_blocking = true); the built-in default bans addresses.
        return "; ".join(f"nat_safe={m}: {_ban_lengths(offence, m)}s" for m in (True, False))

    def repeat_trap_offender_gets_longer_bans() -> str:
        return _both_modes("/.env.production")

    def repeat_waf_offender_gets_longer_bans() -> str:
        return _both_modes("/search?q=1%27+UNION+SELECT+username,password+FROM+users--")

    def slow_login_brute_force_is_contained() -> str:
        attempts = 180  # the default limit is 150 sign-in POSTs in 24 hours
        with tempfile.TemporaryDirectory() as td:
            # rpm=0 switches the per-minute limit off: only a guard for slow attacks can find these attempts.
            with HaldirDaemon(_config(Path(td), rpm=0), admin_port=ADMIN_PORT) as daemon:
                allowed = 0
                xmlrpc_contained = 0
                for i in range(attempts):
                    if _check("198.51.100.41", "/wp-login.php", "POST", f"{BROWSER} r{i % 5}") == "allow":
                        allowed += 1
                    # Jetpack and mobile apps share this path with attackers, so by default it is only reported.
                    if _check("198.51.100.45", "/xmlrpc.php", "POST") != "allow":
                        xmlrpc_contained += 1
                for i in range(6):
                    assert _check("198.51.100.42", "/wp-login.php", "POST") == "allow", f"a person who mistyped {i + 1}x was contained"
                reported = int(daemon.metric_sum("haldir_waf_detections_total"))
        assert allowed < attempts, f"{attempts} login attempts from one address were all allowed"
        assert xmlrpc_contained == 0, f"{xmlrpc_contained} XML-RPC calls contained by default"
        assert reported >= 2, f"XML-RPC abuse was not reported ({reported} detections)"
        return f"{allowed}/{attempts} attempts allowed before containment; XML-RPC reported, not contained; 6 mistyped passwords stay free"

    def secret_probes_are_trapped_and_clean_paths_are_not() -> str:
        with tempfile.TemporaryDirectory() as td:
            with HaldirDaemon(_config(Path(td)), admin_port=ADMIN_PORT):
                missed = [p for i, p in enumerate(SECRET_PATHS) if _check(f"203.0.113.{i + 1}", p) == "allow"]
                hit = [p for i, p in enumerate(CLEAN_PATHS) if _check(f"203.0.113.{i + 100}", p) != "allow"]
        assert not hit, f"clean paths contained: {hit}"
        assert not missed, f"secret-file probes allowed: {missed}"
        return f"{len(SECRET_PATHS)} probes trapped, {len(CLEAN_PATHS)} clean paths allowed"

    def audit_names_the_path_and_stays_small() -> str:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            with HaldirDaemon(_config(d, rpm=30, waf_mode="detect"), admin_port=ADMIN_PORT) as daemon:
                for i in range(1000):
                    _check("198.51.100.43", f"/obituaries/?page={i}")
                _check("198.51.100.44", "/.env.production?token=TOPSECRET")
                time.sleep(1.0)
                counted = int(daemon.metric_sum("haldir_waf_detections_total"))
            rows = _audit(d)
        waf = [r for r in rows if r.get("event") == "waf_detection"]
        sec = [r for r in rows if r.get("event_kind") == "security_audit"]
        assert counted >= 900, f"metrics lost detections: {counted}"
        assert len(waf) <= 50, f"{len(waf)} log lines for one client over the limit"
        assert sec and any(".env.production" in str(r.get("path", "")) for r in sec), "the security event does not name the path"
        assert "TOPSECRET" not in json.dumps(rows), "a query string reached the audit log"
        return f"{counted} detections counted in metrics, {len(waf)} log lines, path recorded without its query"

    def operator_commands_find_the_installed_config() -> str:
        target = Path("/etc/haldir/haldir.toml")
        assert not target.exists(), "refusing to touch an existing /etc/haldir/haldir.toml"
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as elsewhere:
            cfg = _config(Path(td))
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(cfg.read_text())
            try:
                with HaldirDaemon(cfg, admin_port=ADMIN_PORT):
                    cp = subprocess.run([HALDIR_BIN, "bans", "list", "--json"], cwd=elsewhere, capture_output=True, text=True, timeout=20)
                    assert cp.returncode == 0, f"bans list failed: {cp.stderr.strip()[:200]}"
                    json.loads(cp.stdout)
                    bad = subprocess.run([HALDIR_BIN, "bans", "list", "--config", "/nonexistent.toml"], cwd=elsewhere, capture_output=True, text=True, timeout=20)
                    assert bad.returncode != 0, "an explicit --config that does not exist was silently replaced"
            finally:
                target.unlink()
        return "found /etc/haldir/haldir.toml from another directory; an explicit wrong path still fails"

    def start_caddy(d: Path, up_port: int) -> subprocess.Popen[bytes]:
        """Runs a real Caddy on 127.0.0.1:18777 with the shipped Caddyfile in front of `up_port`."""
        caddy = Path("/usr/local/bin/caddy-e2e")
        if not caddy.exists():
            url = f"https://github.com/caddyserver/caddy/releases/download/v{CADDY_VERSION}/caddy_{CADDY_VERSION}_linux_amd64.tar.gz"
            run_cmd(["bash", "-c", f"set -e; t=$(mktemp -d); curl -fsSL {url} | tar -xzf - -C $t caddy; install -m0755 $t/caddy {caddy}; rm -rf $t"], timeout=120)
        here = Path(__file__).resolve()
        roots = (Path("/root/haldir-src"), here.parents[1], here.parents[2])
        tpl = next((r / "deploy/proxies/Caddyfile" for r in roots if (r / "deploy/proxies/Caddyfile").exists()), None)
        assert tpl is not None, "deploy/proxies/Caddyfile not found"
        conf = d / "Caddyfile"
        conf.write_text("{\n\tadmin off\n\tauto_https off\n}\n" + tpl.read_text()
                        .replace("example.internal {", "http://127.0.0.1:18777 {")
                        .replace("127.0.0.1:9091", f"127.0.0.1:{CHECK_PORT}")
                        .replace("127.0.0.1:8080", f"127.0.0.1:{TARPIT_PORT}")
                        .replace("127.0.0.1:3000", f"127.0.0.1:{up_port}"))
        run_cmd([str(caddy), "validate", "--adapter", "caddyfile", "--config", str(conf)])
        with open(d / "caddy.log", "wb") as log:
            return subprocess.Popen([str(caddy), "run", "--adapter", "caddyfile", "--config", str(conf)], stdout=log, stderr=log,
                                    env={**os.environ, "HOME": str(d)})

    def caddy_template_passes_websockets() -> str:
        app = WebSocketEchoServer()
        proc = None

        def handshake(connection: str = "Upgrade", upgrade: str = "websocket") -> bytes:
            return raw_http("127.0.0.1", 18777, (
                f"GET /chat HTTP/1.1\r\nHost: 127.0.0.1:18777\r\nUser-Agent: {BROWSER}\r\nAccept-Language: en\r\n"
                f"Connection: {connection}\r\nUpgrade: {upgrade}\r\nSec-WebSocket-Version: 13\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").encode(), timeout=2).split(b"\r\n")[0]

        def started() -> bool:
            try:
                return bool(handshake())
            except OSError:
                return False
        try:
            with tempfile.TemporaryDirectory() as td:
                d = Path(td)
                proc = start_caddy(d, app.port)
                with HaldirDaemon(_config(d), admin_port=ADMIN_PORT):
                    assert wait_until(started, timeout=10), "caddy did not start"
                    seen = {
                        "haldir up": handshake(),
                        "Firefox": handshake("keep-alive, Upgrade"),
                        "h2c": handshake(upgrade="h2c"),
                    }
                seen["haldir stopped"] = handshake()
                assert b" 101 " in seen["haldir up"] and b" 101 " in seen["Firefox"], f"the app's WebSocket is broken: {seen}"
                assert b" 101 " in seen["haldir stopped"], f"the app's WebSocket is broken while haldir is stopped: {seen}"
                assert b" 101 " not in seen["h2c"], f"another protocol than WebSocket got a tunnel to the app: {seen}"
                return f"caddy {CADDY_VERSION}: handshake answered 101 with haldir up and stopped, h2c refused"
        finally:
            if proc is not None:
                proc.terminate()
                proc.wait(timeout=10)
            app.close()

    def caddy_template_survives_a_stopped_haldir() -> str:
        hits: list[tuple[str, str, bytes]] = []
        lock = threading.Lock()

        class Shop(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_a): pass

            def _any(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                with lock:
                    hits.append((self.command, self.path, body))
                self.send_response(200)
                self.send_header("Content-Length", "4")
                self.end_headers()
                self.wfile.write(b"SHOP")

            do_GET = do_POST = _any

        srv, up_port = start_threaded_http_server(Shop)
        proc = None
        try:
            with tempfile.TemporaryDirectory() as td:
                d = Path(td)
                proc = start_caddy(d, up_port)
                base = "http://127.0.0.1:18777"
                ua = {"User-Agent": BROWSER, "Accept-Language": "en"}

                def alive() -> bool:
                    try:
                        return http_req(base + "/", headers=ua)[0] > 0
                    except OSError:
                        return False
                daemon = HaldirDaemon(_config(d), admin_port=ADMIN_PORT)
                daemon.start()
                try:
                    assert wait_until(alive, timeout=10), "caddy did not start"
                    assert http_req(base + "/", headers=ua)[2] == b"SHOP", "clean request did not reach the shop with haldir up"
                finally:
                    daemon.stop()
                with lock:
                    hits.clear()
                t0 = time.monotonic()
                st, _, body = http_req(base + "/", headers=ua, timeout=15)
                took = time.monotonic() - t0
                assert (st, body) == (200, b"SHOP"), f"with haldir stopped every visitor gets HTTP {st}"
                assert took < 3, f"fail-open took {took:.1f}s"
                st, _, _ = http_req(base + "/checkout/", method="POST", body=b"order=1", headers=ua, timeout=15)
                with lock:
                    posts = [h for h in hits if h[0] == "POST"]
                assert st == 200 and posts == [("POST", "/checkout/", b"order=1")], f"order POST: HTTP {st}, backend saw {posts}"
                return f"caddy {CADDY_VERSION}: haldir stopped -> HTTP 200 in {took * 1000:.0f}ms, order POST delivered exactly once"
        finally:
            if proc is not None:
                proc.terminate()
                proc.wait(timeout=10)
            srv.shutdown()

    def tetragon_flood_does_not_fill_the_database() -> str:
        _ensure_tetragon_running()
        worker = Path("/usr/local/bin/haldir-e2e-flood")
        run_cmd(["cp", "-L", "/usr/bin/python3", str(worker)])
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            pol = d / "pol.yaml"
            run_cmd([HALDIR_BIN, "tetragon", "emit-rce-policy", "--mode", "detect", "--backend-binary", str(worker), "--output", str(pol)])
            run_cmd(["tetra", "tracingpolicy", "delete", "haldir-anti-rce"], check=False)
            cfg = _config(d, extra='[tetragon]\nenabled = true\ngrpc_endpoint = "unix:///var/run/tetragon/tetragon.sock"')
            try:
                with HaldirDaemon(cfg, admin_port=ADMIN_PORT) as daemon:
                    run_cmd(["tetra", "tracingpolicy", "add", str(pol)])
                    time.sleep(1.0)
                    run_cmd([str(worker), "-c", "[open('/etc/shadow').close() for _ in range(5000)]"], timeout=60)
                    wait_until(lambda: daemon.metric_sum("haldir_tetragon_trips_total") >= 4500, timeout=40, interval=0.5)
                    trips = int(daemon.metric_sum("haldir_tetragon_trips_total"))
                    time.sleep(1.0)
                con = sqlite3.connect(str(d / "data/haldir.db"))
                rows = con.execute("SELECT count(*) FROM canary_trips").fetchone()[0]
                reason = (con.execute("SELECT reason FROM audit_events ORDER BY id LIMIT 1").fetchone() or [""])[0]
                con.close()
            finally:
                run_cmd(["tetra", "tracingpolicy", "delete", "haldir-anti-rce"], check=False)
        assert trips >= 1000, f"the flood did not reach haldir ({trips} trips), nothing was measured"
        assert rows <= 100, f"{rows} database rows for {trips} identical events of one process"
        assert worker.name in reason, f"the audit reason does not name the binary: {reason!r}"
        return f"{trips} identical events -> {rows} rows; reason: {reason[:80]}"

    runner.case("D19", "Repeat exploit-trap offender gets a longer ban", repeat_trap_offender_gets_longer_bans)
    runner.case("D19", "Repeat WAF offender gets a longer ban", repeat_waf_offender_gets_longer_bans)
    runner.case("D19", "Slow login brute force below the general rate limit", slow_login_brute_force_is_contained)
    runner.case("D19", "Secret-file probes trapped, clean shop paths allowed", secret_probes_are_trapped_and_clean_paths_are_not)
    runner.case("D19", "Audit names the path and coalesces repeated detections", audit_names_the_path_and_stays_small)
    runner.case("D19", "Operator commands find /etc/haldir/haldir.toml", operator_commands_find_the_installed_config)
    runner.case("D19", "Real Caddy keeps the shop up while Haldir is stopped", caddy_template_survives_a_stopped_haldir)
    runner.case("D19", "Real Caddy passes the app's WebSockets", caddy_template_passes_websockets)
    runner.case("D19", "Tetragon flood from one process stays bounded", tetragon_flood_does_not_fill_the_database)
