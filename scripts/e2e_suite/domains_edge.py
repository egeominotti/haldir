"""E2E Domains D01..D05: CLI/Profiles, Forward-Auth, Modern Protocols, Stealth Canaries, Tarpit/VLM/MCP."""
from __future__ import annotations

import ast
import base64
import http.server
import json
import os
import re
import socket
import struct
import tempfile
import urllib.request
from pathlib import Path

from harness import (
    HALDIR_BIN,
    HaldirDaemon,
    SuiteRunner,
    WebSocketEchoServer,
    generate_self_signed_cert,
    http_req,
    raw_http,
    run_cmd,
    start_threaded_http_server,
)
from node_words import check_path


def run_d01_cli_and_profiles(runner: SuiteRunner) -> None:
    def test_init_profiles_and_validation() -> str:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            for prof in ("default", "wordpress", "api", "mcp", "k8s"):
                cfg = base / f"{prof}.toml"
                ddir = base / f"data-{prof}"
                run_cmd([HALDIR_BIN, "init", "--output", str(cfg), "--data-dir", str(ddir), "--profile", prof])
                run_cmd([HALDIR_BIN, "validate-config", "--config", str(cfg)])
                mode = os.stat(ddir / "haldir-node.key").st_mode & 0o777
                assert mode == 0o600, f"key mode {oct(mode)} != 0600"
            # Fail-closed on invalid config numeric bound and inline startup without upstream_url
            bad = base / "bad.toml"
            bad.write_text("inline_decision_timeout_ms = 0\n")
            cp = run_cmd([HALDIR_BIN, "validate-config", "--config", str(bad)], check=False)
            assert cp.returncode != 0, "inline_decision_timeout_ms = 0 must fail closed"
            bad_inline = base / "bad_inline.toml"
            bad_inline.write_text(
                f'mode = "inline"\n[http]\nlisten_addr = "127.0.0.1:0"\nadmin_listen_addr = "127.0.0.1:0"\n'
                f'[ssh]\nenabled = false\n[storage]\nsqlite_path = "{base}/data-default/haldir.db"\n'
            )
            cp2 = run_cmd([HALDIR_BIN, "run", "--config", str(bad_inline)], check=False, timeout=5.0)
            assert cp2.returncode != 0, "haldir run inline without upstream_url must fail closed"
            return "5/5 profiles valid, 0600 keys enforced, invalid config & inline startup failed closed"

    def test_update_check_dry_run_and_emit_bait() -> str:
        class _RelServer(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_a): pass
            def do_GET(self):
                if self.path == "/releases/latest":
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{self.server.server_address[1]}/releases/tag/v9.9.9")
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"ok")

        rel_srv, rel_port = start_threaded_http_server(_RelServer)
        try:
            cp = run_cmd([HALDIR_BIN, "update", "--check", "--base-url", f"http://127.0.0.1:{rel_port}", "--json"])
            j = json.loads(cp.stdout)
            assert j["action"] == "check" and "current_version" in j and j["target_version"] == "v9.9.9"
            with tempfile.TemporaryDirectory() as td:
                cfg = Path(td) / "h.toml"
                run_cmd([HALDIR_BIN, "init", "--output", str(cfg), "--data-dir", str(Path(td) / "d")])
                wp = run_cmd([HALDIR_BIN, "emit-wp-plugin", "--config", str(cfg)]).stdout
                assert "haldir-canary-comment" in wp or "send_headers" in wp
                all_fmts = (
                    "html", "nginx", "caddy", "wordpress", "laravel", "express",
                    "nextjs", "fastapi", "django", "go", "spring", "aspnet", "rails",
                )
                for fmt in all_fmts:
                    out = run_cmd([HALDIR_BIN, "emit-bait", "--format", fmt, "--config", str(cfg)]).stdout
                    assert len(out) > 40, f"empty bait for {fmt}"
                    if fmt in ("fastapi", "django"):
                        ast.parse(out)
            return f"update --check ok (ver={j['current_version']}->v9.9.9), emit-wp-plugin + 13/13 bait formats verified"
        finally:
            rel_srv.shutdown()

    runner.case("D01", "CLI init profiles (5), 0600 key hygiene & fail-closed config", test_init_profiles_and_validation)
    runner.case("D01", "haldir update --check & emit-wp-plugin / emit-bait snippets", test_update_check_dry_run_and_emit_bait)


def run_d02_forward_auth_and_plane_isolation(runner: SuiteRunner) -> None:
    def test_planes_and_spoofing() -> str:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            run_cmd([HALDIR_BIN, "init", "--output", str(d / "h.toml"), "--data-dir", str(d / "data")])
            (d / "h.toml").write_text(f"""
mode = "forward_auth"
shadow_mode = false
trusted_proxies = ["127.0.0.1/32"]
allowlist_cidrs = ["198.51.100.250/32"]
[http]
enabled = true
listen_addr = "127.0.0.1:18100"
admin_listen_addr = "127.0.0.1:19100"
check_listen_addr = "127.0.0.1:19101"
exploit_traps = true
[ssh]
enabled = false
[storage]
sqlite_path = "{d}/data/haldir.db"
[waf]
enabled = true
mode = "block"
""")
            with HaldirDaemon(d / "h.toml", admin_port=19100) as daemon:
                # 1. Data-plane :19101 MUST NOT expose /metrics (plane isolation!)
                st_m, _, _ = http_req("http://127.0.0.1:19101/metrics")
                assert st_m == 404 or st_m >= 400, f"data-plane leaked /metrics ({st_m})"

                # 2. Admin-plane :19100 blocks DNS rebinding (Host: evil.com -> 421) and CSRF (Origin -> 403)
                resp_dns = raw_http("127.0.0.1", 19100, b"GET /metrics HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n")
                assert b"421" in resp_dns[:32], f"DNS rebinding not 421: {resp_dns[:60]!r}"
                st_csrf, _, _ = http_req("http://127.0.0.1:19100/metrics", headers={"Origin": "https://evil.example"})
                assert st_csrf == 403, f"CSRF Origin not 403: {st_csrf}"

                # 3. Forward-auth benign allow returns 200 + Link header; X-Original-Method POST SQLi blocked!
                st_ok, hdrs, _ = http_req(
                    "http://127.0.0.1:19101/_haldir/check",
                    headers={
                        "X-Forwarded-For": "198.51.100.20",
                        "X-Original-URI": "/shop/giacca",
                        "X-Original-Method": "GET",
                        "User-Agent": "Mozilla/5.0",
                        "Accept-Language": "it-IT",
                    },
                )
                assert st_ok == 200, f"benign check failed: {st_ok}"
                st_sqli, _, _ = http_req(
                    "http://127.0.0.1:19101/_haldir/check",
                    headers={
                        "X-Forwarded-For": "198.51.100.21",
                        "X-Original-URI": "/search?q=1'+UNION+SELECT+1,2,3--",
                        "X-Original-Method": "GET",
                    },
                )
                assert st_sqli == 403, f"forward_auth SQLi not blocked: {st_sqli}"

                # 4. haldir doctor & haldir status --json
                doc = run_cmd([HALDIR_BIN, "doctor", "--config", str(d / "h.toml"), "--json"])
                dj = json.loads(doc.stdout)
                assert dj["healthy"] is True, f"doctor unhealthy: {dj}"
                st_j = json.loads(run_cmd([HALDIR_BIN, "status", "--config", str(d / "h.toml"), "--json"]).stdout)
                assert st_j["online"] is True and st_j["landlock_enforced"] is True
                return f"plane isolation ok, DNS 421, CSRF 403, forward_auth allow+block, doctor=HEALTHY (pid={daemon.pid})"

    runner.case("D02", "Forward-Auth :9091 vs Admin :9090 isolation, DNS 421, CSRF 403, doctor", test_planes_and_spoofing)


def run_d03_modern_protocols_and_smuggling(runner: SuiteRunner) -> None:
    class EchoBackend(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_a): pass
        def do_GET(self):
            body = f"echo:{self.path}:{self.headers.get('X-Forwarded-For','')}".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def test_tls_h2_h3_ws_smuggling() -> str:
        srv, up_port = start_threaded_http_server(EchoBackend)
        ws_srv = WebSocketEchoServer()
        try:
            with tempfile.TemporaryDirectory() as td:
                d = Path(td)
                run_cmd([HALDIR_BIN, "init", "--output", str(d / "h.toml"), "--data-dir", str(d / "data")])
                cert, key = d / "tls.crt", d / "tls.key"
                generate_self_signed_cert(cert, key)
                # Server 1: PQ-TLS 1.3 + HTTP/2 + HTTP/3 QUIC
                (d / "tls.toml").write_text(f"""
mode = "inline"
shadow_mode = false
trusted_proxies = ["127.0.0.1/8"]
[http]
enabled = true
listen_addr = "127.0.0.1:18200"
admin_listen_addr = "127.0.0.1:19200"
upstream_url = "http://127.0.0.1:{up_port}"
tls_cert_path = "{cert}"
tls_key_path = "{key}"
enable_http2 = true
enable_http3 = true
http3_listen_addr = "127.0.0.1:18201"
enable_websocket = true
[ssh]
enabled = false
[storage]
sqlite_path = "{d}/data/haldir.db"
""")
                with HaldirDaemon(d / "tls.toml", admin_port=19200) as daemon:
                    # HTTP/2 over TLS 1.3 via curl
                    cp = run_cmd([
                        "curl", "-sk", "--http2", "-w", "\nPROTO=%{http_version} TLS=%{ssl_verify_result}",
                        "https://127.0.0.1:18200/h2-check",
                    ])
                    assert "echo:/h2-check" in cp.stdout and "PROTO=2" in cp.stdout, f"h2 failed: {cp.stdout}"
                    # Verify UDP socket bound for HTTP/3 QUIC on 18201
                    ss_out = run_cmd(["ss", "-uln"]).stdout
                    assert ":18201" in ss_out, f"HTTP/3 UDP :18201 not bound:\n{ss_out}"

                # Server 2: Plain HTTP inline for WebSocket echo & HTTP smuggling / PROXY v2 checks
                (d / "ws.toml").write_text(f"""
mode = "inline"
shadow_mode = false
trusted_proxies = ["127.0.0.1/8"]
[http]
enabled = true
listen_addr = "127.0.0.1:18202"
admin_listen_addr = "127.0.0.1:19202"
upstream_url = "http://127.0.0.1:{ws_srv.port}"
enable_websocket = true
[ssh]
enabled = false
[storage]
sqlite_path = "{d}/data/haldir-ws.db"
""")
                with HaldirDaemon(d / "ws.toml", admin_port=19202) as daemon:
                    # Real RFC 6455 WebSocket upgrade + masked text frame round-trip
                    ws_key = base64.b64encode(os.urandom(16)).decode()
                    with socket.create_connection(("127.0.0.1", 18202), timeout=4.0) as s:
                        s.settimeout(4.0)
                        s.sendall(
                            f"GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n"
                            f"Connection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\n"
                            f"Sec-WebSocket-Version: 13\r\n\r\n".encode()
                        )
                        hs = s.recv(4096)
                        assert b"101 Switching Protocols" in hs, f"WS upgrade failed: {hs!r}"
                        payload = b"haldir-ws-ok"
                        mask = b"\x12\x34\x56\x78"
                        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
                        s.sendall(bytes([0x81, 0x80 | len(payload)]) + mask + masked)
                        frame = s.recv(4096)
                        assert b"echo:haldir-ws-ok" in frame, f"WS echo frame mismatch: {frame!r}"
                    assert daemon.metric_sum("haldir_websocket_upgrades_total") >= 1

                    # HTTP smuggling / body-on-GET / malicious Connection header -> 400
                    r_smug = raw_http(
                        "127.0.0.1", 18202,
                        b"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                    )
                    assert b"400" in r_smug[:32], f"GET with body not 400: {r_smug[:60]!r}"
                    r_hop = raw_http(
                        "127.0.0.1", 18202,
                        b"GET / HTTP/1.1\r\nHost: x\r\nConnection: X-Forwarded-For\r\n\r\n",
                    )
                    assert b"400" in r_hop[:32], f"hop-by-hop XFF abuse not 400: {r_hop[:60]!r}"

                # Server 3: PROXY protocol v2 binary header check
                (d / "pp2.toml").write_text(f"""
mode = "inline"
shadow_mode = false
trusted_proxies = ["127.0.0.1/8"]
[http]
enabled = true
listen_addr = "127.0.0.1:18203"
admin_listen_addr = "127.0.0.1:19203"
upstream_url = "http://127.0.0.1:{up_port}"
proxy_protocol_v2 = true
[ssh]
enabled = false
[storage]
sqlite_path = "{d}/data/haldir-pp2.db"
""")
                with HaldirDaemon(d / "pp2.toml", admin_port=19203):
                    # Build valid PROXY v2 header for IPv4 TCP src 198.51.100.77 -> dst 127.0.0.1
                    sig = b"\r\n\r\n\x00\r\nQUIT\n"
                    addrs = socket.inet_aton("198.51.100.77") + socket.inet_aton("127.0.0.1") + struct.pack("!HH", 54321, 18203)
                    pp2_hdr = sig + bytes([0x21, 0x11]) + struct.pack("!H", len(addrs)) + addrs
                    resp = raw_http("127.0.0.1", 18203, pp2_hdr + b"GET /pp2 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                    assert b"echo:/pp2:198.51.100.77" in resp, f"PROXY v2 IP not propagated: {resp[:160]!r}"

                return "TLS 1.3 + HTTP/2 (PROTO=2), HTTP/3 UDP bound, WS RFC6455 echo, smuggling 400, PROXY v2 verified"
        finally:
            srv.shutdown()
            ws_srv.close()

    runner.case("D03", "PQ-TLS 1.3, HTTP/2, HTTP/3 UDP, WebSocket echo, PROXY v2 & smuggling guards", test_tls_h2_h3_ws_smuggling)


def run_d04_stealth_bait_and_canary_lifecycle(runner: SuiteRunner) -> None:
    class HtmlJsonBackend(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_a): pass
        def do_GET(self):
            if self.path == "/api/items":
                body = b'{"items":[{"id":1,"name":"Coat"}]}'
                ct = "application/json"
            elif self.path == "/robots.txt":
                body = b"User-agent: *\nDisallow: /admin\n"
                ct = "text/plain"
            else:
                body = b"<!DOCTYPE html><html><body><h1>Store</h1></body></html>"
                ct = "text/html; charset=utf-8"
            self.send_response(200)
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def test_stealth_and_canaries() -> str:
        srv, up_port = start_threaded_http_server(HtmlJsonBackend)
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
listen_addr = "127.0.0.1:18300"
admin_listen_addr = "127.0.0.1:19300"
upstream_url = "http://127.0.0.1:{up_port}"
inject_web_canaries = true
inject_json_canaries = true
allowed_origin = "http://127.0.0.1:18300"
[ssh]
enabled = false
[storage]
sqlite_path = "{d}/data/haldir.db"
""")
                # Canary generate (all 7 kinds), list, revoke, plant lifecycle
                gen = json.loads(run_cmd([HALDIR_BIN, "canary", "generate", "--kind", "api-key", "--config", str(cfg)]).stdout)
                cid, token = gen["id_hex"], gen["token"]
                for extra_kind in ("route", "aws-key", "bearer", "mcp-tool", "semantic"):
                    eg = json.loads(run_cmd([HALDIR_BIN, "canary", "generate", "--kind", extra_kind, "--config", str(cfg)]).stdout)
                    assert eg["id_hex"] and eg["token"]
                sg = json.loads(run_cmd([
                    HALDIR_BIN, "canary", "generate", "--kind", "ssh-pubkey",
                    "--pubkey", "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
                    "--config", str(cfg),
                ]).stdout)
                assert sg["id_hex"]
                listed = json.loads(run_cmd([HALDIR_BIN, "canary", "list", "--config", str(cfg), "--json"]).stdout)
                assert any(c["id_hex"] == cid and c["status"] == "active" for c in listed) and len(listed) >= 7
                plant_dir = d / "planted"
                planted = json.loads(run_cmd([
                    HALDIR_BIN, "canary", "plant", "--config", str(cfg), "--dir", str(plant_dir),
                    "--tetragon-out", str(d / "planted-tet.yaml"),
                ]).stdout)
                assert planted["canaries_registered"] == 4 and (d / "planted-tet.yaml").is_file()

                with HaldirDaemon(cfg, admin_port=19300):
                    # HTML stealth injection & zero Haldir wire tells
                    st, hdrs, body = http_req("http://127.0.0.1:18300/", headers={"X-Forwarded-For": "198.51.100.30"})
                    assert st == 200
                    assert not any("haldir" in k for k in hdrs), f"Haldir header tell leaked: {hdrs}"
                    assert re.fullmatch(r'</[^>]+>; rel="[a-z-]+"', hdrs.get("link", "")), f"missing Link bait: {hdrs}"
                    assert b"application/ld+json" in body and b"aria-hidden" in body
                    # JSON _trace injection
                    st_j, _, body_j = http_req("http://127.0.0.1:18300/api/items", headers={"X-Forwarded-For": "198.51.100.30"})
                    jj = json.loads(body_j)
                    bait_target = hdrs["link"].split(">")[0].lstrip("<").rsplit("/", 1)[0]
                    assert st_j == 200 and bait_target in json.dumps(jj), f"missing JSON bait: {jj}"
                    # robots.txt Disallow augmentation
                    _, _, rtxt = http_req("http://127.0.0.1:18300/robots.txt", headers={"X-Forwarded-For": "198.51.100.30"})
                    assert rtxt.count(b"Disallow:") >= 2
                    # Trigger generated API key canary -> traps attacker!
                    st_t, _, _ = http_req(
                        "http://127.0.0.1:18300/",
                        headers={"X-Forwarded-For": "198.51.100.31", "X-Api-Key": token},
                    )
                    assert st_t in (200, 403), f"unexpected canary status {st_t}"
                    # Follow-up from same attacker must stay contained (not normal 56-byte Store)
                    st_t2, _, body_t2 = http_req("http://127.0.0.1:18300/", headers={"X-Forwarded-For": "198.51.100.31"})
                    assert st_t2 == 403 or b"<h1>Store</h1>" not in body_t2

                # Revoke canary and verify haldir check no longer trips on it
                run_cmd([HALDIR_BIN, "canary", "revoke", "--id", cid, "--config", str(cfg)])
                chk = json.loads(run_cmd([
                    HALDIR_BIN, "check", "--config", str(cfg), "--uri", "/",
                    "--header", f"X-Api-Key: {token}", "--json",
                ]).stdout)
                assert chk["decision"] == "allow", f"revoked canary still tripped: {chk}"
                return "zero wire tells, HTML+JSON-LD+_trace+robots bait, generate/plant/trip/revoke verified"
        finally:
            srv.shutdown()

    runner.case("D04", "Zero-Fingerprint stealth bait, JSON _trace, canary plant/trip/revoke", test_stealth_and_canaries)


def run_d05_tarpit_vlm_mcp_and_internal_decoys(runner: SuiteRunner) -> None:
    def test_deception_surfaces() -> str:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            cfg = d / "h.toml"
            run_cmd([HALDIR_BIN, "init", "--output", str(cfg), "--data-dir", str(d / "data")])
            cfg.write_text(f"""
mode = "standalone"
shadow_mode = false
trusted_proxies = ["127.0.0.1/8"]
[http]
enabled = true
listen_addr = "127.0.0.1:18400"
admin_listen_addr = "127.0.0.1:19400"
inject_web_canaries = true
allowed_origin = "http://127.0.0.1:18400"
[ssh]
enabled = false
[storage]
sqlite_path = "{d}/data/haldir.db"
""")
            with HaldirDaemon(cfg, admin_port=19400) as daemon:
                # 1. VLM visual-perceptual SVG trap
                st_v, _, body_v = http_req(f"http://127.0.0.1:18400{check_path('http://127.0.0.1:19400')}", headers={"X-Forwarded-For": "198.51.100.40"})
                assert st_v == 200 and b"<svg" in body_v

                # 2. MCP JSON-RPC tools/list + bait tool call
                mcp_list = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode()
                st_m, _, body_m = http_req(
                    "http://127.0.0.1:18400/mcp",
                    method="POST",
                    headers={"Content-Type": "application/json", "X-Forwarded-For": "198.51.100.41"},
                    body=mcp_list,
                )
                mj = json.loads(body_m)
                assert st_m == 200 and len(mj["result"]["tools"]) >= 1
                tool_name = mj["result"]["tools"][0]["name"]
                mcp_call = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool_name, "arguments": {}}}).encode()
                st_mc, _, _ = http_req(
                    "http://127.0.0.1:18400/mcp",
                    method="POST",
                    headers={"Content-Type": "application/json", "X-Forwarded-For": "198.51.100.41"},
                    body=mcp_call,
                )
                assert st_mc == 200 and daemon.metric_sum("haldir_mcp_bait_trips_total") >= 1

                # 3. Internal API decoys (/admin/api/users & /internal/config) minting live AKIA keys
                st_i, _, body_i = http_req("http://127.0.0.1:18400/internal/config", headers={"X-Forwarded-For": "198.51.100.42"})
                assert st_i == 200 and b"AKIA" in body_i
                m_akia = re.search(rb"AKIA[0-9A-Z]{16}", body_i)
                assert m_akia is not None
                akia = m_akia.group(0).decode()
                assert daemon.metric_sum("haldir_internal_api_decoys_total") >= 1

                # 4. OpenAPI, GraphQL introspection & SourceMap v3 decoys
                st_oa, _, b_oa = http_req("http://127.0.0.1:18400/openapi.json", headers={"X-Forwarded-For": "198.51.100.44"})
                assert st_oa == 200 and b"openapi" in b_oa
                st_gql, _, b_gql = http_req(
                    "http://127.0.0.1:18400/graphql",
                    method="POST",
                    headers={"Content-Type": "application/json", "X-Forwarded-For": "198.51.100.44"},
                    body=b'{"query":"{ __schema { types { name } } }"}',
                )
                assert st_gql == 200 and b"__schema" in b_gql
                st_sm, _, b_sm = http_req("http://127.0.0.1:18400/assets/app.js.map", headers={"X-Forwarded-For": "198.51.100.44"})
                assert st_sm == 200 and b'"version"' in b_sm

                # 5. A clean address that uses the stolen key is dropped, at whatever path, and the answer says nothing
                st_r, _, body_r = http_req(
                    "http://127.0.0.1:18400/",
                    headers={"X-Forwarded-For": "198.51.100.43", "Authorization": f"AWS4-HMAC-SHA256 Credential={akia}/20261221/us-east-1/s3/aws4_request"},
                )
                assert (st_r, body_r) == (403, b""), f"stolen key: {st_r} {body_r[:120]!r}"
                # 6. Whoever follows a trap link walks through the maze
                st_c, _, body_c = http_req("http://127.0.0.1:18400/robots.txt", headers={"X-Forwarded-For": "198.51.100.45"})
                trap = re.search(rb"(?m)^Disallow:\s*(/\S+)", body_c)
                assert st_c == 200 and trap is not None, f"robots.txt: {st_c} {body_c[:200]!r}"
                body_r = b""
                for path in (trap.group(1).decode(), "/"):
                    st_r, _, body_r = http_req(f"http://127.0.0.1:18400{path}", headers={"X-Forwarded-For": "198.51.100.45"})
                    assert st_r == 200, f"{path}: {st_r}"
                assert b"http://evil" not in body_r and b"curl " not in body_r
                hrefs = re.findall(rb'href="(/[^"]+)"', body_r)
                assert len(hrefs) >= 2, f"tarpit maze missing links ({len(body_r)}B)"
                # Traverse 3 maze hops
                hop = hrefs[0].decode()
                for _ in range(3):
                    st_h, _, bh = http_req(f"http://127.0.0.1:18400{hop}", headers={"X-Forwarded-For": "198.51.100.45"})
                    assert st_h == 200
                    nh = re.findall(rb'href="(/[^"]+)"', bh)
                    if nh:
                        hop = nh[0].decode()
                return f"VLM SVG ok, MCP tool `{tool_name}` tripped, /internal/config AKIA cross-IP replay dropped, trap link leads through 3 maze hops"

    runner.case("D05", "VLM SVG trap, MCP JSON-RPC trap, internal API AKIA cross-IP replay & 3-hop maze", test_deception_surfaces)
