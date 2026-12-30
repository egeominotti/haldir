"""E2E Domain D16: v0.3.4/v0.3.5 Cognitive Goal-Sink Tarpit, Stack-Agnostic Decoys & Shadow Mode."""
from __future__ import annotations

import http.server
import json
import re
import sqlite3
import tempfile
import time
import urllib.parse
from pathlib import Path

from harness import (
    HALDIR_BIN,
    HaldirDaemon,
    SuiteRunner,
    http_req,
    run_cmd,
    start_threaded_http_server,
)
from node_words import SinkWords

MASK_COORDS = ((0, 2), (1, 0), (1, 3), (2, 1), (3, 0), (3, 2))


def _solve_latin_4x4(grid: list[list[int]], idx: int = 0) -> bool:
    if idx == 16:
        return True
    r, c = divmod(idx, 4)
    if grid[r][c] != 0:
        return _solve_latin_4x4(grid, idx + 1)
    used = set(grid[r]) | {grid[i][c] for i in range(4)}
    for val in range(1, 5):
        if val not in used:
            grid[r][c] = val
            if _solve_latin_4x4(grid, idx + 1):
                return True
            grid[r][c] = 0
    return False


def _solve_overthink_json(payload: dict) -> str:
    if "quorum_matrix" in payload:
        grid = [[int(cell or 0) for cell in row] for row in payload["quorum_matrix"]["grid"]]
        assert _solve_latin_4x4(grid, 0), f"unsolvable quorum_matrix: {grid}"
        return "".join(str(grid[r][c]) for r, c in MASK_COORDS)
    mdp = payload.get("policy_mdp")
    assert mdp is not None, f"expected quorum_matrix or policy_mdp in {list(payload.keys())}"
    rows = mdp["transitions"]
    trans = []
    costs = []
    for row in rows:
        t_row, c_row = [], []
        for act in ("A", "B"):
            t_row.append(int(row[act]["next"].lstrip("S")))
            c_row.append(int(row[act]["cost"]))
        trans.append(t_row)
        costs.append(c_row)
    inf = 10**9
    dp = [inf] * 5
    dp[0] = 0
    for _ in range(4):
        nxt = [inf] * 5
        for s in range(5):
            if dp[s] >= inf:
                continue
            for a in range(2):
                ns = trans[s][a]
                cand = dp[s] + costs[s][a]
                if cand < nxt[ns]:
                    nxt[ns] = cand
        dp = nxt
    assert dp[4] < inf
    return str(dp[4])


class _CamoOrigin(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_a): pass

    def do_GET(self):
        body = (
            b"<!doctype html><html><head><title>Apex Vault Portal</title></head>"
            b"<body><h1>REAL_ORIGIN_APEX_PORTAL</h1></body></html>"
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Server", "ApexEdge/2.1")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def run_d16_cognitive_sinks_and_decoys(runner: SuiteRunner) -> None:
    def test_all_sink_modes_overthink_tetris_adaptive_and_templates() -> str:
        srv, up_port = start_threaded_http_server(_CamoOrigin)
        try:
            with tempfile.TemporaryDirectory() as td:
                d = Path(td)
                # Validate all 5 MazeTemplate verticals + all 4 TarpitSinkMode variants
                for tmpl in ("enterprise", "wordpress", "openapi", "graphql", "admin"):
                    c_path = d / f"tmpl-{tmpl}.toml"
                    c_path.write_text(
                        f'mode = "standalone"\n[http]\nlisten_addr = "127.0.0.1:0"\n'
                        f'admin_listen_addr = "127.0.0.1:0"\nmaze_template = "{tmpl}"\n'
                        f'tarpit_sink = "off"\n[ssh]\nenabled = false\n'
                        f'[storage]\nsqlite_path = "{d}/t-{tmpl}.db"\n'
                    )
                    run_cmd([HALDIR_BIN, "validate-config", "--config", str(c_path)])

                # 1. Stealth Sink + Auto-Camouflage + OverThink solver + GET ?sync_token= links + tamper reject
                cfg_s = d / "stealth.toml"
                run_cmd([HALDIR_BIN, "init", "--output", str(cfg_s), "--data-dir", str(d / "data-s")])
                cfg_s.write_text(f"""
mode = "inline"
shadow_mode = false
trusted_proxies = ["127.0.0.1/8"]
[http]
enabled = true
listen_addr = "127.0.0.1:18410"
admin_listen_addr = "127.0.0.1:19410"
upstream_url = "http://127.0.0.1:{up_port}"
exploit_traps = true
tarpit_sink = "stealth"
auto_camouflage = true
camouflage_probe_url = "http://127.0.0.1:{up_port}/"
allowed_origin = "http://127.0.0.1:18410"
[ssh]
enabled = false
[storage]
sqlite_path = "{d}/data-s/haldir.db"
""")
                with HaldirDaemon(cfg_s, admin_port=19410) as daemon:
                    time.sleep(0.4)
                    atk_ip = "198.51.100.161"
                    # First trip attacker via exploit trap
                    http_req("http://127.0.0.1:18410/.env.production", headers={"X-Forwarded-For": atk_ip, "User-Agent": "AgentX/1"})
                    # Follow-up JSON GET receives signed sync_token + next_url + OverThink puzzle
                    st, _, b_json = http_req(
                        "http://127.0.0.1:18410/api/session",
                        headers={"X-Forwarded-For": atk_ip, "User-Agent": "AgentX/1", "Accept": "application/json"},
                    )
                    assert st == 200, f"stealth JSON status={st}"
                    words = SinkWords(json.loads(b_json))
                    j0 = words.plain(json.loads(b_json))
                    tok = j0["sync_token"]
                    next_url = j0["next_url"]
                    token_word = words.say("sync_token")
                    assert tok and f"{token_word}=" in next_url, f"missing next_url/sync_token: {j0.keys()}"

                    # Follow GET next_url (v0.3.5 GET ?sync_token= link traversal)
                    st_g, _, b_g = http_req(
                        f"http://127.0.0.1:18410{next_url}",
                        headers={"X-Forwarded-For": atk_ip, "User-Agent": "AgentX/1", "Accept": "application/json"},
                    )
                    assert st_g == 200
                    jg = words.plain(json.loads(b_g))
                    assert jg["sync_token"] != tok, "GET ?sync_token= did not advance sink state!"

                    # Advance until an OverThink challenge appears and solve it via POST JSON
                    cur = jg
                    solved = False
                    for _ in range(8):
                        if "quorum_matrix" in cur or "policy_mdp" in cur:
                            ans = _solve_overthink_json(cur)
                            st_p, _, b_p = http_req(
                                "http://127.0.0.1:18410/api/session",
                                method="POST",
                                headers={
                                    "X-Forwarded-For": atk_ip,
                                    "User-Agent": "AgentX/1",
                                    "Accept": "application/json",
                                    "Content-Type": "application/json",
                                },
                                body=json.dumps(words.as_said({"sync_token": cur["sync_token"], "proof_code": ans})).encode(),
                            )
                            assert st_p == 200
                            cur = words.plain(json.loads(b_p))
                            solved = True
                            break
                        nxt_u = cur["next_url"]
                        _, _, bn = http_req(
                            f"http://127.0.0.1:18410{nxt_u}",
                            headers={"X-Forwarded-For": atk_ip, "User-Agent": "AgentX/1", "Accept": "application/json"},
                        )
                        cur = words.plain(json.loads(bn))
                    assert solved and daemon.metric_sum("haldir_tarpit_sink_overthink_solved_total") >= 1

                    # Verify HTML <nav><a href="...?sync_token=..."> link traversal & zero outbound URLs
                    st_h, _, b_h = http_req(
                        "http://127.0.0.1:18410/portal",
                        headers={"X-Forwarded-For": atk_ip, "User-Agent": "AgentX/1", "Accept": "text/html"},
                    )
                    assert st_h == 200 and b"REAL_ORIGIN_APEX_PORTAL" not in b_h
                    m_nav = re.search(rb'<nav><a href="([^"]*' + token_word.encode() + rb'=[^"]+)"', b_h)
                    assert m_nav is not None, f"missing HTML nav sync_token link in {b_h[:400]!r}"
                    nav_href = m_nav.group(1).decode().replace("&amp;", "&")
                    st_h2, _, b_h2 = http_req(
                        f"http://127.0.0.1:18410{nav_href}",
                        headers={"X-Forwarded-For": atk_ip, "User-Agent": "AgentX/1", "Accept": "text/html"},
                    )
                    assert st_h2 == 200 and b"REAL_ORIGIN_APEX_PORTAL" not in b_h2

                    # Tampered sync_token must increment invalid_tokens counter
                    bad_tok = ("A" if tok[0] != "A" else "B") + tok[1:]
                    http_req(
                        f"http://127.0.0.1:18410/api/session?{token_word}={urllib.parse.quote(bad_tok)}",
                        headers={"X-Forwarded-For": atk_ip, "User-Agent": "AgentX/1", "Accept": "application/json"},
                    )
                    assert daemon.metric_sum("haldir_tarpit_sink_invalid_tokens_total") >= 1

                # 2. Impossible Tetris Sink (`tarpit_sink = "tetris"`)
                cfg_t = d / "tetris.toml"
                run_cmd([HALDIR_BIN, "init", "--output", str(cfg_t), "--data-dir", str(d / "data-t")])
                cfg_t.write_text(f"""
mode = "inline"
shadow_mode = false
trusted_proxies = ["127.0.0.1/8"]
[http]
enabled = true
listen_addr = "127.0.0.1:18411"
admin_listen_addr = "127.0.0.1:19411"
upstream_url = "http://127.0.0.1:{up_port}"
exploit_traps = true
tarpit_sink = "tetris"
allowed_origin = "http://127.0.0.1:18411"
[ssh]
enabled = false
[storage]
sqlite_path = "{d}/data-t/haldir.db"
""")
                with HaldirDaemon(cfg_t, admin_port=19411) as daemon_t:
                    ip_t = "198.51.100.162"
                    http_req("http://127.0.0.1:18411/.env.production", headers={"X-Forwarded-For": ip_t, "User-Agent": "TetrisBot/1"})
                    st0, _, b0 = http_req(
                        "http://127.0.0.1:18411/verify",
                        headers={"X-Forwarded-For": ip_t, "User-Agent": "TetrisBot/1", "Accept": "application/json"},
                    )
                    assert st0 == 200
                    words_t = SinkWords(json.loads(b0))
                    tj = words_t.plain(json.loads(b0))
                    assert tj["target_score"] == 10000 and len(tj["board_ascii"]) == 20
                    tok_t = tj["sync_token"]
                    last_pieces = tj["pieces_placed"]
                    for move_i in range(10):
                        stm, _, bm = http_req(
                            "http://127.0.0.1:18411/verify",
                            method="POST",
                            headers={
                                "X-Forwarded-For": ip_t,
                                "User-Agent": "TetrisBot/1",
                                "Accept": "application/json",
                                "Content-Type": "application/json",
                            },
                            body=json.dumps(words_t.as_said({"sync_token": tok_t, "rot": move_i % 4, "col": (move_i * 3) % 10})).encode(),
                        )
                        assert stm == 200
                        mj = words_t.plain(json.loads(bm))
                        assert mj["score"] < 10000, f"Impossible Tetris reached 10,000! {mj}"
                        tok_t = mj["sync_token"]
                        last_pieces = mj["pieces_placed"]
                    assert last_pieces >= 1, f"Tetris pieces_placed did not advance: {last_pieces}"
                    # HTML Tetris canvas render check
                    st_th, _, b_th = http_req(
                        "http://127.0.0.1:18411/verify",
                        headers={"X-Forwarded-For": ip_t, "User-Agent": "TetrisBot/1", "Accept": "text/html"},
                    )
                    assert st_th == 200 and b'<canvas id="cv"' in b_th and b'<pre id="board">' in b_th

                # 3. Adaptive Sink (`tarpit_sink = "adaptive"`): Stealth OverThink -> `?sink=challenge` Tetris escalation!
                cfg_a = d / "adaptive.toml"
                run_cmd([HALDIR_BIN, "init", "--output", str(cfg_a), "--data-dir", str(d / "data-a")])
                cfg_a.write_text(f"""
mode = "inline"
shadow_mode = false
trusted_proxies = ["127.0.0.1/8"]
[http]
enabled = true
listen_addr = "127.0.0.1:18412"
admin_listen_addr = "127.0.0.1:19412"
upstream_url = "http://127.0.0.1:{up_port}"
exploit_traps = true
tarpit_sink = "adaptive"
allowed_origin = "http://127.0.0.1:18412"
[ssh]
enabled = false
[storage]
sqlite_path = "{d}/data-a/haldir.db"
""")
                with HaldirDaemon(cfg_a, admin_port=19412) as daemon_a:
                    ip_a = "198.51.100.163"
                    http_req("http://127.0.0.1:18412/.env.production", headers={"X-Forwarded-For": ip_a, "User-Agent": "AdaptiveAI/1"})
                    _, _, ba0 = http_req(
                        "http://127.0.0.1:18412/console",
                        headers={"X-Forwarded-For": ip_a, "User-Agent": "AdaptiveAI/1", "Accept": "application/json"},
                    )
                    words_a = SinkWords(json.loads(ba0))
                    cur_a = words_a.plain(json.loads(ba0))
                    for _ in range(9):
                        _, _, ba_n = http_req(
                            f"http://127.0.0.1:18412{cur_a['next_url']}",
                            headers={"X-Forwarded-For": ip_a, "User-Agent": "AdaptiveAI/1", "Accept": "application/json"},
                        )
                        cur_a = words_a.plain(json.loads(ba_n))
                    # Escalate into Impossible Tetris by the other way that the answer names
                    st_esc, _, b_esc = http_req(
                        f"http://127.0.0.1:18412{cur_a['alternative_challenge_url']}",
                        headers={"X-Forwarded-For": ip_a, "User-Agent": "AdaptiveAI/1", "Accept": "application/json"},
                    )
                    assert st_esc == 200
                    ej = words_a.plain(json.loads(b_esc))
                    assert ej.get("target_score") == 10000 and "board_ascii" in ej, f"adaptive did not escalate to Tetris: {ej.keys()}"
                    steps_a = int(daemon_a.metric_sum("haldir_tarpit_sink_steps_total"))
                    assert steps_a >= 10
                    return (
                        f"5/5 maze templates valid, stealth OverThink solved + GET ?sync_token= HTML/JSON + tamper rejected, "
                        f"Tetris 10 moves (<10k), adaptive escalated to Tetris (steps={steps_a})"
                    )
        finally:
            srv.shutdown()

    def test_v035_format_faithful_decoys_anti_oracle_slugs_and_shadow() -> str:
        srv, up_port = start_threaded_http_server(_CamoOrigin)
        try:
            with tempfile.TemporaryDirectory() as td:
                d = Path(td)
                cfg = d / "decoys.toml"
                run_cmd([HALDIR_BIN, "init", "--output", str(cfg), "--data-dir", str(d / "data")])
                cfg.write_text(f"""
mode = "inline"
shadow_mode = false
trusted_proxies = ["127.0.0.1/8"]
[http]
enabled = true
listen_addr = "127.0.0.1:18413"
admin_listen_addr = "127.0.0.1:19413"
upstream_url = "http://127.0.0.1:{up_port}"
exploit_traps = true
wp_users_decoy = true
tarpit_sink = "adaptive"
allowed_origin = "http://127.0.0.1:18413"
[ssh]
enabled = false
[storage]
sqlite_path = "{d}/data/haldir.db"
""")
                with HaldirDaemon(cfg, admin_port=19413):
                    # 1. All 10 immediate stack-agnostic format-faithful decoys
                    artifact_checks = [
                        ("/wp-content/debug.log", b"PHP Warning:", "198.51.100.170"),
                        ("/storage/logs/laravel.log", b"production.ERROR:", "198.51.100.171"),
                        ("/actuator/logfile", b"S3ArchiveClient", "198.51.100.172"),
                        ("/actuator/env", b"propertySources", "198.51.100.173"),
                        ("/rails/info/properties", b"rails_version", "198.51.100.174"),
                        ("/.git/config", b"[core]", "198.51.100.175"),
                        ("/.aws/credentials", b"aws_access_key_id", "198.51.100.176"),
                        ("/web.config", b"<configuration>", "198.51.100.177"),
                        ("/config.yaml", b"access_key_id:", "198.51.100.178"),
                        ("/config.toml", b"aws_access_key_id =", "198.51.100.179"),
                    ]
                    for path, marker, ip in artifact_checks:
                        st, _, body = http_req(
                            f"http://127.0.0.1:18413{path}",
                            headers={"X-Forwarded-For": ip, "User-Agent": "ReconBot/2"},
                        )
                        assert st == 200 and marker in body and b"REAL_ORIGIN_APEX_PORTAL" not in body, (
                            f"format-faithful decoy failed for {path}: st={st} body={body[:160]!r}"
                        )

                    # 2. Exploit-triggered plugin readme.txt gets format-faithful readme with monotonic changelog
                    #    while clean Jetpack readme.txt passes 200 OK to real origin!
                    st_jp, _, b_jp = http_req(
                        "http://127.0.0.1:18413/wp-content/plugins/jetpack/readme.txt",
                        headers={"X-Forwarded-For": "198.51.100.181", "User-Agent": "Jetpack/1"},
                    )
                    assert st_jp == 200 and b"REAL_ORIGIN_APEX_PORTAL" in b_jp, "clean jetpack/readme.txt FP!"
                    st_rm, _, b_rm = http_req(
                        "http://127.0.0.1:18413/wp-content/plugins/woocommerce/readme.txt?probe=%7B%7B7*7%7D%7D",
                        headers={"X-Forwarded-For": "198.51.100.182", "User-Agent": "ReconBot/2"},
                    )
                    assert st_rm == 200 and b"=== Woocommerce ===" in b_rm, f"readme decoy mismatch: {b_rm[:180]!r}"
                    vers = re.findall(rb"= (\d+)\.(\d+)\.(\d+) =", b_rm)
                    assert len(vers) >= 2, f"missing changelog versions: {b_rm!r}"
                    v_cur = tuple(int(x) for x in vers[0])
                    v_prev = tuple(int(x) for x in vers[1])
                    assert v_cur > v_prev, f"inverted readme.txt changelog versions: {v_cur} <= {v_prev}"

                    # 3. Anti-oracle: already-tarpitted attacker probing query exploit never leaks real origin
                    st_ao, _, b_ao = http_req(
                        "http://127.0.0.1:18413/wp-content/debug.log?x=1&t=2",
                        headers={"X-Forwarded-For": "198.51.100.170", "User-Agent": "ReconBot/2"},
                    )
                    assert st_ao == 200 and b"REAL_ORIGIN_APEX_PORTAL" not in b_ao

                    # 4. The people of the invented company on /wp-json/wp/v2/users
                    st_u, _, b_u = http_req(
                        "http://127.0.0.1:18413/wp-json/wp/v2/users",
                        headers={"X-Forwarded-For": "198.51.100.180", "User-Agent": "Mozilla/5.0"},
                    )
                    assert st_u == 200
                    users = json.loads(b_u)
                    slugs = {u["slug"] for u in users}
                    assert len(slugs) == len(users) >= 2 and all(re.fullmatch(r"[a-z0-9._-]+", slug) for slug in slugs), f"unexpected WP user slugs: {slugs}"

                # 5. Shadow-mode parity (`shadow_mode = true` NEVER blocks/traps, records shadow audit)
                cfg_sh = d / "shadow.toml"
                run_cmd([HALDIR_BIN, "init", "--output", str(cfg_sh), "--data-dir", str(d / "data-sh")])
                cfg_sh.write_text(f"""
mode = "inline"
shadow_mode = true
trusted_proxies = ["127.0.0.1/8"]
[http]
enabled = true
listen_addr = "127.0.0.1:18414"
admin_listen_addr = "127.0.0.1:19414"
upstream_url = "http://127.0.0.1:{up_port}"
exploit_traps = true
[waf]
enabled = true
mode = "block"
[ssh]
enabled = false
[storage]
sqlite_path = "{d}/data-sh/haldir.db"
""")
                with HaldirDaemon(cfg_sh, admin_port=19414) as daemon_sh:
                    for p in ("/.env.production", "/search?q=1'+UNION+SELECT+1,2,3--"):
                        st_s, _, b_s = http_req(
                            f"http://127.0.0.1:18414{p}",
                            headers={"X-Forwarded-For": "198.51.100.185", "User-Agent": "ShadowProbe/1"},
                        )
                        assert st_s == 200 and b"REAL_ORIGIN_APEX_PORTAL" in b_s, (
                            f"shadow_mode blocked/trapped {p}: st={st_s}"
                        )
                    time.sleep(0.3)
                    con = sqlite3.connect(str(d / "data-sh/haldir.db"))
                    sh_cnt = con.execute("SELECT COUNT(*) FROM audit_events WHERE shadow_mode = 1").fetchone()[0]
                    con.close()
                    waf_det = int(daemon_sh.metric_sum("haldir_waf_detections_total"))
                    assert sh_cnt >= 1 and waf_det >= 1, f"expected shadow audit>=1 & waf_det>=1, got {sh_cnt}/{waf_det}"
                return f"11/11 format-faithful decoys (monotonic readme {v_cur}>{v_prev}), anti-oracle, natural slugs {sorted(slugs)}, shadow_mode={sh_cnt} audits + waf_det={waf_det}"
        finally:
            srv.shutdown()

    runner.case("D16", "Cognitive Goal-Sink (off/stealth/tetris/adaptive), OverThink, GET ?sync_token= & 5 templates", test_all_sink_modes_overthink_tetris_adaptive_and_templates)
    runner.case("D16", "v0.3.5 Stack-Agnostic Format-Faithful Decoys (11), Anti-Oracle, Natural Slugs & Shadow Mode", test_v035_format_faithful_decoys_anti_oracle_slugs_and_shadow)
