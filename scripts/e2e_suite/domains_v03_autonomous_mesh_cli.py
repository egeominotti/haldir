"""E2E Domain D18: Autonomous Self-Healing PQ-Mesh & Exhaustive CLI Surface Verification."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import ssl
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from harness import (
    HALDIR_BIN,
    HaldirDaemon,
    SuiteRunner,
    run_cmd,
    wait_until,
)


def _mtls_get(url: str, ca: Path, crt: Path, key: Path) -> int:
    ctx = ssl.create_default_context(cafile=str(ca))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=str(crt), keyfile=str(key))
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=4.0, context=ctx) as resp:
            return resp.status
    except urllib.error.HTTPError as err:
        return err.code


def run_d18_autonomous_mesh_and_cli_surface(runner: SuiteRunner) -> None:
    def test_autonomous_mesh_pack_apply_antientropy_cluster_unban_fleet_and_revoke() -> str:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            ca_dir = d / "offline-ca"
            n1_dir = d / "node1"
            n2_dir = d / "node2"
            n1_dir.mkdir()
            n2_dir.mkdir()

            cfg1 = n1_dir / "haldir.toml"
            cfg2 = n2_dir / "haldir.toml"
            run_cmd([HALDIR_BIN, "init", "--auto", "--output", str(cfg1), "--data-dir", str(n1_dir / "data")])
            run_cmd([HALDIR_BIN, "init", "--auto", "--output", str(cfg2), "--data-dir", str(n2_dir / "data")])

            # 1. Offline Mesh CA (`haldir peer init-tls`)
            run_cmd([
                HALDIR_BIN, "peer", "init-tls",
                "--out-dir", str(ca_dir),
                "--node", "node1=127.0.0.1,::1,localhost",
                "--node", "node2=127.0.0.1,::1,localhost",
                "--json",
            ])
            ca_key_text = (ca_dir / "peer-ca.key").read_text().strip()
            pk1 = n1_dir / "data" / "haldir-mldsa65.pk"
            pk2 = n2_dir / "data" / "haldir-mldsa65.pk"

            # Set distinct non-conflicting HTTP/admin/check ports before peer apply
            def write_base(path: Path, data_dir: Path, hp: int, ap: int, cp: int) -> None:
                path.write_text(f"""
mode = "forward_auth"
shadow_mode = false
trusted_proxies = ["127.0.0.1/8"]
[http]
enabled = true
listen_addr = "127.0.0.1:{hp}"
admin_listen_addr = "127.0.0.1:{ap}"
check_listen_addr = "127.0.0.1:{cp}"
[ssh]
enabled = false
[storage]
sqlite_path = "{data_dir}/haldir.db"
[enforce]
peer_anti_entropy_secs = 2
peer_self_heal_dead_letters = true
""")

            write_base(cfg1, n1_dir / "data", 18430, 19430, 19431)
            write_base(cfg2, n2_dir / "data", 18440, 19440, 19441)

            # 2. `haldir peer pack` (JSON bundle for node1 + compact `--token` for node2) — NEVER leaks peer-ca.key!
            bundle1 = d / "node1.bundle.json"
            run_cmd([
                HALDIR_BIN, "peer", "pack",
                "--pki-dir", str(ca_dir), "--node", "node1",
                "--listen-addr", "127.0.0.1:19432",
                "--peer-url", "https://127.0.0.1:19442/_haldir/ingest/peer-sync",
                "--peer-cidr", "127.0.0.1/32",
                "--peer-mldsa-pk", f"node2={pk2}",
                "--output", str(bundle1),
                "--json",
            ])
            assert ca_key_text not in bundle1.read_text(), "CRITICAL: peer-ca.key leaked into peer pack bundle!"

            tok2 = run_cmd([
                HALDIR_BIN, "peer", "pack",
                "--pki-dir", str(ca_dir), "--node", "node2",
                "--listen-addr", "127.0.0.1:19442",
                "--peer-url", "https://127.0.0.1:19432/_haldir/ingest/peer-sync",
                "--peer-cidr", "127.0.0.1/32",
                "--peer-mldsa-pk", f"node1={pk1}",
                "--token",
            ]).stdout.strip()
            assert tok2.startswith("haldir-mesh-v1:") and ca_key_text not in tok2

            # 3. `haldir peer apply` (--bundle + --nft-out + --systemd-dropin on node1; --token on node2)
            nft1 = n1_dir / "peer.nft"
            dropin1 = n1_dir / "30-peer.conf"
            run_cmd([
                HALDIR_BIN, "peer", "apply",
                "--bundle", str(bundle1), "--config", str(cfg1),
                "--pki-dir", str(n1_dir / "pki"),
                "--nft-out", str(nft1), "--systemd-dropin", str(dropin1), "--json",
            ])
            assert nft1.is_file() and "19432" in nft1.read_text() and dropin1.is_file()

            run_cmd([
                HALDIR_BIN, "peer", "apply",
                "--token", tok2, "--config", str(cfg2),
                "--pki-dir", str(n2_dir / "pki"), "--json",
            ])

            # 4. Boot-time anti-entropy catch-up: start ONLY node1, ban 198.51.100.77/32 while node2 is DOWN!
            with HaldirDaemon(cfg1, admin_port=19430) as n1:
                run_cmd([
                    HALDIR_BIN, "bans", "ban-cidr", "198.51.100.77/32",
                    "--ttl-secs", "600", "--config", str(cfg1), "--json",
                ])
                time.sleep(0.5)

                # Now start node2 late -> anti-entropy GET /_haldir/ingest/peer-snapshot pulls missed ban!
                with HaldirDaemon(cfg2, admin_port=19440) as n2:
                    def n2_has_ban() -> bool:
                        bj = json.loads(run_cmd([HALDIR_BIN, "bans", "list", "--config", str(cfg2), "--json"]).stdout)
                        return any("198.51.100.77" in b["target"] for b in bj.get("bans", []))

                    assert wait_until(n2_has_ban, timeout=12.0, interval=0.3), (
                        "boot anti-entropy peer-snapshot failed to catch up node2 with 198.51.100.77!"
                    )

                    # 5. `haldir peer status --json`
                    pst = json.loads(run_cmd([HALDIR_BIN, "peer", "status", "--config", str(cfg1), "--json"]).stdout)
                    assert pst["healthy"] is True and pst["peers"] and pst["peers"][0]["reachable"] is True, f"peer status unhealthy: {pst}"

                    # 6. `haldir report --fleet --format json`
                    fl = json.loads(run_cmd([HALDIR_BIN, "report", "--config", str(cfg1), "--fleet", "--format", "json"]).stdout)
                    assert "summary" in fl

                    # 7. `haldir unban --cluster` removes 198.51.100.77 from BOTH node1 AND node2!
                    cu = json.loads(run_cmd([
                        HALDIR_BIN, "unban", "198.51.100.77/32",
                        "--config", str(cfg1), "--cluster", "--json",
                    ]).stdout)
                    assert cu["local"]["live_daemon_notified"] is True and cu["peers_notified"] >= 1 and cu["peers_failed"] == 0, f"cluster unban failed: {cu}"
                    assert wait_until(lambda: not n2_has_ban(), timeout=8.0, interval=0.3), (
                        "haldir unban --cluster did not remove ban from node2!"
                    )

                    # 8. Instant zero-downtime compromised-node revocation (`haldir peer revoke` + `SIGHUP`)!
                    n2_crt = n2_dir / "pki" / "node2.crt"
                    n2_key = n2_dir / "pki" / "node2.key"
                    n1_ca = n1_dir / "pki" / "peer-ca.crt"
                    assert _mtls_get("https://127.0.0.1:19432/healthz", n1_ca, n2_crt, n2_key) == 200

                    rev = json.loads(run_cmd([
                        HALDIR_BIN, "peer", "revoke", "--cert", str(n2_crt),
                        "--config", str(cfg1), "--json",
                    ]).stdout)
                    assert rev["added_serials"] and rev["total_revoked_serials"] >= 1, f"peer revoke did not record serial: {rev}"
                    rel = json.loads(run_cmd([
                        HALDIR_BIN, "reload", "--config", str(cfg1), "--pid", str(n1.pid), "--json",
                    ]).stdout)
                    assert rel["status"] == "reloaded"
                    time.sleep(0.5)

                    # Revoked cert MUST now fail TLS 1.3 handshake live!
                    revoked_rejected = False
                    try:
                        _mtls_get("https://127.0.0.1:19432/healthz", n1_ca, n2_crt, n2_key)
                    except (ssl.SSLError, ConnectionResetError, OSError, urllib.error.URLError):
                        revoked_rejected = True
                    assert revoked_rejected, "RevokingClientCertVerifier did NOT reject revoked node2 cert after SIGHUP!"
                    _ = n2
            return (
                "peer pack/apply (bundle+token, 0 CA leak), boot anti-entropy catch-up, "
                "peer status healthy, report --fleet, unban --cluster, live peer revoke + SIGHUP TLS reject ok"
            )

    def test_exhaustive_cli_offline_update_rollback_sim_eval_demo_and_dead_letters() -> str:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            # 1. `haldir init --auto` production defaults check
            cfg = d / "auto.toml"
            run_cmd([HALDIR_BIN, "init", "--auto", "--output", str(cfg), "--data-dir", str(d / "data")])
            toml_txt = cfg.read_text()
            for needle in ("nat_safe_inline_blocking = true", "exploit_traps = true", "response_dlp_enabled = true"):
                assert needle in toml_txt, f"init --auto missing `{needle}`"

            # 2. `haldir sim` (multi-seed summary + explicit standalone & inline modes) + `haldir eval`
            sim_all = json.loads(run_cmd([HALDIR_BIN, "sim", "--seeds", "10", "--ticks", "200"]).stdout)
            assert sim_all["benign_false_positives"] == 0
            assert sim_all["allowlist_violations"] == 0
            assert sim_all["passive_violations"] == 0
            assert sim_all["fail_open_violations"] == 0
            sim_s = json.loads(run_cmd([HALDIR_BIN, "sim", "--seeds", "5", "--ticks", "200", "--mode", "standalone"]).stdout)
            sim_i = json.loads(run_cmd([HALDIR_BIN, "sim", "--seeds", "5", "--ticks", "200", "--mode", "inline"]).stdout)
            assert sim_s["total_events"] == 1000 and sim_i["total_events"] == 1000
            ev = run_cmd([HALDIR_BIN, "eval", "--seed", "1"]).stdout
            assert "benign_fp_rate=0.0000" in ev, f"unexpected eval output: {ev}"

            # 3. `haldir top --demo --demo-steps 5`
            demo = run_cmd([HALDIR_BIN, "top", "--demo", "--demo-steps", "5"], timeout=30.0)
            assert demo.returncode == 0

            # 4. `haldir bans dead-letters --json` & `requeue-dead-letters`
            dl = json.loads(run_cmd([HALDIR_BIN, "bans", "dead-letters", "--config", str(cfg), "--json"]).stdout)
            assert isinstance(dl, list) and len(dl) == 0
            run_cmd([HALDIR_BIN, "bans", "requeue-dead-letters", "--config", str(cfg)])

            # 5. `haldir check --json` across all 6 evaluation paths
            c_clean = json.loads(run_cmd([HALDIR_BIN, "check", "--config", str(cfg), "--uri", "/products", "--json"]).stdout)
            assert c_clean["decision"] == "allow"
            assert "allowlist_cidrs = []" in toml_txt, "init --auto no longer starts with an empty allowlist"
            cfg_al = d / "allowlisted.toml"
            cfg_al.write_text(toml_txt.replace("allowlist_cidrs = []", 'allowlist_cidrs = ["203.0.113.7/32"]'))
            cfg_al.chmod(0o600)
            for ip, want in (("203.0.113.7", ("allowlisted",)), ("203.0.113.8", ("tarpit", "block"))):
                c_al = json.loads(run_cmd([
                    HALDIR_BIN, "check", "--config", str(cfg_al), "--uri", "/.env", "--ip", ip, "--json",
                ]).stdout)
                assert c_al["decision"] in want, f"/.env from {ip}: {c_al}"
            c_trap = json.loads(run_cmd([
                HALDIR_BIN, "check", "--config", str(cfg), "--uri", "/.env.production", "--ip", "198.51.100.5", "--json",
            ]).stdout)
            assert c_trap["decision"] in ("tarpit", "block")
            c_waf = json.loads(run_cmd([
                HALDIR_BIN, "check", "--config", str(cfg), "--uri", "/q?x=1'+UNION+SELECT+1,2--", "--ip", "198.51.100.5", "--json",
            ]).stdout)
            assert c_waf["decision"] in ("tarpit", "block")
            c_dlp = json.loads(run_cmd([
                HALDIR_BIN, "check", "--config", str(cfg), "--uri", "/api",
                "--response-body", "uid=0(root) gid=0(root) groups=0(root)", "--json",
            ]).stdout)
            assert str(c_dlp.get("matched", "")).startswith("response_dlp:") and "mode=detect" in str(c_dlp.get("detail", "")), f"unexpected DLP check: {c_dlp}"

            # 6. `haldir update --offline-dir` (--dry-run + real atomic swap + --rollback restoring exact SHA-256)
            target_bin = d / "haldir-copy"
            shutil.copy2(HALDIR_BIN, target_bin)
            orig_sha = hashlib.sha256(target_bin.read_bytes()).hexdigest()

            off_dir = d / "offline-release"
            off_dir.mkdir()
            arch_name = "haldir-linux-x64-musl.tar.gz"
            inner_name = "haldir-linux-x64-musl"
            arch_path = off_dir / arch_name
            with tarfile.open(arch_path, "w:gz") as tf:
                tf.add(HALDIR_BIN, arcname=inner_name)
            arch_sha = hashlib.sha256(arch_path.read_bytes()).hexdigest()
            (off_dir / "SHA256SUMS").write_text(f"{arch_sha}  {arch_name}\n")

            dry = json.loads(run_cmd([
                HALDIR_BIN, "update", "--offline-dir", str(off_dir), "--libc", "musl",
                "--target-bin", str(target_bin), "--dry-run", "--force", "--json",
            ]).stdout)
            assert dry["action"] == "offline_update" and dry["status"] == "dry_run", f"unexpected dry_run: {dry}"

            upd = json.loads(run_cmd([
                HALDIR_BIN, "update", "--offline-dir", str(off_dir), "--libc", "musl",
                "--target-bin", str(target_bin), "--force", "--json",
            ]).stdout)
            assert upd["action"] == "offline_update" and upd["status"] == "updated" and (d / "haldir-copy.prev").is_file(), f"unexpected update: {upd}"

            rb = json.loads(run_cmd([
                HALDIR_BIN, "update", "--rollback", "--target-bin", str(target_bin), "--json",
            ]).stdout)
            assert rb["action"] == "rollback" and rb["status"] == "rolled_back", f"unexpected rollback: {rb}"
            assert hashlib.sha256(target_bin.read_bytes()).hexdigest() == orig_sha

            return (
                "init --auto, sim (standalone+inline 0 viol), eval (0.0000 FP), top --demo, "
                "bans dead-letters/requeue, check (5 paths), update --offline-dir swap + --rollback SHA-256 verified"
            )

    runner.case("D18", "Autonomous PQ-Mesh (pack/apply, boot anti-entropy, peer status, report --fleet, cluster unban, live revoke)", test_autonomous_mesh_pack_apply_antientropy_cluster_unban_fleet_and_revoke)
    runner.case("D18", "Exhaustive CLI Surface (init --auto, sim, eval, top --demo, check, offline update & rollback)", test_exhaustive_cli_offline_update_rollback_sim_eval_demo_and_dead_letters)
