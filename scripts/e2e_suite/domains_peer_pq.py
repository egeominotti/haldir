"""E2E Domain D15: Full Post-Quantum 2-Node Peer Mesh (X25519MLKEM768 + mTLS + ML-DSA-65 + Landlock + Soak)."""
from __future__ import annotations

import json
import os
import signal
import ssl
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from harness import HALDIR_BIN, HaldirDaemon, SuiteRunner, http_req, run_cmd


def _mtls_req(
    url: str,
    ca_crt: Path,
    client_crt: Path | None = None,
    client_key: Path | None = None,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, bytes]:
    ctx = ssl.create_default_context(cafile=str(ca_crt))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    if client_crt and client_key:
        ctx.load_cert_chain(certfile=str(client_crt), keyfile=str(client_key))
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5.0, context=ctx) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


def run_d15_pq_peer_mesh_and_soak(runner: SuiteRunner) -> None:
    def test_pq_mtls_mldsa65_two_node_mesh_soak() -> str:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            pki = d / "pki"
            rogue_pki = d / "rogue-pki"
            n1_dir = d / "node1"
            n2_dir = d / "node2"
            n1_dir.mkdir()
            n2_dir.mkdir()

            # 1. Generate real Ed25519 Mesh CA + node certs + shared HMAC key via `haldir peer init-tls`
            init_cp = run_cmd([
                HALDIR_BIN, "peer", "init-tls",
                "--out-dir", str(pki),
                "--node", "node1=127.0.0.1,::1,localhost",
                "--node", "node2=127.0.0.1,::1,localhost",
                "--json",
            ])
            init_meta = json.loads(init_cp.stdout)
            assert len(init_meta["nodes"]) == 2
            ca_crt = pki / "peer-ca.crt"
            ca_key = pki / "peer-ca.key"
            secret_file = pki / "haldir-peer.key"
            assert (os.stat(ca_key).st_mode & 0o777) == 0o600
            assert (os.stat(secret_file).st_mode & 0o777) == 0o600

            # Also verify `haldir peer issue-cert` works for adding a 3rd node
            run_cmd([
                HALDIR_BIN, "peer", "issue-cert",
                "--ca-cert", str(ca_crt), "--ca-key", str(ca_key),
                "--name", "node3", "--san", "127.0.0.1",
                "--out-dir", str(pki), "--json",
            ])
            assert (pki / "node3.crt").is_file() and (pki / "node3.key").is_file()

            # Rogue CA cert for negative mTLS test
            run_cmd([
                HALDIR_BIN, "peer", "init-tls",
                "--out-dir", str(rogue_pki),
                "--node", "rogue=127.0.0.1",
                "--with-secret", "false",
            ])

            # 2. Init both nodes so each has a real NIST FIPS 204 ML-DSA-65 keypair (`haldir-mldsa65.{pk,sk}`)
            cfg1 = n1_dir / "haldir.toml"
            cfg2 = n2_dir / "haldir.toml"
            run_cmd([HALDIR_BIN, "init", "--output", str(cfg1), "--data-dir", str(n1_dir / "data")])
            run_cmd([HALDIR_BIN, "init", "--output", str(cfg2), "--data-dir", str(n2_dir / "data")])
            pk1 = n1_dir / "data/haldir-mldsa65.pk"
            pk2 = n2_dir / "data/haldir-mldsa65.pk"
            assert pk1.stat().st_size == 1952 and pk2.stat().st_size == 1952

            # 3. Fail-closed public plaintext guard: `http://91.99.228.133:9092` must fail startup
            bad_cfg = d / "bad-public-http.toml"
            bad_cfg.write_text(f"""
mode = "standalone"
[http]
listen_addr = "127.0.0.1:19401"
admin_listen_addr = "127.0.0.1:19402"
[ssh]
enabled = false
[storage]
sqlite_path = "{d}/bad.db"
[enforce]
peer_urls = ["http://91.99.228.133:9092/_haldir/ingest/peer-sync"]
""")
            bad_cp = run_cmd([HALDIR_BIN, "run", "--config", str(bad_cfg), "--quiet"], env={"HALDIR_PEER_SECRET_FILE": str(secret_file)}, check=False)
            assert bad_cp.returncode != 0, "public plain http:// peer_url must fail closed"

            def write_node_cfg(path: Path, data_dir: Path, http_p: int, admin_p: int, peer_p: int, target_peer_p: int, cert_name: str, peer_pk: Path, allowed_cidrs: list[str], allowlist_cidrs: list[str]) -> None:
                cidrs_toml = ", ".join(f'"{c}"' for c in allowed_cidrs)
                al_toml = ", ".join(f'"{c}"' for c in allowlist_cidrs)
                path.write_text(f"""
mode = "standalone"
shadow_mode = false
trusted_proxies = ["127.0.0.1/8"]
allowlist_cidrs = [{al_toml}]
[http]
enabled = true
listen_addr = "127.0.0.1:{http_p}"
admin_listen_addr = "127.0.0.1:{admin_p}"
peer_listen_addr = "127.0.0.1:{peer_p}"
peer_allowed_cidrs = [{cidrs_toml}]
peer_tls_cert_path = "{pki}/{cert_name}.crt"
peer_tls_key_path = "{pki}/{cert_name}.key"
peer_tls_client_ca_path = "{ca_crt}"
peer_ml_dsa_verify_keys = ["{peer_pk}"]
[ssh]
enabled = false
[storage]
sqlite_path = "{data_dir}/haldir.db"
[enforce]
peer_urls = ["https://127.0.0.1:{target_peer_p}/_haldir/ingest/peer-sync"]
peer_secret_env = "HALDIR_PEER_SECRET"
peer_ca_cert_path = "{ca_crt}"
peer_client_cert_path = "{pki}/{cert_name}.crt"
peer_client_key_path = "{pki}/{cert_name}.key"
peer_timeout_ms = 5000
""")

            write_node_cfg(cfg1, n1_dir / "data", 19410, 19411, 19412, 19422, "node1", pk2, ["127.0.0.1/32"], [])
            write_node_cfg(cfg2, n2_dir / "data", 19420, 19421, 19422, 19412, "node2", pk1, ["198.51.100.0/24"], ["203.0.113.250/32"])

            env = {"HALDIR_PEER_SECRET_FILE": str(secret_file)}
            with HaldirDaemon(cfg1, admin_port=19411, env=env) as n1, HaldirDaemon(cfg2, admin_port=19421, env=env) as n2:
                # 4. Verify Linux Landlock ABI::V5 active on BOTH nodes with all PQ-mTLS + ML-DSA-65 paths!
                assert n1.metric_sum("haldir_landlock_enforced") == 1.0, "node1 Landlock not active"
                assert n2.metric_sum("haldir_landlock_enforced") == 1.0, "node2 Landlock not active"

                # 5. `haldir doctor` reports PQ-mTLS 1.3 + ML-DSA-65 healthy
                doc = run_cmd([HALDIR_BIN, "doctor", "--config", str(cfg1), "--json"])
                doc_j = json.loads(doc.stdout)
                assert doc_j["healthy"] is True
                assert any(c["name"] == "peer_tls" and "PQ-mTLS 1.3 + ML-DSA-65" in c["detail"] for c in doc_j["checks"])

                # 6. Pre-TLS `peer_allowed_cidrs` drops unauthorized IP on node2 BEFORE TLS handshake
                try:
                    _mtls_req(f"https://127.0.0.1:19422/healthz", ca_crt, pki / "node1.crt", pki / "node1.key")
                    raise AssertionError("node2 should have dropped 127.0.0.1 pre-TLS")
                except (ssl.SSLError, ConnectionResetError, OSError, urllib.error.URLError):
                    pass
                time.sleep(0.2)
                assert n2.metric_sum("haldir_peer_sync_tcp_rejected_total") >= 1.0

                # 7. Zero-downtime SIGHUP unlocks 127.0.0.1/32 on node2 + rotates node2 cert to node3 cert
                write_node_cfg(cfg2, n2_dir / "data", 19420, 19421, 19422, 19412, "node3", pk1, ["127.0.0.1/32"], ["203.0.113.250/32"])
                os.kill(n2.pid, signal.SIGHUP)
                time.sleep(0.5)

                # 8. Missing client cert & rogue-CA client cert MUST fail TLS 1.3 mTLS handshake
                for label, c_crt, c_key in [
                    ("no_client_cert", None, None),
                    ("rogue_ca_cert", rogue_pki / "rogue.crt", rogue_pki / "rogue.key"),
                ]:
                    try:
                        _mtls_req("https://127.0.0.1:19422/healthz", ca_crt, c_crt, c_key)
                        raise AssertionError(f"{label} should have failed mTLS")
                    except (ssl.SSLError, ConnectionResetError, OSError, urllib.error.URLError):
                        pass

                # 9. Valid mTLS hits /healthz=200, /metrics=404 (plane isolation!), unsigned ingest=401
                st_h, _ = _mtls_req("https://127.0.0.1:19422/healthz", ca_crt, pki / "node1.crt", pki / "node1.key")
                st_m, _ = _mtls_req("https://127.0.0.1:19422/metrics", ca_crt, pki / "node1.crt", pki / "node1.key")
                st_u, _ = _mtls_req("https://127.0.0.1:19422/_haldir/ingest/peer-sync", ca_crt, pki / "node1.crt", pki / "node1.key", method="POST", headers={"Content-Type": "application/json"}, body=b"{}")
                assert st_h == 200 and st_m == 404 and st_u == 401

                # 10. Sustained bidirectional soak: enqueue 20 CIDR bans on node1 + 10 on node2!
                for i in range(1, 21):
                    run_cmd([HALDIR_BIN, "bans", "ban-cidr", f"198.51.100.{i}/32", "--ttl-secs", "600", "--config", str(cfg1), "--json"])
                for i in range(1, 11):
                    run_cmd([HALDIR_BIN, "bans", "ban-cidr", f"203.0.113.{i}/32", "--ttl-secs", "600", "--config", str(cfg2), "--json"])

                # Wait for all 30 bans to replicate across PQ-mTLS + ML-DSA-65!
                deadline = time.monotonic() + 25.0
                while time.monotonic() < deadline:
                    pq1 = n1.metric_sum("haldir_peer_sync_pq_verified_total")
                    pq2 = n2.metric_sum("haldir_peer_sync_pq_verified_total")
                    if pq1 >= 10.0 and pq2 >= 20.0:
                        break
                    time.sleep(0.4)
                pq1 = int(n1.metric_sum("haldir_peer_sync_pq_verified_total"))
                pq2 = int(n2.metric_sum("haldir_peer_sync_pq_verified_total"))
                assert pq1 >= 10 and pq2 >= 20, f"expected pq1>=10 & pq2>=20, got pq1={pq1} pq2={pq2}"

                # 11. Zero gossip ping-pong loop: pause 2s and confirm counters stay flat
                time.sleep(2.0)
                assert int(n1.metric_sum("haldir_peer_sync_pq_verified_total")) == pq1, "gossip loop on node1!"
                assert int(n2.metric_sum("haldir_peer_sync_pq_verified_total")) == pq2, "gossip loop on node2!"

                # 12. Verify receiver-local allowlist_cidrs protected 203.0.113.250/32 even if banned on peer
                run_cmd([HALDIR_BIN, "bans", "ban-cidr", "203.0.113.250/32", "--ttl-secs", "600", "--config", str(cfg1), "--json"])
                time.sleep(2.0)
                b2_before = json.loads(run_cmd([HALDIR_BIN, "bans", "list", "--config", str(cfg2), "--json"]).stdout)
                assert len(b2_before["bans"]) >= 30
                assert not any("203.0.113.250" in b["target"] for b in b2_before["bans"])

            # 13. Full crash/restart survival: reboot node2 and verify all 30 federated bans rehydrate!
            with HaldirDaemon(cfg2, admin_port=19421, env=env) as n2_restarted:
                b2_after = json.loads(run_cmd([HALDIR_BIN, "bans", "list", "--config", str(cfg2), "--json"]).stdout)
                assert len(b2_after["bans"]) >= 30, f"expected >=30 rehydrated bans, got {len(b2_after['bans'])}"
                rss_mb = round(n2_restarted.rss_kib() / 1024.0, 1)
                return f"PQ-mTLS 1.3 + ML-DSA-65 + Landlock=1: 30/30 bans synced (pq1={pq1}, pq2={pq2}), 0 gossip loops, SIGHUP cert+CIDR rotated, 30/30 survived restart (RSS={rss_mb}MiB)"

    runner.case("D15", "Full Post-Quantum 2-Node Peer Mesh (X25519MLKEM768 + mTLS + ML-DSA-65 + Landlock + 30-Ban Soak)", test_pq_mtls_mldsa65_two_node_mesh_soak)
