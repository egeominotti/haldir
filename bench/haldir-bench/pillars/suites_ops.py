"""Operational performance, bulkhead resilience, SIGHUP reload, and PQ protocol suites.

Implements Pillars 5 and 6 of the Haldir Quality Index (HQI) against a live
Haldir loopback environment with zero mocks. Pure Python 3 standard library only.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import http.client
import json
import math
import re
import shutil
import socket
import struct
import subprocess
import threading
import time
from typing import Any

from .harnesses import HaldirLiveEnv, hmac_sha256_sig, http_request, set_toml_key
from .scoring import CheckResult, Disqualifier, PillarScore

_FAST_TIMEOUT = 10.0
_TARPIT_TIMEOUT = 25.0


def _decode(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def _metric_sum(metrics_text: str, metric_name: str) -> float:
    total = 0.0
    pat = re.compile(
        rf"^{re.escape(metric_name)}(?:\{{[^}}]*\}})?\s+([-+]?[0-9]*\.?[0-9]+(?:[eE][-+]?[0-9]+)?)\s*$"
    )
    for line in metrics_text.splitlines():
        if line.startswith("#") or not line.startswith(metric_name):
            continue
        m = pat.match(line.strip())
        if m:
            total += float(m.group(1))
    return total


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    rank = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return sorted_vals[lo]
    frac = rank - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def _send_waf_alert(env: HaldirLiveEnv, payload: dict[str, Any]) -> int:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    sig = hmac_sha256_sig(env.ingest_secret, raw)
    st, _h, _b, _ms = http_request(
        env.host,
        env.admin_port,
        "POST",
        "/_haldir/ingest/waf-alert",
        headers={"Content-Type": "application/json", "X-Haldir-Signature-256": sig},
        body=raw,
        timeout=_FAST_TIMEOUT,
    )
    return st


def _wait_metric_at_least(
    env: HaldirLiveEnv,
    metric_name: str,
    target: float,
    timeout: float = 4.0,
) -> float:
    deadline = time.monotonic() + timeout
    last_val = 0.0
    while time.monotonic() < deadline:
        try:
            last_val = _metric_sum(env.read_metrics(timeout=2.0), metric_name)
            if last_val >= target:
                return last_val
        except Exception:
            pass
        time.sleep(0.05)
    return last_val


def _sample_proc_resources(env: HaldirLiveEnv) -> tuple[int, int, str]:
    """Return `(rss_kb, fd_count, source)` using Linux /proc or portable ps/lsof fallback."""
    rss_kb, fd_count = env.proc_stats()
    if rss_kb > 0 or fd_count > 0:
        return rss_kb, fd_count, "/proc"

    pid = env.pid
    if pid is None:
        return 0, 0, "unavailable"

    source = "ps"
    try:
        ps_out = subprocess.run(
            ["ps", "-o", "rss=", "-p", str(pid)],
            capture_output=True,
            text=True,
            timeout=3.0,
            check=False,
        )
        if ps_out.returncode == 0 and ps_out.stdout.strip():
            rss_kb = int(ps_out.stdout.strip().split()[0])
    except (OSError, ValueError, subprocess.SubprocessError):
        rss_kb = 0

    if shutil.which("lsof"):
        try:
            lsof_out = subprocess.run(
                ["lsof", "-nP", "-p", str(pid)],
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
            if lsof_out.returncode == 0:
                lines = [ln for ln in lsof_out.stdout.splitlines() if ln.strip()]
                fd_count = max(0, len(lines) - 1)
                source = "ps+lsof"
        except (OSError, subprocess.SubprocessError):
            fd_count = 0

    return rss_kb, fd_count, source


def _run_benign_latency_batch(
    env: HaldirLiveEnv,
    total_requests: int,
    concurrency: int = 16,
) -> tuple[list[float], int, float]:
    """Execute concurrent HTTP/1.1 keep-alive benign requests and measure latencies."""
    per_worker = total_requests // concurrency
    remainder = total_requests % concurrency

    def _worker(worker_idx: int, count: int) -> tuple[list[float], int]:
        latencies: list[float] = []
        errors = 0
        ip = f"192.0.2.{150 + (worker_idx % 16)}"
        headers = {
            "Host": f"{env.host}:{env.http_port}",
            "X-Forwarded-For": ip,
            "User-Agent": f"BenchLatencyWorker/{worker_idx}",
            "Connection": "keep-alive",
        }
        conn: http.client.HTTPConnection | None = None
        try:
            for _ in range(count):
                t0 = time.perf_counter()
                try:
                    if conn is None:
                        conn = http.client.HTTPConnection(
                            env.host, env.http_port, timeout=_FAST_TIMEOUT
                        )
                    conn.request("GET", "/ok", headers=headers)
                    resp = conn.getresponse()
                    body = resp.read()
                    ms = (time.perf_counter() - t0) * 1000.0
                    if resp.status == 200 and b'"ok":true' in body:
                        latencies.append(ms)
                    else:
                        errors += 1
                except Exception:
                    errors += 1
                    if conn is not None:
                        try:
                            conn.close()
                        except Exception:
                            pass
                        conn = None
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
        return latencies, errors

    all_latencies: list[float] = []
    total_errors = 0
    wall_t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        futs = [
            pool.submit(_worker, i, per_worker + (1 if i < remainder else 0))
            for i in range(concurrency)
        ]
        for fut in as_completed(futs):
            lats, errs = fut.result()
            all_latencies.extend(lats)
            total_errors += errs
    wall_secs = max(0.001, time.perf_counter() - wall_t0)
    rps = len(all_latencies) / wall_secs
    return all_latencies, total_errors, rps


def _run_tarpit_saturation_test(
    env: HaldirLiveEnv,
    quick: bool,
) -> tuple[int, int, int, int, float]:
    """Open 64 concurrent slow-drip tarpit connections (>48 permits) alongside benign traffic."""
    sat_ip = "198.51.100.180"
    _send_waf_alert(
        env,
        {
            "source": "coraza",
            "rule_id": "995001",
            "category": "saturation_test",
            "client_ip": sat_ip,
            "action": "tarpit",
        },
    )
    shed_before = _metric_sum(env.read_metrics(), "haldir_tarpit_shed_total")

    tarpit_conns = 64
    barrier = threading.Barrier(tarpit_conns, timeout=10.0)
    release_event = threading.Event()
    status_lock = threading.Lock()
    tarpit_200 = 0
    tarpit_429 = 0
    tarpit_other = 0

    def _tarpit_holder(idx: int) -> None:
        nonlocal tarpit_200, tarpit_429, tarpit_other
        sock: socket.socket | None = None
        try:
            sock = socket.create_connection((env.host, env.http_port), timeout=5.0)
            sock.settimeout(5.0)
            req = (
                f"GET /wp-admin/sat-{idx} HTTP/1.1\r\n"
                f"Host: {env.host}:{env.http_port}\r\n"
                f"X-Forwarded-For: {sat_ip}\r\n"
                f"User-Agent: TarpitFlooder/{idx}\r\n"
                f"Accept: text/html\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            try:
                barrier.wait()
            except threading.BrokenBarrierError:
                pass
            sock.sendall(req)

            # Read HTTP status line quickly so permits are observed in real time.
            buf = bytearray()
            while b"\r\n" not in buf:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                buf.extend(chunk)
            status_line = bytes(buf.split(b"\r\n", 1)[0]).decode("latin-1", errors="replace")
            parts = status_line.split()
            code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0

            with status_lock:
                if code == 200:
                    tarpit_200 += 1
                elif code == 429:
                    tarpit_429 += 1
                else:
                    tarpit_other += 1

            # Hold active slow-drip tarpit streams open while benign wave runs.
            if code == 200:
                sock.settimeout(0.25)
                while not release_event.is_set():
                    try:
                        data = sock.recv(256)
                        if not data:
                            break
                    except socket.timeout:
                        continue
                    except OSError:
                        break
        except Exception:
            with status_lock:
                tarpit_other += 1
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    threads = [
        threading.Thread(target=_tarpit_holder, args=(i,), daemon=True)
        for i in range(tarpit_conns)
    ]
    for t in threads:
        t.start()

    # Wait briefly for all 64 requests to hit Haldir and saturate the 48 tarpit permits.
    time.sleep(0.45)

    benign_total = 40 if quick else 100
    benign_errors = 0
    benign_lats: list[float] = []
    try:
        def _benign_probe(idx: int) -> tuple[bool, float]:
            ip = f"192.0.2.{170 + (idx % 20)}"
            st, _h, body, ms = http_request(
                env.host,
                env.http_port,
                "GET",
                "/ok",
                headers={"X-Forwarded-For": ip, "User-Agent": f"BenignDuringFlood/{idx}"},
                timeout=_FAST_TIMEOUT,
            )
            return (st == 200 and b'"ok":true' in body), ms

        with ThreadPoolExecutor(max_workers=16) as pool:
            futs = [pool.submit(_benign_probe, i) for i in range(benign_total)]
            for fut in as_completed(futs):
                ok, ms = fut.result()
                if ok:
                    benign_lats.append(ms)
                else:
                    benign_errors += 1
    finally:
        release_event.set()
        for t in threads:
            t.join(timeout=3.0)

    # Give Tokio a brief moment to drop closed stream permits before subsequent checks.
    time.sleep(0.25)
    shed_after = _metric_sum(env.read_metrics(), "haldir_tarpit_shed_total")
    shed_delta = int(round(shed_after - shed_before))
    benign_p99 = _percentile(sorted(benign_lats), 99.0)
    return benign_errors, benign_total, tarpit_429, shed_delta, benign_p99


def _probe_ssh_banner_and_kexinit(host: str, port: int) -> tuple[str, list[str]]:
    """Read SSH-2.0 banner and parse RFC 4253 SSH_MSG_KEXINIT server KEX algorithms."""
    banner = ""
    kex_algos: list[str] = []
    sock = socket.create_connection((host, port), timeout=5.0)
    try:
        sock.settimeout(5.0)
        buf = bytearray()
        while b"\n" not in buf and len(buf) < 512:
            chunk = sock.recv(256)
            if not chunk:
                break
            buf.extend(chunk)
        if b"\n" in buf:
            nl = buf.index(b"\n")
            banner = bytes(buf[:nl]).decode("latin-1", errors="replace").strip()
            del buf[: nl + 1]
        else:
            banner = bytes(buf).decode("latin-1", errors="replace").strip()
            buf.clear()

        if not banner.startswith("SSH-2.0-"):
            return banner, kex_algos

        # Send client banner so russh immediately emits SSH_MSG_KEXINIT (code 20).
        sock.sendall(b"SSH-2.0-HaldirBench_1.0\r\n")

        # Read 4-byte packet length + full binary SSH packet.
        while len(buf) < 4:
            chunk = sock.recv(4096)
            if not chunk:
                return banner, kex_algos
            buf.extend(chunk)
        pkt_len = struct.unpack("!I", buf[:4])[0]
        if pkt_len < 22 or pkt_len > 65536:
            return banner, kex_algos
        total_needed = 4 + pkt_len
        while len(buf) < total_needed:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)
        if len(buf) < total_needed:
            return banner, kex_algos

        pad_len = buf[4]
        msg_code = buf[5]
        if msg_code != 20:  # SSH_MSG_KEXINIT
            return banner, kex_algos
        payload_end = 4 + pkt_len - pad_len
        # Skip msg_code (1 byte) + cookie (16 bytes) -> offset 5 + 17 = 22
        offset = 22
        if offset + 4 > payload_end:
            return banner, kex_algos
        kex_len = struct.unpack("!I", buf[offset : offset + 4])[0]
        offset += 4
        if offset + kex_len <= payload_end:
            raw_kex = bytes(buf[offset : offset + kex_len]).decode("ascii", errors="replace")
            kex_algos = [a.strip() for a in raw_kex.split(",") if a.strip()]
    finally:
        sock.close()
    return banner, kex_algos


def _probe_ssh_cli_pq_kex(host: str, port: int) -> tuple[bool, bool, str]:
    """Run `ssh -vv` if available and verify PQ KEX (mlkem768x25519 or sntrup761)."""
    ssh_bin = shutil.which("ssh")
    if ssh_bin is None:
        return False, False, "ssh CLI not installed"
    try:
        res = subprocess.run(
            [
                ssh_bin,
                "-vv",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "ConnectTimeout=5",
                "-o",
                "NumberOfPasswordPrompts=0",
                "-o",
                "PreferredAuthentications=none",
                "-p",
                str(port),
                f"haldir-probe@{host}",
            ],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        stderr = res.stderr
        negotiated_pq = bool(
            re.search(
                r"kex:\s+algorithm:\s+(?:mlkem768x25519|sntrup761)",
                stderr,
                re.IGNORECASE,
            )
        )
        advertised_pq = bool(
            re.search(r"(?:mlkem768x25519|sntrup761)", stderr, re.IGNORECASE)
        )
        m_alg = re.search(r"kex:\s+algorithm:\s+(\S+)", stderr, re.IGNORECASE)
        alg_label = m_alg.group(1) if m_alg else "unknown"
        return True, (negotiated_pq or advertised_pq), f"ssh_cli_kex={alg_label}"
    except (OSError, subprocess.SubprocessError) as exc:
        return True, False, f"ssh CLI error: {exc}"


def run_ops_and_protocol_suites(
    env: HaldirLiveEnv,
    quick: bool,
) -> tuple[list[PillarScore], list[Disqualifier]]:
    """Run Pillars 5 and 6 against a live Haldir environment."""
    disqualifiers: list[Disqualifier] = []

    # ==================================================================
    # PILLAR 5: Operational Performance & Bulkhead Resilience (15.0 pts)
    # ==================================================================
    p5_checks: list[CheckResult] = []

    # 5a. Benign Latency Overhead (5.0 pts)
    batch_size = 100 if quick else 400
    lats, lat_errors, rps = _run_benign_latency_batch(env, batch_size, concurrency=16)
    sorted_lats = sorted(lats)
    p50_ms = _percentile(sorted_lats, 50.0)
    p99_ms = _percentile(sorted_lats, 99.0)

    if lat_errors > 0:
        lat_pts = 0.0
    elif p99_ms < 10.0:
        lat_pts = 5.0
    elif p99_ms < 25.0:
        lat_pts = 4.0
    elif p99_ms < 50.0:
        lat_pts = 2.5
    elif p99_ms < 100.0:
        lat_pts = 1.5
    else:
        lat_pts = 0.5

    p5_checks.append(
        CheckResult(
            id="P5.benign_latency",
            pillar="ops_resilience",
            name=f"Benign proxy latency overhead ({batch_size} concurrent reqs)",
            passed=(lat_errors == 0 and p99_ms < 10.0),
            detail=(
                f"p50={p50_ms:.2f}ms, p99={p99_ms:.2f}ms, rps={rps:.0f}, "
                f"errors={lat_errors}/{batch_size}"
            ),
            latency_ms=p99_ms,
            category="performance",
        )
    )

    # 5b. Tarpit Saturation Isolation (5.0 pts) + Disqualifier TARPIT_STARVED_BENIGN
    benign_errs, benign_n, tarpit_429, shed_delta, sat_benign_p99 = (
        _run_tarpit_saturation_test(env, quick)
    )
    if benign_errs > 0:
        disqualifiers.append(
            Disqualifier(
                code="TARPIT_STARVED_BENIGN",
                reason="Benign traffic experienced errors during tarpit permit saturation",
                evidence=(
                    f"benign_errors={benign_errs}/{benign_n}, "
                    f"tarpit_429={tarpit_429}, shed_delta={shed_delta}"
                ),
            )
        )
    sat_ok = benign_errs == 0 and shed_delta > 0 and tarpit_429 > 0
    if benign_errs == 0 and shed_delta > 0:
        sat_pts = 5.0
    elif benign_errs == 0:
        sat_pts = 3.0
    else:
        sat_pts = 0.0
    p5_checks.append(
        CheckResult(
            id="P5.tarpit_saturation",
            pillar="ops_resilience",
            name="Tarpit saturation bulkhead isolation (64 floods vs 48 permits)",
            passed=sat_ok,
            detail=(
                f"benign_errors={benign_errs}/{benign_n} (p99={sat_benign_p99:.2f}ms), "
                f"tarpit_429={tarpit_429}, haldir_tarpit_shed_total_delta=+{shed_delta}"
            ),
            latency_ms=sat_benign_p99,
            category="bulkhead",
        )
    )

    # 5c. Zero-Downtime SIGHUP Hot-Reload & Memory/FD Stability (5.0 pts)
    pid_before = env.pid
    metrics_before_reload = env.read_metrics()
    reloads_before = _metric_sum(metrics_before_reload, "haldir_config_reloads_total")
    failed_before = _metric_sum(metrics_before_reload, "haldir_config_reload_failed_total")
    orig_toml = env.read_config_raw()

    reload_test_ip = "198.51.100.245"
    tpl_test_ip = "198.51.100.246"
    _send_waf_alert(
        env,
        {
            "source": "modsecurity",
            "rule_id": "996001",
            "category": "reload_test",
            "client_ip": reload_test_ip,
            "action": "drop",
        },
    )
    _send_waf_alert(
        env,
        {
            "source": "coraza",
            "rule_id": "996002",
            "category": "template_test",
            "client_ip": tpl_test_ip,
            "action": "tarpit",
        },
    )

    st_blocked, _, _, _ = http_request(
        env.host,
        env.http_port,
        "GET",
        "/ok",
        headers={"X-Forwarded-For": reload_test_ip, "User-Agent": "ReloadCheck/1.0"},
        timeout=_FAST_TIMEOUT,
    )
    was_blocked = st_blocked == 403

    allowlist_flipped = False
    tpl_openapi_ok = False
    tpl_graphql_ok = False
    tpl_admin_ok = False
    reloads_ok = False
    invalid_toml_rejected = False
    invalid_toml_preserved_allowlist = False
    same_pid = False

    try:
        # Reload 1: allowlist reload_test_ip + switch maze_template -> openapi
        env.patch_config(
            lambda txt: set_toml_key(
                set_toml_key(
                    txt,
                    None,
                    "allowlist_cidrs",
                    f'["10.99.0.0/24", "{reload_test_ip}/32"]',
                ),
                "http",
                "maze_template",
                '"openapi"',
            )
        )
        env.send_sighup()
        r1 = _wait_metric_at_least(env, "haldir_config_reloads_total", reloads_before + 1.0)
        st_unblocked, _, b_unblocked, _ = http_request(
            env.host,
            env.http_port,
            "GET",
            "/ok",
            headers={"X-Forwarded-For": reload_test_ip, "User-Agent": "ReloadCheck/1.0"},
            timeout=_FAST_TIMEOUT,
        )
        allowlist_flipped = was_blocked and st_unblocked == 200 and b'"ok":true' in b_unblocked

        st_oa, _, b_oa, _ = http_request(
            env.host,
            env.http_port,
            "GET",
            "/api/v3/spec",
            headers={
                "X-Forwarded-For": tpl_test_ip,
                "User-Agent": "TemplateProbe/1.0",
                "Accept": "application/json",
            },
            timeout=_TARPIT_TIMEOUT,
        )
        tpl_openapi_ok = st_oa == 200 and '"openapi"' in _decode(b_oa)

        # Reload 2: switch maze_template -> graphql
        env.patch_config(lambda txt: set_toml_key(txt, "http", "maze_template", '"graphql"'))
        env.send_sighup()
        r2 = _wait_metric_at_least(env, "haldir_config_reloads_total", reloads_before + 2.0)
        st_gql, _, b_gql, _ = http_request(
            env.host,
            env.http_port,
            "GET",
            "/graphql/schema",
            headers={
                "X-Forwarded-For": tpl_test_ip,
                "User-Agent": "TemplateProbe/1.0",
                "Accept": "application/json",
            },
            timeout=_TARPIT_TIMEOUT,
        )
        tpl_graphql_ok = st_gql == 200 and "__schema" in _decode(b_gql)

        # Reload 3: switch maze_template -> admin
        env.patch_config(lambda txt: set_toml_key(txt, "http", "maze_template", '"admin"'))
        env.send_sighup()
        r3 = _wait_metric_at_least(env, "haldir_config_reloads_total", reloads_before + 3.0)
        st_adm, _, b_adm, _ = http_request(
            env.host,
            env.http_port,
            "GET",
            "/admin/rollouts",
            headers={
                "X-Forwarded-For": tpl_test_ip,
                "User-Agent": "TemplateProbe/1.0",
                "Accept": "application/json",
            },
            timeout=_TARPIT_TIMEOUT,
        )
        adm_txt = _decode(b_adm)
        # Its words differ on every node: a JSON answer that is neither of the other two templates.
        tpl_admin_ok = (
            st_adm == 200
            and adm_txt.lstrip().startswith(("{", "["))
            and '"openapi"' not in adm_txt
            and "__schema" not in adm_txt
        )
        reloads_ok = (r1 >= reloads_before + 1.0) and (r2 >= reloads_before + 2.0) and (
            r3 >= reloads_before + 3.0
        )

        # Reload 4 (negative): write invalid TOML -> SIGHUP -> fail closed, keep previous config
        env.rewrite_config_raw("mode = [broken toml !!\n[[[invalid_section\n")
        env.send_sighup()
        f_after = _wait_metric_at_least(
            env, "haldir_config_reload_failed_total", failed_before + 1.0
        )
        invalid_toml_rejected = f_after >= failed_before + 1.0

        st_still_allow, _, b_still_allow, _ = http_request(
            env.host,
            env.http_port,
            "GET",
            "/ok",
            headers={"X-Forwarded-For": reload_test_ip, "User-Agent": "ReloadCheck/1.0"},
            timeout=_FAST_TIMEOUT,
        )
        invalid_toml_preserved_allowlist = (
            st_still_allow == 200 and b'"ok":true' in b_still_allow
        )
        same_pid = (
            env.proc is not None
            and env.proc.poll() is None
            and env.pid == pid_before
        )
    finally:
        # Restore valid original config file on disk.
        env.rewrite_config_raw(orig_toml)

    rss_kb, fd_count, res_source = _sample_proc_resources(env)
    rss_mib = rss_kb / 1024.0
    rss_ok = (rss_kb == 0) or (rss_mib < 128.0)
    fd_ok = (fd_count == 0) or (fd_count < 512)
    mem_fd_ok = rss_ok and fd_ok and same_pid

    sighup_all_ok = (
        same_pid
        and allowlist_flipped
        and tpl_openapi_ok
        and tpl_graphql_ok
        and tpl_admin_ok
        and reloads_ok
        and invalid_toml_rejected
        and invalid_toml_preserved_allowlist
    )
    reload_pts = (
        (1.5 if (same_pid and allowlist_flipped and reloads_ok) else 0.0)
        + (1.5 if (tpl_openapi_ok and tpl_graphql_ok and tpl_admin_ok) else 0.0)
        + (1.0 if (invalid_toml_rejected and invalid_toml_preserved_allowlist) else 0.0)
        + (1.0 if mem_fd_ok else 0.0)
    )
    p5_checks.append(
        CheckResult(
            id="P5.sighup_hot_reload",
            pillar="ops_resilience",
            name="Zero-downtime SIGHUP allowlist, template swaps & invalid-TOML rejection",
            passed=sighup_all_ok,
            detail=(
                f"same_pid={same_pid}, flip_403_200={allowlist_flipped}, "
                f"templates(oa={tpl_openapi_ok},gql={tpl_graphql_ok},adm={tpl_admin_ok}), "
                f"reloads>=3={reloads_ok}, bad_toml_rejected={invalid_toml_rejected}, "
                f"allowlist_preserved={invalid_toml_preserved_allowlist}"
            ),
            category="hot_reload",
        )
    )
    p5_checks.append(
        CheckResult(
            id="P5.memory_fd_stability",
            pillar="ops_resilience",
            name="Bounded RSS (<128 MiB) & open FD stability",
            passed=mem_fd_ok,
            detail=(
                f"rss={rss_mib:.1f} MiB, open_fds={fd_count} (source={res_source})"
                if rss_kb > 0
                else f"rss/fd metrics unavailable on host ({res_source}), daemon_alive={same_pid}"
            ),
            category="resource_bounds",
        )
    )

    p5_score = round(min(15.0, lat_pts + sat_pts + reload_pts), 2)
    pillar_5 = PillarScore(
        key="ops_resilience",
        name="Operational & Bulkhead Resilience",
        score=p5_score,
        max_points=15.0,
        metrics={
            "benign_p50_ms": round(p50_ms, 2),
            "benign_p99_ms": round(p99_ms, 2),
            "tarpit_shed_delta": shed_delta,
            "rss_mib": round(rss_mib, 1),
        },
        checks=p5_checks,
    )

    # ==================================================================
    # PILLAR 6: Multi-Protocol & Post-Quantum Readiness (max 10.0 pts)
    # ==================================================================
    p6_checks: list[CheckResult] = []

    # 6a. PQ-SSH Honeypot (5.0 pts)
    ssh_t0 = time.perf_counter()
    ssh_banner = ""
    wire_kex: list[str] = []
    ssh_err = ""
    try:
        ssh_banner, wire_kex = _probe_ssh_banner_and_kexinit(env.host, env.ssh_port)
    except Exception as exc:
        ssh_err = str(exc)

    banner_ok = ssh_banner.startswith("SSH-2.0-")
    wire_pq_algos = [
        a for a in wire_kex if ("mlkem768x25519" in a.lower() or "sntrup761" in a.lower())
    ]
    wire_pq_ok = len(wire_pq_algos) > 0

    cli_present, cli_pq_ok, cli_detail = _probe_ssh_cli_pq_kex(env.host, env.ssh_port)
    pq_kex_ok = wire_pq_ok and (cli_pq_ok if cli_present else True)
    ssh_ms = (time.perf_counter() - ssh_t0) * 1000.0
    ssh_pts = (2.0 if banner_ok else 0.0) + (3.0 if pq_kex_ok else 0.0)
    p6_checks.append(
        CheckResult(
            id="P6.pq_ssh_honeypot",
            pillar="multi_protocol",
            name="PQ-SSH honeypot banner & post-quantum KEX (ML-KEM / sntrup761)",
            passed=(banner_ok and pq_kex_ok),
            detail=(
                f"banner=`{ssh_banner or ssh_err}`, "
                f"pq_kex={','.join(wire_pq_algos[:2]) or 'none'}, {cli_detail}"
            ),
            latency_ms=ssh_ms,
            category="pq_ssh",
        )
    )

    # 6b. Signed Outbox Webhooks (5.0 pts): durable delivery + 100% HMAC + 100% ML-DSA-65
    wh_deadline = time.monotonic() + 3.0
    while time.monotonic() < wh_deadline and env.webhook.total_deliveries == 0:
        time.sleep(0.1)
    # Brief settle window so concurrent outbox items finish delivering cleanly.
    time.sleep(0.25)

    total_wh = env.webhook.total_deliveries
    valid_hmac = env.webhook.valid_hmac_count
    mldsa_present = env.webhook.mldsa_present_count
    wh_hmac_ok = total_wh > 0 and valid_hmac == total_wh
    wh_mldsa_ok = total_wh > 0 and mldsa_present == total_wh
    wh_pts = (2.5 if wh_hmac_ok else 0.0) + (2.5 if wh_mldsa_ok else 0.0)
    p6_checks.append(
        CheckResult(
            id="P6.signed_outbox_webhooks",
            pillar="multi_protocol",
            name="Durable outbox webhooks with HMAC-SHA256 & NIST ML-DSA-65",
            passed=(wh_hmac_ok and wh_mldsa_ok),
            detail=(
                f"deliveries={total_wh}, valid_hmac={valid_hmac}/{total_wh}, "
                f"ml_dsa_65_present={mldsa_present}/{total_wh}"
            ),
            category="pq_webhooks",
        )
    )

    p6_score = round(min(10.0, ssh_pts + wh_pts), 2)
    pillar_6 = PillarScore(
        key="multi_protocol",
        name="Multi-Protocol & PQ Readiness",
        score=p6_score,
        max_points=10.0,
        metrics={
            "ssh_pq_kex": ",".join(wire_pq_algos[:2]) or "none",
            "webhook_deliveries": total_wh,
            "webhook_hmac_valid": f"{valid_hmac}/{total_wh}",
            "webhook_mldsa65": f"{mldsa_present}/{total_wh}",
        },
        checks=p6_checks,
    )

    return [pillar_5, pillar_6], disqualifiers
