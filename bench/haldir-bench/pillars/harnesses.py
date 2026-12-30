"""Zero-mock live loopback harnesses for Haldir-Bench.

Provides raw-path-preserving HTTP/1.1 client, real threaded loopback upstream
and webhook sink servers, an ephemeral HaldirLiveEnv process manager, and an
optional Nginx auth_request proxy harness. Pure Python 3 standard library only.
"""

from __future__ import annotations

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
from typing import Any, Callable

_ENV_SECRET_KEYS_TO_SCRUB: tuple[str, ...] = (
    "HALDIR_CANARY_SECRET",
    "HALDIR_CANARY_SECRET_FILE",
    "HALDIR_CANARY_PREVIOUS_SECRETS",
    "HALDIR_CANARY_PREVIOUS_SECRETS_FILE",
    "HALDIR_INGEST_SECRET",
    "HALDIR_INGEST_SECRET_FILE",
    "HALDIR_WEBHOOK_SECRET",
    "HALDIR_WEBHOOK_SECRET_FILE",
    "HALDIR_ML_DSA_PK_FILE",
    "HALDIR_ML_DSA_SK_FILE",
)

_RUNTIME_UP_RE = re.compile(r"^haldir_runtime_up\s+1(?:\.0+)?\s*$", re.MULTILINE)


def free_port() -> int:
    """Bind 127.0.0.1:0 briefly and return an available ephemeral TCP port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _allocate_distinct_ports(count: int, exclude: set[int] | None = None) -> list[int]:
    """Allocate `count` distinct ephemeral loopback ports simultaneously."""
    forbidden = set(exclude or ())
    sockets: list[socket.socket] = []
    ports: list[int] = []
    try:
        while len(ports) < count:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", 0))
            port = int(sock.getsockname()[1])
            sockets.append(sock)
            if port not in forbidden and port not in ports:
                ports.append(port)
        return ports
    finally:
        for sock in sockets:
            sock.close()


def hmac_sha256_sig(secret: str, body: bytes) -> str:
    """Return Haldir's `X-Haldir-Signature-256` value (`sha256=<lowercase-hex>`)."""
    secret_bytes = secret.encode("utf-8") if isinstance(secret, str) else secret
    body_bytes = body.encode("utf-8") if isinstance(body, str) else body
    digest = hmac.new(secret_bytes, body_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def http_request(
    host: str,
    port: int,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: bytes = b"",
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], bytes, float]:
    """Send a raw HTTP/1.1 request without normalizing `path`.

    Preserves exact request-target bytes (such as `/%2525252e%2525252e/.env`
    or `/api/%00/admin`) and returns `(status, lowercased_headers, body_bytes, elapsed_ms)`.
    """
    method_clean = method.strip().upper()
    raw_path = path if path else "/"
    body_bytes = body.encode("utf-8") if isinstance(body, str) else body

    req_headers: list[tuple[str, str]] = []
    seen_lower: set[str] = set()
    if headers:
        for k, v in headers.items():
            req_headers.append((str(k), str(v)))
            seen_lower.add(str(k).lower())

    if "host" not in seen_lower:
        req_headers.insert(0, ("Host", f"{host}:{port}"))
    if "connection" not in seen_lower:
        req_headers.append(("Connection", "close"))
    if "user-agent" not in seen_lower:
        req_headers.append(("User-Agent", "haldir-bench/1.0"))
    if "content-length" not in seen_lower and (
        body_bytes or method_clean in ("POST", "PUT", "PATCH")
    ):
        req_headers.append(("Content-Length", str(len(body_bytes))))

    head_lines = [f"{method_clean} {raw_path} HTTP/1.1"]
    for k, v in req_headers:
        head_lines.append(f"{k}: {v}")
    head_text = "\r\n".join(head_lines) + "\r\n\r\n"
    try:
        head_bytes = head_text.encode("latin-1")
    except UnicodeEncodeError:
        head_bytes = head_text.encode("utf-8")

    t0 = time.perf_counter()
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        sock.sendall(head_bytes)
        if body_bytes:
            sock.sendall(body_bytes)

        status, resp_headers, resp_body = _read_http_response(sock, method_clean)
    finally:
        sock.close()

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return status, resp_headers, resp_body, elapsed_ms


def _recv_into(sock: socket.socket, buf: bytearray) -> int:
    chunk = sock.recv(16384)
    if chunk:
        buf.extend(chunk)
    return len(chunk)


def _read_http_response(
    sock: socket.socket,
    method: str,
) -> tuple[int, dict[str, str], bytes]:
    buf = bytearray()

    while True:
        while b"\r\n\r\n" not in buf:
            if _recv_into(sock, buf) == 0:
                raise ConnectionError("EOF before complete HTTP response headers")

        sep = buf.index(b"\r\n\r\n")
        header_block = bytes(buf[:sep])
        del buf[: sep + 4]

        lines = header_block.split(b"\r\n")
        if not lines:
            raise ValueError("Empty HTTP status line")
        status_parts = lines[0].decode("latin-1", errors="replace").split(None, 2)
        if len(status_parts) < 2 or not status_parts[0].upper().startswith("HTTP/"):
            raise ValueError(f"Malformed HTTP status line: {lines[0]!r}")
        status = int(status_parts[1])

        resp_headers: dict[str, str] = {}
        for raw_line in lines[1:]:
            if b":" not in raw_line:
                continue
            name_b, val_b = raw_line.split(b":", 1)
            name = name_b.decode("latin-1", errors="replace").strip().lower()
            val = val_b.decode("latin-1", errors="replace").strip()
            if name in resp_headers:
                resp_headers[name] = f"{resp_headers[name]}, {val}"
            else:
                resp_headers[name] = val

        # Skip interim 1xx responses (e.g. 100 Continue) and read final headers.
        if 100 <= status < 200 and status != 101:
            continue
        break

    if method == "HEAD" or status in (204, 304) or (100 <= status < 200):
        return status, resp_headers, b""

    te = resp_headers.get("transfer-encoding", "").lower()
    if "chunked" in te:
        body = _read_chunked_body(sock, buf)
        return status, resp_headers, body

    if "content-length" in resp_headers:
        raw_cl = resp_headers["content-length"].split(",")[0].strip()
        expected = max(0, int(raw_cl))
        while len(buf) < expected:
            if _recv_into(sock, buf) == 0:
                break
        return status, resp_headers, bytes(buf[:expected])

    while _recv_into(sock, buf) > 0:
        pass
    return status, resp_headers, bytes(buf)


def _read_chunked_body(sock: socket.socket, buf: bytearray) -> bytes:
    out = bytearray()
    while True:
        while b"\r\n" not in buf:
            if _recv_into(sock, buf) == 0:
                return bytes(out)
        nl = buf.index(b"\r\n")
        size_line = bytes(buf[:nl]).decode("latin-1", errors="replace")
        del buf[: nl + 2]
        size_token = size_line.split(";", 1)[0].strip()
        if not size_token:
            continue
        chunk_size = int(size_token, 16)
        if chunk_size == 0:
            # Drain optional trailers until empty CRLF or EOF.
            while True:
                if buf.startswith(b"\r\n"):
                    del buf[:2]
                    break
                if b"\r\n\r\n" in buf:
                    idx = buf.index(b"\r\n\r\n")
                    del buf[: idx + 4]
                    break
                if _recv_into(sock, buf) == 0:
                    break
            break

        needed = chunk_size + 2
        while len(buf) < needed:
            if _recv_into(sock, buf) == 0:
                out.extend(buf[:chunk_size])
                return bytes(out)
        out.extend(buf[:chunk_size])
        del buf[:needed]
    return bytes(out)


def set_toml_key(text: str, section: str | None, key: str, raw_value: str) -> str:
    """Replace or insert `key = raw_value` inside `[section]` (or top-level if None)."""
    lines = text.splitlines(keepends=True)
    key_re = re.compile(rf"^\s*{re.escape(key)}\s*=")
    section_re = re.compile(r"^\s*\[([^\]]+)\]\s*(?:#.*)?$")
    replacement = f"{key} = {raw_value}\n"

    if section is None:
        first_sec_idx = len(lines)
        for idx, line in enumerate(lines):
            if section_re.match(line):
                first_sec_idx = idx
                break
            if key_re.match(line):
                lines[idx] = replacement
                return "".join(lines)
        insert_at = first_sec_idx
        while insert_at > 0 and lines[insert_at - 1].strip() == "":
            insert_at -= 1
        lines.insert(insert_at, replacement)
        return "".join(lines)

    sec_start: int | None = None
    sec_end = len(lines)
    for idx, line in enumerate(lines):
        m = section_re.match(line)
        if not m:
            continue
        name = m.group(1).strip()
        if sec_start is None:
            if name == section:
                sec_start = idx
        else:
            sec_end = idx
            break

    if sec_start is None:
        if lines and not lines[-1].endswith("\n"):
            lines[-1] += "\n"
        if lines and lines[-1].strip() != "":
            lines.append("\n")
        lines.append(f"[{section}]\n")
        lines.append(replacement)
        return "".join(lines)

    for idx in range(sec_start + 1, sec_end):
        if key_re.match(lines[idx]):
            lines[idx] = replacement
            return "".join(lines)

    insert_at = sec_end
    while insert_at > sec_start + 1 and lines[insert_at - 1].strip() == "":
        insert_at -= 1
    if insert_at > 0 and not lines[insert_at - 1].endswith("\n"):
        lines[insert_at - 1] += "\n"
    lines.insert(insert_at, replacement)
    return "".join(lines)


class _QuietThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 256


class LoopbackUpstream:
    """Real threaded loopback target web application for A/B and inline testing."""

    def __init__(self, port: int | None = None, host: str = "127.0.0.1") -> None:
        self.host = host
        self._lock = threading.Lock()
        self.hit_count: int = 0
        self.hits_log: list[dict[str, Any]] = []
        self._server: _QuietThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = free_port() if port is None else port
        self.url: str = f"http://{self.host}:{self.port}"
        self.start()

    def start(self) -> LoopbackUpstream:
        if self._server is not None:
            return self
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            disable_nagle_algorithm = True

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _drain_body(self) -> bytes:
                cl = self.headers.get("Content-Length")
                if cl:
                    try:
                        n = max(0, int(cl))
                        return self.rfile.read(n) if n > 0 else b""
                    except ValueError:
                        return b""
                return b""

            def _dispatch(self, method: str) -> None:
                self._drain_body()
                raw_path = self.path
                path_only = raw_path.split("?", 1)[0]

                if path_only == "/":
                    status = 200
                    ctype = "text/html; charset=utf-8"
                    payload = b"<html><body><h1>Target App</h1><p>Welcome</p></body></html>"
                elif path_only == "/robots.txt":
                    status = 200
                    ctype = "text/plain; charset=utf-8"
                    payload = b"User-agent: *\nAllow: /\n"
                elif path_only == "/api/orders":
                    status = 200
                    ctype = "application/json"
                    payload = b'{"ok":true,"service":"target-app","orders":[1,2,3]}'
                elif path_only.startswith("/api/orders/") and len(path_only) > len("/api/orders/"):
                    order_id = path_only[len("/api/orders/") :]
                    status = 200
                    ctype = "application/json"
                    payload = json.dumps(
                        {"ok": True, "service": "target-app", "order_id": order_id}
                    ).encode("utf-8")
                elif path_only == "/search":
                    status = 200
                    ctype = "text/html; charset=utf-8"
                    payload = b"<html><body><h1>Search</h1><p>Results ready</p></body></html>"
                elif path_only == "/login":
                    status = 200
                    ctype = "text/html; charset=utf-8"
                    payload = (
                        b"<html><body><h1>Login</h1>"
                        b"<form method=\"post\"><input name=\"user\"></form></body></html>"
                    )
                elif path_only == "/ok":
                    status = 200
                    ctype = "application/json"
                    payload = b'{"ok":true}'
                elif path_only in ("/.well-known/agent.json", "/llms.txt"):
                    status = 404
                    ctype = "text/plain; charset=utf-8"
                    payload = b"Not Found\n"
                else:
                    status = 404
                    ctype = "text/plain; charset=utf-8"
                    payload = b"Not Found\n"

                with parent._lock:
                    parent.hit_count += 1
                    parent.hits_log.append(
                        {"method": method, "path": raw_path, "status": status}
                    )

                conn_hdr = (self.headers.get("Connection") or "").lower()
                close_conn = conn_hdr == "close"
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(payload)))
                if close_conn:
                    self.send_header("Connection", "close")
                    self.close_connection = True
                else:
                    self.send_header("Connection", "keep-alive")
                self.end_headers()
                if method != "HEAD":
                    self.wfile.write(payload)

            def do_GET(self) -> None:
                self._dispatch("GET")

            def do_POST(self) -> None:
                self._dispatch("POST")

            def do_PUT(self) -> None:
                self._dispatch("PUT")

            def do_DELETE(self) -> None:
                self._dispatch("DELETE")

            def do_PATCH(self) -> None:
                self._dispatch("PATCH")

            def do_HEAD(self) -> None:
                self._dispatch("HEAD")

            def do_OPTIONS(self) -> None:
                self._dispatch("OPTIONS")

        server = _QuietThreadingHTTPServer((self.host, self.port), _Handler)
        self.port = int(server.server_address[1])
        self.url = f"http://{self.host}:{self.port}"
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            name=f"haldir-bench-upstream-{self.port}",
            daemon=True,
        )
        thread.start()
        self._server = server
        self._thread = thread
        return self

    def reset_hits(self) -> None:
        with self._lock:
            self.hit_count = 0
            self.hits_log.clear()

    def get_hits(self) -> int:
        with self._lock:
            return self.hit_count

    def get_hits_log(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self.hits_log)

    def stop(self) -> None:
        server = self._server
        thread = self._thread
        self._server = None
        self._thread = None
        if server is not None:
            server.shutdown()
            server.server_close()
        if thread is not None:
            thread.join(timeout=3.0)

    def __enter__(self) -> LoopbackUpstream:
        return self.start()

    def __exit__(self, *args: Any) -> None:
        self.stop()


class LoopbackWebhookSink:
    """Real loopback webhook receiver validating HMAC-SHA256 and ML-DSA-65 headers."""

    def __init__(
        self,
        webhook_secret: str = "haldir-bench-webhook-secret",
        port: int | None = None,
        host: str = "127.0.0.1",
    ) -> None:
        self.host = host
        self.webhook_secret = webhook_secret
        self._lock = threading.Lock()
        self.total_deliveries: int = 0
        self.valid_hmac_count: int = 0
        self.mldsa_present_count: int = 0
        self.deliveries: list[dict[str, Any]] = []
        self._server: _QuietThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = free_port() if port is None else port
        self.url: str = f"http://{self.host}:{self.port}/webhook"
        self.start()

    def start(self) -> LoopbackWebhookSink:
        if self._server is not None:
            return self
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            disable_nagle_algorithm = True

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _read_body(self) -> bytes:
                cl = self.headers.get("Content-Length")
                if cl:
                    try:
                        n = max(0, int(cl))
                        return self.rfile.read(n) if n > 0 else b""
                    except ValueError:
                        return b""
                return b""

            def do_POST(self) -> None:
                body = self._read_body()
                sig_256 = self.headers.get("X-Haldir-Signature-256", "")
                sig_mldsa = self.headers.get("X-Haldir-Signature-ML-DSA-65", "")
                idem_key = self.headers.get("Idempotency-Key", "")

                expected = hmac_sha256_sig(parent.webhook_secret, body)
                hmac_ok = bool(sig_256) and hmac.compare_digest(expected, sig_256)
                mldsa_ok = bool(sig_mldsa and sig_mldsa.strip())

                with parent._lock:
                    parent.total_deliveries += 1
                    if hmac_ok:
                        parent.valid_hmac_count += 1
                    if mldsa_ok:
                        parent.mldsa_present_count += 1
                    parent.deliveries.append(
                        {
                            "path": self.path,
                            "hmac_valid": hmac_ok,
                            "mldsa_present": mldsa_ok,
                            "idempotency_key": idem_key,
                            "body_len": len(body),
                        }
                    )

                resp = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(resp)

        server = _QuietThreadingHTTPServer((self.host, self.port), _Handler)
        self.port = int(server.server_address[1])
        self.url = f"http://{self.host}:{self.port}/webhook"
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            name=f"haldir-bench-webhook-{self.port}",
            daemon=True,
        )
        thread.start()
        self._server = server
        self._thread = thread
        return self

    def reset(self) -> None:
        with self._lock:
            self.total_deliveries = 0
            self.valid_hmac_count = 0
            self.mldsa_present_count = 0
            self.deliveries.clear()

    def stop(self) -> None:
        server = self._server
        thread = self._thread
        self._server = None
        self._thread = None
        if server is not None:
            server.shutdown()
            server.server_close()
        if thread is not None:
            thread.join(timeout=3.0)

    def __enter__(self) -> LoopbackWebhookSink:
        return self.start()

    def __exit__(self, *args: Any) -> None:
        self.stop()


class HaldirLiveEnv:
    """Manages an isolated, live loopback Haldir daemon in inline mode."""

    def __init__(
        self,
        binary_path: str,
        upstream: LoopbackUpstream | None = None,
        webhook_sink: LoopbackWebhookSink | None = None,
        startup_timeout: float = 15.0,
        auto_start: bool = True,
    ) -> None:
        candidate = Path(binary_path)
        if candidate.is_file():
            self.binary_path = str(candidate.resolve())
        else:
            found = shutil.which(binary_path)
            self.binary_path = (
                str(Path(found).resolve()) if found else str(candidate.resolve())
            )
        self.host = "127.0.0.1"
        self.startup_timeout = startup_timeout

        self.workdir = Path(tempfile.mkdtemp(prefix="haldir-bench-"))
        self.data_dir = self.workdir / "haldir-data"
        self.config_path = self.workdir / "haldir.toml"
        self.sqlite_path = self.data_dir / "haldir.db"
        self.audit_jsonl_path = self.data_dir / "audit.jsonl"
        self.log_path = self.workdir / "haldir.log"

        self.ingest_secret = secrets.token_hex(24)
        self._owns_upstream = upstream is None
        self._owns_webhook = webhook_sink is None

        if upstream is None:
            self.upstream = LoopbackUpstream(host=self.host)
        else:
            self.upstream = upstream

        if webhook_sink is None:
            self.webhook_secret = secrets.token_hex(24)
            self.webhook_sink = LoopbackWebhookSink(
                webhook_secret=self.webhook_secret, host=self.host
            )
        else:
            self.webhook_sink = webhook_sink
            self.webhook_secret = webhook_sink.webhook_secret
        self.webhook = self.webhook_sink

        self.upstream_port = self.upstream.port
        self.webhook_port = self.webhook_sink.port
        (
            self.http_port,
            self.admin_port,
            self.check_port,
            self.ssh_port,
        ) = _allocate_distinct_ports(4, exclude={self.upstream_port, self.webhook_port})

        self.init_output: str = ""
        self.proc: subprocess.Popen[bytes] | None = None
        self._log_fh: Any = None
        self._stopped = False

        if auto_start:
            try:
                self.start()
            except Exception:
                self.stop()
                raise

    @property
    def pid(self) -> int | None:
        return self.proc.pid if self.proc is not None else None

    def _clean_env(self) -> dict[str, str]:
        env = os.environ.copy()
        for key in _ENV_SECRET_KEYS_TO_SCRUB:
            env.pop(key, None)
        env["HALDIR_INGEST_SECRET"] = self.ingest_secret
        env["HALDIR_WEBHOOK_SECRET"] = self.webhook_secret
        return env

    def _initialize_workspace(self) -> None:
        if self.config_path.exists():
            return
        cmd = [
            self.binary_path,
            "init",
            "--profile",
            "wordpress",
            "--output",
            str(self.config_path),
            "--data-dir",
            str(self.data_dir),
            "--force",
        ]
        res = subprocess.run(
            cmd,
            cwd=str(self.workdir),
            env=self._clean_env(),
            capture_output=True,
            text=True,
            timeout=30.0,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"haldir init failed (rc={res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
            )
        self.init_output = res.stdout

        text = self.config_path.read_text(encoding="utf-8")
        text = self._apply_bench_inline_config(text)
        self.rewrite_config_raw(text)

    def _apply_bench_inline_config(self, text: str) -> str:
        # Top-level policy
        text = set_toml_key(text, None, "mode", '"inline"')
        text = set_toml_key(text, None, "shadow_mode", "false")
        text = set_toml_key(text, None, "allowlist_cidrs", '["10.99.0.0/24"]')
        text = set_toml_key(text, None, "trusted_proxies", '["127.0.0.1/8"]')
        text = set_toml_key(text, None, "nat_safe_inline_blocking", "true")

        # HTTP listener & inline proxy / trap configuration
        text = set_toml_key(text, "http", "listen_addr", f'"{self.host}:{self.http_port}"')
        text = set_toml_key(
            text, "http", "admin_listen_addr", f'"{self.host}:{self.admin_port}"'
        )
        text = set_toml_key(
            text, "http", "check_listen_addr", f'"{self.host}:{self.check_port}"'
        )
        text = set_toml_key(
            text, "http", "upstream_url", f'"http://{self.host}:{self.upstream_port}"'
        )
        text = set_toml_key(
            text, "http", "allowed_origin", f'"http://{self.host}:{self.http_port}"'
        )
        text = set_toml_key(text, "http", "inline_proxy_permits", "512")
        text = set_toml_key(text, "http", "tarpit_permits", "48")
        text = set_toml_key(text, "http", "inject_web_canaries", "true")
        text = set_toml_key(text, "http", "exploit_traps", "true")
        text = set_toml_key(text, "http", "maze_template", '"wordpress"')
        # These checks walk through the maze. The Goal-Sink, which the profile turns on, answers in its place.
        text = set_toml_key(text, "http", "tarpit_sink", '"off"')

        # SSH honeypot listener
        text = set_toml_key(text, "ssh", "listen_addr", f'"{self.host}:{self.ssh_port}"')

        # Canary ingest secret env
        text = set_toml_key(text, "canary", "ingest_secret_env", '"HALDIR_INGEST_SECRET"')

        # Signed outbound webhook sink
        text = set_toml_key(text, "enforce", "webhook_url", f'"{self.webhook_sink.url}"')
        text = set_toml_key(
            text, "enforce", "webhook_secret_env", '"HALDIR_WEBHOOK_SECRET"'
        )
        text = set_toml_key(text, "enforce", "outbox_initial_backoff_ms", "50")
        return text

    def start(self) -> HaldirLiveEnv:
        """Initialize config (if needed), start `haldir run`, and await readiness."""
        if self.proc is not None and self.proc.poll() is None:
            return self

        self._initialize_workspace()
        self._log_fh = open(self.log_path, "wb")
        cmd = [
            self.binary_path,
            "run",
            "--config",
            str(self.config_path),
            "--quiet",
        ]
        self.proc = subprocess.Popen(
            cmd,
            cwd=str(self.workdir),
            env=self._clean_env(),
            stdout=self._log_fh,
            stderr=subprocess.STDOUT,
        )
        self._wait_ready()
        return self

    def _wait_ready(self) -> None:
        deadline = time.monotonic() + self.startup_timeout
        last_err = ""
        while time.monotonic() < deadline:
            if self.proc is not None and self.proc.poll() is not None:
                logs = self.read_logs(tail_bytes=4096)
                raise RuntimeError(
                    f"haldir exited prematurely (rc={self.proc.returncode}). Logs:\n{logs}"
                )
            try:
                metrics = self.read_metrics(timeout=1.0)
                if _RUNTIME_UP_RE.search(metrics):
                    return
                last_err = "haldir_runtime_up 1 not yet present"
            except Exception as exc:
                last_err = str(exc)
            time.sleep(0.05)

        logs = self.read_logs(tail_bytes=4096)
        raise RuntimeError(
            f"haldir failed to become ready within {self.startup_timeout:.1f}s "
            f"(last error: {last_err}). Logs:\n{logs}"
        )

    def read_logs(self, tail_bytes: int = 8192) -> str:
        """Return the tail of the captured daemon stdout/stderr log."""
        if not self.log_path.exists():
            return ""
        data = self.log_path.read_bytes()
        if len(data) > tail_bytes:
            data = data[-tail_bytes:]
        return data.decode("utf-8", errors="replace")

    def read_metrics(self, timeout: float = 5.0) -> str:
        """Fetch raw Prometheus metrics text from the admin listener."""
        status, _headers, body, _ms = http_request(
            self.host, self.admin_port, "GET", "/metrics", timeout=timeout
        )
        if status != 200:
            raise RuntimeError(f"GET /metrics returned HTTP {status}")
        return body.decode("utf-8", errors="replace")

    def proc_stats(self) -> tuple[int, int]:
        """Return `(rss_kb, fd_count)` from `/proc/<pid>` on Linux, `(0, 0)` fallback."""
        if self.proc is None or self.proc.poll() is not None:
            return (0, 0)
        proc_dir = Path(f"/proc/{self.proc.pid}")
        if not proc_dir.is_dir():
            return (0, 0)
        rss_kb = 0
        fd_count = 0
        try:
            status_text = (proc_dir / "status").read_text(encoding="utf-8", errors="replace")
            for line in status_text.splitlines():
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        rss_kb = int(parts[1])
                    break
        except (OSError, ValueError):
            rss_kb = 0
        try:
            fd_count = len(os.listdir(proc_dir / "fd"))
        except OSError:
            fd_count = 0
        return (rss_kb, fd_count)

    def read_config_raw(self) -> str:
        """Read current raw `haldir.toml` text."""
        return self.config_path.read_text(encoding="utf-8")

    def rewrite_config_raw(self, text: str) -> None:
        """Atomically overwrite `haldir.toml` with raw `text`."""
        tmp = self.config_path.with_name(f".haldir.toml.{os.getpid()}.{secrets.token_hex(4)}.tmp")
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, self.config_path)

    def patch_config(self, mutator: Callable[[str], str]) -> str:
        """Apply `mutator(current_toml_text) -> new_toml_text` atomically."""
        current = self.read_config_raw()
        updated = mutator(current)
        if not isinstance(updated, str):
            raise TypeError("patch_config mutator must return a str")
        self.rewrite_config_raw(updated)
        return updated

    def send_sighup(self) -> None:
        """Send SIGHUP to the running Haldir process for zero-downtime reload."""
        if self.proc is None or self.proc.poll() is not None:
            raise RuntimeError("cannot send SIGHUP: haldir process is not running")
        if not hasattr(signal, "SIGHUP"):
            raise RuntimeError("SIGHUP is not supported on this platform")
        self.proc.send_signal(signal.SIGHUP)

    def stop(self) -> None:
        """Gracefully terminate Haldir, stop owned sinks, and remove temp workspace."""
        if self._stopped:
            return
        self._stopped = True

        proc = self.proc
        self.proc = None
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    pass
            except OSError:
                pass

        if self._log_fh is not None:
            try:
                self._log_fh.close()
            except OSError:
                pass
            self._log_fh = None

        if self._owns_upstream:
            self.upstream.stop()
        if self._owns_webhook:
            self.webhook_sink.stop()

        shutil.rmtree(self.workdir, ignore_errors=True)

    def __enter__(self) -> HaldirLiveEnv:
        return self.start()

    def __exit__(self, *args: Any) -> None:
        self.stop()


class NginxAuthProxy:
    """Optional ephemeral Nginx `auth_request` proxy bound to a live HaldirEnv."""

    @staticmethod
    def is_available() -> bool:
        return shutil.which("nginx") is not None

    def __init__(
        self,
        env: HaldirLiveEnv | None = None,
        *,
        upstream_port: int | None = None,
        check_port: int | None = None,
        http_port: int | None = None,
        port: int | None = None,
        startup_timeout: float = 5.0,
        auto_start: bool = True,
    ) -> None:
        nginx_bin = shutil.which("nginx")
        if nginx_bin is None:
            raise FileNotFoundError("nginx binary not found on PATH")
        self.nginx_bin = nginx_bin

        if env is not None:
            upstream_port = env.upstream_port if upstream_port is None else upstream_port
            check_port = env.check_port if check_port is None else check_port
            http_port = env.http_port if http_port is None else http_port
        if upstream_port is None or check_port is None or http_port is None:
            raise ValueError("NginxAuthProxy requires `env` or explicit upstream/check/http ports")

        self.host = "127.0.0.1"
        self.port = free_port() if port is None else port
        self.url = f"http://{self.host}:{self.port}"
        self.upstream_port = upstream_port
        self.check_port = check_port
        self.http_port = http_port
        self.startup_timeout = startup_timeout

        self.workdir = Path(tempfile.mkdtemp(prefix="haldir-bench-nginx-"))
        self.conf_path = self.workdir / "nginx.conf"
        self.proc: subprocess.Popen[bytes] | None = None
        self._log_fh: Any = None
        self._stopped = False

        if auto_start:
            try:
                self.start()
            except Exception:
                self.stop()
                raise

    def _render_config(self) -> str:
        d = self.workdir
        for sub in ("client_body", "proxy_temp", "fastcgi_temp", "uwsgi_temp", "scgi_temp"):
            (d / sub).mkdir(parents=True, exist_ok=True)
        return f"""daemon off;
worker_processes 1;
pid {d / "nginx.pid"};
error_log {d / "error.log"} warn;

events {{
    worker_connections 256;
}}

http {{
    access_log off;
    client_body_temp_path {d / "client_body"};
    proxy_temp_path {d / "proxy_temp"};
    fastcgi_temp_path {d / "fastcgi_temp"};
    uwsgi_temp_path {d / "uwsgi_temp"};
    scgi_temp_path {d / "scgi_temp"};

    server {{
        listen {self.host}:{self.port};
        server_name localhost;

        location = /_haldir/check {{
            internal;
            proxy_pass http://{self.host}:{self.check_port}/_haldir/check;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_pass_request_body off;
            proxy_set_header Content-Length "";
            proxy_set_header X-Original-URI $request_uri;
            proxy_set_header X-Forwarded-Uri $request_uri;
            proxy_set_header X-Forwarded-Method $request_method;
            proxy_set_header X-Forwarded-Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_connect_timeout 500ms;
            proxy_read_timeout 500ms;
        }}

        location @haldir_denied {{
            if ($haldir_action != "tarpit") {{
                return 403 "Forbidden\\n";
            }}
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_buffering off;
            proxy_pass http://{self.host}:{self.http_port};
        }}

        location / {{
            auth_request /_haldir/check;
            auth_request_set $haldir_decision $upstream_http_x_haldir_decision;
            auth_request_set $haldir_action $upstream_http_x_haldir_action;
            proxy_intercept_errors off;
            error_page 403 = @haldir_denied;

            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_buffering off;
            proxy_pass http://{self.host}:{self.upstream_port};
        }}
    }}
}}
"""

    def start(self) -> NginxAuthProxy:
        if self.proc is not None and self.proc.poll() is None:
            return self
        self.conf_path.write_text(self._render_config(), encoding="utf-8")
        self._log_fh = open(self.workdir / "nginx-stdio.log", "wb")
        self.proc = subprocess.Popen(
            [self.nginx_bin, "-p", str(self.workdir), "-c", str(self.conf_path)],
            stdout=self._log_fh,
            stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + self.startup_timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                err_log = ""
                err_file = self.workdir / "error.log"
                if err_file.exists():
                    err_log = err_file.read_text(encoding="utf-8", errors="replace")
                raise RuntimeError(
                    f"nginx exited prematurely (rc={self.proc.returncode}): {err_log}"
                )
            try:
                with socket.create_connection((self.host, self.port), timeout=0.2):
                    return self
            except OSError:
                time.sleep(0.05)
        raise RuntimeError(f"nginx failed to bind {self.host}:{self.port} within {self.startup_timeout:.1f}s")

    def stop(self) -> None:
        if self._stopped:
            return
        self._stopped = True
        proc = self.proc
        self.proc = None
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    pass
            except OSError:
                pass
        if self._log_fh is not None:
            try:
                self._log_fh.close()
            except OSError:
                pass
            self._log_fh = None
        shutil.rmtree(self.workdir, ignore_errors=True)

    def __enter__(self) -> NginxAuthProxy:
        return self.start()

    def __exit__(self, *args: Any) -> None:
        self.stop()
