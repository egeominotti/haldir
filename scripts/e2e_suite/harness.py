"""Shared zero-mock E2E harness primitives for Haldir Proxmox KVM testing."""
from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import re
import signal
import socket
import ssl
import subprocess
import threading
import time
import traceback
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable

HALDIR_BIN = os.environ.get("HALDIR_E2E_HALDIR_BIN", "/usr/local/bin/haldir")
SENTINEL_BIN = os.environ.get("HALDIR_E2E_SENTINEL_BIN", "/usr/local/bin/haldir-sentinel")
TRAIN_BIN = os.environ.get("HALDIR_E2E_TRAIN_BIN", "/usr/local/bin/haldir-sentinel-train")


def wait_until(pred: Callable[[], bool], timeout: float = 10.0, interval: float = 0.1) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(interval)
    return pred()


@dataclass
class CaseResult:
    domain: str
    name: str
    status: str  # PASS | FAIL
    duration_ms: float
    detail: str = ""
    error: str = ""


class SuiteRunner:
    def __init__(self, out_dir: Path, ebpf_obj: Path | None = None) -> None:
        self.out_dir = out_dir
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.ebpf_obj = ebpf_obj if (ebpf_obj and ebpf_obj.is_file()) else None
        self.results: list[CaseResult] = []
        self.metrics_meta: dict[str, Any] = {}

    def case(self, domain: str, name: str, fn: Callable[[], str | None]) -> bool:
        t0 = time.monotonic()
        try:
            detail = fn() or "ok"
            ms = round((time.monotonic() - t0) * 1000.0, 1)
            self.results.append(CaseResult(domain, name, "PASS", ms, str(detail)))
            print(f"  [PASS] [{domain}] {name} ({ms}ms) — {detail}", flush=True)
            return True
        except Exception as exc:
            ms = round((time.monotonic() - t0) * 1000.0, 1)
            tb = traceback.format_exc()
            self.results.append(CaseResult(domain, name, "FAIL", ms, "", f"{exc}\n{tb[-600:]}"))
            print(f"  [FAIL] [{domain}] {name} ({ms}ms) — {exc}", flush=True)
            return False

    def write_reports(self, total_secs: float) -> tuple[int, int]:
        passed = sum(1 for r in self.results if r.status == "PASS")
        failed = sum(1 for r in self.results if r.status == "FAIL")
        payload = {
            "haldir_version": run_cmd([HALDIR_BIN, "--version"], check=False).stdout.strip(),
            "kernel": os.uname().release,
            "lsm": Path("/sys/kernel/security/lsm").read_text().strip()
            if Path("/sys/kernel/security/lsm").exists()
            else "",
            "total": len(self.results),
            "passed": passed,
            "failed": failed,
            "duration_secs": round(total_secs, 2),
            "meta": self.metrics_meta,
            "cases": [asdict(r) for r in self.results],
        }
        (self.out_dir / "report.json").write_text(json.dumps(payload, indent=2) + "\n")

        lines = [
            f"# Haldir Proxmox KVM E2E Torture Matrix (`{payload['haldir_version']}`)",
            "",
            f"- **Kernel**: `{payload['kernel']}` | **LSM**: `{payload['lsm']}`",
            f"- **Score**: **{passed}/{len(self.results)} PASSED** ({failed} failed) in `{payload['duration_secs']}s`",
            "",
            "| Domain | Test Case | Status | Time (ms) | Detail |",
            "| :--- | :--- | :---: | ---: | :--- |",
        ]
        for r in self.results:
            badge = "PASS" if r.status == "PASS" else "**FAIL**"
            info = (r.detail if r.status == "PASS" else r.error.splitlines()[0]).replace("|", "/")[:110]
            lines.append(f"| `{r.domain}` | {r.name} | {badge} | {r.duration_ms} | {info} |")
        if failed:
            lines.append("\n## Failure Diagnostics\n")
            for r in self.results:
                if r.status == "FAIL":
                    lines.append(f"### `{r.domain}` — {r.name}\n```\n{r.error}\n```\n")
        (self.out_dir / "report.md").write_text("\n".join(lines) + "\n")
        return passed, failed


def run_cmd(
    args: list[str],
    *,
    env: dict[str, str] | None = None,
    timeout: float = 30.0,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    cp = subprocess.run(args, capture_output=True, text=True, timeout=timeout, env=merged)
    if check and cp.returncode != 0:
        raise RuntimeError(
            f"cmd {args} exited {cp.returncode}\nstdout: {cp.stdout[:400]}\nstderr: {cp.stderr[:400]}"
        )
    return cp


class HaldirDaemon:
    """Manages a real `haldir run` child process with health readiness and clean shutdown."""

    def __init__(
        self,
        config_path: Path,
        admin_port: int = 9090,
        env: dict[str, str] | None = None,
        log_path: Path | None = None,
    ) -> None:
        self.config_path = config_path
        self.admin_port = admin_port
        self.env = env or {}
        self.log_path = log_path or config_path.with_suffix(".log")
        self.proc: subprocess.Popen[bytes] | None = None
        self._log_fp: Any = None

    def start(self, wait_secs: float = 10.0) -> None:
        merged = os.environ.copy()
        merged.update(self.env)
        self._log_fp = open(self.log_path, "ab")
        self.proc = subprocess.Popen(
            [HALDIR_BIN, "run", "--config", str(self.config_path), "--quiet"],
            stdin=subprocess.DEVNULL,
            stdout=self._log_fp,
            stderr=subprocess.STDOUT,
            env=merged,
        )
        deadline = time.monotonic() + wait_secs
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                log_tail = self.log_path.read_text(errors="replace")[-800:]
                raise RuntimeError(f"haldir exited early ({self.proc.returncode}):\n{log_tail}")
            try:
                st, _, _ = http_req(f"http://127.0.0.1:{self.admin_port}/healthz", timeout=1.0)
                if 200 <= st < 300:
                    return
            except Exception:
                pass
            time.sleep(0.1)
        raise RuntimeError(f"haldir did not become healthy on :{self.admin_port} within {wait_secs}s")

    @property
    def pid(self) -> int:
        assert self.proc is not None
        return self.proc.pid

    def rss_kib(self) -> int:
        txt = Path(f"/proc/{self.pid}/status").read_text()
        m = re.search(r"VmRSS:\s+(\d+)\s+kB", txt)
        return int(m.group(1)) if m else 0

    def fd_count(self) -> int:
        return len(os.listdir(f"/proc/{self.pid}/fd"))

    def metrics(self) -> dict[str, float]:
        st, _, body = http_req(f"http://127.0.0.1:{self.admin_port}/metrics", timeout=3.0)
        if st != 200:
            raise RuntimeError(f"/metrics returned {st}")
        out: dict[str, float] = {}
        for line in body.decode("utf-8", "replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.rsplit(None, 1)
            if len(parts) == 2:
                try:
                    out[parts[0]] = float(parts[1])
                except ValueError:
                    pass
        return out

    def metric_sum(self, prefix: str) -> float:
        m = self.metrics()
        return sum(v for k, v in m.items() if k == prefix or k.startswith(prefix + "{"))

    def stop(self, sig: int = signal.SIGTERM) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.send_signal(sig)
            try:
                self.proc.wait(timeout=8.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3.0)
        if self._log_fp is not None:
            self._log_fp.close()
            self._log_fp = None

    def __enter__(self) -> "HaldirDaemon":
        self.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.stop()


class SentinelDaemon:
    """Manages a real `haldir-sentinel` micro-sidecar process with UDS readiness and clean shutdown."""

    def __init__(
        self,
        sock_path: Path,
        model_path: Path,
        pk_path: Path,
        secret_file: Path,
        *,
        allow_uid: int | None = None,
        allow_gid: int | None = None,
        workers: int = 1,
        no_sandbox: bool = False,
        log_path: Path | None = None,
    ) -> None:
        self.sock_path = sock_path
        self.model_path = model_path
        self.pk_path = pk_path
        self.secret_file = secret_file
        self.allow_uid = allow_uid
        self.allow_gid = allow_gid
        self.workers = workers
        self.no_sandbox = no_sandbox
        self.log_path = log_path or sock_path.with_suffix(".log")
        self.proc: subprocess.Popen[bytes] | None = None
        self._log_fp: Any = None

    def start(self, wait_secs: float = 10.0) -> None:
        args = [
            SENTINEL_BIN,
            "--socket", str(self.sock_path),
            "--model", str(self.model_path),
            "--model-pk", str(self.pk_path),
            "--secret-file", str(self.secret_file),
            "--workers", str(self.workers),
        ]
        if self.allow_uid is not None:
            args += ["--allow-uid", str(self.allow_uid)]
        if self.allow_gid is not None:
            args += ["--allow-gid", str(self.allow_gid)]
        if self.no_sandbox:
            args.append("--no-sandbox")
        self._log_fp = open(self.log_path, "ab")
        self.proc = subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=self._log_fp,
            stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + wait_secs
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                log_tail = self.log_path.read_text(errors="replace")[-800:]
                raise RuntimeError(f"haldir-sentinel exited early ({self.proc.returncode}):\n{log_tail}")
            if self.sock_path.exists():
                return
            time.sleep(0.05)
        raise RuntimeError(f"haldir-sentinel socket {self.sock_path} not ready within {wait_secs}s")

    @property
    def pid(self) -> int:
        assert self.proc is not None
        return self.proc.pid

    def rss_kib(self) -> int:
        txt = Path(f"/proc/{self.pid}/status").read_text()
        m = re.search(r"VmRSS:\s+(\d+)\s+kB", txt)
        return int(m.group(1)) if m else 0

    def stop(self, sig: int = signal.SIGTERM) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.send_signal(sig)
            try:
                self.proc.wait(timeout=6.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3.0)
        if self._log_fp is not None:
            self._log_fp.close()
            self._log_fp = None

    def __enter__(self) -> "SentinelDaemon":
        self.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.stop()


def http_req(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 5.0,
    insecure_tls: bool = False,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    ctx = ssl._create_unverified_context() if insecure_tls else None
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, hdrs, resp.read()
    except urllib.error.HTTPError as err:
        hdrs = {k.lower(): v for k, v in err.headers.items()}
        return err.code, hdrs, err.read()


def raw_http(host: str, port: int, payload: bytes, timeout: float = 4.0) -> bytes:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(payload)
        chunks: list[bytes] = []
        while True:
            try:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
            except socket.timeout:
                break
        return b"".join(chunks)


def generate_self_signed_cert(cert_path: Path, key_path: Path, cn: str = "haldir-e2e.local") -> str:
    run_cmd([
        "openssl", "req", "-x509", "-newkey", "ec",
        "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-keyout", str(key_path), "-out", str(cert_path),
        "-days", "2", "-nodes", "-subj", f"/CN={cn}",
        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
    ])
    os.chmod(key_path, 0o600)
    fp = run_cmd(["openssl", "x509", "-in", str(cert_path), "-noout", "-fingerprint", "-sha256"]).stdout
    return fp.strip()


class _HighBacklogThreadingHTTPServer(http.server.ThreadingHTTPServer):
    request_queue_size = 256
    allow_reuse_address = True


def start_threaded_http_server(
    handler_cls: type[http.server.BaseHTTPRequestHandler],
    port: int = 0,
) -> tuple[http.server.ThreadingHTTPServer, int]:
    srv = _HighBacklogThreadingHTTPServer(("127.0.0.1", port), handler_cls)
    actual_port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, actual_port


class WebSocketEchoServer:
    """Minimal real RFC 6455 WebSocket echo server over loopback TCP (zero deps)."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(8)
        self._stop = False
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        self.sock.settimeout(0.5)
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(4.0)
            req = conn.recv(4096).decode("latin1", "replace")
            m = re.search(r"(?i)sec-websocket-key:\s*([^\r\n]+)", req)
            if not m:
                return
            # A proxy that dropped one of these two headers has turned the handshake into a plain GET.
            if not (re.search(r"(?im)^upgrade:\s*websocket\s*$", req) and re.search(r"(?im)^connection:.*\bupgrade\b", req)):
                conn.sendall(b"HTTP/1.1 426 Upgrade Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            accept = base64.b64encode(
                hashlib.sha1((m.group(1).strip() + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
            ).decode()
            conn.sendall(
                f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n".encode()
            )
            hdr = conn.recv(2)
            if len(hdr) < 2:
                return
            masked = (hdr[1] & 0x80) != 0
            length = hdr[1] & 0x7F
            mask = conn.recv(4) if masked else b""
            data = conn.recv(length)
            if masked:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            reply = b"echo:" + data
            conn.sendall(bytes([0x81, len(reply)]) + reply)

    def close(self) -> None:
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass
