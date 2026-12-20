#!/usr/bin/env python3
"""Haldir-Bench — Zero-dependency real-world defensive quality evaluation CLI.

Launches an isolated, real loopback Haldir daemon (plus real upstream, signed
webhook sink, and optional Nginx `auth_request` proxy), executes all 6 HQI
pillars and 5 hard disqualifiers, prints a crisp ASCII scorecard, optionally
exports JSON and Markdown reports, and exits non-zero when disqualified or
below `--min-hqi`.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import time

_BENCH_DIR = Path(__file__).resolve().parent
if str(_BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(_BENCH_DIR))

from pillars.harnesses import HaldirLiveEnv, NginxAuthProxy
from pillars.scoring import (
    BenchmarkReport,
    compute_hqi,
    render_markdown_report,
    render_terminal_scorecard,
)
from pillars.suites_attack import run_attack_and_benign_suites
from pillars.suites_ops import run_ops_and_protocol_suites

BENCH_VERSION = "1.0.0"


def _discover_binary(explicit: str | None) -> Path:
    """Resolve the `haldir` binary from --binary, PATH, or local Cargo target dirs."""
    if explicit:
        cand = Path(explicit)
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand.resolve()
        found = shutil.which(explicit)
        if found:
            return Path(found).resolve()
        raise FileNotFoundError(f"haldir binary not found or not executable: {explicit}")

    repo_root = _BENCH_DIR.parent.parent
    candidates: list[Path] = [
        Path("./target/release/haldir"),
        repo_root / "target" / "release" / "haldir",
        Path("./target/debug/haldir"),
        repo_root / "target" / "debug" / "haldir",
    ]
    on_path = shutil.which("haldir")
    if on_path:
        candidates.insert(0, Path(on_path))

    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand.resolve()

    raise FileNotFoundError(
        "Could not locate `haldir` binary on PATH or in ./target/{release,debug}/haldir. "
        "Build with `cargo build --release --bin haldir` or pass `--binary <path>`."
    )


def _read_binary_version(binary_path: Path) -> str:
    try:
        res = subprocess.run(
            [str(binary_path), "--version"],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return BENCH_VERSION


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="haldir_bench.py",
        description=(
            "Haldir-Bench: real-world quality evaluation framework computing the "
            "Haldir Quality Index (HQI, 0-100) across 6 scientific pillars."
        ),
    )
    parser.add_argument(
        "--binary",
        default=None,
        help="Path to the `haldir` executable (defaults to PATH or ./target/release/haldir).",
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--quick",
        action="store_true",
        help="Run the quick profile (60 benign reqs, 15 maze hops, 100 latency reqs; default).",
    )
    mode_group.add_argument(
        "--full",
        action="store_true",
        help="Run the full profile (150 benign reqs, 30 maze hops, 400 latency reqs).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional output path for the structured JSON benchmark report.",
    )
    parser.add_argument(
        "--md",
        type=Path,
        default=None,
        help="Optional output path for the publication-ready Markdown report.",
    )
    parser.add_argument(
        "--no-nginx",
        action="store_true",
        help="Skip optional Nginx `auth_request` proxy integration check.",
    )
    parser.add_argument(
        "--min-hqi",
        type=float,
        default=80.0,
        help="Minimum passing HQI score threshold for CI/CD gating (default: 80.0).",
    )
    return parser.parse_args(argv)


def _write_text_file(path: Path, content: str) -> None:
    if path.parent and not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    quick = not args.full

    try:
        binary_path = _discover_binary(args.binary)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    bin_version = _read_binary_version(binary_path)
    host_os = f"{platform.system()} {platform.release()} ({platform.machine()})"
    timestamp_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = time.perf_counter()

    env: HaldirLiveEnv | None = None
    nginx: NginxAuthProxy | None = None

    try:
        env = HaldirLiveEnv(binary_path=str(binary_path), auto_start=True)

        if not args.no_nginx and NginxAuthProxy.is_available():
            try:
                nginx = NginxAuthProxy(env, auto_start=True)
            except Exception as exc:
                print(
                    f"[haldir-bench] warning: nginx available but failed to start ({exc}); "
                    "continuing without nginx proxy check",
                    file=sys.stderr,
                )
                nginx = None

        (
            baseline_caught,
            baseline_total,
            confusion,
            attack_pillars,
            attack_disqualifiers,
        ) = run_attack_and_benign_suites(env, nginx, quick=quick)

        ops_pillars, ops_disqualifiers = run_ops_and_protocol_suites(env, quick=quick)

        pillars = attack_pillars + ops_pillars
        disqualifiers = attack_disqualifiers + ops_disqualifiers
        hqi_score, grade, verdict = compute_hqi(pillars, disqualifiers)
        duration_secs = time.perf_counter() - t0

        report = BenchmarkReport(
            version=f"{BENCH_VERSION} ({bin_version})",
            binary_path=str(binary_path),
            host_os=host_os,
            timestamp_utc=timestamp_utc,
            duration_secs=duration_secs,
            baseline_caught=baseline_caught,
            baseline_total=baseline_total,
            confusion=confusion,
            pillars=pillars,
            disqualifiers=disqualifiers,
            hqi_score=hqi_score,
            grade=grade,
            verdict=verdict,
        )
    finally:
        if nginx is not None:
            try:
                nginx.stop()
            except Exception:
                pass
        if env is not None:
            try:
                env.stop()
            except Exception:
                pass

    print(render_terminal_scorecard(report), end="")

    if args.out is not None:
        _write_text_file(
            args.out,
            json.dumps(report.to_dict(), indent=2, sort_keys=False) + "\n",
        )
    if args.md is not None:
        _write_text_file(args.md, render_markdown_report(report))

    if report.disqualifiers or report.hqi_score < args.min_hqi:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
