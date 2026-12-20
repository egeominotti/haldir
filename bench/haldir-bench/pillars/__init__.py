"""Haldir-Bench core scoring engine and live loopback evaluation harnesses."""

from __future__ import annotations

from .harnesses import (
    HaldirLiveEnv,
    LoopbackUpstream,
    LoopbackWebhookSink,
    NginxAuthProxy,
    free_port,
    hmac_sha256_sig,
    http_request,
    set_toml_key,
)
from .scoring import (
    PILLAR_MAX_POINTS,
    BenchmarkReport,
    CheckResult,
    ConfusionMatrix,
    Disqualifier,
    PillarScore,
    compute_hqi,
    render_markdown_report,
    render_terminal_scorecard,
)

__all__ = [
    "BenchmarkReport",
    "CheckResult",
    "ConfusionMatrix",
    "Disqualifier",
    "HaldirLiveEnv",
    "LoopbackUpstream",
    "LoopbackWebhookSink",
    "NginxAuthProxy",
    "PILLAR_MAX_POINTS",
    "PillarScore",
    "compute_hqi",
    "free_port",
    "hmac_sha256_sig",
    "http_request",
    "render_markdown_report",
    "render_terminal_scorecard",
    "set_toml_key",
]
