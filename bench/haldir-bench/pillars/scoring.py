"""Scientific scoring engine for Haldir-Bench (Haldir Quality Index / HQI).

Combines GoTestWAF/OWASP Matthews Correlation Coefficient (MCC), Honeyval
deception fidelity, Cloudflare AI Labyrinth cost asymmetry, and SRE bulkhead
resilience into a reproducible 0-100 Haldir Quality Index with hard security
disqualifiers. Pure Python 3 standard library only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import math
from typing import Any

PILLAR_MAX_POINTS: dict[str, float] = {
    "classification": 25.0,
    "ai_entrapment": 20.0,
    "cost_asymmetry": 15.0,
    "security_boundary": 15.0,
    "ops_resilience": 15.0,
    "multi_protocol": 10.0,
}

_GRADE_THRESHOLDS: tuple[tuple[float, str], ...] = (
    (95.0, "A+"),
    (90.0, "A"),
    (85.0, "A-"),
    (80.0, "B+"),
    (75.0, "B"),
    (65.0, "C"),
    (50.0, "D"),
)


@dataclass
class ConfusionMatrix:
    """Binary classification matrix with explicit out-of-scope tracking."""

    tp: int = 0
    tn: int = 0
    fp: int = 0
    fn: int = 0
    out_of_scope_total: int = 0
    out_of_scope_caught: int = 0

    def tpr(self) -> float:
        """True Positive Rate (Recall): TP / (TP + FN)."""
        denom = self.tp + self.fn
        return (self.tp / denom) if denom > 0 else 0.0

    def fpr(self) -> float:
        """False Positive Rate: FP / (FP + TN)."""
        denom = self.fp + self.tn
        return (self.fp / denom) if denom > 0 else 0.0

    def precision(self) -> float:
        """Positive Predictive Value: TP / (TP + FP)."""
        denom = self.tp + self.fp
        return (self.tp / denom) if denom > 0 else 0.0

    def f1(self) -> float:
        """Harmonic mean of precision and recall."""
        p = self.precision()
        r = self.tpr()
        return (2.0 * p * r / (p + r)) if (p + r) > 0.0 else 0.0

    def mcc(self) -> float:
        """Exact Matthews Correlation Coefficient in [-1.0, 1.0], 0.0 if undefined."""
        denom_sq = (
            (self.tp + self.fp)
            * (self.tp + self.fn)
            * (self.tn + self.fp)
            * (self.tn + self.fn)
        )
        if denom_sq <= 0:
            return 0.0
        numerator = (self.tp * self.tn) - (self.fp * self.fn)
        return numerator / math.sqrt(denom_sq)

    def accuracy(self) -> float:
        """Overall in-scope accuracy: (TP + TN) / (TP + TN + FP + FN)."""
        total = self.tp + self.tn + self.fp + self.fn
        return ((self.tp + self.tn) / total) if total > 0 else 0.0

    def to_dict(self) -> dict[str, Any]:
        """Serialize raw counts and derived OWASP/GoTestWAF metrics."""
        oos_rate = (
            (self.out_of_scope_caught / self.out_of_scope_total)
            if self.out_of_scope_total > 0
            else 0.0
        )
        return {
            "tp": self.tp,
            "tn": self.tn,
            "fp": self.fp,
            "fn": self.fn,
            "tpr": round(self.tpr(), 6),
            "fpr": round(self.fpr(), 6),
            "precision": round(self.precision(), 6),
            "f1": round(self.f1(), 6),
            "mcc": round(self.mcc(), 6),
            "accuracy": round(self.accuracy(), 6),
            "out_of_scope_total": self.out_of_scope_total,
            "out_of_scope_caught": self.out_of_scope_caught,
            "out_of_scope_catch_rate": round(oos_rate, 6),
        }


@dataclass
class CheckResult:
    """Result of an individual live verification probe."""

    id: str
    pillar: str
    name: str
    passed: bool
    detail: str
    latency_ms: float = 0.0
    category: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "pillar": self.pillar,
            "name": self.name,
            "passed": self.passed,
            "detail": self.detail,
            "latency_ms": round(self.latency_ms, 3),
            "category": self.category,
        }


@dataclass
class PillarScore:
    """Weighted score and telemetry for one HQI evaluation pillar."""

    key: str
    name: str
    score: float
    max_points: float
    metrics: dict[str, Any] = field(default_factory=dict)
    checks: list[CheckResult] = field(default_factory=list)

    def pct(self) -> float:
        """Percentage of max_points achieved, in [0.0, 100.0]."""
        if self.max_points <= 0.0:
            return 0.0
        return max(0.0, min(100.0, (self.score / self.max_points) * 100.0))

    def to_dict(self) -> dict[str, Any]:
        passed_count = sum(1 for c in self.checks if c.passed)
        return {
            "key": self.key,
            "name": self.name,
            "score": round(self.score, 2),
            "max_points": round(self.max_points, 2),
            "pct": round(self.pct(), 2),
            "checks_passed": passed_count,
            "checks_total": len(self.checks),
            "metrics": _json_safe(self.metrics),
            "checks": [c.to_dict() for c in self.checks],
        }


@dataclass
class Disqualifier:
    """Hard security or safety failure that overrides numeric HQI grade."""

    code: str
    reason: str
    evidence: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "reason": self.reason,
            "evidence": self.evidence,
        }


def compute_hqi(
    pillars: list[PillarScore],
    disqualifiers: list[Disqualifier],
) -> tuple[float, str, str]:
    """Compute (hqi_score, grade, verdict) from pillar scores and disqualifiers."""
    raw_sum = 0.0
    for pillar in pillars:
        val = float(pillar.score)
        if math.isfinite(val):
            raw_sum += val
    clamped = max(0.0, min(100.0, raw_sum))
    hqi_score = round(clamped, 2)

    if disqualifiers:
        return hqi_score, "DISQUALIFIED", "FAIL"

    grade = "F"
    for threshold, letter in _GRADE_THRESHOLDS:
        if hqi_score >= threshold:
            grade = letter
            break

    if hqi_score >= 80.0:
        verdict = "PASS"
    elif hqi_score >= 65.0:
        verdict = "WARN"
    else:
        verdict = "FAIL"

    return hqi_score, grade, verdict


@dataclass
class BenchmarkReport:
    """Complete Haldir-Bench run output combining A/B baseline and 6 HQI pillars."""

    version: str
    binary_path: str
    host_os: str
    timestamp_utc: str
    duration_secs: float
    baseline_caught: int
    baseline_total: int
    confusion: ConfusionMatrix
    pillars: list[PillarScore]
    disqualifiers: list[Disqualifier]
    hqi_score: float
    grade: str
    verdict: str

    def to_dict(self) -> dict[str, Any]:
        """Convert the full report into a JSON-serializable dictionary."""
        baseline_rate = (
            (self.baseline_caught / self.baseline_total)
            if self.baseline_total > 0
            else 0.0
        )
        with_haldir_rate = self.confusion.tpr()
        all_checks = [c for p in self.pillars for c in p.checks]
        checks_passed = sum(1 for c in all_checks if c.passed)
        return {
            "version": self.version,
            "binary_path": self.binary_path,
            "host_os": self.host_os,
            "timestamp_utc": self.timestamp_utc,
            "duration_secs": round(self.duration_secs, 3),
            "baseline_caught": self.baseline_caught,
            "baseline_total": self.baseline_total,
            "confusion": self.confusion.to_dict(),
            "pillars": [p.to_dict() for p in self.pillars],
            "disqualifiers": [d.to_dict() for d in self.disqualifiers],
            "hqi_score": round(self.hqi_score, 2),
            "grade": self.grade,
            "verdict": self.verdict,
            "summary": {
                "baseline_catch_rate": round(baseline_rate, 6),
                "with_haldir_catch_rate": round(with_haldir_rate, 6),
                "delta_catch_rate": round(with_haldir_rate - baseline_rate, 6),
                "checks_passed": checks_passed,
                "checks_total": len(all_checks),
                "disqualifier_count": len(self.disqualifiers),
            },
        }


def _json_safe(value: Any) -> Any:
    """Recursively normalize arbitrary metric values for strict JSON export."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    return str(value)


def _ascii_bar(pct: float, width: int = 20) -> str:
    clamped = max(0.0, min(100.0, pct))
    filled = int(round((clamped / 100.0) * width))
    return "[" + ("#" * filled) + ("." * (width - filled)) + "]"


def _md_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _ab_rates(report: BenchmarkReport) -> tuple[float, float, float, int]:
    in_scope_total = report.confusion.tp + report.confusion.fn
    base_pct = (
        (report.baseline_caught / report.baseline_total) * 100.0
        if report.baseline_total > 0
        else 0.0
    )
    haldir_pct = report.confusion.tpr() * 100.0
    delta_pp = haldir_pct - base_pct
    return base_pct, haldir_pct, delta_pp, in_scope_total


def render_terminal_scorecard(report: BenchmarkReport) -> str:
    """Render an ANSI-free ASCII scorecard suitable for terminals and CI logs."""
    width = 78
    hline = "+" + ("-" * (width - 2)) + "+"
    dline = "+" + ("=" * (width - 2)) + "+"

    def box_line(text: str) -> str:
        inner = width - 4
        if len(text) > inner:
            text = text[: inner - 3] + "..."
        return f"| {text:<{inner}} |"

    cm = report.confusion
    base_pct, haldir_pct, delta_pp, in_scope_total = _ab_rates(report)
    all_checks = [c for p in report.pillars for c in p.checks]
    failed_checks = [c for c in all_checks if not c.passed]

    lines: list[str] = [
        dline,
        box_line(f"HALDIR-BENCH v{report.version} :: QUALITY EVALUATION SCORECARD"),
        dline,
        box_line(
            f"HQI Score : {report.hqi_score:6.2f} / 100.00    "
            f"Grade: {report.grade:<12}  Verdict: {report.verdict}"
        ),
        box_line(
            f"Host OS   : {report.host_os}    "
            f"Duration: {report.duration_secs:.2f}s"
        ),
        box_line(f"Timestamp : {report.timestamp_utc}"),
        box_line(f"Binary    : {report.binary_path}"),
        hline,
        box_line("A/B EFFECTIVENESS (Phase A Without Haldir vs Phase B With Haldir)"),
        box_line(
            f"  Without Haldir (baseline) : {report.baseline_caught:>4}/{report.baseline_total:<4} "
            f"caught ({base_pct:5.1f}%)"
        ),
        box_line(
            f"  With Haldir (in-scope)    : {cm.tp:>4}/{in_scope_total:<4} "
            f"caught ({haldir_pct:5.1f}%)   Delta: {delta_pp:+6.1f} pp"
        ),
    ]
    if cm.out_of_scope_total > 0:
        oos_pct = (cm.out_of_scope_caught / cm.out_of_scope_total) * 100.0
        lines.append(
            box_line(
                f"  Out-of-scope (info only)  : {cm.out_of_scope_caught:>4}/"
                f"{cm.out_of_scope_total:<4} caught ({oos_pct:5.1f}%)"
            )
        )

    lines.extend(
        [
            hline,
            box_line("CLASSIFICATION CONFUSION MATRIX (OWASP / GoTestWAF MCC)"),
            box_line(
                f"  TP: {cm.tp:<5}  FN: {cm.fn:<5}  TN: {cm.tn:<5}  FP: {cm.fp:<5}"
            ),
            box_line(
                f"  TPR/Recall: {cm.tpr() * 100:5.1f}%   FPR: {cm.fpr() * 100:5.2f}%   "
                f"Precision: {cm.precision() * 100:5.1f}%   F1: {cm.f1():.4f}"
            ),
            box_line(f"  Matthews Correlation Coefficient (MCC): {cm.mcc():+.4f}"),
            hline,
            box_line("PILLAR BREAKDOWN (100 POINTS TOTAL)"),
        ]
    )

    for pillar in report.pillars:
        passed_p = sum(1 for c in pillar.checks if c.passed)
        total_p = len(pillar.checks)
        bar = _ascii_bar(pillar.pct(), width=16)
        name_col = pillar.name[:24]
        lines.append(
            box_line(
                f"  {name_col:<24} {pillar.score:5.2f}/{pillar.max_points:5.1f} "
                f"{bar} {pillar.pct():5.1f}% ({passed_p}/{total_p})"
            )
        )

    lines.append(hline)
    if report.disqualifiers:
        lines.append(
            box_line(f"HARD DISQUALIFIERS ({len(report.disqualifiers)} TRIGGERED)")
        )
        for dq in report.disqualifiers:
            lines.append(box_line(f"  [{dq.code}] {dq.reason}"))
            lines.append(box_line(f"    Evidence: {dq.evidence}"))
    else:
        lines.append(box_line("HARD DISQUALIFIERS: NONE"))

    lines.append(hline)
    if failed_checks:
        lines.append(
            box_line(
                f"FAILED CHECKS ({len(failed_checks)} of {len(all_checks)} failed)"
            )
        )
        for chk in failed_checks:
            lines.append(
                box_line(f"  [FAIL] {chk.id} ({chk.pillar}) {chk.name}")
            )
            lines.append(box_line(f"         {chk.detail}"))
    else:
        lines.append(
            box_line(
                f"ALL CHECKS PASSED ({len(all_checks)}/{len(all_checks)} passed, 0 failed)"
            )
        )
    lines.append(dline)
    return "\n".join(lines) + "\n"


def render_markdown_report(report: BenchmarkReport) -> str:
    """Render a publication-ready Markdown evaluation report."""
    cm = report.confusion
    base_pct, haldir_pct, delta_pp, in_scope_total = _ab_rates(report)
    all_checks = [c for p in report.pillars for c in p.checks]
    passed_checks = sum(1 for c in all_checks if c.passed)
    failed_checks = [c for c in all_checks if not c.passed]

    out: list[str] = [
        "# Haldir-Bench Quality Evaluation Report",
        "",
        "## Executive Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| **Haldir Quality Index (HQI)** | **{report.hqi_score:.2f} / 100.00** |",
        f"| **Grade** | **{report.grade}** |",
        f"| **Verdict** | **{report.verdict}** |",
        f"| Checks Passed | {passed_checks} / {len(all_checks)} |",
        f"| Hard Disqualifiers | {len(report.disqualifiers)} |",
        f"| Benchmark Version | `{_md_escape(report.version)}` |",
        f"| Binary Path | `{_md_escape(report.binary_path)}` |",
        f"| Host OS | `{_md_escape(report.host_os)}` |",
        f"| Timestamp (UTC) | `{_md_escape(report.timestamp_utc)}` |",
        f"| Duration | {report.duration_secs:.2f}s |",
        "",
    ]

    if report.disqualifiers:
        out.extend(
            [
                "## Hard Disqualifiers",
                "",
                "> One or more mandatory security or safety invariants failed, overriding the numeric HQI grade to `DISQUALIFIED` (`FAIL`).",
                "",
                "| Code | Reason | Evidence |",
                "| --- | --- | --- |",
            ]
        )
        for dq in report.disqualifiers:
            out.append(
                f"| `{_md_escape(dq.code)}` | {_md_escape(dq.reason)} | {_md_escape(dq.evidence)} |"
            )
        out.append("")

    out.extend(
        [
            "## A/B Effectiveness Comparison (Without vs With Haldir)",
            "",
            "| Phase | Caught | Total | Catch Rate | Delta |",
            "| --- | ---: | ---: | ---: | ---: |",
            f"| Phase A: Without Haldir (baseline target app) | {report.baseline_caught} | {report.baseline_total} | {base_pct:.1f}% | — |",
            f"| Phase B: With Haldir (in-scope attacks) | {cm.tp} | {in_scope_total} | {haldir_pct:.1f}% | {delta_pp:+.1f} pp |",
        ]
    )
    if cm.out_of_scope_total > 0:
        oos_pct = (cm.out_of_scope_caught / cm.out_of_scope_total) * 100.0
        out.append(
            f"| Out-of-Scope Probes (informational, excluded from MCC) | {cm.out_of_scope_caught} | {cm.out_of_scope_total} | {oos_pct:.1f}% | n/a |"
        )
    out.append("")

    out.extend(
        [
            "## Classification Confusion Matrix & OWASP/GoTestWAF Metrics",
            "",
            "| Actual \\ Predicted | Caught / Blocked / Tarpitted | Allowed |",
            "| --- | ---: | ---: |",
            f"| **In-Scope Attack** | **TP = {cm.tp}** | **FN = {cm.fn}** |",
            f"| **Benign Traffic** | **FP = {cm.fp}** | **TN = {cm.tn}** |",
            "",
            "| Metric | Value |",
            "| --- | ---: |",
            f"| True Positive Rate (Recall) | {cm.tpr() * 100:.2f}% |",
            f"| False Positive Rate (FPR) | {cm.fpr() * 100:.2f}% |",
            f"| Precision | {cm.precision() * 100:.2f}% |",
            f"| F1 Score | {cm.f1():.4f} |",
            f"| **Matthews Correlation Coefficient (MCC)** | **{cm.mcc():+.4f}** |",
            "",
            "## Pillar Breakdown (HQI 0–100)",
            "",
            "| Pillar | Weight | Score | Achieved | Checks | Key Metrics |",
            "| --- | ---: | ---: | ---: | ---: | --- |",
        ]
    )

    for pillar in report.pillars:
        p_passed = sum(1 for c in pillar.checks if c.passed)
        p_total = len(pillar.checks)
        metric_summary = ", ".join(
            f"`{k}={v}`" for k, v in list(pillar.metrics.items())[:4]
        )
        if not metric_summary:
            metric_summary = "—"
        out.append(
            f"| {_md_escape(pillar.name)} (`{_md_escape(pillar.key)}`) "
            f"| {pillar.max_points:.1f} | {pillar.score:.2f} | {pillar.pct():.1f}% "
            f"| {p_passed}/{p_total} | {_md_escape(metric_summary)} |"
        )
    out.append("")

    if failed_checks:
        out.extend(
            [
                "## Failed Checks",
                "",
                "| ID | Pillar | Category | Check | Latency (ms) | Detail |",
                "| --- | --- | --- | --- | ---: | --- |",
            ]
        )
        for chk in failed_checks:
            cat = chk.category or "—"
            out.append(
                f"| `{_md_escape(chk.id)}` | `{_md_escape(chk.pillar)}` | {_md_escape(cat)} "
                f"| {_md_escape(chk.name)} | {chk.latency_ms:.1f} | {_md_escape(chk.detail)} |"
            )
        out.append("")

    out.extend(
        [
            "## Check Results by Pillar",
            "",
            "| ID | Pillar | Category | Check | Status | Latency (ms) | Detail |",
            "| --- | --- | --- | --- | :---: | ---: | --- |",
        ]
    )
    for chk in all_checks:
        status = "PASS" if chk.passed else "FAIL"
        cat = chk.category or "—"
        out.append(
            f"| `{_md_escape(chk.id)}` | `{_md_escape(chk.pillar)}` | {_md_escape(cat)} "
            f"| {_md_escape(chk.name)} | {status} | {chk.latency_ms:.1f} | {_md_escape(chk.detail)} |"
        )
    out.append("")

    out.extend(
        [
            "## Methodology",
            "",
            "Haldir-Bench synthesizes four complementary evaluation standards against a real loopback Haldir binary with zero mocks:",
            "",
            "1. **GoTestWAF / OWASP MCC (25 pts)**: Measures in-scope attack detection and benign false-positive rate via exact Matthews Correlation Coefficient (`MCC`), separating out-of-scope WAF payloads transparently.",
            "2. **Honeyval AI Entrapment & Deception Fidelity (20 pts)**: Evaluates discovery bait, hidden-instruction canaries, deterministic cognitive maze traversal, MCP/VLM traps, and passive deception realism.",
            "3. **Cloudflare AI Labyrinth Cost Asymmetry (15 pts)**: Quantifies attacker latency amplification and upstream shielding relative to benign pass-through overhead.",
            "4. **Security Boundary Invariants (15 pts + Hard Disqualifiers)**: Verifies allowlist supremacy, XFF spoofing defense, null-byte canonicalization, passive-only output sanitization, and listener separation.",
            "5. **SRE Bulkhead & Operational Resilience (15 pts)**: Exercises tarpit permit saturation without starving inline benign traffic, zero-downtime `SIGHUP` reloads, malformed-config rejection, and bounded RSS/FD usage.",
            "6. **Multi-Protocol & Signed Telemetry (10 pts)**: Validates SSH honeypot containment, forward-auth `/_haldir/check`, and HMAC-SHA256 + NIST FIPS 204 `ML-DSA-65` webhook signing.",
            "",
            "**Grading Scale**: `A+ >= 95`, `A >= 90`, `A- >= 85`, `B+ >= 80`, `B >= 75`, `C >= 65`, `D >= 50`, `F < 50`. "
            "Verdict is `PASS` when `HQI >= 80` with zero disqualifiers, `WARN` when `65 <= HQI < 80` with zero disqualifiers, and `FAIL` otherwise. "
            "Any triggered hard disqualifier sets Grade to `DISQUALIFIED` and Verdict to `FAIL`.",
            "",
        ]
    )

    return "\n".join(out)
