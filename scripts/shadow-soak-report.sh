#!/usr/bin/env bash
set -euo pipefail

if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: python3 is required to run scripts/shadow-soak-report.sh" >&2
    exit 1
fi

PY_SCRIPT="$(cat <<'PY'
import argparse
from collections import Counter, defaultdict
import json
import sys
from urllib.parse import urlsplit

KNOWN_PROBE_EXACT = {
    "/.env",
    "/.git/config",
    "/.git/HEAD",
    "/phpinfo.php",
    "/phpmyadmin",
    "/admin.php",
    "/shell.php",
    "/actuator/env",
    "/actuator/heapdump",
}

KNOWN_PROBE_PREFIXES = (
    "/.git/",
    "/.env.",
    "/cgi-bin/",
    "/phpmyadmin/",
    "/_haldir/",
)

# Scanners probe these on every site, but on a WordPress site its own editors use them too.
WORDPRESS_EXACT = {"/wp-login.php", "/wp-admin", "/xmlrpc.php"}
WORDPRESS_PREFIXES = ("/wp-admin/", "/wp-content/", "/wp-includes/")

# Pages that take a password: excluding one would switch off every WAF check on it.
LOGIN_SUFFIXES = ("/wp-login.php", "/xmlrpc.php")


def normalize_path(raw: str) -> str:
    if not raw:
        return "/"
    parsed = urlsplit(raw)
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")
    return path


# These kinds are raised by requests to many different paths, so mixed paths are expected.
PATH_SCAN_KINDS = {"script_probe_flood", "not_found_probe_flood"}

# Any other kind on a WordPress path looks at content, so it may be an editor saving a post.
WORDPRESS_PROBE_KINDS = PATH_SCAN_KINDS | {"login_brute_force"}


def detection_count(rec: dict) -> int:
    """Detections one log line stands for. Lines written before `waf_count` existed mean one."""
    count = rec.get("waf_count")
    if isinstance(count, int) and not isinstance(count, bool) and count > 0:
        return count
    return 1


def is_literal_path(path: str) -> bool:
    """False for a path the log redacted or cut: it must not become an exclude_paths entry."""
    return "[redacted]" not in path and not path.endswith("...")


def is_known_probe_path(path: str) -> bool:
    lower = path.lower()
    if lower in KNOWN_PROBE_EXACT:
        return True
    return any(lower.startswith(prefix) for prefix in KNOWN_PROBE_PREFIXES)


def is_wordpress_path(path: str) -> bool:
    lower = path.lower()
    return lower in WORDPRESS_EXACT or lower.startswith(WORDPRESS_PREFIXES)


def review_kinds(path: str, kinds: Counter) -> Counter:
    """The detections on one path that an operator has to look at before promoting."""
    if is_known_probe_path(path):
        return Counter()
    if is_wordpress_path(path):
        return Counter({k: n for k, n in kinds.items() if k not in WORDPRESS_PROBE_KINDS})
    return kinds


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="shadow-soak-report.sh",
        description=(
            "Analyze Haldir flat SIEM NDJSON logs from a shadow-mode / "
            "waf.mode=\"detect\" soak and emit a GO / REVIEW promotion report."
        ),
    )
    parser.add_argument(
        "--log",
        default="-",
        help="Path to Haldir flat SIEM NDJSON log file (default: '-' for stdin).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON instead of a Markdown report.",
    )
    parser.add_argument(
        "--burst-threshold",
        type=int,
        default=3,
        help=(
            "Minimum repeated waf_detection hits on a benign path to flag it "
            "as a candidate exclude_paths entry (default: 3)."
        ),
    )
    parser.add_argument(
        "--top",
        type=int,
        default=10,
        help="Maximum number of top WAF paths/fingerprints to include (default: 10).",
    )
    return parser.parse_args()


def analyze_stream(lines, burst_threshold: int, top_n: int) -> dict:
    total_events = 0
    parse_errors = 0
    error_count = 0
    warn_count = 0
    sample_errors = []

    waf_total = 0
    waf_by_kind = Counter()
    waf_by_fingerprint = Counter()
    waf_by_mode = Counter()
    waf_path_counts = Counter()
    waf_path_kinds = defaultdict(Counter)
    waf_path_ips = defaultdict(set)
    unattributed_path_hits = 0
    unattributed_review_hits = 0

    internal_api_decoy_total = 0
    internal_api_routes = Counter()

    decoy_service_total = 0
    decoy_services = Counter()

    ssh_lateral_total = 0
    ssh_lateral_signals = Counter()

    sandbox_statuses = []

    for lineno, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            parse_errors += 1
            continue
        if not isinstance(rec, dict):
            parse_errors += 1
            continue

        total_events += 1
        level = str(rec.get("level", "")).upper()
        if level == "ERROR":
            error_count += 1
            if len(sample_errors) < 5:
                msg = str(rec.get("message") or rec.get("error") or "<no message>")
                sample_errors.append({"line": lineno, "message": msg})
        elif level == "WARN":
            warn_count += 1

        sandbox_val = rec.get("sandbox_status")
        if isinstance(sandbox_val, str) and sandbox_val:
            sandbox_statuses.append(sandbox_val)

        event = rec.get("event")
        if event == "waf_detection":
            count = detection_count(rec)
            waf_total += count
            kind = str(rec.get("waf_kind") or "unknown")
            fp = str(rec.get("waf_fingerprint") or "unknown")
            mode = str(rec.get("waf_mode") or "unknown")
            path = normalize_path(str(rec.get("path") or "/"))
            client_ip = rec.get("client_ip")

            waf_by_kind[kind] += count
            waf_by_mode[mode] += count
            # A mixed summary names only the latest path or fingerprint: that one got at least one.
            fp_hits = 1 if rec.get("waf_mixed_fingerprints") is True else count
            waf_by_fingerprint[fp] += fp_hits
            if count > fp_hits:
                waf_by_fingerprint["(mixed)"] += count - fp_hits
            path_hits = 1 if rec.get("waf_mixed_paths") is True else count
            waf_path_counts[path] += path_hits
            unattributed_path_hits += count - path_hits
            if kind not in PATH_SCAN_KINDS:
                unattributed_review_hits += count - path_hits
            waf_path_kinds[path][kind] += path_hits
            if isinstance(client_ip, str) and client_ip:
                waf_path_ips[path, kind].add(client_ip)
        elif event == "internal_api_decoy":
            internal_api_decoy_total += 1
            route = str(rec.get("route") or "unknown")
            internal_api_routes[route] += 1
        elif event == "decoy_service_interaction":
            decoy_service_total += 1
            service = str(rec.get("service") or "unknown")
            decoy_services[service] += 1
        elif event == "ssh_lateral_movement":
            ssh_lateral_total += 1
            signal = str(rec.get("signal") or "unknown")
            ssh_lateral_signals[signal] += 1

    def distinct_ips(path: str, kinds) -> int:
        return len(set().union(*(waf_path_ips[path, kind] for kind in kinds)))

    sorted_paths = sorted(
        waf_path_counts.items(),
        key=lambda item: (-item[1], item[0]),
    )
    top_paths = [
        {
            "path": path,
            "count": count,
            "kinds": sorted(waf_path_kinds[path]),
            "distinct_ips": distinct_ips(path, waf_path_kinds[path]),
            "known_probe": not review_kinds(path, waf_path_kinds[path]),
        }
        for path, count in sorted_paths[: max(1, top_n)]
    ]

    threshold = max(1, burst_threshold)
    candidate_exclude_paths = [
        {
            "path": path,
            "count": sum(kinds.values()),
            "kinds": sorted(kinds),
            "distinct_ips": distinct_ips(path, kinds),
        }
        for path, kinds in ((p, review_kinds(p, waf_path_kinds[p])) for p, _ in sorted_paths)
        if sum(kinds.values()) >= threshold
    ]
    wordpress_candidates = [c for c in candidate_exclude_paths if is_wordpress_path(c["path"])]
    benign_candidates = [c for c in candidate_exclude_paths if not is_wordpress_path(c["path"])]

    latest_sandbox = sandbox_statuses[-1] if sandbox_statuses else "not_observed"
    distinct_sandbox = list(dict.fromkeys(sandbox_statuses))
    sandbox_enforced = latest_sandbox in ("enforced", "partially_enforced")
    if latest_sandbox == "enforced":
        sandbox_note = "Linux Landlock filesystem sandbox fully enforced."
    elif latest_sandbox == "partially_enforced":
        sandbox_note = "Linux Landlock filesystem sandbox partially enforced (older kernel ABI)."
    elif latest_sandbox == "unsupported_kernel":
        sandbox_note = "Kernel does not support Landlock; consider upgrading Linux kernel >= 5.13."
    elif latest_sandbox == "skipped_external_firewall":
        sandbox_note = "Landlock skipped because external firewall command execution is enabled."
    elif latest_sandbox == "unsupported_os":
        sandbox_note = "Non-Linux OS; Landlock confinement is Linux-only."
    elif latest_sandbox == "failed":
        sandbox_note = "Landlock initialization failed (ran fail-open); inspect startup logs."
    else:
        sandbox_note = "No sandbox_status event found in log slice."

    reasons = []
    if total_events == 0:
        reasons.append(
            "No SIEM events in this log slice: nothing was observed. Check the path, log rotation "
            "and observability.audit_jsonl_path."
        )
    if error_count > 0:
        reasons.append(f"Observed {error_count} ERROR-level SIEM log event(s).")
    if parse_errors > 0:
        reasons.append(f"Encountered {parse_errors} malformed non-JSON log line(s).")
    if benign_candidates:
        paths_preview = ", ".join(c["path"] for c in benign_candidates)
        reasons.append(
            f"Detected repeated waf_detection burst(s) (>= {threshold} hits) on benign candidate "
            f"path(s): {paths_preview}"
        )
    if wordpress_candidates:
        hits = sum(c["count"] for c in wordpress_candidates)
        paths_preview = ", ".join(c["path"] for c in wordpress_candidates)
        reasons.append(
            f"{hits} waf_detection hit(s) on WordPress path(s): {paths_preview}. If this site runs "
            "WordPress, check whether they are your own editors."
        )
    if unattributed_review_hits >= threshold:
        reasons.append(
            f"{unattributed_review_hits} repeated waf_detection hit(s) were spread over several "
            "paths of the same client; check that client before promoting."
        )

    verdict = "GO" if not reasons else "REVIEW"

    return {
        "verdict": verdict,
        "reasons": reasons,
        "burst_threshold": threshold,
        "summary": {
            "total_events": total_events,
            "error_count": error_count,
            "warn_count": warn_count,
            "parse_errors": parse_errors,
            "waf_detections": waf_total,
            "internal_api_decoy": internal_api_decoy_total,
            "decoy_service_interaction": decoy_service_total,
            "ssh_lateral_movement": ssh_lateral_total,
        },
        "sandbox_status": {
            "status": latest_sandbox,
            "enforced": sandbox_enforced,
            "observed": distinct_sandbox,
            "note": sandbox_note,
        },
        "waf_breakdown": {
            "by_kind": dict(sorted(waf_by_kind.items(), key=lambda kv: (-kv[1], kv[0]))),
            "by_fingerprint": dict(
                sorted(waf_by_fingerprint.items(), key=lambda kv: (-kv[1], kv[0]))[: max(1, top_n)]
            ),
            "by_mode": dict(sorted(waf_by_mode.items(), key=lambda kv: (-kv[1], kv[0]))),
            "top_paths": top_paths,
            "unattributed_path_hits": unattributed_path_hits,
        },
        "deception_breakdown": {
            "internal_api_decoy_routes": dict(
                sorted(internal_api_routes.items(), key=lambda kv: (-kv[1], kv[0]))
            ),
            "decoy_service_interactions": dict(
                sorted(decoy_services.items(), key=lambda kv: (-kv[1], kv[0]))
            ),
            "ssh_lateral_movement_signals": dict(
                sorted(ssh_lateral_signals.items(), key=lambda kv: (-kv[1], kv[0]))
            ),
        },
        "candidate_exclude_paths": candidate_exclude_paths,
        "sample_errors": sample_errors,
    }


def render_markdown(report: dict) -> str:
    s = report["summary"]
    sb = report["sandbox_status"]
    waf = report["waf_breakdown"]
    verdict = report["verdict"]

    lines = [
        "# Haldir Shadow-Mode Soak Promotion Report",
        "",
        f"**Verdict:** `{verdict}`",
        "",
        "## Overview",
        "",
        "| Metric | Count |",
        "| --- | ---: |",
        f"| Total SIEM events | {s['total_events']} |",
        f"| `ERROR` level events | {s['error_count']} |",
        f"| `WARN` level events | {s['warn_count']} |",
        f"| Malformed JSON lines | {s['parse_errors']} |",
        f"| `waf_detection` | {s['waf_detections']} |",
        f"| `internal_api_decoy` | {s['internal_api_decoy']} |",
        f"| `decoy_service_interaction` | {s['decoy_service_interaction']} |",
        f"| `ssh_lateral_movement` | {s['ssh_lateral_movement']} |",
        "",
        "## Sandbox Status",
        "",
        f"- **Status:** `{sb['status']}` (`enforced={str(sb['enforced']).lower()}`)",
        f"- **Note:** {sb['note']}",
        "",
        "## Zero-Rule WAF Breakdown",
        "",
    ]

    if waf["by_kind"]:
        lines.append("### By `waf_kind`")
        lines.append("")
        lines.append("| `waf_kind` | Hits |")
        lines.append("| --- | ---: |")
        for kind, count in waf["by_kind"].items():
            lines.append(f"| `{kind}` | {count} |")
        lines.append("")
    else:
        lines.append("- No `waf_detection` events observed.")
        lines.append("")

    if waf["by_fingerprint"]:
        lines.append("### By `waf_fingerprint`")
        lines.append("")
        lines.append("| `waf_fingerprint` | Hits |")
        lines.append("| --- | ---: |")
        for fp, count in waf["by_fingerprint"].items():
            lines.append(f"| `{fp}` | {count} |")
        lines.append("")

    if waf["top_paths"]:
        lines.append("### Top Triggering Paths")
        lines.append("")
        lines.append("| Path | Hits | Distinct IPs | Kinds | Known Probe |")
        lines.append("| --- | ---: | ---: | --- | --- |")
        for entry in waf["top_paths"]:
            kinds_str = ", ".join(entry["kinds"])
            probe_str = "yes" if entry["known_probe"] else "no"
            lines.append(
                f"| `{entry['path']}` | {entry['count']} | {entry['distinct_ips']} | "
                f"`{kinds_str}` | {probe_str} |"
            )
        lines.append("")
        if waf["unattributed_path_hits"]:
            lines.append(
                f"- {waf['unattributed_path_hits']} more hit(s) come from summaries that cover "
                "several paths of one client."
            )
            lines.append("")

    lines.append("## Promotion Decision")
    lines.append("")
    if verdict == "GO":
        lines.append(
            "- **GO:** Zero `ERROR` events and no unexpected repeated `waf_detection` bursts "
            f"(>= {report['burst_threshold']} hits) on benign application paths."
        )
        lines.append(
            "- Safe to promote `[waf]` to `mode = \"tarpit\"` (and `shadow_mode = false`) "
            "via `SIGHUP` reload."
        )
    else:
        lines.append("- **REVIEW:** Address the items below before flipping `[waf]` to `mode = \"tarpit\"`:")
        for reason in report["reasons"]:
            lines.append(f"  - {reason}")
        if report["candidate_exclude_paths"]:
            candidates = [
                c["path"]
                for c in report["candidate_exclude_paths"]
                if is_literal_path(c["path"]) and not c["path"].lower().endswith(LOGIN_SUFFIXES)
            ]
            toml_list = ", ".join(json.dumps(p) for p in candidates)
            lines.append("")
            lines.append("### Candidate `exclude_paths` to Inspect")
            lines.append("")
            for c in report["candidate_exclude_paths"]:
                kinds_str = ", ".join(c["kinds"])
                lines.append(
                    f"- `{c['path']}` — {c['count']} hits across {c['distinct_ips']} IP(s) "
                    f"(`{kinds_str}`)"
                )
            if candidates:
                lines.append("")
                lines.append("```toml")
                lines.append("[waf]")
                lines.append(f"exclude_paths = [{toml_list}]")
                lines.append("```")
        if report["sample_errors"]:
            lines.append("")
            lines.append("### Sample `ERROR` Events")
            lines.append("")
            for err in report["sample_errors"]:
                lines.append(f"- Line {err['line']}: `{err['message']}`")

    return "\n".join(lines) + "\n"


def main() -> int:
    args = parse_args()
    if args.log == "-":
        report = analyze_stream(sys.stdin, args.burst_threshold, args.top)
    else:
        try:
            with open(args.log, "r", encoding="utf-8") as fh:
                report = analyze_stream(fh, args.burst_threshold, args.top)
        except OSError as exc:
            print(f"ERROR: failed to read log file '{args.log}': {exc}", file=sys.stderr)
            return 1

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=False))
    else:
        sys.stdout.write(render_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
PY
)"

exec python3 -c "${PY_SCRIPT}" "$@"
