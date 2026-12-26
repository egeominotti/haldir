#!/usr/bin/env python3
"""Haldir 19-Domain Proxmox KVM E2E Torture Suite Entrypoint."""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from domains_deception_kernel import (
    run_d09_ssh_and_all_decoy_services,
    run_d10_landlock_backend_sandbox,
    run_d11_tetragon_anti_rce_sigkill,
    run_d12_xdp_ebpf_veth,
)
from domains_edge import (
    run_d01_cli_and_profiles,
    run_d02_forward_auth_and_plane_isolation,
    run_d03_modern_protocols_and_smuggling,
    run_d04_stealth_bait_and_canary_lifecycle,
    run_d05_tarpit_vlm_mcp_and_internal_decoys,
)
from domains_ops_chaos import (
    run_d13_reload_pq_webhook_report_and_top,
    run_d14_chaos_concurrency_slowloris_and_crash_recovery,
)
from domains_peer_pq import run_d15_pq_peer_mesh_and_soak
from domains_production_replay import run_d19_production_replay
from domains_v03_autonomous_mesh_cli import run_d18_autonomous_mesh_and_cli_surface
from domains_v03_cognitive_decoys import run_d16_cognitive_sinks_and_decoys
from domains_v03_sentinel import run_d17_edge_ai_sentinel_pipeline
from domains_waf_dlp import (
    run_d06_waf_exploit_traps_and_zero_fp,
    run_d07_nat_escalation_allowlist_and_bans_cli,
    run_d08_response_dlp_guard,
)
from harness import SuiteRunner

ALL_DOMAINS = [
    ("D01", run_d01_cli_and_profiles),
    ("D02", run_d02_forward_auth_and_plane_isolation),
    ("D03", run_d03_modern_protocols_and_smuggling),
    ("D04", run_d04_stealth_bait_and_canary_lifecycle),
    ("D05", run_d05_tarpit_vlm_mcp_and_internal_decoys),
    ("D06", run_d06_waf_exploit_traps_and_zero_fp),
    ("D07", run_d07_nat_escalation_allowlist_and_bans_cli),
    ("D08", run_d08_response_dlp_guard),
    ("D09", run_d09_ssh_and_all_decoy_services),
    ("D10", run_d10_landlock_backend_sandbox),
    ("D11", run_d11_tetragon_anti_rce_sigkill),
    ("D12", run_d12_xdp_ebpf_veth),
    ("D13", run_d13_reload_pq_webhook_report_and_top),
    ("D14", run_d14_chaos_concurrency_slowloris_and_crash_recovery),
    ("D15", run_d15_pq_peer_mesh_and_soak),
    ("D16", run_d16_cognitive_sinks_and_decoys),
    ("D17", run_d17_edge_ai_sentinel_pipeline),
    ("D18", run_d18_autonomous_mesh_and_cli_surface),
    ("D19", run_d19_production_replay),
]


def main() -> int:
    ap = argparse.ArgumentParser(description="Haldir 19-Domain Zero-Mock E2E Functional Matrix")
    ap.add_argument("--domains", default="all", help="Comma-separated domain IDs (D01..D19) or 'all'")
    ap.add_argument("--out-dir", required=True, type=Path)
    ap.add_argument("--ebpf-obj", type=Path, default=None)
    args = ap.parse_args()

    selected = (
        {d for d, _ in ALL_DOMAINS}
        if args.domains.strip().lower() == "all"
        else {tok.strip().upper() for tok in args.domains.split(",") if tok.strip()}
    )
    unknown = selected - {d for d, _ in ALL_DOMAINS}
    if unknown or not selected:
        ap.error(f"unknown or empty --domains: {', '.join(sorted(unknown)) or '(none)'}")
    runner = SuiteRunner(args.out_dir, args.ebpf_obj)
    t0 = time.monotonic()
    for code, fn in ALL_DOMAINS:
        if code in selected:
            print(f"\n=== Running {code} ===", flush=True)
            fn(runner)
    passed, failed = runner.write_reports(time.monotonic() - t0)
    print(f"\n=== E2E SUMMARY: {passed}/{passed + failed} PASSED ({failed} failed) ===", flush=True)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
