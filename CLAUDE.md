# CLAUDE.md

`AGENTS.md` is the **single source of truth** for all engineering rules, hard prohibitions, crate DAG ownership, formal-first workflows, and repository conventions in Haldir.

Before editing code or running reviews:

1. Read `AGENTS.md`.
2. Load the matching project-local skill from `.agents/skills/`:
   - `.agents/skills/haldir-formal-change/SKILL.md`
   - `.agents/skills/haldir-zero-mock-testing/SKILL.md`
   - `.agents/skills/haldir-security-audit/SKILL.md`
   - `.agents/skills/haldir-proxmox-profiling/SKILL.md`
3. Run `./scripts/check-agent-invariants.sh` for fast guardrail checks and `./scripts/verify-all.sh` before finishing.

Key operational notes (details in `AGENTS.md`):
- **Separated listeners**: data-plane `http.check_listen_addr` (`127.0.0.1:9091` `/_haldir/check*`) vs control-plane `http.admin_listen_addr` (`127.0.0.1:9090` `/metrics`, `/_haldir/ingest/canary-trip`).
- **Profile-first on Proxmox KVM**: never estimate speedups or profile Rust on macOS/prod; always run BEFORE/AFTER function-level profiling (`perf`, `callgrind`, `heaptrack`, HTTP load) via `bash scripts/profile-proxmox.sh` on an ephemeral Proxmox VM (`--cpu host --balloon 0`) and always `--purge` when done.
- **TLA+ trace refinement**: `./scripts/verify-tla.sh` verifies both `HaldirSafety`/`HaldirRouter` state spaces and real-Rust trace refinement (`formal/tla/HaldirSafetyTrace.tla` via `haldir-sim/examples/export_tla_trace.rs`).
- **SHA-256 Git repo**: GitHub Actions workflows must use `actions/checkout@v7` (`v6.0.3+`) and never assume 40-char SHA-1 hashes.
