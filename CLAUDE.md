# CLAUDE.md

[AGENTS.md](AGENTS.md) is the **authoritative Harness router and engineering constitution** for Haldir.

## Session Startup (execute in order)

1. Check `pwd` and `git status --short`.
2. Read [AGENTS.md](AGENTS.md) and [ARCHITECTURE.md](ARCHITECTURE.md).
3. Read [docs/QUALITY_SCORE.md](docs/QUALITY_SCORE.md) and [claude-progress.md](claude-progress.md).
4. Check active scope in [feature_list.json](feature_list.json) and [docs/PLANS.md](docs/PLANS.md).
5. Run `./scripts/init.sh` to verify a green baseline before editing code.

## Key Documentation & Skills

- Architecture & strict crate DAG: [ARCHITECTURE.md](ARCHITECTURE.md)
- Core beliefs & formal index: [docs/design-docs/core-beliefs.md](docs/design-docs/core-beliefs.md), [docs/design-docs/index.md](docs/design-docs/index.md)
- Product specs, security & reliability: [docs/product-specs/index.md](docs/product-specs/index.md), [docs/SECURITY.md](docs/SECURITY.md), [docs/RELIABILITY.md](docs/RELIABILITY.md)
- Project-local skills (`.agents/skills/`):
  - [.agents/skills/haldir-formal-change/SKILL.md](.agents/skills/haldir-formal-change/SKILL.md)
  - [.agents/skills/haldir-zero-mock-testing/SKILL.md](.agents/skills/haldir-zero-mock-testing/SKILL.md)
  - [.agents/skills/haldir-security-audit/SKILL.md](.agents/skills/haldir-security-audit/SKILL.md)
  - [.agents/skills/haldir-proxmox-profiling/SKILL.md](.agents/skills/haldir-proxmox-profiling/SKILL.md)
  - [.agents/skills/haldir-rust-hardening/SKILL.md](.agents/skills/haldir-rust-hardening/SKILL.md)

## Operational Guardrails (details in `AGENTS.md`)

- **Fast invariant gate**: `./scripts/check-agent-invariants.sh` (all 8 checks: Zero Mocks, `<= 300`-line files, pure Sans-IO `haldir-core`, zero `unsafe` in userspace + panic-free lints, single `SafeDeceptionPayload(` constructor, zero sibling coupling, zero `ring`, and Harness system-of-record integrity).
- **Full verification gate**: `./scripts/verify-all.sh` before claiming completion or flipping `"passes": true` in [feature_list.json](feature_list.json).
- **Separated listeners**: data-plane `http.check_listen_addr` (`127.0.0.1:9091` `/_haldir/check*`) vs control-plane `http.admin_listen_addr` (`127.0.0.1:9090` `/metrics`, `/_haldir/ingest/*`, `/_haldir/admin/*`).
- **Profile-first on Proxmox KVM**: never estimate speedups or profile Rust on macOS/prod; use `bash scripts/profile-proxmox.sh` (`--label before --keep-vm` -> `--label after --reuse-vm` -> `--compare` -> `--purge`).
- **TLA+ trace refinement**: `./scripts/verify-tla.sh` checks `HaldirSafety`, `HaldirRouter`, and Rust-to-TLA+ trace refinement (`formal/tla/HaldirSafetyTrace.tla` via `crates/haldir-sim/examples/export_tla_trace.rs`).
- **SHA-256 Git repo**: never assume 40-char SHA-1 hashes; use `actions/checkout@v7` (`v6.0.3+`) in GitHub Actions.
- **Handoff hygiene**: update affected docs and [claude-progress.md](claude-progress.md) before ending a session.
