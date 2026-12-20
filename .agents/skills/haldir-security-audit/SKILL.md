---
name: haldir-security-audit
description: Use when auditing or modifying security boundaries in Haldir: PassiveOnlySanitizer, allowlist/XDP precedence, proxy header trust, PQ crypto, secret handling, or non-root isolation.
---

# Haldir Security Audit Checklist

Verify every item against actual implementation lines (`file:line`) before reporting findings or merging changes.

## 1. Passive-Only Legal Boundary

- Confirm `SafeDeceptionPayload` has a private inner `String` and is constructed ONLY in `crates/haldir-core/src/tarpit/sanitizer.rs`.
- Check escape normalization (`\/`, `\\/`, `\u002f`, `\u003a`, ASCII `\u00XX`) and same-origin URL enforcement on both LLM outputs (`haldir-llm`) and deterministic tarpit responses (`haldir-core`, `haldir-http`, `haldir-ssh`).
- Verify no outbound payload or VFS response instructs reverse shells or attacker-host credential access.

## 2. Allowlist & XDP Precedence

- Confirm `allowlist_cidrs` normalizes IPv4-mapped IPv6 addresses before matching.
- Confirm `crates/haldir-ebpf/src/main.rs` checks `ALLOWLIST_V4`/`ALLOWLIST_V6` strictly before `BLOCKLIST_V4`/`BLOCKLIST_V6` and fails open (`XDP_PASS`) on truncated/malformed packets.
- Confirm tarpitted AI agents receive `ACTION_PASS_TO_TARPIT` (never `ACTION_DROP`) so `InvTarpitReachable` holds.

## 3. Spoofing & Admin Boundaries

- Verify `X-Forwarded-For`, `X-Real-IP`, `X-JA4`, and `PROXY protocol v2` headers are accepted only from peers inside `trusted_proxies`.
- Verify proxy templates (especially `deploy/proxies/nginx.conf`) pass Haldir's upstream header (`$upstream_http_x_haldir_action`), never client-supplied headers.
- Verify `admin_listen_addr` (`/_haldir/check`, `/_haldir/ingest/canary-trip`, `/metrics`) binds to loopback or a private management interface.

## 4. Cryptography & Secrets

- Confirm all secret/signature comparisons use constant-time `subtle`.
- Confirm PQ crypto uses `aws-lc-rs`, `russh` (`kex-sntrup`), and `fips204` (`ML-DSA-65`); zero `ring` features in any `Cargo.toml`.
- Confirm secrets load from `*_env`, `{VAR}_FILE`, or mode-0600 key files — never literals in TOML, logs, or audit records.

## 5. Memory, Panic & Container Safety

- Confirm `unsafe_code = "forbid"` in root `Cargo.toml` and `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)` in all userspace crates.
- Confirm `Dockerfile` runs as `65532:65532` on distroless nonroot, and `docker-compose.yml` preserves `read_only`, `cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit`, `mem_limit`, and loopback `9090`.
- Run `./scripts/check-agent-invariants.sh`.
