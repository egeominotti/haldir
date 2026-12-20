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
- Confirm `crates/haldir-ebpf/src/main.rs` uses BTF `.maps` (`#[btf_map(pin_by_name)]` + `crates/haldir-ebpf/.cargo/config.toml`), checks `LpmTrie` allowlists (`ALLOWLIST_V4`/`ALLOWLIST_V6`) strictly before `BLOCKLIST_V4`/`BLOCKLIST_V6`, and fails open (`XDP_PASS`) on truncated/malformed packets.
- Confirm tarpitted AI agents receive `ACTION_PASS_TO_TARPIT` (never `ACTION_DROP`) so `InvTarpitReachable` holds.

## 3. Spoofing, NAT Isolation & Listener Boundaries

- Verify `X-Forwarded-For`, `X-Real-IP`, `X-JA4`, and `PROXY protocol v2` headers are accepted only from peers inside `trusted_proxies`.
- Verify proxy templates (especially `deploy/proxies/nginx.conf`) pass Haldir's upstream header (`$upstream_http_x_haldir_action`), never client-supplied headers.
- Verify strict listener separation between control-plane `admin_listen_addr` (`127.0.0.1:9090` for `/metrics`, `/_haldir/ingest/canary-trip`) and data-plane `check_listen_addr` (`127.0.0.1:9091` for `/_haldir/check*`), both bound to loopback or private management interfaces.
- Verify NAT-safe method-invariant session fingerprinting (`crates/haldir-core/src/actor.rs`: `compute_http_fingerprint` ignores HTTP method) and the `/%00/` null-byte `400` guard (`canonical.rs` / `inline_proxy.rs` / `standalone.rs`) before forwarding or classification.

## 4. Cryptography, TLS & Secrets

- Confirm all secret/signature comparisons use constant-time `subtle`.
- Confirm PQ crypto uses `aws-lc-rs`, `russh` (`kex-sntrup` / `mlkem768x25519`), and `fips204` (`ML-DSA-65`); zero `ring` features in any `Cargo.toml`.
- Confirm native TLS (`crates/haldir-http/src/tls.rs`) enforces TLS 1.3 only, `aws-lc-rs` (`X25519MLKEM768` preferred), 1 MiB PEM cap (`MAX_TLS_PEM_BYTES`), handshake timeout, and fail-closed startup on partial cert/key config.
- Confirm secrets load from `*_env`, `{VAR}_FILE`, or mode-0600 key files — never literals in TOML, logs, or audit records.
- Confirm enforcement sinks (`crates/haldir-enforce/src/sinks/`) set `HeaderValue::set_sensitive(true)`, redact secrets in `fmt::Debug` and error previews, and validate Cloudflare `account_id`/`list_id` path segments.

## 5. Bounded Resources, Panic & Container/Systemd Safety

- Confirm `unsafe_code = "forbid"` in root `Cargo.toml` and `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)` in all userspace crates.
- Confirm bounded resources across every surface: HTTP/SSH pre-auth connection semaphores, HTTP/1 `header_read_timeout` (`conn.rs`), `UPSTREAM_HEADER_TIMEOUT` in `inline_proxy.rs` (without `reqwest::ClientBuilder::read_timeout` breaking SSE streams), bounded `SqliteStore` `sync_channel` & `persist_permits` semaphore, `BanTable` `DEFAULT_MAX_BAN_ENTRIES` + per-map CoW, `RouterState::sessions` cap (`max_tracked_sessions`), and firewall/outbox/shutdown timeouts.
- Confirm `Dockerfile` runs as `65532:65532` on distroless nonroot, `docker-compose.yml` preserves `read_only`, `cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit`, `mem_limit`, and loopback `9090`, and `scripts/install.sh` (`render_systemd_unit`) enforces hardened `systemd` sandboxing (`NoNewPrivileges=true`, `ProtectSystem=strict`, `PrivateUsers=true`, `CapabilityBoundingSet=`, `MemoryDenyWriteExecute=true`, `MemoryMax=256M`, `TasksMax=256`).
- Run `./scripts/check-agent-invariants.sh`.
