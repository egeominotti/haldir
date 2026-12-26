# Peer-to-Peer Threat Federation ("Herd Immunity", `v0.2.18`) Design

**Date:** 2026-12-21  
**Status:** Approved & Implementing  
**Target Version:** `v0.2.18`

## Goal

Allow multiple Haldir instances (e.g. `dmluxurybrands-com` and `modernist-shop-com` connected over private Tailscale WireGuard) to propagate confirmed bans (`DropIp`, `DropCidr`, `TarpitIp`, `TarpitCidr`) to each other in real time with:

- **Zero infinite gossip loops** (mathematically 1-hop loop-free via `status = 'delivered'` persistence + `origin_node_id` self-check).
- **Strict per-node `allowlist_cidrs` precedence (`InvAllowlistProtected`)** and `shadow_mode` parity, formally proven by an **18th Kani CBMC harness**.
- **Strict listener isolation** via optional `http.peer_listen_addr` (e.g. Tailscale IP `:9092`) mounting ONLY `POST /_haldir/ingest/peer-sync` + `GET /healthz`, keeping `admin_listen_addr` (`127.0.0.1:9090`) and `check_listen_addr` (`127.0.0.1:9091`) 100% loopback-only.
- **Mandatory timestamp-bound `v2` HMAC-SHA256 authentication** (`X-Haldir-Timestamp` ±300s + `X-Haldir-Signature-256` with dedicated `enforce.peer_secret_env` / `{VAR}_FILE`, zero secrets in TOML/logs).
- **Zero-loss restart durability** and **`haldir unban` compatibility** on receiving peers.

## Configuration Schema

```toml
[http]
peer_listen_addr = "100.71.239.89:9092" # optional dedicated private/Tailscale peer sync listener

[enforce]
peer_urls = ["http://100.90.9.94:9092"] # up to 32 peer endpoints (auto-appends /_haldir/ingest/peer-sync)
peer_secret_env = "HALDIR_PEER_SECRET"  # reads env var or HALDIR_PEER_SECRET_FILE (mode 0600)
peer_timeout_ms = 3000                  # per-peer HTTP request timeout (> 0)
```

## Security & Anti-Loop Architecture

1. **Pure Sans-IO Core (`haldir-core`)**:
   - `derive_peer_node_id(node_secret: &[u8; 32]) -> String`: keyed BLAKE3 (`"haldir-peer-node-id"`) truncated to 16 lowercase hex chars (never leaks `node_secret`).
   - `is_peer_sync_action_permitted(action: &EnforcementAction, allowlist: &[IpNet]) -> bool`: allows ONLY `DropIp`, `DropCidr`, `TarpitIp { Ip | Session }`, `TarpitCidr`; rejects any IP inside `allowlist` (after `canonical_ip`) and any CIDR covered by or overlapping `allowlist`.
   - **18th Kani CBMC proof** (`verify_peer_sync_allowlist_and_action_safety`) in `crates/haldir-core/src/classifier/kani_proofs.rs`.
2. **Outbound Driver (`crates/haldir-enforce/src/sinks/peer_sync.rs` — `PeerSyncEnforcer`)**:
   - Implements `Enforcer` inside `OutboxWorker` (automatic exponential retry if a peer is rebooting; zero hot-path latency).
   - Skips `RevokeCredential`, `IsolateWorkload`, `AuditOnly`, and `TarpitIp { Workload }` cleanly (`Ok(())`).
   - Fans out to all `peer_urls` at once, without short-circuiting, so unreachable peers never block delivery to healthy peers.
   - Signs every request with `v2` HMAC-SHA256 (`v2\n<unix_secs>\nPOST\n/_haldir/ingest/peer-sync\n<body>`) + `Idempotency-Key`, redirects disabled (`Policy::none()`), secret redacted in `Debug` & error previews.
3. **Inbound Handler & Dedicated Listener (`crates/haldir-http/src/peer_sync.rs`)**:
   - Mounted on optional `http.peer_listen_addr` (with `GET /healthz` + `peer_security_guard`) AND on `admin_listen_addr`.
   - Enforces `application/json`, `<= 16 KiB` body, mandatory `X-Haldir-Timestamp` (±300s), mandatory `v2` HMAC-SHA256 against `peer_secret` (503 if unconfigured).
   - Rejects self-originated `origin_node_id`, disallowed actions, expired TTLs, allowlisted targets (`skipped_allowlisted`), and `shadow_mode` writes (`shadow`).
   - Applies to receiver's `BanTable` immediately and persists atomically to SQLite (`SqliteStore::record_peer_sync_durable_async`) with **`enforcement_outbox.status = 'delivered'`** (so receiver's `OutboxWorker` NEVER re-broadcasts it, while restarts rehydrate it and `haldir unban` clears it!).
   - Emits `haldir_peer_sync_received_total{status="applied|skipped_allowlisted|ignored_self|ignored_expired|ignored_future|ignored_unbanned|shadow"}` and `haldir_enforcer_deliveries_total{enforcer="peer_sync",status="ok|error"}`.
