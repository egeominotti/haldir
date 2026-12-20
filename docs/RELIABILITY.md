# Reliability, Verification Paths & Golden Journeys — Haldir

Operational runbook defining Haldir's standard verification gates, required runtime observability signals, and end-to-end reliability journeys.

## 1. Standard Verification Paths

| Gate | Command | When to Run |
| --- | --- | --- |
| **Session Bootstrap** | `./scripts/init.sh` (or `./scripts/init.sh --full`) | Start of every session before editing code (`< 3s` default check-only) |
| **Fast Agent Invariants** | `./scripts/check-agent-invariants.sh` | After every code or harness edit (checks all 8 mechanical invariants) |
| **Formal TLA+ & Trace Refinement** | `./scripts/verify-tla.sh` | Any state-machine, allowlist/XDP, router-budget, or outbox change |
| **Installer Zero-Mock E2E** | `./scripts/test-install.sh` | Any change touching `scripts/install.sh` or proxy templates |
| **Full Completion Gate** | `./scripts/verify-all.sh` | Mandatory before claiming task completion, tagging, or flipping `passes: true` |
| **Proxmox KVM Profiling** | `bash scripts/profile-proxmox.sh --label before --keep-vm` | Mandatory BEFORE and AFTER any performance optimization (always `--purge` afterward) |

### What `./scripts/verify-all.sh` Executes (9 Stages)

1. `./scripts/check-agent-invariants.sh` (all 8 mechanical invariants)
2. Shell syntax checks (`sh -n scripts/install.sh` and `bash -n` on bash scripts)
3. `./scripts/test-install.sh` (loopback installer tests)
4. `cargo clippy --workspace --all-targets -- -D warnings`
5. `cargo test --workspace` (unit, `proptest`, DST, Zero-Mock E2E, concurrency stress)
6. `./scripts/verify-tla.sh` (`HaldirSafety`, `HaldirRouter`, `HaldirSafetyTrace`)
7. Kani formal proofs (`cargo kani -p haldir-core && cargo kani -p haldir-ebpf-common`, when installed/Docker available; mandatory in CI `formal-kani`)
8. `cargo run --release --locked -p haldir-cli -- sim --seeds 200 --ticks 1000`
9. `cargo run --release --locked -p haldir-cli -- eval` (Honeyval adversarial benchmark)

## 2. Required Runtime Signals

| Signal | Endpoint / Path / CLI | Expected Contract |
| --- | --- | --- |
| **Flat SIEM NDJSON Logs** | `stderr` (`log_format = "json"`) & `observability.audit_jsonl_path` (`RotatingAuditWriter`, `0600`) | Flat top-level JSON (`flatten_event(true)`, no nested `fields`, no `span`/`spans`, single `"target"` key, zero Rust `Debug` enum dumps); rotation never splits a JSON line. |
| **Liveness & Readiness** | `GET /healthz`, `GET /readyz` on `admin_listen_addr` (`:9090`) | Fast local health checks for systemd/Kubernetes probes; protected by `admin_security_guard`. |
| **Prometheus Metrics** | `GET /metrics` on `admin_listen_addr` (`:9090`) | Exposes `haldir_runtime_up`, `haldir_landlock_enforced`, `haldir_rehydrated_enforcements_total`, `haldir_config_reloads_total`, `haldir_config_reload_failed_total`, `haldir_exploit_traps_total{kind}`, `haldir_internal_api_decoys_total{route}`, `haldir_ssh_lateral_movement_total{signal}`, `haldir_tetragon_*`, `haldir_persist_dropped_total`, and outbox delivery/dead-letter counters. |
| **Live SOC Dashboard** | `haldir top` (`--once`, `--demo`) | Interactive 4-tab `ratatui` TUI (live `/_haldir/admin/bans` with SQLite WAL + Prometheus fallback, newest-first event stream, kill-chain inspector, live unban/requeue). |
| **Forensic Reports** | `haldir report --format markdown\|json` | Reconstructs chronological per-attacker timelines, coordinated multi-layer campaigns (`haldir-core::correlator`), and SOC/CISO ROI metrics directly from SQLite WAL. |

## 3. Golden Journeys

### Journey 1 — Inline Fail-Open & Deception (`mode = "inline"`)
- Benign client traffic passes through `inline_proxy_permits` to `http.upstream_url` with zero allocations on the clean exploit/canary scan path.
- If upstream times out, an internal bulkhead saturates, or JSON canary buffering exceeds `256 KiB` / `5s`, non-blocked actors fail open cleanly — never blackholed.
- When an attacker trips a polymorphic canary, SIMD exploit trap, or opt-in `[waf]` lexer, `BanTable` updates atomically (`ArcSwap`), the event persists asynchronously via bounded `persist_permits`, and the attacker is trapped inside the Zero-LLM Cognitive Tarpit (or dropped with `Connection: close`).

### Journey 2 — ForwardAuth Listener Separation (`mode = "forward_auth"`)
- Reverse proxies (Caddy, Nginx, Traefik, Envoy, HAProxy, K8s Ingress) send subrequests strictly to data-plane `http.check_listen_addr` (`127.0.0.1:9091` `/_haldir/check*`).
- Control-plane `http.admin_listen_addr` (`127.0.0.1:9090`) stays completely isolated from proxy subrequest traffic and enforces `admin_security_guard` (`421`/`403`/`415`/v2 HMAC).
- Proxy templates forward `X-Haldir-Client-IP` / `X-Original-URI`, strip untrusted `Connection`/`X-JA4`/`X-Haldir-*`, and route denied/tarpitted actors to Haldir's `:8080` deception maze.

### Journey 3 — Zero-Downtime `SIGHUP` Hot-Reload
- Sending `SIGHUP` (`systemctl reload haldir`) invokes `HaldirRuntime::reload_from_path`: reads TOML, validates config, loads rotated secrets, reloads SQLite canaries, atomically swaps `ArcSwap<HttpConfigSnapshot>` via serialized `HttpReloadHandle::apply`, and reconciles `allowlist_cidrs` across `BanTable` and enforcers (`Enforcer::replace_allowlist`).
- Invalid TOML, missing secrets, or validation failures **fail closed** (incrementing `haldir_config_reload_failed_total`) while active listeners continue serving the previous valid snapshot without dropping connections.

### Journey 4 — Graceful Shutdown, Outbox Drain & WAL Checkpoint
- On `SIGINT`/`SIGTERM`, `HaldirRuntime::shutdown` sets `haldir_runtime_up = 0.0`, broadcasts shutdown via `watch::Sender<bool>`, and awaits all listener/worker tasks up to `SHUTDOWN_DEADLINE` (`5s`, aborting stragglers cleanly if exceeded).
- Executes a bounded final `OutboxWorker::run_once` drain (`5s` deadline) to flush pending enforcement commands, then calls `SqliteStore::close_async()` to run a passive WAL checkpoint and join the dedicated writer thread off the Tokio pool.

### Journey 5 — Crash-Safe Restart & Ban Rehydration
- On startup, `HaldirRuntime::start` opens SQLite WAL (`busy_timeout_ms`, `PRAGMA temp_store = MEMORY`, `0600`), loads all registered canaries, queries `list_active_delivered_enforcements_async(now_ms)`, and calls `BanTable::apply_batch` (`O(N)` single `ArcSwap` publish) before binding listeners.
- Any partial bind failure, invalid config, or missing required secret fails closed before accepting traffic.

## 4. Reliability & Clean-Restart Rules

- **Dedicated SQLite Writer Thread**: All SQLite ops serialize on `haldir-sqlite-writer` via a bounded `mpsc::sync_channel` (`DEFAULT_STORE_QUEUE_CAPACITY = 4096`) — preventing `SQLITE_BUSY` storms and avoiding blocking Tokio workers.
- **Poison-Pill Outbox Isolation**: Permanently failing outbox rows transition individually to dead-letter status (inspectable via `haldir bans dead-letters` and replayable via `haldir bans requeue-dead-letters`) without blocking subsequent enforcement deliveries.
- **Unban Tombstones**: `BanTable` tracks per-IP unban tombstones so detached persistence/outbox retries cannot resurrect an operator-revoked ban.
- **No Unbounded Background Work**: Every spawned persistence task, tarpit stream, SSH channel, and MCP SSE session acquires a bounded permit (`Semaphore`) and drops it via RAII on completion or client disconnect.
