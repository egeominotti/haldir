# Reliability, Verification Paths & Golden Journeys — Haldir

Operational runbook defining Haldir's standard verification gates, required runtime observability signals, and end-to-end reliability journeys.

## 1. Standard Verification Paths

| Gate | Command | When to Run |
| --- | --- | --- |
| **Session Bootstrap** | `./scripts/init.sh` (or `./scripts/init.sh --full`) | Start of every session before editing code (`< 3s` default check-only) |
| **Fast Agent Invariants** | `./scripts/check-agent-invariants.sh` | After every code or harness edit (checks all 8 mechanical invariants) |
| **Formal TLA+ & Trace Refinement** | `./scripts/verify-tla.sh` | Any state-machine, allowlist/XDP, router-budget, or outbox change |
| **Loom Concurrency Model Check** | `cargo test -p haldir-enforce --test loom_concurrency` | Any lock-order (`actors -> write_mu`), tombstone, or per-IP limiter change (`< 2s`, 100% schedule coverage) |
| **Mutation Testing (`cargo-mutants`)** | `./scripts/run-mutants.sh` (`--in-diff`, `--file`, `--security-core`) | Every PR (diff-scoped in CI `mutation-testing` job) or security-core logic change (configured in `.config/mutants.toml`) |
| **Shadow-Mode Soak Promotion** | `./scripts/shadow-soak-report.sh --log <audit.jsonl> [--json]` | After a 24h shadow-mode / `waf.mode = "detect"` soak before promoting to `mode = "tarpit"` |
| **Installer Zero-Mock E2E** | `./scripts/test-install.sh` | Any change touching `scripts/install.sh` or proxy templates |
| **Full Completion Gate** | `./scripts/verify-all.sh` | Mandatory before claiming task completion, tagging, or flipping `passes: true` |
| **Proxmox KVM Profiling** | `bash scripts/profile-proxmox.sh --label before --keep-vm` | Mandatory BEFORE and AFTER any performance optimization (always `--purge` afterward) |

### What `./scripts/verify-all.sh` Executes (9 Stages)

1. `./scripts/check-agent-invariants.sh` (all 8 mechanical invariants)
2. Shell syntax checks (`sh -n scripts/install.sh` and `bash -n` on bash scripts)
3. `./scripts/test-install.sh` (loopback installer tests)
4. `cargo clippy --workspace --all-targets -- -D warnings`
5. `cargo test --workspace` (unit, `proptest`, DST, Zero-Mock E2E, concurrency stress)
6. `./scripts/verify-tla.sh` (`HaldirSafety`, `HaldirRouter`, `HaldirOffense`, `HaldirSafetyTrace`)
7. Kani formal proofs (`cargo kani -p haldir-core && cargo kani -p haldir-ebpf-common`, when installed/Docker available; mandatory in CI `formal-kani`)
8. `cargo run --release --locked -p haldir-cli -- sim --seeds 200 --ticks 1000`
9. `cargo run --release --locked -p haldir-cli -- eval` (Honeyval adversarial benchmark)

### Additional Bug-Elimination & Rollout Gates

- **Deterministic Concurrency Model Checking (`loom`):** `crates/haldir-enforce/tests/loom_concurrency.rs` exhaustively explores 100% of thread interleavings for (1) strict acyclic `actors -> BanTable::write_mu` lock ordering alongside lock-free atomic snapshot reads, (2) monotonic unban tombstones blocking stale outbox replays while permitting fresh post-unban commands, and (3) RAII `PerIpConnLimiter` cap enforcement and map cleanup. Runs in CI (`agent-invariants-and-rust`) and locally via `cargo test -p haldir-enforce --test loom_concurrency`.
- **Mutation Testing (`cargo-mutants`):** `.config/mutants.toml` scopes mutation testing to Haldir's security-critical Sans-IO core (`waf/`, `canonical.rs`, `canary/stealth.rs`, `correlator.rs`, `tarpit/sanitizer.rs`, `classifier/`) while excluding `kani_proofs.rs`, `tests/`, and `benches/`. Run `./scripts/run-mutants.sh` locally (auto-selecting fast `--in-diff` against `origin/main` when a diff exists, or `--file <path>` / `--security-core`); CI runs diff-scoped mutation testing automatically on every pull request and full `--security-core` on manual `workflow_dispatch`.
- **Deterministic Attack & Edge-Case Corpus (`crates/haldir-core/tests/corpus/`):** Curated adversarial and benign regression payloads stored under `tests/corpus/` (`crates/haldir-core/tests/corpus/`) complement Haldir's 13-target `fuzz/` suite so regressions are caught deterministically on every `cargo test` run without overnight fuzzing.
- **Shadow-Mode Soak Promotion (`scripts/shadow-soak-report.sh`):** Parses flat SIEM NDJSON logs (`--log <path>` or stdin) using stdlib `python3` and prints a Markdown or `--json` promotion report summarizing `ERROR` events, `waf_detection` breakdowns (`waf_kind`, `waf_fingerprint`, top paths), `internal_api_decoy` / `decoy_service_interaction` / `ssh_lateral_movement` counts, `sandbox_status` (`enforced` vs `unsupported_kernel`), and an automatic `GO` / `REVIEW` verdict with candidate `exclude_paths`.

## 2. Required Runtime Signals

| Signal | Endpoint / Path / CLI | Expected Contract |
| --- | --- | --- |
| **Flat SIEM NDJSON Logs** | `stderr` (`log_format = "json"`) & `observability.audit_jsonl_path` (`RotatingAuditWriter`, `0600`) | Flat top-level JSON (`flatten_event(true)`, no nested `fields`, no `span`/`spans`, single `"target"` key, zero Rust `Debug` enum dumps); rotation never splits a JSON line. HTTP `security_audit` and `waf_detection` events carry `method` and a sanitized `path` (`haldir_core::audit_safe_path`: no query, `<= 256` bytes, token-like segments redacted). Repeated observe-only detections are coalesced (`crates/haldir-http/src/waf_log.rs`): the number of detections is the sum of `waf_count`, not the number of lines. |
| **Liveness & Readiness** | `GET /healthz`, `GET /readyz` on `admin_listen_addr` (`:9090`) | Fast local health checks for systemd/Kubernetes probes; protected by `admin_security_guard`. |
| **Prometheus Metrics** | `GET /metrics` on `admin_listen_addr` (`:9090`) | Exposes `haldir_runtime_up`, `haldir_landlock_enforced`, `haldir_rehydrated_enforcements_total`, `haldir_config_reloads_total`, `haldir_config_reload_failed_total`, `haldir_check_decisions_total{decision}` (one per request in `forward_auth` and `inline` mode), `haldir_exploit_traps_total{kind}`, `haldir_internal_api_decoys_total{route}`, `haldir_ssh_lateral_movement_total{signal}`, `haldir_tetragon_*` (`haldir_tetragon_trips_total` counts every event; `haldir_tetragon_trips_coalesced_total` those stored only as part of a summary), `haldir_peer_sync_received_total{status}`, `haldir_persist_dropped_total`, and outbox delivery/dead-letter counters (incl. `enforcer="peer_sync"`). |
| **Live SOC Dashboard** | `haldir top` (`--once`, `--demo`) | Interactive 4-tab `ratatui` TUI (live `/_haldir/admin/bans` with SQLite WAL + Prometheus fallback, newest-first event stream, kill-chain inspector, live unban/requeue). An unban the daemon refuses or does not confirm leaves the saved ban alone and is shown as an error (a daemon that was only slow may still apply it); a daemon that does not answer never blocks the keyboard. `--once` exits non-zero when the daemon does not answer. |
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
- When Haldir is unreachable or does not answer within `250ms`, the Caddy, Nginx, HAProxy, Envoy and K8s Ingress templates send the request once to the app without a verdict; a `block`/`tarpit` answer is never bypassed. The Apache (inline) template does so only when the connection is refused. Traefik `forwardAuth` cannot fail open (`500`), which its template states together with a health-checked alternative.

### Journey 3 — Zero-Downtime `SIGHUP` Hot-Reload
- Sending `SIGHUP` (`systemctl reload haldir`) invokes `HaldirRuntime::reload_from_path`: reads TOML, validates config, loads rotated secrets, reloads SQLite canaries, atomically swaps `ArcSwap<HttpConfigSnapshot>` via serialized `HttpReloadHandle::apply`, and reconciles `allowlist_cidrs` across `BanTable` and enforcers (`Enforcer::replace_allowlist`).
- Invalid TOML, missing secrets, or validation failures **fail closed** (incrementing `haldir_config_reload_failed_total`) while active listeners continue serving the previous valid snapshot without dropping connections.

### Journey 4 — Graceful Shutdown, Outbox Drain & WAL Checkpoint
- On `SIGINT`/`SIGTERM`, `HaldirRuntime::shutdown` sets `haldir_runtime_up = 0.0`, broadcasts shutdown via `watch::Sender<bool>`, and awaits all listener/worker tasks up to `SHUTDOWN_DEADLINE` (`5s`, aborting stragglers cleanly if exceeded).
- Executes a bounded final `OutboxWorker::run_once` drain (`5s` deadline) to flush pending enforcement commands, then calls `SqliteStore::close_async()` to run a passive WAL checkpoint and join the dedicated writer thread off the Tokio pool.

### Journey 5 — Crash-Safe Restart & Ban Rehydration
- On startup, `HaldirRuntime::start` opens SQLite WAL (`busy_timeout_ms`, `PRAGMA temp_store = MEMORY`, `0600`), loads all registered canaries, queries `list_active_enforcements_async(now_ms, 100_000)` (rehydrating both `pending` and `delivered` bans, including peer-synced bans), restores SQLite V3 `runtime_counters`, and calls `BanTable::apply_batch` (`O(N)` single `ArcSwap` publish) before binding listeners.
- Any partial bind failure, invalid config, or missing required secret fails closed before accepting traffic.

## 4. Reliability & Clean-Restart Rules

- **Dedicated SQLite Writer Thread**: All SQLite ops serialize on `haldir-sqlite-writer` via a bounded `mpsc::sync_channel` (`DEFAULT_STORE_QUEUE_CAPACITY = 4096`) — preventing `SQLITE_BUSY` storms and avoiding blocking Tokio workers. Canary trips queued together share one transaction (up to 256, one savepoint each), so a burst of bans is saved without weakening the all-or-nothing guarantee of each trip; at most half of the queue (2,048) can be used by request-path writes, beyond which they are dropped and counted in `haldir_persist_dropped_total`.
- **Bounded Kernel-Trip Storage**: The first trip of a process (per rule, hook, workload, binary, uid and peer) is stored and enforced at once, as is each new pid or target, up to 16 of either per window. Repeats are counted in memory, without waiting for the event being stored, and written as one trip row and one audit row (`repeated=<n>`) after 1 minute, then 2, 4, ... up to every 60 minutes, when the flood has been quiet for 5 minutes, and at shutdown. A crash loses the count since the last summary, not the first record. A repeat goes through the whole pipeline again once its ban expired or was lifted, or the policy was reloaded.
- **Tetragon Log Position**: How far `tetragon.json_log_path` was read is kept in `haldir-tetragon-log.position` next to the database (under 512 bytes, saved at most once per second and at shutdown). After a restart, events written in between are processed, also from files rotated or truncated meanwhile (up to 16, not compressed ones), unless they are more than 24 hours old; nothing already read is acted upon again. After a crash, up to about a second of events may be read twice. If the position file is missing or damaged, as on the first start, only events of the last 10 minutes are taken from the existing log. If the log it refers to is gone, a warning says so, and reading goes on from one minute before the last known moment. Events left out as too old are reported once and counted in `haldir_tetragon_events_skipped_total`.
- **Retention Never Ends a Ban**: `storage.retention_days` removes the row of a delivered or dead-lettered ban only once the ban is over. A ban without end stays until it is lifted.
- **Bounded History**: Besides `storage.retention_days`, `storage.max_event_rows` (default `0` = no cap, so an upgrade never deletes history you asked to keep) limits `audit_events` and `canary_trips` to their newest rows, checked every `storage.prune_interval_secs`. Bans, undelivered outbox rows and the trips they refer to are never removed by this cap. SQLite reuses the freed pages; the file itself shrinks only after a manual `VACUUM`.
- **Poison-Pill Outbox Isolation**: Permanently failing outbox rows transition individually to dead-letter status (inspectable via `haldir bans dead-letters` and replayable via `haldir bans requeue-dead-letters`) without blocking subsequent enforcement deliveries.
- **Unban Tombstones**: `BanTable` tracks per-IP unban tombstones so detached persistence/outbox retries cannot resurrect an operator-revoked ban.
- **No Unbounded Background Work**: Every spawned persistence task, tarpit stream, SSH channel, and MCP SSE session acquires a bounded permit (`Semaphore`) and drops it via RAII on completion or client disconnect.
