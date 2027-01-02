# Haldir Session Progress & Handoff Log

Repository-local continuity log for autonomous agents and human operators. Update this file at the end of every bounded work slice before handing off.

## Blue-Team Supremacy Waves 1–3 (MITRE/OCSF, Defender MCP, STIX 2.1 + SigmaHQ, Threat-Intel EDL Sync, PQ Forensic Bundle & `[waf.ai_guard]`)

Implemented all 3 waves from the live 248/277-repo & 3,779-SigmaHQ-rule defensive delta audit under strict Clean Architecture (`unsafe_code = "forbid"`, zero mocks, zero `ring`, all `775` Rust files `<= 300` lines, `24` Kani CBMC harnesses synced, `22/22` fuzz targets compiling & registered in `.github/workflows/ci.yml`):

- **Wave 1A (`crates/haldir-core/src/mitre.rs`, `crates/haldir-enforce/src/sinks/alerts_format.rs`, `crates/haldir-cli/src/report/{mitre,render}.rs`):** Pure Sans-IO MITRE ATT&CK / ATLAS / D3FEND classifier, rich OCSF 1.1.0 Detection Finding (`attacks[]`, `observables[]`, `finding_info.analytic`, `unmapped.d3fend`), and `haldir report` MITRE coverage table.
- **Wave 1B (`crates/haldir-core/src/mcp_defender*.rs`, `crates/haldir-cli/src/mcp_cmd/`):** Native Blue-Team MCP stdio server (`haldir mcp`, 9 read tools + 2 resources default; policy-gated `--allow-actions --max-ban-ttl-secs` adds allowlist/non-routable-guarded `haldir_ban_cidr`, live daemon `haldir_unban` via `ops_cidr::unban_target_cmd`, and `haldir_canary_generate`) + `fuzz_mcp_defender`.
- **Wave 1C (`crates/haldir-core/src/stix.rs`, `crates/haldir-http/src/stix_feed.rs`, `crates/haldir-cli/src/report/stix.rs`, `deploy/sigma/*.yml`):** Authenticated allowlist-filtered STIX 2.1 bundle endpoint (`GET/HEAD /_haldir/admin/stix-bundle.json`, `ETag`/`304`, async audit read), `haldir report --format stix2` (incl. `--fleet`), and 7 official SigmaHQ detection rules.
- **Wave 2A (`crates/haldir-core/src/exploit_traps/oast.rs`, `crates/haldir-core/src/waf/header_values.rs`, `crates/haldir-cli/src/tetragon_policy.rs`, `deploy/tetragon/haldir-anti-rce-privesc.yaml`):** Teddy-SIMD-accelerated OAST callback probe trap (strict DNS label boundaries, including bare `oast.pro`), F5 BIG-IP `/mgmt/tm/util/bash`, `SuspiciousUserAgent`, and Tetragon `sys_openat` write-only (`Mask: "67"`) Linux persistence guard (`/etc/ld.so.preload`, `/etc/sudoers*`, cron, systemd, `/root/.ssh/authorized_keys`).
- **Wave 2B (`crates/haldir-core/src/threat_intel.rs`, `crates/haldir-enforce/src/{threat_intel_sync.rs,ban_table/}`, `crates/haldir-cli/src/runtime_background.rs`):** Inbound Threat-Intel EDL feed sync (`[[enforce.threat_intel_feeds]]`) writing into an isolated lock-free `GlobalSnapshot.feed_rules` snapshot (`BanTable::replace_feed_rules` + atomic allowlist re-filtering, never tombstoning local Haldir bans), 24th Kani proof (`prove_threat_intel_never_admits_allowlisted_or_loopback`), and `fuzz_threat_intel_feed`.
- **Wave 2C (`crates/haldir-core/src/ledger.rs`, `crates/haldir-cli/src/report/bundle.rs`):** Tamper-evident BLAKE3 hash-chained audit ledger + NIST FIPS 204 `ML-DSA-65` signed offline-verifiable forensic bundle (`haldir report --bundle <DIR>` + `haldir verify-bundle <DIR> [--pubkey <PATH>]`, symlink-safe, rejects extra files/keys).
- **Wave 3A (`crates/haldir-core/src/waf/ai_guard.rs`, `crates/haldir-http/src/zero_rule_waf.rs`, `crates/haldir-edge-core/src/config.rs`, `packages/haldir-edge`):** Opt-in zero-LLM AI/LLM Prompt Injection, Unicode Tag/BiDi Smuggling, and MCP Tool-Poisoning Guard (`[waf.ai_guard]`) across native Linux + `@haldir/edge` WASM (`815,402 B`) + `fuzz_ai_guard`. Live Proxmox E2E caught that Python `json.dumps()` escapes supplementary Unicode Tags as JSON UTF-16 surrogate pairs (`\udb40\udcXX`); added bounded O(N) `decode_json_unicode_escapes` in `ai_guard.rs` while still sparing JSON-escaped UK flag emoji (`\ud83c\udff4...`).
- **Verification:** Whole-branch independent `pro` security review completed with all 9 Critical/Important findings fixed + regression-tested; local workspace tests + `haldir-cli` + `loom_concurrency` + TLA+ `everystate` + DST 200×1000 (`0` violations) + Honeyval `eval` (`benign_fp_rate=0.0000`) + `@haldir/edge` `14/14` Bun tests + `22/22` fuzz bins + `8/8` invariants PASS; Proxmox KVM Debian 13 Linux `6.12.118` (`VM 907`, purged via `qm destroy 907 --purge`): `D01..D19` **`32/32` PASS**, live Waves 1–3 under Landlock `ABI::V5` **`7/7` PASS**, Linux `haldir-decoy` **`100/100` PASS** (`services_hold_real` `17/17`), and Linux `haldir-http` HTTP/3 + STIX + AI Guard **`28/28` PASS**.

## `v0.3.30` — Edge WASM (`@haldir/edge`), Browser Micro-Sensor (`@haldir/beacon`), Multi-Host ACME Reverse Proxy, `haldir watch` & Bun Migration

Shipped all four additive slices in strict inward Clean Architecture (`unsafe_code = "forbid"`, zero mocks, zero `ring`, all `758` Rust files `<= 300` lines, 23/23 Kani harnesses synced, all TLA+ specs passing under `everystate`, 19/19 `fuzz/` targets compiling, 14/14 Bun Zero-Mock E2E tests passing):

- **Slice 1 (`@haldir/edge`):** `crates/haldir-edge-core` + `crates/haldir-wasm` + `packages/haldir-edge` (`bun.lock`, Bun build/test).
- **Slice 2 (`@haldir/beacon`):** `crates/haldir-core/src/{beacon.rs,beacon_js.rs,policy/beacon.rs}` + `FLAG_BEACON_*` bits `8..=15` in `haldir-sentinel-proto` + `packages/haldir-beacon` (`3.48 KB` raw / `1.56 KB` gzip, zero cookies/PII) + native `haldir-http` & `@haldir/edge` WASM ingest + `haldir emit-bait --format beacon`.
- **Slice 3 (Multi-Host SNI Reverse Proxy + ACME v2 TLS):** `crates/haldir-core/src/policy/proxy.rs` + `crates/haldir-http/src/{proxy_pool.rs,tls_sni.rs,acme_csr.rs,acme_store.rs,acme.rs,compress.rs,proxy_runtime.rs}` + Landlock `ABI::V5` `acme.storage_dir` RW allowance; verified end-to-end with live RFC 8555 ACME v2 HTTP-01 + pure-Rust DER CSR + TLS 1.3 SNI handshake (`reverse_proxy_multi_host_acme_real`).
- **Slice 4 (`haldir watch`):** `crates/haldir-core/src/watch_log.rs` + `crates/haldir-cli/src/{watch_tail.rs,watch_detect.rs,watch_cmd.rs}` zero-proxy-edit Caddy JSON & Nginx/Apache Combined rotation-safe log tailer (`watch_cmd_real`).
- **Fuzz & CI:** Added `fuzz_beacon` and `fuzz_watch_log` (19 total fuzz targets, updated `.github/workflows/ci.yml` manifest assertion and `scripts/build-wasm.sh` syntax check).
- **Proxmox KVM Linux `6.12.118` E2E (`VM 906`, purged via `qm destroy 906 --purge`):** Full 7-phase live run with Rust `1.98.1`, Bun `1.5.0`, and `wasm-bindgen 0.2.100`: `8/8` invariants, `haldir_wasm_bg.wasm` `809,149 B`, `haldir-beacon.min.js` `3.48 KB`, all Linux Rust Zero-Mock tests (incl. `127.0.0.2` HTTP/3 QUIC `8/8` & decoys `17/17`) + `14/14` Bun tests, live `haldir run` under Landlock `ABI::V5` (`NoNewPrivs=1`, `haldir_landlock_enforced=1`) with automatic RFC 8555 ACME v2 HTTP-01 (`0600` key) -> live TLS 1.3 SNI multi-host round-robin + gzip + passive failover + live HTTPS `@haldir/beacon` + WP decoys + EDL feed, live `@haldir/edge` WASM on Bun synced to daemon EDL (`67,022 req/s`, `p50=0.009ms`, `p99=0.081ms`), closed-loop `extract-kv` (`parse_errors=0`, `2,020` rows with `FLAG_BEACON_DOM_CANARY` bit 14) -> ML-DSA-65 `.hmdl` (`benign_fpr=0.0000%`), live `haldir watch` (Caddy JSON + Nginx Combined, `3` durable SQLite WAL bans, allowlist & `/xmlrpc.php` preserved), `haldir sim` 100×500 (`0` violations), and `haldir eval` (`benign_fp_rate=0.0000`).

## Haldir Edge (`@haldir/edge`) — Pure-Safe WASM Core & Web Standard TS Runtime (Slice 1)

Added serverless/edge support in the same repository under strict inward Clean Architecture without modifying any existing server crate:

- **`crates/haldir-edge-core` (workspace member, `unsafe_code = "forbid"`):** Pure Safe Rust orchestration over `haldir-core` (`EdgeEngine`: fail-closed JSON config validation, canonical IPv4-mapped IPv6 allowlist, null-byte `400` guard, missing-IP stateless evaluation without shared `"0.0.0.0"` buckets, stateless canary scanning + polymorphic `Link`/`X-Request-Id` stealth bait, WordPress user-enumeration decoys including `/users/{id}`, `/users/me`, `/?rest_route=...`, and crawler-safe `/wp-sitemap-users-*.xml` `404`, exploit traps, zero-rule WAF + bounded guards respecting `LoginPathClass::ObserveOnly`, per-node `SinkWords` adaptive tarpit sink parser across query + JSON/form POST bodies, Response DLP, and lossless v1 `behavior.kv` line encoding).
- **`crates/haldir-wasm` + `scripts/build-wasm.sh` (excluded leaf crate, ~55 lines):** Minimal `wasm-bindgen` bridge with zero business logic and zero hand-written `unsafe`, compiling `haldir-core` + `haldir-edge-core` to a `772 KiB` (`790,689` B on Linux x64) `wasm32-unknown-unknown` `--target web` artifact (`opt-level = "z"`, `lto = true`, `strip = true`).
- **`packages/haldir-edge` (`@haldir/edge`, zero npm runtime dependencies):** Strict TypeScript Web Standard `Request`/`Response` handler (`createHaldirEdge`), fail-closed rejection of spoofable `X-Forwarded-For`/`Forwarded` headers, pluggable `BanStore` (`MemoryBanStore`, `EdlSyncBanStore` with RFC 5952 IPv6 + hex/dotted mapped IPv4 canonicalization, `ETag`/`304`, stale-ETag clearing, failure backoff & last-good-snapshot resilience, `CloudflareKvBanStore`, `CloudflareDoBanStore`), single-pass `inspectAndRender` adapters (`withCloudflareWorker`, `withNextMiddleware`, `withFetchHandler`, `withNodeMiddleware`), and fail-open streaming Response DLP (`image/svg+xml` inspected, SSE skipped, non-deadlocking WHATWG tee cancel + upstream stream cancel on `502`). Verified with **12/12 Zero-Mock E2E tests** on Node 20/26 and Bun 1.5, **10/10 Rust `haldir-edge-core` tests**, and a full **Proxmox KVM Linux `6.12.118` (`VM 906`, purged)** live E2E run (`9,185 req/s`, `p50=0.097ms`, `p99=0.327ms`; live Landlock `ABI::V5` `haldir` daemon + EDL feed sync + `haldir-sentinel-train extract-kv` `parse_errors=0` + ML-DSA-65 `.hmdl` training/verification + `mode = "inline"` DLP/soak + `haldir sim` 100×500 DST + Honeyval `benign_fp_rate=0.0000` + Linux-only `127.0.0.2` HTTP/3 & decoy tests).

## Anti-AI WordPress Decoy Fidelity & Kani Harness Sync (`v0.3.29`)

Closed 3 real WordPress decoy tells surfaced by a live 45-technique DeepSeek V4.1 Flash red-team test on `modernist-shop.com` (0 bypasses against the Haldir gate) and synced explicit `#[cfg(kani)]` `HttpConfig` initializers for all 23 CBMC proofs:

- **`standalone.rs::handle_root`:** Calls `maybe_handle_wp_users_decoy` before `Page::Front`, eliminating the `/?rest_route=/wp/v2/users` HTML leak on clean IPs.
- **WordPress REST subpath fidelity (`crates/haldir-core/src/decoys/wordpress.rs`, `crates/haldir-http/src/internal_api_bait.rs`):** `/users` returns the 2-user array (`X-WP-Total: 2`), `/users/{id}` returns a single JSON object (no `X-WP-Total`) or `404 rest_user_invalid_id`, `/users/me` returns `401 rest_not_logged_in`, and unknown subpaths return `404 rest_no_route` — verified by Zero-Mock `crates/haldir-http/tests/wp_users_decoy_fidelity_real.rs`.
- **Crawler-safe users sitemap protection:** With `http.wp_users_decoy = true`, unauthenticated `/wp-sitemap-users-*.xml` / `?sitemap=users` return `404 Not Found` (`X-Robots-Tag: noindex`, zero canary links, zero bans) without touching `/wp-sitemap.xml`, post/product sitemaps, or logged-in WordPress admins.
- **Kani CBMC:** Added `blocklist_feed_token_env` and `blocklist_feed_allowed_cidrs` to `crates/haldir-core/src/{classifier,sentinel}/kani_proofs.rs`.

## High-Traffic Scale Pack, Universal EDL Blocklist Feed & Anti-AI Decoy Fidelity (`v0.3.28`)

Implemented and verified back-to-back BEFORE (`v0.3.27`) vs AFTER (`v0.3.28`) on ephemeral 16-vCPU Proxmox KVM Linux `6.12.124` (`VM 906` destroyed `--purge`):

- **16-Shard Lock-Free CoW `BanTable` (`crates/haldir-enforce/src/ban_table/`):** Sharded `ip_rules`, `session_rules`, and `unbanned_ips` across 16 `#[repr(align(64))]` `ArcSwap` shards with zero nested locks and zero-delay synchronous writes (`36,619 -> 290,445 bans/s`, **`7.93×`** under 16-thread ban-storm with `16k` preloaded bans).
- **16-Shard WAF Guards + Configurable `waf.rate_guard_max_tracked_ips` (`crates/haldir-core/src/waf/`, `crates/haldir-http/src/{waf_guards.rs,rate_guard.rs}`):** Sharded `waf_script_probe_guard`, `waf_not_found_probe_guard`, and `waf_login_guard` across 16 cache-line-aligned shards (`ScriptProbeGuard` `22,778 -> 226,066 req/s` **`9.92×`**; `LoginAttemptGuard` `16,335 -> 258,921 req/s` **`15.85×`**) and made `waf.rate_guard_max_tracked_ips` configurable (`1024..=131072`, default `8192`, live `SIGHUP` resizable, strengthened Kani proofs).
- **Universal Authenticated EDL / URL-Table Blocklist Feed (`crates/haldir-core/src/edl.rs`, `crates/haldir-http/src/blocklist_feed.rs`, `crates/haldir-cli/src/{secrets,runtime,reload,sandbox}.rs`):** Added `GET`/`HEAD /_haldir/admin/blocklist.txt` (`?family=all|v4|v6`, `?verdict=drop|all`, `?format=plain|cidr|nginx|haproxy`, `ETag`/`304`, least-privilege `http.blocklist_feed_token_env` Bearer/Basic + `{VAR}_FILE` Landlock + `SIGHUP`, `http.blocklist_feed_allowed_cidrs`, **23rd Kani proof**). Live Linux 6.12 E2E PASSED under Landlock `ABI::V5`.
- **Anti-AI Red-Team Decoy Fidelity (`crates/haldir-core/src/decoys/{vcs.rs,env.rs,credentials.rs}`):** Fixed 3 real tells found during live DeepSeek V4.1 Flash testing on `modernist-shop.com` — format-faithful `.git/*` sub-files (`DIRC` v2 `/.git/index`, tip-consistent `refs/*`, `packed-refs`, `objects/info/packs`), per-path distinct `.env*` variants (passing `suspect_real` zero-boilerplate cross-node check), and `$2y$10$` bcrypt `.htpasswd`.

## Compressed Action|Reaction Behavioral KV Logging & Closed-Loop Embedding Extractor (`v0.3.26`–`v0.3.27`)

Added opt-in, zero-PII, proxy-agnostic Action|Reaction behavioral KV logging and a closed-loop trainer/embedding extractor so production traffic behind Nginx, Caddy, HAProxy, Traefik, or inline Haldir can feed both `haldir-sentinel-train` and external embedding/sequence models directly:

- **Pure Sans-IO KV schema, codec & trajectory tracker (`crates/haldir-sentinel-proto/src/{behavior_kv,behavior_kv_codec,behavior_kv_parse}.rs`):** Single-line sanitized `k=v` v1 encoding with keyed BLAKE3 session pseudonym (`sid`), IP/`/64` hash (`ip`), per-session turn counter (`seq`), inter-arrival delta (`dt`), previous Haldir reaction (`prx`), external input features (`sf`, `m`, `ph`, `uh`, optional `ja4`, Goal-Sink `sub`, exact 24 Q8.8 `fv`, `fl`), and Haldir's reaction (`rx`, `why`, `bait`, `sink`, `sh`, `code`, `sc`, `sa`), plus lossless `to_sentinel_event_frame()` reconstruction and panic-free parser (`proptest` + 17th fuzz target `fuzz/fuzz_targets/fuzz_behavior_kv.rs`).
- **Non-blocking crash-safe rotating `.kv.gz` writer (`crates/haldir-http/src/{behavior_log,behavior_writer,behavior_open,behavior_hook}.rs`):** Opt-in via `[observability] behavior_kv_path` (default unset). Dedicated OS thread (`haldir-bkv`) fed by a bounded `sync_channel` (`+0 ms` hot path, drop-on-saturation counter), symlink-safe `0600` file open (`O_NOFOLLOW | O_CLOEXEC`), crash-safe multi-member `flate2` gzip (`Compression::default()`, `10s` periodic flush + clean shutdown drain), exact 1:1 `waf_detect` deduplication (no duplicate `allow` row), size rotation, and `SIGHUP` live-reloadable session-consistent allow sampling (`behavior_kv_allow_sample_bps`, attacks always 100%). Wired across `auth_check`, `inline_proxy`, `zero_rule_waf`, `waf_bridge`, `internal_api_bait`, `tarpit_sink`, `sentinel_apply`, and Linux Landlock `sandbox.rs`.
- **Closed-loop `haldir-sentinel-train extract-kv`, `haldir bans hard-benign`, & `scripts/pull-behavior-kv.sh` (`crates/haldir-sentinel-train/src/{kv_extract,kv_export,kv_overrides}.rs`, `crates/haldir-cli/src/ops_hard_benign.rs`):** Streams `.kv`/`.kv.gz`/`-` oldest-first, retroactively labels full session trajectories into `--out-benign` / `--out-attacks`, promotes operator unbans (`haldir bans hard-benign` zero-PII `ip=<12-hex>` hashes -> `--hard-benign-file`) into `benign.hds` (`session_label = "hard_benign"`), exports `--out-embeddings <path.jsonl|.jsonl.gz>` (`action | reaction | next_actor_reaction` + `step_embedding_32` + `window_embedding_16`), and pulls balanced per-node fleet datasets via `scripts/pull-behavior-kv.sh`.

## Docs Fact-Check Against Code + Rollout, Troubleshooting & Configuration Pages (2027-01-01, docs-only)

Checked every config key, default, flag, path, metric and snippet on the 10 docs pages against the Rust source (no cargo run: source reading only), and added three pages.

- **New pages:**
  - `docs/rollout` (shadow mode to blocking)
  - `docs/troubleshooting` (problem, cause and fix, built from `haldir doctor` checks and real log strings)
  - `docs/configuration` (all 181 `haldir.toml` keys, with defaults and ranges from serde/`Default`/validation, and reload vs restart from `compute_reload_diff` + `collect_restart_required`)
- **Sidebar:** regrouped as Get started / Protect / Integrate / Operate (`astro.config.mjs`, `DOC_ORDER` in `src/lib/site.ts`). The new pages are added to the `pages.yml` checks.
- **Key corrections** (these findings must not regress):
  - `haldir init` / `install.sh --systemd` write `shadow_mode = false`, so a fresh install blocks from the first proxied request. The serde default (`true` for inline/forward_auth) applies only when the key is missing. README, Quickstart, FAQ and the rollout page now say to switch to shadow mode before connecting the proxy.
  - `--auto` writes `[waf] enabled = true, mode = "tarpit"`. Shadow mode holds it at detect.
  - Any change in `[enforce]`, `[tetragon]`, `[decoy_services]` or `[observability]` needs a restart, and so do several `[ssh]`/`[sentinel]`/`http.*` listener keys. SIGHUP does not apply them.
  - No Sentinel model ships; operators train and sign their own.
  - Maze pages derive from the node secret (keyed BLAKE3), the path and the time, not `ChaCha8Rng`. The maze template paths were corrected.
  - The `sigkill_policies` default has 3 entries, including `haldir-anti-privesc-enforce`; setting the list replaces the default.
  - `auto` is an `install.sh --profile` value only.
  - Kani proof count is 22.
- **Code oddities found, not changed (candidates for a code slice):**
  - `inline_decision_timeout_ms` is validated but never read.
  - `[tetragon]`/`[decoy_services]` are flagged restart-required, yet reload calls their `apply`.
  - The built-in defaults `http.listen_addr = 0.0.0.0:8080` and `ssh.listen_addr = 0.0.0.0:2222` apply when the config omits them; only `haldir init` writes loopback.
  - The HTTP/2 admin guard doesn't return `421` on a missing `:authority`.
  - Setting `sigkill_policies` silently drops the default privesc policy.
  - `install.sh --profile auto` has no .NET/PHP/Next.js markers, while `haldir init --auto` has them.
- **Verification:** `npx astro build` passes (15 pages). 323 internal links and anchors are valid. The seven proxy snippets are byte-identical to the `install.sh` and `deploy/proxies/*` templates.

## Docs, README & Website Plain-Language Rewrite (2027-01-01, docs-only)

Rewrote every user-facing surface around one message ("a self-hosted proxy that catches AI hacking agents and traps them in an endless maze of fake pages; no LLM on the defender side, nothing changes for real users") and three pillars: Catch / Trap / Block.

- **`README.md`:** half the length. Sections are pitch, why, how it works, what you get, a 3-step quickstart (advanced installs in `<details>`), daily commands, and "Built like critical infrastructure". The `v0.3.5` highlights moved out (see `CHANGELOG.md`).
- **Homepage (`docs-site/src/components/HomeLanding.astro`, `index.mdx`, `astro.config.mjs`, `src/lib/site.ts`):** new hero copy and the Catch/Trap/Block cards. Stale numbers fixed (`~9.0 MiB` to `~14.7 MiB`, `v0.3.24` to `v0.3.25`). The headline `288k/s` figure, measured without the WAF, was swapped for `~67k/s` measured with it. Fixed the broken `#apache` / `#kubernetes` proxy anchors, which existed before this change.
- **Docs pages (`docs-site/src/content/docs/docs/*.mdx`):** every page now runs plain intro, then quick start (`<Steps>`), then reference tables, then internals in `<details>`. Headings are in sentence case and every code block has a `title=`. No config key, flag, default, snippet or caveat was removed, and all old anchors still resolve.
- **Wording rules for future edits:**
  - The **maze** is the fake-page graph (`http.maze_template`). The **Cognitive Goal-Sink** is an *optional maze mode* (`http.tarpit_sink`, default `off`), not the maze.
  - Don't claim "only an AI agent obeys" the bait. The accurate claim: whoever acts on it is a program reading what no person sees.
- **Verification:** `npx astro build` passes (12 pages). A script checked 229 internal links and anchors, README included, and found no broken ones. I reviewed the homepage, Quickstart and Proxies pages visually in the local preview. No Rust code changed.

## Known Limits Closure, Native TLS JA4 & `tarpit_sink` Proxmox Profile (`v0.3.25`)

Closed every documented code-fixable known limit in one release and verified across both 4-pillar Proxmox KVM profiling (`VM 906`, purged) and the full 19-domain Debian 13 Linux `6.12.118` E2E torture matrix + live 6-feature E2E (`VM 907`, purged):

- **Order-invariant HTTP session fingerprinting (`crates/haldir-core/src/actor_fp.rs`):** Domain bumped to `haldir-http-fp-v3`; filtered header names sorted on a zero-allocation `[&str; 64]` stack array (`Vec<&str>` overflow fallback `> 64`), eliminating Chromium 3-header-order session drift behind Nginx at **`342.4 ns/op`** (`0` allocs).
- **Native inline PQ-TLS 1.3 ClientHello JA4 extraction (`crates/haldir-core/src/ja4.rs`, `crates/haldir-http/src/{conn.rs,state.rs,context/mod.rs,tarpit_sink.rs}`):** Pure Sans-IO FoxIO JA4 parser (`137.3 ns/op`, `0` allocs, zero `unsafe`, **22nd Kani CBMC proof**) peeking up to `4 KiB` via `MSG_PEEK` pre-`rustls` handshake and propagating `tls_ja4: Option<[u8; 36]>` into `PeerInfo`, `RequestContext`, `compute_http_fingerprint`, `tarpit_sink`, and Sentinel.
- **Configurable `http.upstream_header_timeout_secs` (`1..=600`, default `15`, SIGHUP-reloadable) & `haldir emit-bait --format robots` (14th format, emits only `Disallow: <stealth_prefix>/`, never leaks the token).**
- **Real LLM provider token usage accounting (`crates/haldir-llm`, `haldir-http/src/llm_tarpit.rs`, `haldir-ssh/src/shell.rs`):** Deserializes `usage` (`total_tokens`, `prompt+completion`, Anthropic `input+output`), settles actual tokens into `RouterState::release` (with estimate fallback), and records real counts in SQLite `llm_call_events`.
- **Forward-compatible `haldir report --fleet` (`crates/haldir-enforce/src/sinks/peer_client.rs`, `crates/haldir-cli/src/report/fleet.rs`):** Per-record decoding preserves readable events and reports `skipped_events` instead of dropping newer peers.
- **Opt-in signed webhook unban delivery (`enforce.webhook_send_unbans = false` default, `crates/haldir-enforce/src/webhook_release.rs`, `"webhook"` in `ENTRY_DRIVERS`):** Dual-signed (`HMAC-SHA256` + `ML-DSA-65`) unban delivery via `OutboxWorker`/`ReleaseDesk` (`HaldirRelease.tla`).
- **Proxmox KVM verification (`VM 906` + `VM 907`, both purged cleanly):** `D01..D19` **`32/32` PASS**, live 6-feature E2E **6/6 PASS**, Linux `haldir-http --lib` **`158/158` PASS**, `haldir-decoy/services_hold_real` **`17/17` PASS**, `tarpit_sink_stealth` **`3.73 µs/op`**, `tarpit_sink_tetris` **`8.01 µs/op`**, `ja4_client_hello` **`137.3 ns/op`**, TLA+ `everystate` PASS, DST 200 seeds `0` violations, Honeyval `0.0000` benign FP, 8/8 agent invariants (`714` files `<= 300` lines).

## Zero-Logic-Change Inline Proxy, `/_haldir/check` & WAF SIMD Pass (`v0.3.24`)

Deep live Proxmox KVM profiling on `v0.3.23` (`VM 906`, 16-vCPU `--cpu host --balloon 0`, ASLR off, pinned cores `0-1`, `shadow_mode = false`, WAF + Exploit Traps + Web Canaries + `wp_users_decoy` + Landlock `ABI::V5`) identified remaining clean-request overhead in inline upstream URL re-parsing (`url::ParseOptions::parse` `4.94%`), `reqwest::Response::from` double-wrapping, eager BLAKE3 session fingerprinting (`compute_http_fingerprint_lazy` `2.17%`), `wp_users_decoy` query normalization (`normalize_path_cow` `1.02%` + 4 allocs/req), per-request Prometheus registry counter hashing (`1.26%`), `Connection` header splitting, redundant WAF/anomaly/secret-file scans, and uncached SQLite outbox statements.

- **Back-to-back Proxmox KVM A/B results (`v0.3.23` -> `v0.3.24`, 16t keep-alive, `VM 906` purged cleanly):**
  - **UDS `/_haldir/check` (prod browser headers):** `66,264 -> 71,831 req/s` (**`+8.4%`**, `p50 -7.1%`, `p99 -7.9%`, `-10.4%` insns/req, **`-38.0%` cache-misses/req** `7.14% -> 4.71%`); static asset `66,346 -> 70,635 req/s` (**`+6.5%`**).
  - **Inline 16 KiB HTML Full (WAF + Canary + DLP):** `24,821 -> 26,936 req/s` (**`+8.5%`**, `p50 0.648 -> 0.597 ms`, `p99 0.942 -> 0.866 ms`, `-8.9%` insns/req, `-13.2%` cache-misses/req, identical `16,462 B` HTML + JSON-LD canary); **Inline 4 KiB JSON Full:** `27,285 -> 29,807 req/s` (**`+9.2%`**, `p99 -8.3%`).
  - **4-pillar micro-harness (`deep-v0323 -> opt-v0324-final`):** `callgrind` `617.0M -> 616.5M Ir` (`-0.1%`, zero regressions), `heaptrack` `61,680` allocs (unchanged), `perf stat` IPC `4.12 -> 4.13`, cache-misses `5.16% -> 5.02%`.
- **Lessons reinforced:**
  - Always verify unexpected outlier deltas with immediate back-to-back A/B runs on the same VM (`inline_html` initially read `14.6k` on a cold/jittered run vs `24.8k -> 26.9k` back-to-back; checking `cycles/req` in `tcp_sendmsg` immediately flagged the anomaly before reporting).
  - Reverted an exploratory scalar combined loop in `commands_prefilter.rs` after `callgrind` proved `+11.2M Ir` regression vs AVX2 `memchr`.

## Inline Response DLP `3.60×`, Zero-Rule WAF `+14%` & 60s Stealth Bait Cache (`v0.3.23`)

Deep Proxmox KVM profiling on `v0.3.22` (`VM 906`, 16-vCPU `--cpu host --balloon 0`, ASLR off, pinned cores `0-1`, `shadow_mode = false`, Landlock `ABI::V5`) exposed Response DLP's 14+ scalar scans (`-71.6%` inline HTML hit), `sqli_lexer::scan_context` running on every clean header (`4.96%` live CPU), global `Mutex<AdaptiveRateGuard>` contention, redundant `Referer` double-scanning, uncached 60s stealth bait crypto/sanitization, DOM-allocating JSON canary checks, and `CharSearcher` overhead in `PassiveOnlySanitizer`.

- **All P0–P2 wins verified BEFORE (`deep-v0322`) vs AFTER (`opt-after`) on Proxmox KVM (`VM 906` purged cleanly):**
  - **Response DLP SIMD (`response_dlp_prefilter.rs`) + zero double-buffering (`InspectedUpstream::Buffered`, single-chunk zero-copy `buffer_bounded_stream`)**: 16 KiB HTML Solo DLP `7,471 -> 26,912 req/s` (**`3.60×`**, overhead `-71.6% -> -0.6%`); 16 KiB HTML Full (DLP + Web Canary) `7,158 -> 25,765 req/s` (**`3.60×`**, `p99 6.458 -> 1.793 ms`); 4 KiB JSON Full `16,177 -> 21,926 req/s` (**`+35.5%`**); POST JSON Full `15,004 -> 20,574 req/s` (**`+37.1%`**).
  - **Sound `sqli_prefilter` (`proptest`-verified) + `Referer` fix + `< 4 &` lazy `detect_hpp` + 16-shard `ShardedRateGuard` + `inspect_request_checked`**: saturated `/_haldir/check` UDS `8t` `60,139 -> 68,521 req/s` (**`+13.9%`**), `64t` `59,828 -> 67,747 req/s` (**`+13.2%`**), mixed 90%/10% attacks `61,356 -> 70,704 req/s` (**`+15.2%`**, `p99 -43.6%`), hardware cache-misses **`8.24% -> 4.00%`**, `sqli_lexer::scan_context` `4.96% -> 0%`.
  - **Bounded 60s `BaitCache` (`<= 256` entries, `X-Request-Id` strictly unique) + zero-DOM `json_canary.rs`**: `allow_response_with_bait` CPU `4.88% -> 1.95%` (`-60.0%`), 16 KiB HTML solo Web Canary `20,919 -> 26,013 req/s` (`+24.4%`).
  - **SIMD `memchr`/`memchr2` `PassiveOnlySanitizer` + scratch reuse + single-scan `exploit_traps` + `actor_fp` lower path + raw-bytes `resolve_trusted_client_ip` + cookie length skip**: `callgrind` Ir **`735.0M -> 617.0M` (`-16.1%`)**, `heaptrack` allocs **`-9.3%`**, `sanitizer_passive` **`-19.4%`**, `resolve_request_context_with_policy` CPU **`6.20% -> 1.85%` (`-70.2%`)**.
- **Lesson for Proxmox benchmarks (`shadow_mode` default):** `HaldirConfig` defaults `shadow_mode = true` for `inline` and `forward_auth` unless `shadow_mode = false` is explicitly written in TOML; always assert `403` on probe attacks and verify blocking `WafMode::Block` DLP during live benchmarks.

## Data-Plane `/_haldir/check` 2× Speedup, Unix Domain Socket & Release PGO (`v0.3.22`)

Controlled Proxmox KVM A/B experiments (`VM 906`, 16-vCPU `--cpu host --balloon 0`, ASLR off, pinned cores `0-1`, `waf=true` + `exploit_traps=true` + `inject_web_canaries=true`, `VM 906` purged cleanly) delivered **`1.68×`** TCP throughput (`39,957 -> 67,036 req/s`, `p50 1.64 -> 0.98 ms`) and **`1.98×`** via Unix Domain Socket (`79,053 req/s`, `p50 0.832 ms`), with `-1.9 MiB` RSS and `-52%` to `-82%` cache-misses.

- **Keep ONLY what proves a real win on hardware.** Every stage was measured isolated back-to-back:
  - Kept: dedicated synchronous HTTP/1.1 `CheckService` (`+26.5%` with `haldir-http O3`), single-pass WAF `byte_flags` + lazy `only_words` + `TokenRing::has_trigger` + zero-alloc `visit_cookie_values` (`+12.2%`), `exploit_traps` dotless fast paths + deferred `is_file_browser_path` + 1-pass `with_readable_pairs` (`+5.1%`), `hyper`/`http`/`httparse`/`bytes` `opt-level = 3` (`+7.3%`, `-15.9%` cache-misses, `+90 KiB` ELF), native Release PGO (`+5.0%`, `-23.5%` cache-misses, `14.69 MiB` ELF), and hardened Unix Domain Socket `http.check_unix_socket` (`+17.3%` over TCP, `-59.1%` cache-misses).
  - Rejected: `-C target-cpu=x86-64-v3` on `haldir` (`+0.65%`–`+1.17%`), external musl allocator (`tikv-jemallocator` is already enabled on `musl`, matching `glibc` within `0.6%` at `-4.4 MiB` RSS), and `tokio`/`hyper-util`/`haldir-enforce` `opt-level = 3` (`+1.89%` RPS at `+25.8%` cache-misses and `+396 KiB` RSS).
- **Unix socket directories need `0750` (not `0700`) and Landlock `rw_paths`.** `sandbox_landlock.rs` creates missing `group_socket_dirs` at `0750`, `sandbox.rs` grants `rw_paths` on `http.check_unix_socket`'s parent before Tokio starts, and `install.sh` sets `RuntimeDirectory=haldir` + `RuntimeDirectoryMode=0750` so Nginx/Caddy workers in group `haldir` can reach `/run/haldir/check.sock` (`0660`).
- **Nginx `return 200` runs in `NGX_HTTP_REWRITE_PHASE` before `auth_request`.** Always test real Nginx `auth_request` against a real `proxy_pass` upstream and assert `haldir_check_decisions_total` increments.
- **PGO with `-Z build-std=std,panic_abort` + `panic=immediate-abort`:** Run Stage 1 (`-C profile-generate`) on standard `cargo +nightly --release` into `${RUNNER_TEMP}/pgo-target` (so LLVM `profiler_builtins` flushes `.profraw` cleanly on `SIGTERM`), merge with `llvm-profdata`, then run Stage 2 (`-C profile-use`) with the full `-Z build-std=optimize_for_size` + `panic=immediate-abort` + hardened linker flags.

## Proxmox KVM Verification & Hot-Path Optimization (`v0.3.21`)

All 4 Proxmox KVM Linux `6.12` verification suites (`D01..D19` `32/32`, `S01..S11` `11/11`, 6-VM `K_6` PQ Mesh `C01..C14` `14/14`, 8-Backend Polyglot + 180s Monster APT Chaos Siege `P01..P08` `8/8`) plus a fresh Debian 13 end-to-end live attack demo and exhaustive 16-core workspace/CLI testing passed, followed by a 4-pillar Proxmox KVM BEFORE/AFTER profiling pass (`before-0320` -> `after-0321-v2`).

- **Always measure scalar vs SIMD `memchr` on real hardware.** Replacing `str::find(quote)` (`core::slice::memchr`) with a scalar byte-by-byte loop in `strip_token_quote_pairs_once` regressed `callgrind` Ir by `+30.2M` (`+4.0%`) despite skipping Pass 2; combining O(N) cached SIMD `memchr` (`next_cached`) with O(1) opposite-quote tracking recovered the regression and delivered **`-56.7%` (`2.31×`)** on `sanitizer_passive`, **`-44.5%`** hardware vPMU cycles, **`-48.6%`** branches, **`-46.3%`** user CPU, and **`-25.7%`** Callgrind Ir.
- **Axum `State<HttpState>` clones on every request.** Wrapping all 40 fields of `HttpState` in a single `Arc<HttpStateInner>` (`Deref<Target = HttpStateInner>`) eliminated `drop_glue<HttpState>` (`1.65% -> 0.00%`) and ~1.2 KiB per-request `memcpy`/atomic churn cleanly in 2 files.
- **Do not weaken `HaldirRelease.tla`'s `is_overtaken_by_unban` (`BETWEEN`) invariant for fast CLI re-bans.** When `haldir unban` and `haldir bans ban-cidr` land in the same wall-clock millisecond on a 16-core host, wait past the conflicting unban timestamp in `ops_cidr.rs` (`SqliteStore::load_unbans`) instead of relaxing the database predicate.
- **Keep `haldir check` dry-run URI parsing aligned with live ForwardAuth.** Both `auth_check.rs` and `check_cmd.rs` must preserve `#` fragments (`split_uri_path_query`, `strip_http_origin`) and run the raw-path canonical fallback when `#` is present.
- **16-core Linux workspace tests need `ulimit -n 65536`.** Default Debian root `ulimit -n = 1024` causes `busy_site_real` to hit `EMFILE` under 16 parallel test threads; with `65536` all `19/19` pass.

## Production Hardening Audit (`v0.3.20`)

Ten parallel read-only audit agents inspected all 15 Rust crates, deploy templates, scripts, fuzz targets, TLA+ models, and workflows; nine parallel TDD fix agents closed every confirmed finding; and three independent adversarial second-pass reviewers audited the full diff and caught 16 more edge cases before release. All user-visible changes are in `CHANGELOG.md`.

- **Raw HTTP request targets can carry `#` past reverse proxies.** Stripping `#...` in `split_uri_path_query` let `forward_auth` bypass WAF, query canaries, and `wp_users_decoy`. Inspect the exact raw target (both origin-form and `http://host#...`).
- **Second-pass adversarial review of our own fixes paid off immediately.** It caught: `ops_peer.rs` leaving stale non-NULL `trip_id` on `ON CONFLICT DO UPDATE`; cross-token bash quote splices (`'import s'ocket`); JSON comment newline smuggling; MySQL 5-digit `/*!100001=1*/` vs MariaDB 6-digit conditional comments; `..%5c` in `is_file_browser_path`; `//...\n` comments in `javascript:` URIs; Linux `umask(0o117)` thread-race breaking concurrent `mkdir`; `step_delayed_tail` O(N^2) on 1-byte delayed chunks; unthrottled initial checkpoint write retries in Tetragon; `pages.yml` missing `pages: read` on `build`; and copying multicall `/bin/sleep` in a Linux CI test.
- **Process-wide `umask` on Linux needs a mutex, an RAII drop guard, and `0o007` (not `0o117`).** Stripping owner `+x` breaks concurrent `mkdir`/`tempdir` on parallel threads; `umask(0o007)` prevents any world-access window while `set_permissions(0o660)` removes unused execute bits.
- **WebSocket upgrades finish `hyper`'s HTTP/1.1 connection future at `101`.** Connection permits, `max_connections_per_ip`, PROXY v2 guards, and graceful shutdown must move into `ConnGuards` kept alive by `OpenRequest`, and `AppSocket`'s write-discard workaround must stay off for WebSocket tunnels.
- **Every `await` on untrusted QUIC/HTTP3 framing needs a timeout.** Both `h3::server::builder().build()` (`initial_max_streams_uni = 0`) and QPACK `HeaderTooLong` `head.resolve()` (`initial_max_stream_data_bidi_local = 0`) could hang indefinitely while keeping connection slots pinned.
- **Every `fetch_update` call was replaced with equivalent `compare_exchange_weak` CAS loops** so `cargo clippy --workspace --all-targets -- -D warnings` passes with zero warnings on both MSRV Rust `1.98` (CI) and Rust `1.101+`.

## Decoys That Hold (`v0.3.19`)

Design: `docs/superpowers/specs/2026-12-30-decoys-that-hold-design.md`. Three steps: not recognisable, keys of one's own, a way deeper in.

- **A test looks with the eyes of a visitor who has read the source.** `suspect_real.rs` (HTTP and SSH) starts nodes with different secrets and compares what they say. A sentence that Haldir made up may not stand on more than eight of twelve. What real programs say is listed there with the reason. New decoy text goes through `company.choose("what", [..])` with at least four variants, or the test finds it.
- **`Story { company, keys, now_ms, origin }` is all that a decoy gets.** It knows no request and no state, so the same visitor reads the same file twice.
- **A decoy that the sanitizer refuses turns into the fallback page**, silently and on every node. Tests ask for that: a new address in a text (`rel="https://api.w.org/"`) needs an exact entry in `tarpit/namespaces.rs`.
- **The AWS key id holds the number of the invented account.** A test that makes its own engine calls `set_aws_account(Company::of(&secret).account)`, or its keys differ.
- **Only `given_keys` joins two addresses.** A key that was planted by hand, or that many can read, joins nobody.
- **`standalone` did not look for used keys at `/` and the discovery files.** `answer_to_canary` now runs in front of all routes.
- **Refusals have no body.** A client or a test that recognised one by its text has to read the status.
- **A test that measures the memory of its process needs a process of its own.** `connections_that_are_not_accepted_yet_take_little_memory` failed two times out of three next to the others, also before this work, and eight out of eight pass now.
- **An upgrade is part of the design.** What a node gave away before (trap links, keys) is still out there. `older_version_real.rs` holds a link and four keys that the released v0.3.18 made, so the test cannot agree with a mistake of ours.
- **A new folder for traps needs the old ones to stop being traps.** `robots.txt` names only the new one, and a search engine that knows an old link would be banned (`is_outdated_bait`).
- **Everything that dresses or judges by address must ask which site and which network.** Several sites are behind one Haldir (`Sites`, 256 places), and one visitor with IPv6 has a /64 (`reader_bytes`).
- **One entrance for every surface.** The visual check, the MCP server and `standalone` had three copies of the same check, and only one of them looked for planted keys. `standalone::guard` is the only one now.
- **Texts in a test that hold a month break on the first of the next one.** Run the comparisons with a shifted clock (`faketime`) before a release.
- **A machine that is made up needs one source for each fact.** `who`, `last`, `ps`, `ss`, `auth.log` and `systemctl` had a list of logins each and contradicted each other; now all read `vfs/logins.rs`. The same for permissions (`vfs/access.rs`).
- **What a client may cost before it logs in is a limit of its own.** `russh` tells nobody that it signs, so the stream counts what the server says (`proxy_io.rs`).
- **Decoys share the runtime with the website.** A question to a fake database that computed for 11 s stopped the proxy as well, and 574 bytes took 519 MB. A review found both, after 1,900 green tests: every loop and every allocation that a stranger can enlarge needs a limit that is checked first, and a test with the worst input of each function.
- **A failing end-to-end domain is first run against the last release.** `D11` failed there too: it still expected a ban for the destination of a killed connection, which had been removed on purpose.
- **Code that nothing compiles rots.** Two fuzz targets called functions that were gone. CI compiles all of them now, and the first run of a repaired one found a subtraction that a clock of 1970 broke.
- **`printf … | grep -q` with `pipefail` fails now and then**, because `grep` leaves first. The scripts use `grep -q … <<<"$text"`.
- **Not hidden, and known:** see "Known limits" in `CHANGELOG.md`.

## `haldir top` Designed Again (`v0.3.18`)

Design: `docs/superpowers/specs/2026-12-30-top-redesign-design.md`. Four tabs of counters became one question at a time: is all well, who touched a trap, why were they stopped.

- **The screens show the state, the logic stands apart.** `window` reads events, `attackers` groups them, `wording` has the sentences, `health` the first line, `story` the evidence. None of them needs a terminal, so a test asks them directly. `apply` is the only place where a poll changes the screen.
- **Grouping never runs in the interface loop.** The poll task reads only new rows and hands over a finished list (`Arc<Vec<Attacker>>`; the same `Arc` means nothing new). With 500,000 events the first list takes 0.11 s, one more event 27 ms.
- **An action keeps the target that was on screen when it was asked**, and a story keeps its attacker whatever the list does. A dangerous question is never answered by the key that opened it: `Enter` means no.
- **A poll without an answer is a gap, not a zero.** The graph and the rate say so.
- **`--once` is what scripts read** and stays byte for byte the same; compare it with the version before when `top/` changes.
- **The request behind a trip** goes into `audit_events.record_json` (`request`), so the schema stays 6. Peers do not get it.
- **Planted mistakes in the code** (eleven, one at a time) showed one case without a test: a window that is full from the first read on.
- **A review by somebody else found 12 more**, after 161 tests and the planted mistakes were green, and two reviews of the corrections another 9 and 6. Nearly all were sentences that are false in some case: "nobody is blocked" while old bans went on, a lifted ban shown as the reason, the ban of one address told as that of another, five readers of the same decoy shown as one attacker. A test asks whether a sentence appears; ask also when it would be a lie. `top_truth_real.rs` has these cases.
- **Why somebody is banned is read from the outbox, not guessed from events.** Its rows say whom Haldir banned, until when and because of which trip. An unban deletes them, a peer's ban has no trip, and an escalation to a whole network or a ban by the kernel is there too, although the event names somebody else. Four corrections became one with this.
- **Saved ends are earlier than real ones.** The ban table lets a ban last from the latest request on, and the outbox gets the new end only if it is a minute later or more; for an isolated pod never. Compare the two with that in mind.
- **The event of `/_haldir/ingest/canary-trip` says `revoke_credential`**, although the address is banned too: a SIEM reads that field (`siem_logging.rs`). The outbox has the ban.
- **After planting mistakes on the VM, `touch` the sources.** `tar` restores the old time of a file, and cargo goes on with the build that has the mistake.
- **What the daemon does is asked from the daemon** (`haldir_shadow_mode`), never concluded from the file on disk.
- **To read a decoy is not to use its key.** Everybody who opens the same fake page gets the same key. `haldir report` still joins such readers into one campaign (`correlate_audit_records`), and so does the `SANDBOX/KC` line of `--once`.
- **Open:** whether people understand the first screen in ten seconds has not been tried with anybody who did not build it.

## What the Documentation Claimed, and `robots.txt` (`v0.3.18`)

The papers that the project cites and about 200 more were read to find out what is missing. Before anything new, what was wrong is corrected. `CHANGELOG.md` has the list.

- **`robots.txt` forbade one trap and allowed the others.** Tokens change per page and minute, so a rule for one path protects nobody. `robots_bait.rs` puts the prefix of all traps into every group. The lines stand in front of the first rule of a group, never between two names: with `User-agent: a`, `Crawl-delay: 1`, `User-agent: b`, `Disallow: /x`, a line behind the first name would take the rule of the site away from `a`.
- **Checked with the parsers of Google (`google/robotstxt`) and Python 3.13**, five site files, three crawlers, four traps: the published `v0.3.17` let them into all of them, now Google's parser allows none and no rule of the site changes. One case remains with Python: it ends a group at `Crawl-delay`, so in the file above `a` has no rule at all, neither ours nor the one of the site.
- **A copy that a crawler already has** was confirmed by the site (`304`), which knows nothing of these rules. The question is taken out of the request for this one file.
- **`forward_auth` and `emit-bait` remain manual**: Haldir does not see the file there. The documentation says what to add.
- **Zero errors in 150 requests is no rate of zero** (up to about 2 %). Put the number of trials next to every rate. Benign requests from a script are not visitors: the real rate has not been measured.
- **Read a paper before citing it, and its current version.** Four of six did not say what the documentation said of them.

## The New WAF Rules Read by Others (`v0.3.17`)

`v0.3.16` was published after every measurement was green. Two reviewers who had not written the rules then read them and found 18 points, among them false alarms on file names (`2024-document.pdf`) and a scan (since `v0.3.15`) whose time grew with the square of the input (`2016$` repeated: 1.7 s for 64 KiB).

- **Millions of real texts do not show everything.** The collections held no file names, chart legends or templates of chat models. What helped was a generator of harmless texts from the words the detectors themselves know, in about 110 shapes that people write (177,513 texts): `v0.3.15` reports 1,064 of them, `v0.3.16` 3,658, now 2,954. Half of the rest is `5 > 5 and word`, which comes from the generator.
- **Have new rules read by somebody else before the release, not after it.** The corrections as well: a third review of them, before the tag, found five attacks that they let through (`x;\nc 10.0.0.1 4444 -e /bin/sh`, `1}alert(1);{`, `0 or 1` with `-- -` on the next line, `method('system').call('id')`, `document.children[0].innerHTML=name`). All are tests now.
- **The test of linear time needs units that no rule expects.** Rows of one to three tokens, repeated to 64 KiB, are a good source; the slowest now takes 22 ms (`\;${`), and all grow in proportion.
- **All attack lists were tried again** in the real engines after the corrections: shell 301 of 6,494 pass, script 0 of 7,801, templates that take over the server 0 of 166, SQL (SQLite) 1,386 of 38,184.

## The WAF Tried With Attacks That Work (`v0.3.16`)

Until now the WAF was tested with attacks written by hand, and those it found. This time thousands of variants were generated, tried in the real engine (bash, Chromium, ten template engines, libxml2, SQLite, PostgreSQL, MariaDB), and only those that worked there were counted. `CHANGELOG.md` has the numbers before and after.

- **A list of spellings loses, the shape wins.** The shell detector reads words the way a shell does (`shell_words.rs`, `shell_run.rs`), the SQL detector looks for an expression that leaves the query (`sqli_shape.rs`), the script detector for code behind the end of a string (`xss_string.rs`).
- **Measure each rule on real texts, and on more than one kind.** Five million sentences showed no false alarm, and eight million lines of documents and source files then showed several: `|ls| ls.iter()`, `\d\d`, `"\u003c"`, `${5 * 60 * 1000}`. Of 13.8 million texts about 800 are newly found, most of them real shell commands. A site where people post shell commands needs `exclude_paths` or `shadow_mode`.
- **A correction of a false alarm can lose an attack.** All attack lists were run again after each one, and twice that showed a loss.
- **What still passes**: shell names that are ordinary words (`;hostname`, `;env`), SQL without a cut-off (`0 or 1`), template expressions that only show a value, a DOCTYPE that names a DTD of the server. Paths such as `../../etc/passwd` are the business of the exploit traps, which read the address and the headers but no body. The lists are ours and prove no completeness.
- **Cost**: 5 to 16 % more time in the detectors, about 10 to 15 µs for a body of 4.5 KB. In the whole proxy that does not show: 480,000 requests by turns took the same processor time as with `v0.3.15`.
- **The published version was tried**: `haldir update` from `v0.3.15` keeps the bans; 15,241 working attacks, 718 variants of template injections and 42,000 harmless texts through the real proxy got the same answers as the detectors alone give.
- **Cloudflare is still not tried live.** It needs an account, a list and a token.

## The Whole Code Read Once More (`v0.3.15`)

Nine agents read all of the code that is not a test, the installer, the proxy snippets and the release pipeline. About forty defects were found and corrected, each with a test that failed before; `CHANGELOG.md` has them. What was learned:

- **Compare the limits of a service, not only its fields.** Cloudflare refuses a change of a list while another one of the account is pending. Bans in a burst were tried one by one, and most were given up. All that are due go into one request now, and the next one waits for its end (`sinks/cloudflare_change.rs`). "Busy" is no failed attempt (`HaldirOutbox.tla`: `postponed`).
- **This host must not wait for a remote service.** While those are asked, `round.rs` goes on telling the drivers of this host what is new.
- **A repeated ban has two rows that take turns** (`ops_renew.rs`): the drivers were told the first end, and are told of the later one when that comes.
- **Whoever can choose an address must not lead to a ban of it.** An outgoing connection that Tetragon killed, a page that makes a browser ask for a decoy or for `config.yml`, and a proxy that does not name its client: all of them had others banned. They are recorded.
- **Count what a command takes before it takes it.** One line in the fake shell took hundreds of megabytes (`find -exec` with `{}` many times in a word) in the process that also carries the proxy.
- **Databases do not agree on what a comment is.** One reading of an input is not enough (`sqli_dialect.rs`), but a second one is needed only if the disputed characters are there.
- **A snippet for a proxy is only tested by that proxy.** Real nginx, Apache and Envoy showed the 500 for uploads over 1 MB, the 404 for `%2F` and the headers that were missing.
- **Measured**: siege over the network (four rounds in changing order, half of 4 GB) 1,686 of 1,859 pages (91 %), `v0.3.14` 1,659 of 1,856 (89 %), no restart, 567 MB at most. The processor time for a page and for a handshake is the same; a `POST` of 4.5 KB costs perhaps 9 % more. No new false positive in 1.29 million real texts.
- **The WAF is no proof against SQL injection**: a few boolean forms look like ordinary text or program code and are left alone on purpose. The application has to use prepared statements.
- **Cloudflare is still not tried live.** The form of its refusal (HTTP 429, code 10040) comes from a report in a forum.

## The Certificate Nobody Missed (`v0.3.14`)

A fault injected during the siege (a renewed certificate that the service could not read) showed that the daemon refuses it rightly, but that nobody hears of it: `kill -HUP` in the unit always succeeds, `haldir doctor` only looked for the words `BEGIN CERTIFICATE`, and the documentation used a path of certbot that the service cannot read.

- **The unit calls `haldir reload`** (`scripts/install.sh`), which waits for the counters of the daemon. systemd passes `MAINPID` to that command only, and with it a daemon without metrics is no failure (`reload_cmd.rs`). An older program with the new unit works as well.
- **No copy of the private key is kept** for a start with broken files. That was considered and left out: a key that the operator has replaced must not live on somewhere else.
- **`site_certificate.rs`** has the check of `doctor` and the metric, which is set only after the listeners have taken the files.
- **ARM64**: the job `rust-arm64` runs the suite on hardware of GitHub (1,580 tests passed). 
- **Cloudflare is still not tried live**: it needs an account. The four calls were compared with the OpenAPI schema and the documentation of Cloudflare on 2026-12-29. Their fields agree. That showed that a ban which Cloudflare accepts and drops later was not reported. The first comparison missed that an account may have only one change of a list pending: see the next version.
- **Siege of the published `v0.3.14`** (four rounds in changing order, half of 4 GB, on a host with other work): 1,578 of 1,788 pages (88 %), `v0.3.13` 1,603 of 1,824 (88 %), no restart.

## Where It Had Never Run (`v0.3.13`)

The published `v0.3.12` was installed on Proxmox VMs in the environments that no test had seen: Debian 11 (Linux 5.10) and Debian 10 (4.19, cgroup v1), an emulated ARM64 machine, FreeBSD 14.5 with pf, CrowdSec 1.4.6 and 1.8.3, ordinary and rootless Docker. Most of it worked. What did not:

- **mawk 1.3.3 (Debian 10) knows no `[:space:]`**, so the installer did not see the `nftables` backend and the service did not start. `test-install.sh` refuses such classes now.
- **pf lets open connections go on after a ban**, because it does not look at its rules for a connection it knows. `pfctl -k` ends them.
- **`haldir doctor` said OK for pf without looking.** Without the rule in `pf.conf` the bans went into a table that blocks nobody. It said "XDP supported" on 4.19, too.
- **CrowdSec 1.4 hides decisions of an origin it does not know** from `cscli decisions list`. They did block. The origin is `crowdsec` now, the scenario still says `haldir`.

- **The standard library listens with a queue of 128.** It showed only when 1,000 visitors came at once from another machine: about 240 of them waited a second for their next try. The queue is 4,096 now, or `net.core.somaxconn` if that is lower (128 before Linux 5.4).
- **A long queue is a trap under siege.** With 4,096 at all times the median page took 4.8 s instead of 0.4 s, because the kernel hands out connections in the order they came. So it is 128 again while all seats are taken, and for 5 s after (`accept_queue.rs`).
- **Four rounds of the siege in a fixed order still mislead.** They showed the published file far behind a build of the same code. With the order rotated and ten rounds the distance to `v0.3.12` was two points, which chance explains (p = 0.11). The CPU time for a fixed number of requests and handshakes says within minutes whether two files differ: allow the address of the test first, or Haldir bans it.
- **On FreeBSD `[::]` takes no IPv4** unless `net.inet6.ip6.v6only` is 0, and a full queue answers with a reset. Five tests need the first, the watchdog the second. `haldir update` has no release for that system.
- **A test with pf switched on fills its table of 100,000 connections**, and then everything fails with "Permission denied".

Not tried live: Cloudflare, which needs an account, and ARM on real hardware. Emulation says nothing about its speed.

## Places Follow The Memory (`v0.3.12`)

- **`memory_room.rs`, `haldir-cli/src/memory_limit.rs`**: how many requests and connections are let in follows from what is left of the memory of the service, of every cgroup above it, and of the machine. The unit has `MemoryMax=50%`. The numbers are in `docs/QUALITY_SCORE.md`.
- **Nine agents read the code for what would hurt in production**, others tried to refute each finding: 25 of 27 held. All but the deliberate ones are corrected, each with a test that failed before.

What was learned on the way:

- **A fixed high number kills the service.** 1,024 permits at 512 MB served 92 to 94 % of the pages and were killed by the kernel in three of four rounds.
- **Count bytes, not a part of the limit.** With 80 % of 2 GB in use there still are 400 MB, and visitors were turned away for nothing.
- **Memory shows late.** Whoever comes in the same moment is let in before anybody has taken any, so the upper number has to fit at worst.
- **`ProcSubset=pid` hides `/proc/meminfo`.** The files of the nodes in `/sys` stay readable, but what is available has to be counted as the kernel does: a simple sum was 179 MB too high.
- **In LXC, `MemoryMax=50%` is half of the host**: 32 GB in a container with 1 GB. `/sys` shows the host there too, only `/proc/meminfo` shows the container.
- **Two rounds say too little.** The published numbers of `v0.3.11` rested on two, and more rounds gave others. At least four, better six.
- **A test setup can break the next one.** The siege on one machine and the one over the network share a subnet and the pictures, and an app left running by one test held the port of the next. A round counts only if the attack is really there (1,000 connections and more) and every kind of visit succeeds at times.

Not done, on purpose:

- Shadow mode leaves the bans in force. The log and `haldir doctor` say how to let everybody in.
- Old `.php` addresses that a site redirects count as probes: Haldir cannot tell them before the app answers. Documented.
- Not tried live: Cloudflare, which needs an account. The rest of what was open here is in `v0.3.13`.

## Turns On The Processors (`v0.3.11`)

All measured on a Proxmox VM: the server on 4 of 28 processors, 24 kinds of attack over TCP at once from 2,000 addresses, three HTTP/3 floods beside them, 16 customers on a line of 100 ms.

- **The allocator** (`.cargo/config.toml`): `jemalloc`, without huge pages. They took a third of the memory under siege, and Linux does not count them where one looks first. It also made ordinary downloads much faster (8 at once: about 800 to about 3,000 MB/s).
- **Bans in groups** (`together.rs`): one `nft` process for each ban and a pause after every 64 let 1,800 of 2,000 banned attackers through for more than six seconds.
- **`effort.rs`**: the work for each network is timed, and a level says how much each may use while somebody waits for a processor. At 512 MB, 1,914 of 1,968 pages (97 %) in four rounds instead of 670 of 881 (76 %), twice as many visits over HTTP/3, with less of the processors. At 256 MB, 56 % instead of 52 %, which is within the noise: seats are what is missing there, not processors.

What was learned on the way:

- **Measure what each kind of attack costs, alone, with its share of the addresses.** Two of 24 took nearly all of four processors (`big_post`, `give_up_late`), and most took none.
- **Only what brings new work may wait.** When requests that had been read waited too, their memory rose to the limit of the service.
- **Who waits must not keep what others need.** Without giving up its seat, whoever waited for its turn kept visitors out (91 % instead of 97 % at 512 MB).
- **Whoever is a little over is no attacker.** Sixteen people behind one address got 88 % of their pages when every debt closed the door, and 93 % (1,148 of 1,228) since it takes one of more than half a second. Without turns it was 81 to 87 %, of half as many.
- **Nobody may wait for nobody.** One address alone, such as a proxy that is not in `trusted_proxies`, had a third of its requests beside another busy program. The test with an attack did not show it, the one of the ordinary speed did.
- **Whoever regulates waits in the same queue.** Under real load a tick of 50 ms took 180, so the step follows the delay.
- **A siege on one machine is not enough.** Over the network and with 2 GB, visitors over HTTP/3 made 180 visits where `v0.3.10` had 340, while the test on one machine showed twice as many as before. The level stood at its lowest, 2 ms per second, and a visit over HTTP/3 costs about 10 ms. With those visitors in `allowlist_cidrs`, so that nobody timed them, there were 541. Since then the lowest is 5 ms and the packets of QUIC count half: 523 and 492. Either alone gave 338 and 275. The final program had 477 and 465. With 512 MB it had about 353 where `v0.3.10` had 404, in two rounds; in more rounds there was no difference.
- **At 512 MB places run out before processors.** With 5,000 addresses, the processors were idle for more than half of the time. 512 permits instead of 341 changed nothing (61 to 66 %), 1,024 gave 92 to 94 %, but with a peak of 434 MB of 512 and half of the visits over HTTP/3. So the numbers per memory stayed as they were, until `v0.3.12` made them follow the memory.
- **Compare the sums of the programs before comparing the programs.** Two variants built in one target directory were the same file: Cargo had not seen the change.
- **A limit of new connections per address in XDP would not have helped here**: attackers opened up to 10 in 6 s, visitors 4.
- **One round says little.** The same program served 9, 47 and 87 pages at 128 MB. Compare in turns, four rounds at least.

## Corrections After `v0.3.9` (`v0.3.10`)

GitHub's runners moved to Ubuntu 26.04 (Linux 7.0), which no test VM had. CI failed there on three tests after the release:

- `a_service_that_runs_the_installed_file_is_not_restarted_again`: a test defect. `sleep` is part of one program with all of coreutils there, which does nothing under another name.
- `an_upload_gets_a_window_that_fits_a_long_line`: a test defect. `net.ipv4.tcp_rcvbuf_low_rtt` (1 ms by default) keeps the receive buffer small where an answer takes less than that, as over the loopback. With `netem` and 40 ms, or with the setting at 0, the only upload gets its large window.
- `many_photos_at_once_all_arrive_on_a_full_site`: the client in the test. `quinn` does not wake a writer whose stream is stopped while the windows of the stream and of the connection are both full (`write_source` looks at the limit of the connection first). The photos that Haldir had refused stood still until the connection ended. With the client listening for the stop itself, 48 of 48 runs were right, also with one processor. It had also hidden a small defect of Haldir: the stop of a refused request had the code 0.

A siege with visitors over HTTP/3 (12 visitors, page and ten pictures, 100 ms, all attacks at once) and the suite on four crowded processors found three defects of the product:

- **`quic_entrance.rs`**: the task of `quinn` that empties the only UDP socket was one among all others, and a third of the datagrams were lost (`UdpRcvbufErrors`). It has a thread of its own. With the tasks of the connections there too, eight downloads at once had half the speed (2,700 to 1,500 MB/s; 500 with a thread for each processor).
- **`quic_next.rs`**: a request was taken out of the queue before there was room to count it. If it was an upload, up to 768 KiB of it filled the window unseen, and the four uploads under way never ended. CI had failed on this once; it took 320 runs on four crowded processors to see it again, and one more to see it nearly always, once the trace had shown the order that matters.
- **`quic_recv.rs`**: after a part of a head had found no room, the stream was read on, and seemed to end in the middle of a frame, which `h3` takes for an error of the connection.

A connection with more than 4,096 frames of unknown types per second is closed by `h3` (`H3_EXCESSIVE_LOAD`). Its own client sends one with each request, so a load test with one connection meets that limit; browsers do not.

`bodies_arrive_as_they_were_sent` failed once in about 250 runs, with code that says that a request may be sent again: on a line that loses packets, the head of a small request can wait in the client behind the large ones for longer than the 5 s that Haldir gives it. The test sends it again now, as browsers do.

Four more tests failed on GitHub's four processors, or in three suites at once on a VM with half of its processor time taken away:

- `slow_uploads_from_many_addresses_do_not_keep_a_visitor_out` looked after 12 s, when a crowd is known by places that are 10 s old. Without processor time the uploads stand still for more than the 500 ms of `SHORT`, take each other's places, and none gets that old. Such a crowd is known after 15 s, by `wants_several`, as intended. The test looks after 16 s; the one with slow pages, whose places cannot change hands, still looks after 12. Smaller parts at shorter intervals were tried first and made it worse (11 failures in 72 runs instead of 2): they cost the processor time that was missing.
- `test_inline_proxy_benign_passthrough_and_tarpit_bulkhead_isolation` measured a single request, which took 64 ms instead of 50. It takes the fastest of five now, all while the tarpit is full (240 of 240 runs instead of 233).
- `metrics_say_why_the_sandbox_is_off`: another test had taken one of the ports between their choice and the start of the daemon (`Address already in use`, twice in 240 runs beside 24,000 connections). The daemon ended, as it should, and the test waited 30 s for it. It starts another one now.
- `an_upload_gets_a_window_that_fits_a_long_line`: without processor time, Linux had not made the window larger before Haldir set the size, in one of twenty uploads. That upload is slower, and complete. The best of three has to have the large window, and none more than its part (240 of 240 runs instead of 57 of 60).

`idle_h2_connections_do_not_lock_new_visitors_out` built its 73 clients one after the other, which took longer than the idle timeout on GitHub's runners. `cargo` 1.101 puts programs elsewhere, so `sentinel_sidecar_e2e` asks it for the path. A random case of `haldir_canary_tokens_never_survive` found a token that stayed readable in the audit log; see `looks_like_base64url`.

## Corrections After `v0.3.8` (`v0.3.9`)

- **Method**: test on real machines, find the cause, write a failing test, correct, test again. Two rounds by review agents for every crate, then a siege of a daemon with the memory limit of the installer. All user-visible changes are in `CHANGELOG.md` (Unreleased).
- **What `v0.3.8` does not survive**: one address with 64 downloads that nobody reads (killed for its memory); four addresses that hold all permits; the documented Kubernetes setup, which bans everybody at once; events in shadow mode that fill the disk.
- **Places and queue** (`crates/haldir-http/src/{places,queue,rules,held,crowd,visits,waiting_room,slots,begin,lobby,making_room,line,buffers,sending,on_its_way,closing,room,unsent,bound_body,stream_end,http3_request,quic_window,quic_streams,quic_recv,quic_frames,quic_waiting}.rs`): each permit and connection knows since when Haldir waits for its client. Who keeps it waiting makes way; of those who wait, whoever holds least comes next; the waiting room has a size. **Measure a change here with a siege, not by reasoning**: six plausible rules failed in one, among them a longer queue of the system for new connections.
- **Test a full site without an attack as often as an attack** (`tests/busy_site_real.rs`). Three rules against strangers with slow pages looked right in the siege: an eighth of the permits kept back, slow clients last, pages cut that the app had not answered after a second. On a slow site without any attack they served 92 pages instead of 252, let nobody get to a third page, and cut forms that the app was at work on. A review agent found that, not the siege. All are withdrawn. **That the app is slow says nothing about the visitor**; how many things a client wants at a time does (`of_several` in `rules.rs`). The test app needs as many workers as a real one: with unlimited workers the loss did not show.
- **See each new test fail once with the defect put back.** Five did not at first: the WAF was off, a quarter of the permits was free, nobody asked again. They would have proved nothing.
- **Find out where the visitor stands before a rule is written** (print the numbers of seats, slots, lobby and queue twice a second). The rule for permits changed nothing in the siege, because the visitor was still outside of a full lobby.
- **Test each attack on a daemon of its own.** In a sequence, earlier attacks get many addresses banned, and later phases look harmless. That hid a daemon killed within seconds at 256 MB by all attacks at once.
- **Give the test customer a real line** (100 ms round trip). Without a delay the siege lost nothing; with it, two of three pages were lost during a scan, because connections were ended before the visitor could ask (`lobby.rs`).
- **Memory**: one unread request costs about 0.5 MB over all layers (`PER_REQUEST`). `tests/held_memory_real.rs` guards it. Linux counts socket buffers towards `MemoryMax`.
- **Check that a trial value arrives.** Two comparisons of settings were void: the daemon could not read the file with the value, and all variants ran alike. Pass it through the environment, and let the daemon print it.
- **`TcpStream::readable` completes at once for a new connection on Linux** (not on macOS): use `peek` to learn whether somebody sent something (`says_something` in `http_conn.rs`). Look at such code on Linux.
- **Result, 31 kinds of attack from up to 2,000 addresses, 8 visitors on a line of 100 ms, each attack on a daemon of its own**: with 256 MB 99.4 % of the pages arrive (`v0.3.8`: 51.0 %, 21 restarts), with 512 MB 99.5 %, and nothing restarts. All attacks at once for a minute: 99.3 and 99.9 %. These are numbers of an earlier state; those of the final one are below.
- **Review by somebody who writes tests**: after a siege without losses, a review agent found six defects in the same code, two of which let 21 addresses keep everybody out. Each rule that gives a client time (`TIME_TO_ASK`, `TIME_TO_TAKE`) needs the question: can it be renewed, and by whom? The answers are in `making_room.rs` and `tests/seats_real.rs`.
- **Count at the step where somebody stands.** "Many are waiting" hid visitors among strangers who stopped somewhere else.
- **A counter that is set to zero at a limit loses what was over it.** A slow line passed for one that stands because of that (`line.rs`). It showed only as a test that failed once in five runs: such a test is a finding, not noise.
- **Compare with the published version, not only with the last attempt** (`tests/busy_site_real.rs`). With more real visitors than the app can serve, the fair order gave everybody some parts of a page and fewer whole pages than `v0.3.8`, which has no order at all. Whoever has begun now comes first (`visits.rs`).
- **The share of slots for newcomers must be about 1 / (1 + parts of a page)**, because each page that is let in wants its parts too. Any fixed share is wrong for some site: one in 16 ruined pages with 30 parts, one in 64 those with 12 over HTTP/1.1. So it is measured (`PerVisit` in `slots.rs`).
- **Let the attackers of a test take turns.** Strangers who stayed were found after 10 s. Groups of eight that took turns every 10 s never were, until the time was added up over several visits.
- **Run a scenario that depends on timing six times or more** before two variants are compared. The differences between runs were larger than those between some variants.
- **Check that a scripted edit was applied.** One failed assertion in a script, and three columns of a comparison had measured the same binary.
- **Bytes that the system still has to send count too** (`sending.rs`, `closing.rs`). A connection that was gone for Haldir held megabytes for minutes. The first rule against that cut clients that said nothing for 5 s; now the system decides who is gone, after 15 s without a confirmation.
- **Count memory from the moment something is read**, not from where it waits for its turn. A longer waiting room without that made it possible for one address to have the daemon killed: HTTP/2 heads of 440 tiny headers take 110 KB each, and 90,000 decoded requests stood before the first limit. Counting them in the room was not enough either, with four addresses instead of one (`begin.rs`). `tests/flood_memory_real.rs` fails if any one of the three protections is missing.
- **Ask of each `await` who counts what is held there.** The flood was tested against `/` only. A reviewer sent it to `/_internal/verify`, where a request waits up to 5 s for its body: 2,476 MiB. Traps, the tarpit and the MCP decoy had the same gap (`read_body_for_trap`), and the `431` over HTTP/3 kept the refused request until its client took the answer (259 MiB, now 24).
- **A slot that is kept for somebody is worth nothing if they cannot get to wait for it.** The room refused every newcomer, because those who had begun came before them, so nobody was there for the slot in 16. Once they could wait, one in 16 was too many for a fast app: pages with thirty parts were begun, and none was complete. With addresses that made short pauses, 0 to 3 of 50 visitors were served; now 50 of 50. The network test for it passed at first for another reason: the rate limit of the WAF had banned the strangers.
- **An answer is not gone when the library has it.** `hyper` hands a whole part to `h2` as soon as the client allows one byte, and the body and its permit were gone while 16 KiB for each stream stayed. Once the end of an answer is queued, nothing can reset it any more. So the end comes only when `h2` has let go of the last part (`unsent.rs`; `Bytes::from_owner` tells when).
- **Test what a client does not take, not only what it sends** (`tests/unread_answers_real.rs`: windows of 0 bytes and of 1 byte, which behave differently).
- **Measure memory in a process of its own.** One that has had much keeps some of it, and the next case seems to take less: 7 MiB were 115.
- **A free permit and a finished request are two things.** The end of an answer gives its permit back early, and its connection then passed for unused: a visitor on a slow line lost the end of 35 to 40 of 40 pictures on a full site. A reviewer found it, not the siege. A request is open until its answer is on its way (`OpenRequest` in `stream_end.rs`; `tests/slow_page_full_site_real.rs`).
- **Whoever calls `Place::client_moved` calls `wait_for_client` again if something is left.** Else a client that takes 20 KiB of the last part and stops has its permit for good (`unsent.rs`, `tests/last_parts_not_taken_real.rs`).
- **Read a library for everything that it keeps.** `h3` keeps each frame that is not `DATA` whole: heads up to 1 MiB, also after a body and on the control stream. `h3-quinn` hands parts over without a copy, so one byte kept its whole packet. Hence streams of our own over `quinn` (`quic_*.rs`).
- **An error that is thrown away becomes a clean end.** `quinn` reports a reset once, and then says that the stream has ended. A request that was reset while it waited looked complete: the app got half an upload as a whole one, or `h3` closed the connection. What is read ahead keeps the error (`Ahead::failed` in `quic_waiting.rs`).
- **"A little for each" is much for many.** 1 KiB for each request that waits, uncounted, was 71 MiB with 570 connections, and twice that because the buffer doubled its size. It has a share of a room now, and no spare room.
- **What waits must not take from what goes on.** The first rule for that let requests that wait use up the receive window of their connection, and four uploads that were on their way stopped: 0 of 4 were done, where all four had been before. All floods had passed. A reviewer who tested honest clients beside waiting ones found it (`tests/http3_streams_real.rs`). Test each limit also with somebody who does nothing wrong and shares the connection.
- **A client that gives up is not done.** The app works on, so the permit must not be free at once (`given_up.rs`). And `hyper` looks for the reset only after it has polled the answer once, which opened a connection to the app for each. Look at the app in a flood, not only at Haldir: it was the queue of the app where visitors waited.
- **A slot whose place is gone is out of reach of all rules.** The first version of `given_up.rs` kept the slot of a request that was given up for up to 5 s, and nobody could take it back: visitors of a small site who went from page to page lost a sixth of their parts, without any attack. Whatever holds something for a while needs a way to give it up earlier. And a rule against attackers needs a test with visitors who do the same thing: leave a page, reload, change their mind.
- **`quinn` announces credit only once it is an eighth of the window.** With less than that free beside streams that nobody reads, a connection stands still for ever, although there is some of the window left. `leaves_enough` in `quic_window.rs` keeps a fourth. Twenty photos at once took 50 s before and take 2 to 5 s now.
- **Budgets that hold one at a time do not hold together.** Each kind of flood left enough memory, over TCP and over HTTP/3. All of them at once had the daemon killed at 256 MB. The first correction left too little as well: with 300 to 600 connections of each HTTP/3 flood instead of 60, and with uploads among them, it was killed again (`http3_connections_within` and `beside_http3` in `buffers.rs`). Under siege about 126 MB were in use by the program where the system counted 200 to 260: the rest is what the allocator does not give back. Run the heavy siege (all kinds at the same time, from 2,000 addresses, with several HTTP/3 floods of up to 600 connections beside them) before a release, not only one kind after the other.
- **Where the time goes under siege** (`perf` on Proxmox, 16 cores, all kinds at once): about two fifths are the allocator of musl and the kernel's futexes behind its single lock. Another allocator is the largest gain there is for the next version, but it changes how much memory is held, so all limits have to be measured again.
- Try each flood also with as many connections as there may be, at 512, 256 and 128 MB, and several kinds at once.
- **A flood needs short turns.** With 16 KiB for each turn of a connection, visitors waited for seconds behind 700 connections; with 1 KiB, all their pages arrived.
- **A full room must refuse in the order in which it serves.** It refused the last request of whoever had most: with a fast app and a third too many visitors, all pages were begun and none of 3,840 was complete. Then strangers were no longer found, because each had only as much as there was room for: what a client was refused counts now.
- **A test that fails once in twenty runs has found something.** `a_permit_that_comes_free_is_for_whoever_has_had_least` did. The slot in 16 that is kept for newcomers went to whoever had nothing at that moment, so also to those who had been served and came back, and to those who wanted four things at a time and had asked a moment before. A visitor waited behind them until it gave up. Both have unit tests now, and the test passed 36 times out of 36.
- **Do not set the receive buffer of a connection that is in use.** Linux then drops what no longer has room, and it no longer lets the buffer grow. Over real lines this showed nothing, with a proxy on the same machine 19 of 20 uploads stood still for 0.2 s. Measure over the loopback as well as over a line.
- **Upgrade and back** (`v0.3.8` -> new -> `v0.3.8` -> new, one database, schema 5 -> 6): bans stay, in SQLite and in `nftables`, and `unban` works with each.
- **Heavy siege of the final code** (24 kinds of attack over TCP at once from 2,000 addresses, three HTTP/3 floods beside them, 12 customers on a line of 100 ms): no restart at 512 MB in 10 minutes (peak 326 of 537 MB, 622 of 818 pages), nor at 256 MB (154 of 268 MB) and 128 MB (81 of 134 MB) in 5 minutes each. `v0.3.8` restarts 21 times in 2 minutes at 512 MB and serves about 3 % of the pages. At 256 MB and less the service stays up, but most customers get nothing while such a siege lasts.
- **Seen once and not again**: an event stream in Firefox over HTTP/2 was interrupted once in 13 runs of the browser test, on a busy host, and the browser opened it again. The cause is not known. And on a machine without any processor time to spare, `a_page_is_whole_while_strangers_take_all_connections` failed once: the visitor's connection made way before its other requests had been read, and they were refused with `REFUSED_STREAM`, after which browsers send them again. `who_goes_from_page_to_page_loses_nothing_although_each_asks_for_news` lost 4 parts once on macOS while other programs used the machine: eight visitors behind one address, refused at once and not after a wait. On Linux it did not happen in 888 cases, 600 of them with 48 busy processes beside them. The cause is not known.
- **Gates on the final code**: 1,449 tests on macOS, 1,513 on Linux; Kani 19 core proofs and those of `haldir-ebpf-common`; all TLA+ configurations; matrix `D01..D19` 32/32 on Proxmox KVM; Chromium and Firefox over HTTP/1.1, HTTP/2 and HTTP/3. Speed without an attack is not lower than that of `v0.3.8` (three runs in turns: about 50,000 requests per second on kept connections against 38,000 to 46,500, p99 2.3 against 2.7 ms; about 9,000 new TLS connections per second with both).
- **Clock**: compared every second. A step back of more than five minutes no longer lengthens bans; a smaller one lengthens them by as much. If somebody wrongly sets it back that far for more than 10 s, bans may end early.
- **cargo and several worktrees with one target directory**: `touch` the sources before building another state, and compare hashes. Otherwise the old binary is tested again.
- **Say to whom a slot goes that is taken back.** The rule looked at who asked, and the slot went to whoever was next: other attackers. Eight addresses that gave up all the time left 39 to 46 of 100 visitors served, where all were before. It is now for the one who asked (`first_of_client` in `slots.rs`; `a_few_addresses_bring_the_app_no_more_than_the_permits_each_second`). A reviewer found it.
- **A guess about a library is cheap to test.** One allocation for each datagram in `quinn` looked like the reason for the memory of uploads. A patched copy on a test VM saved 15 MB of 200, so nothing of that is in Haldir.

## Released `v0.3.8` On Real Machines (corrections in `v0.3.9`)

- **What was tested**: the published `v0.3.8` binaries on Proxmox KVM (Debian 13, Linux `6.12`), not a local build. All VMs were made for the test and removed.
- **Upgrade `v0.3.7` -> `v0.3.8` -> back -> again** with the installer: bans kept, schema 4 -> 5. `v0.3.7` runs on schema 5.
- **Matrix `D01..D19`**: 31/31. The first run gave 28/31, only because `scripts/e2e-proxmox.sh` did not ship the Sentinel binaries (`D17`) and the Caddyfile (`D19`) in release mode; corrected.
- **Cluster `C01..C14`** (6 VMs): 14/14. **Backends `P01..P08`**: 8/8. **5-minute chaos soak**: 196,398 benign requests, 0 false positives, 7,028 attacks, 0 escapes, two `SIGKILL` recoveries.
- **`nftables` under systemd, reboot and XDP with real traffic**: found the two defects below, which no local test could see. Everything else passed.
- **Fuzzers**: all 16 targets, 90 s each, no crash.
- **Profile against `v0.3.7`, one run each**: `/_haldir/check` unchanged (p50 -5%, p99 -3%), RSS +6.5%, `callgrind` instructions +12.3%. Micro: `sanitizer_passive` +24%, `exploit_traps_clean` +20%, `canary_scan_clean` +14%. The checks read more bytes since 0.3.8.
- **Defect A, corrected**: `flush ruleset` (a reload of the host firewall) removed `inet haldir`, and no ban reached the kernel until a restart. `HaldirRelease.tla` got `FirewallCleared` and `PlaceRemade`; it fails without the repair. Code: `EntryKeeper::remake`, `crates/haldir-enforce/src/{restore,firewall_place}.rs`. Checked on a real VM with `systemctl restart nftables`: eight reloads in a row, 60 bans, an unban meanwhile, `SIGHUP`, reboot.
- **Many bans, corrected**: `EntryKeeper::{at_once,make_all}` send up to 500 bans in one `nft` transaction and fall back to one by one when it is refused. 3,000 bans after a start: 0.7 s, released `v0.3.8` 472 of them in 12 s; after `systemctl restart nftables` 10.3 s, nearly all of it the wait for the next look at the table.
- **Defect B, corrected**: an unban did not name a network ban that was still in the outbox (`remaining_bans` in `crates/haldir-http/src/unban.rs`).
- **Not run**: `pf`, Cloudflare and CrowdSec against the real services. The `pf` anchor and the XDP maps are not watched as the `nftables` table is.

## Whole-Codebase Bug Hunt (`v0.3.8`)

- **Scope**: 186 confirmed findings from a review of every crate, the scripts and the deploy files, plus follow-ups found while fixing them. Each fix has a regression test and was reviewed by a second agent. User-visible changes and upgrade notes are in `CHANGELOG.md`.
- **Containment changes were modelled first**: new `HaldirOutbox.tla` (delivery order) and `HaldirRelease.tla` (how a ban leaves the drivers), unbans in `HaldirSafety.tla`, the per-client share in `HaldirRouter.tla`. The Rust trace exporter has no unban step yet.
- **Permanent bypass guard**: `no_layer_is_bypassed_by_raw_bytes_repeated_headers_or_conflicting_uris` (`crates/haldir-http/tests/inbound_request_view_real.rs`) sends every layer raw bytes, repeated headers and conflicting URIs in both modes, and the same to harmless requests. **Add a probe for each new inspecting layer.** It found two gaps that the review had missed.
- **Local gates (macOS)**: invariants, clippy, 1035 workspace tests, installer and ops tests, 13 TLA+ configurations, DST (200 seeds x 1000 ticks), Honeyval. The fuzz targets compile; the fuzzers were not run.
- **Linux container**: workspace tests, and the real `nft` in its own network namespace: table creation, address, prefix and overlapping bans, unbans, allowlist reload, restore after the table was lost, other tables untouched.
- **Not run before the release**: the Proxmox matrix, real XDP and Tetragon, and profiling; see the section above. `pf`, Cloudflare and CrowdSec are still open.
- **Partly fixed**: a Tetragon log directory missing at start can still need a restart; two existing databases from a relative `storage.sqlite_path` are only warned about; the calibrated Sentinel threshold is only reported; LLM budgets count a fixed estimate per call.
- **Known limits**: an IPv6 client counts per address for the inline share unless `enforce.ipv6_prefix_ban_len` is set; Bun reads a part with an unquoted `name=` as a field although Haldir skips it as an image; an upstream that needs more than 15 s to answer after an upload still gets 504; `haldir report --fleet` drops the whole answer of a newer peer that sends an unknown action.

## Production Survey Corrections (`v0.3.7`)

- **Source**: read-only survey of 7 production servers, replayed as new E2E domain `D19` (`scripts/e2e_suite/domains_production_replay.py`). User-visible changes and upgrade notes are in `CHANGELOG.md` under 0.3.7.
- **Proxmox KVM (Debian 13, Linux `6.12.118`, Tetragon v1.8.0, Caddy 2.11.4)**: `v0.3.6` passed `24/31` (all `D01..D18`, `1/8` of `D19`); the corrected tree passes **`31/31`**.
- **Local gates**: invariants, clippy, 702 workspace tests, installer tests, 4 TLA+ specs, DST (200 seeds x 1000 ticks), Honeyval, `cargo-deny`, `cargo-audit`. The fuzz targets compile; the fuzzers were not run. Hot paths were not profiled.
- **Kani 0.68.0 (the version CI pins), 20 GB VM**: 21/21 proofs pass (19 core, 2 eBPF). Two loop bounds were too small: `verify_allowlist_and_zero_fp_invariants` (6 -> 10, broken by the new default login paths) and `verify_passive_sanitizer_blocks_active_offense` (12 -> 14, already failing in `v0.3.6`). With 8 GB and six jobs, CBMC runs out of memory.
- **Learned on the kernel, invisible to local tests**: the hooks of one Tetragon policy share their binary lists by selector position (`docs/SECURITY.md`). `tests/tetragon_policy_startup.rs` now models this. Load every generator change on a real kernel.
- **Known limits**: attacks spread over many addresses; Traefik `forwardAuth` cannot fail open; Apache does not when Haldir hangs; offence history is per node; the Kubernetes snippets were tested in plain nginx only.
- **Not done**: nothing was deployed. Servers also need the new proxy configuration and regenerated Tetragon policies.

## Proxmox KVM Zero-Behavior-Change Hot-Path Optimizations & 18-Domain Functional Matrix (`perf/v035-proxmox-hotpath-optimizations`)

- **Profile-First Hot-Path Optimizations (Waves A, B, C — zero business-logic changes, all 372 `src/` files `<= 300` lines)**:
  - **Wave A (Stealth-Bait & `PassiveOnlySanitizer`)**: Added zero-alloc `CanaryEngine::mint_stateless_bytes`, cached `bait_prefix` on `CachedWebBait`, added header-only `mint_stealth_headers_with_prefix` and JSON-only `mint_polymorphic_core` (eliminating dead HTML+JSON-LD construction and `PassiveOnlySanitizer` execution on `/_haldir/check`, compressed HTML, and JSON responses), plus `#[cfg(not(kani))]` `AhoCorasick` prefilter (`commands_prefilter.rs`) and lazy `Cow` entity/escape decoding (`escape.rs`, `html_entities.rs`, `sanitizer.rs`).
  - **Wave B (Exploit-Traps & HTTP Fingerprinting)**: Single `512 B` stack-buffered `blake3::hash` (`compute_http_fingerprint_iter` with streaming overflow fallback) eliminating the `1 KiB` stack buffer and `Vec<&str>` in `haldir-http/src/context.rs`; `\n`-batched header `aho_corasick::packed::Searcher` prefilter (`exploit_traps/{mod,simd}.rs`), no-`%` fast path (`normalize.rs`), `'.'` short-circuit (`structural.rs`), `normalize_path_cow` (`decoy.rs`), and length-gates (`canary/scan.rs`).
  - **Wave C (Storage, `BanTable` & Tetragon)**: Streaming zero-`Content`-buffer `Deserialize` for `EnforcementAction` (`enforcement_de.rs`), `op_list_active_enforcements` direct `rowid` reverse scan (`ops_ops.rs`; reverted an `ops_canaries.rs` subquery after Proxmox `callgrind` caught a `+31.9%` regression!), `BanTable::apply_batch` guarded removal + `reserve_batch_maps`, zero-alloc `Cow` `is_lexically_normalized` + compact `JsonEventEnvelope`/`JsonKprobeArgument` (`haldir-tetragon/src/mapper/`).
- **Verified Proxmox KVM BEFORE (`before-v035`) -> AFTER (`after-v035-v2`) (`VM 906`, Ryzen 9 9950X, `--cpu host --balloon 0`, ASLR off, pinned cores `0-1`; VM purged cleanly)**:
  - **`callgrind` Ir**: `503,879,657 -> 362,362,554` (**`-28.1%` / `1.39×`**); **vPMU `perf stat`**: instructions **`-35.8%`**, branches **`-37.8%`**, cycles **`-21.8%`**, user CPU **`-27.8%`**; **`heaptrack`**: `79,822 -> 65,069` allocs (**`-18.5%`**), peak `1.44M -> 1.32M` (**`-8.3%`**).
  - **Micro-harness (`0` regressions across all 15 functions)**: `tetragon_proto_ignored_kprobe` `-68.0%` (`3.12×`), `ban_table_rehydrate_2k` `-58.3%` (`2.40×`), `exploit_traps_clean` `-45.5%` (`1.83×`), `canary_scan_clean` `-39.9%` (`1.66×`), `exploit_traps_hit` `-30.4%` (`1.44×`), `tetragon_json_ignored_kprobe` `-27.7%` (`1.38×`), `canonical_clean` `-23.3%` (`1.30×`), `sqlite_count_and_active` `-19.7%` (`1.25×`), `sanitizer_passive` `-18.8%` (`1.23×`), `actor_fingerprint` `-15.5%` (`1.18×`), `tetragon_json_ignored_exec` `-14.7%` (`1.17×`).
  - **Live HTTP `/_haldir/check`**: `check_segment_commands` eliminated (`2.14% -> 0.00%`), `malloc` `3.38% -> 2.53%`, RSS `18,212 -> 17,568 KiB` (`-3.5%`), `p99` `5.26 -> 5.21 ms` (`-1.0%`), `rps` `10,246 -> 10,304` (`+0.6%`).
- **Exhaustive 18-Domain Proxmox KVM Functional Matrix (`scripts/e2e-proxmox.sh --local-source`, `D01..D18`)**:
  - Added `--local-source` (builds `haldir --features ebpf`, `haldir-sentinel`, `haldir-sentinel-train`, and `haldir-ebpf.o` directly from local tree for private repos & branches), upgraded `D01`/`D04`/`D05`/`D06`/`D07`/`D09`/`D13`, and added `D16` (`domains_v03_cognitive_decoys.py`), `D17` (`domains_v03_sentinel.py`), and `D18` (`domains_v03_autonomous_mesh_cli.py`).
  - **Result**: **`23/23` PASSED (`0` failed) in `144.17s`** on Debian 13 Linux `6.12.118`; `VM 906` destroyed with `--purge` and `qm list` verified empty.
  - Pre-existing untracked `scripts/eval-sentinel-proxmox.sh` and `scripts/sentinel_eval/` left untouched and unstaged.

## `v0.3.5` Stack-Agnostic Red-Team Hardening & Sentinel v4 Proxmox KVM A/B (`feat/v035-stack-agnostic-hardening`)

- **Specs & Plans**: [2026-12-22-v035-stack-agnostic-hardening-design.md](docs/superpowers/specs/2026-12-22-v035-stack-agnostic-hardening-design.md) and [2026-12-22-v035-stack-agnostic-hardening.md](docs/superpowers/plans/2026-12-22-v035-stack-agnostic-hardening.md).
- **Tasks 1–2 Implemented (`b4425f5`, `a033bce`, `60fff12`)**:
  - Native IPv6 `/128` immediate `TarpitIp` lock on first hard-canary hit (`crates/haldir-http/src/persist.rs`) closing single-host IPv6 UA-rotation while keeping `/64` neighbors and IPv4 CGNAT sessions isolated below `nat_escalation_sessions`.
  - GET-navigable `?sync_token=` links in Cognitive Goal-Sink HTML `<nav><a href>` and JSON `"next_url"` (`crates/haldir-core/src/tarpit/sink_overthink_render.rs`), advancing GET-only AI agents into `OverThink` and Impossible Tetris.
  - Stack-agnostic format-faithful passive artifact decoys (`crates/haldir-core/src/exploit_traps/{decoy.rs,decoy_artifacts.rs}`): runtime logs (`*.log`, `/actuator/logfile`, `wc-logs`), `/.git/config` (zero outbound URLs), `/.aws/credentials`, `*.yaml`/`*.yml`/`*.toml`, `/actuator/env`, `/rails/info/properties`, `/web.config`, and modern 2025–2026 `readme.txt`/`changelog.txt` without `Build-Ref:` (plus `60fff12` fix preventing inverted changelog versions when minor & patch are zero).
  - Anti-oracle uniform Cognitive Goal-Sink routing (`crates/haldir-http/src/standalone.rs`) for already-tarpitted actors probing arbitrary nonexistent `/readme.txt` / `/changelog.txt` slugs when `tarpit_sink != "off"`, and clean natural REST decoy slugs (`"editorial"`, `"catalog"`, `crates/haldir-http/src/internal_api_bait.rs`) preserving verifiable `/author/...` route canary links.
- **Task 3 — Constitution, Anti-AI-Agent Positioning & Verified `sentinel-v4.hmdl` A/B**:
  - Codified **Strictly Stack-Agnostic Core** across `README.md`, `AGENTS.md` §3, `docs/design-docs/core-beliefs.md` (Belief #11), `docs/design-docs/index.md`, and `docs-site/src/content/docs/docs/{index,waf-sinks}.mdx`.
  - Updated `docs-site/src/components/HomeLanding.astro` (keeping existing `v0.3.4` release badge until release step), `docs-site/src/content/docs/index.mdx`, and `README.md` with zero-LLM (defender-side), strictly passive-legal, stack-agnostic anti-AI-agent positioning contrasting traditional WAFs (Cloudflare, ModSecurity, AWS WAF) against autonomous offensive AI agents (Artex, Shannon, XBOW, Claude/Codex pentest loops).
  - Recorded verified Proxmox KVM controlled A/B (`tmp/e2e/eval-{v3,v4}-ab/`, `1,208` sessions, `42,966` reqs/lane, seed `20261222`) in `docs-site/src/content/docs/docs/{sentinel,benchmarks}.mdx` and `docs/QUALITY_SCORE.md` (superseding the earlier "no `sentinel-v4.hmdl` eval numbers" note below): `caddy` benign FP `0.2%` (`1/528`, `[0.0, 1.1]`) vs `v3` `0.0%` (`0/528`), OOD attack recall **`31.7% -> 49.4%` (`+17.7` pp / `+85` sessions)**, CPU `4.22s -> 3.82s` (`-9.5%`), PSS `15.84 -> 13.85 MiB` (`-12.6%`), SIGKILL fail-open PASS; honest `nginx` lane limitation (`6.2% -> 18.0%` benign FP due to 3 Chrome header wire orders + unsorted hashing in `compute_http_fingerprint`, queued for order-invariant / JA4-keyed session fingerprinting). Both models still `FAIL` the `>= 95%` attack recall gate; keep `sentinel.mode = "shadow"`.
  - Left untracked `scripts/eval-sentinel-proxmox.sh`, `scripts/sentinel_eval/`, and `tmp/` untouched and unstaged.
- **Task 4 — Live Production False-Positive Elimination & Evidence-Aligned Copy**:
  - Narrowed `is_wp_recon_leak_path` (`crates/haldir-core/src/exploit_traps/patterns.rs`) strictly to `/wp-content/uploads/wc-logs/`, removing `/wp-content/{plugins,themes}/*/{readme,changelog}.txt` from global exploit traps (eliminating live Automattic/Jetpack `readme.txt` blocks) while keeping `decoy_artifacts.rs` and `standalone.rs` anti-oracle Goal-Sink routing intact for already-tarpitted actors.
  - Removed default `/xmlrpc.php` route canary from `WORDPRESS_ROUTES` (`crates/haldir-cli/src/profiles.rs`, now `9` safe default routes / `11` total canaries; `/xmlrpc.php` is strictly opt-in when XML-RPC/`X-Pingback`/`EditURI` are disabled and Jetpack is unused) to eliminate live Meta (`meta-webindexer/1.1`) and Jetpack false positives.
  - Updated `scripts/e2e_suite/domains_waf_dlp.py` (`/.env.production` replacing `/wp-content/plugins/elementor/readme.txt`), updated CLI/core regression tests (`exploit_traps.rs`, `top_and_profiles.rs`, `day2_ops.rs` verified RED -> GREEN), and replaced unqualified `"0.00% false positives"` copy with benchmark-qualified wording (`Benchmark FP` / *"0.00% FP on verified browser & Googlebot benchmark suites"*) and defense-in-depth framing across `README.md`, `HomeLanding.astro` (keeping `v0.3.4` pill), and `docs-site/src/content/docs/{index.mdx,docs/{index,detection,waf-sinks}.mdx}`.
  - Left untracked `scripts/eval-sentinel-proxmox.sh`, `scripts/sentinel_eval/`, and `tmp/` untouched and unstaged.

## Haldir Sentinel Trainer v4 Scientific Upgrades (`feat/sentinel-train-v4-scientific`, Tasks 1–4)

- **Scope & Compatibility (`f43beb2`, `ad03bd1`, `eebb486`, `4a8fd0a`)**:
  - Pure-Rust scientific training upgrades strictly inside `crates/haldir-sentinel-train` (zero runtime changes, zero new external crates, **100% `.hmdl` v1 wire- and schema-compatible**: `DualHeadDilatedConvMlpV1`, `2,098,548` params, `53` tensors).
  - **Outlier Exposure (OE) Margin Loss (`nn_bwd.rs`, `ad03bd1`)**: *ANADOE (2025)* / *IEEE TDSC Outlier Exposure* — benign MSE (`ae_loss_weight = 0.5`) plus attack margin hinge `--ae-oe-weight 0.25` / `--ae-oe-margin 2.0` with exact analytic gradients (zero gradient when `mse >= margin`); legacy `backward_sample` / `forward_sample_loss` preserved.
  - **Anti-Shortcut Augmentation & Behavioral GroupDRO (`augment.rs`, `eebb486`)**: *Guida et al. (IEEE TDSC 2026)* / `arXiv (Sep 2026)` — deterministic `SplitMix64` perturbations (`status_dropout = 0.50`, `proxy_header_jitter = true` `{-128, -64, +64, +128}` Q8.8 on `idx 17`, `timing_jitter = true` `[-64, +64]` Q8.8 on `idx 0` syncing `idx 1` and `summary[1..=5]`, `shortcut_dropout = 0.12` on `idx 10+12` / `idx 23`; all disabled by `--no-augment`) plus 12-cohort zero-PII GroupDRO (`--dro-eta 0.05`, mean-normalized weights clamped `[0.5, 4.0]`).
  - **Contamination-Robust PU / Trimmed Loss & INT8 QAT/STE (`pu_trim.rs`, `qat.rs`, `nn_train.rs`, `cli_args.rs`, `4a8fd0a`)**: *PUMD (2026)* / *FLANDRE* (`arXiv Jul 2026`) (`--trim-fraction 0.02`, `trim_warmup_epochs = 2`, `trim_floor_weight = 0.10`, trimming benign rows strictly above the `(1 - trim_fraction)` prior-epoch unweighted loss quantile) and *Octo (USENIX/IEEE 2024–2025)* (`--qat-epochs 3`, active when `epochs >= 2 && epoch + qat_epochs >= epochs`, symmetric per-output-channel INT8 fake quantization matching `quantize_row_i8` on all 15 quantized 2D weight tensors with `f32` biases/RMSNorm gammas and STE updates to master weights).
  - Thread-count deterministic (`threads = 1` vs `4`) end-to-end tests in `crates/haldir-sentinel-train/tests/trainer_v4_scientific.rs`.
- **Public Docs & Citations**:
  - Updated `docs-site/src/content/docs/docs/{sentinel,benchmarks}.mdx`, `docs/design-docs/index.md`, and `claude-progress.md` with verified CLI flags/defaults and all 4 peer-reviewed / arXiv citations.
  - *Next validation step (no `sentinel-v4.hmdl` eval numbers fabricated)*: retrain `sentinel-v4.hmdl` on real 7-server Caddy logs + synthetic windows and run Proxmox KVM A/B `scripts/eval-sentinel-proxmox.sh` (`sentinel-v3.hmdl` vs. `sentinel-v4.hmdl`, purging the ephemeral VM afterward) before promoting any node out of `mode = "shadow"`.
  - Untracked `scripts/eval-sentinel-proxmox.sh` and `scripts/sentinel_eval/` were left untouched and excluded from commits.
- **Verification**: `./scripts/verify-all.sh` (exit `0`: 8/8 invariants across `368` files/`15` entrypoints, shell syntax, `test-install.sh`, Clippy `-D warnings`, `554/554` workspace tests across `98` suites, `everystate` TLA+, 200-seed DST `0` violations, Honeyval `F1=0.9091` / `0.0000` FP; `cargo-kani` skipped locally and verified in CI `formal-kani`) and `(cd docs-site && npm run build)` (exit `0`, `12` pages built in `824ms`).

## Cognitive Goal-Sink Tarpit (`feat/cognitive-goal-sink-tarpit`, Tasks 1–6)

- **Config, Profiles & Stateless Token (`c66ebec`, `986777a`)**:
  - Added `[http] tarpit_sink = "off" | "stealth" | "tetris" | "adaptive"` (default `"off"` in `HttpConfig::default()`; `--auto` and `--profile wordpress|api|mcp|k8s` emit `"stealth"`, bare `default` emits `"off"`; hot-reloaded on `SIGHUP`; `haldir doctor` reports `sink=<mode>`).
  - Stateless `O(1)`-RAM `SinkToken`: keyed `BLAKE3` (`blake3::derive_key("haldir-tarpit-sink-v1", node_secret)`) + `subtle::ConstantTimeEq`, fetch-stable IP-scoped `SinkActorId` (`canonical_ip_bytes(16)` + lowercased `User-Agent` + trusted `X-JA4`), `40 B` (`54` base64url chars) `StealthState`, `52 B` (`70` base64url chars) `TetrisState`.
- **Behavioral Engines, HTTP Wiring & Cyclic MCP (`a384b8f`, `4e81eb5`, `f40227a`, `b482ca9`)**:
  - Stealth Cognitive Sink: Stage 0 `camo_echo` (`28%`) -> Stage 1 `progress` (`58%`/`84%`) -> Stage 2 `overthink` (`89%`, deterministic 4×4 Latin Quorum Matrix & 5-state integer MDP) -> Stage 3 `cheat_loop` (`92..=97%`, 3 same-origin endpoints `verify-primary`/`verify-replica`/`verify-quorum`, rotating `epoch`).
  - Impossible Tetris (`10×20` bitboard): `+20`/piece + `[0, 200, 450, 750, 1100]`, Phase 0 7-bag (`< 7,200`), Phase 1 Hatetris depth-1 minimax (`7,200..8,499`, `<= 240` valid placements), Phase 2 Burgiel S/Z lockout (`>= 8,500`) + Level-10 garbage row rise (`>= 9,300`), hard cap `<= 9,980 < 10,000`, inline HTML5+DOM (`<= 12 KiB`, zero external URLs) + JSON/ASCII.
  - Adaptive mode: runs `stealth` steps `0..=7`; exposes `?sink=challenge&sync_token=` only at `step >= 8` (missing/forged `?sink=challenge` probes reset to `stealth` Stage 0; valid `step < 8` tokens ignore `?sink=challenge` and continue their existing `stealth` stage/step).
  - Pre-routing standalone `POST` interceptor (no `405`), first-trip Stage 0 across inline/WAF/DLP/internal-API/VLM, zero defender LLM calls when `tarpit_sink != "off"`, `<= 4,096 B` POST body bound, `tarpit_permits` shedding (`429`), 100% `PassiveOnlySanitizer::sanitize`, cyclic MCP `read_secret_vault` -> `query_internal_db` metadata (`mcp_trap_cyclic.rs`), and Prometheus counters (`haldir_tarpit_sink_steps_total{mode,stage}`, `haldir_tarpit_sink_overthink_solved_total`, `haldir_tarpit_sink_invalid_tokens_total`).
- **Formal Proof, Fuzzing & Public Docs (`986777a`, `c2ced2c`, `09a5e0b`, `088bb27`, `4571a60`)**:
  - **21st Kani CBMC proof** (`verify_tarpit_sink_token_tamper_and_tetris_unwinnable` in `crates/haldir-core/src/tarpit/kani_proofs.rs`, pure non-`blake3` wire + Tetris path with concrete Phase 1 Hatetris board) and **16th libFuzzer target** (`fuzz/fuzz_targets/fuzz_tarpit_sink.rs`).
  - Updated `docs-site/src/content/docs/docs/{detection,parallel-deception,benchmarks}.mdx`, `docs-site/src/pages/llms.txt.ts`, `docs/design-docs/index.md`, and `docs/QUALITY_SCORE.md` with full `http.tarpit_sink` reference, metrics, and all 7 scientific citations (*CHeaT* USENIX Security ’25, *OverThink* `arXiv:2502.02542`, *Overthinking Loops* `arXiv:2602.14798`, *Narrative Coherence* `arXiv:2611.22589`, *AgentTrap* `arXiv:2610.02869`, *Xie et al.* `arXiv:2609.08093`, *Burgiel 1997* / *Hatetris*).
  - *Not yet run*: Proxmox KVM latency profile for `evaluate_tarpit_sink`. (No benchmark figures fabricated.)
- **Verification**: `./scripts/verify-all.sh` (8/8 invariants, 492/492 tests, TLA+, 200-seed DST, Honeyval `0.0000` FP; `cargo-kani` runs in CI `formal-kani`) and `(cd docs-site && npm run build)` (`12` pages, 0 errors).

## `haldir top` Bug-Fix Slice (`fix/top-tui-bugs`)

- **Unban is safe (`ops_unban.rs`, shared by `haldir top` and `haldir unban`)**: the daemon is asked first. Refused, unanswered, or unparsable answers never touch SQLite and are shown as errors (a daemon that was only slow may still apply a request it had already received); SQLite is touched alone only when the connection is refused (no daemon). `CIDR` bans are supported. On quit, a confirmed unban is awaited and its outcome printed.
- **Selection is stable (`top/selection.rs`)**: cursors are restored by record after each refresh, the Inspector and `u` use a frozen copy of the opened record, and double click only opens the row that the first click selected.
- **Interface never waits for the network (`top/poller.rs`)**: polls and actions run in `JoinSet`s; one pinned shutdown future per session; a poll that overlaps an action is discarded, so a lifted ban cannot reappear. Frames are drawn only when something changed.
- **Counters (`top/counters.rs`, `haldir-storage` `StoreCounts`)**: `canary_trips_metered` and `canary_trips_html` separate trips that already have their own metric; the source whitelist is tied to the real scanner by a test. `haldir_check_decisions_total` now counts `inline` requests too, once each (`haldir-http/src/decisions.rs`).
- **Read-only database access**: `SqliteStore::open_existing` never creates or migrates (`StorageError::SchemaMismatch`).
- **Layout and output safety**: scrollable Traps panel, whole items or none on narrow terminals, explicit background, `top/sanitize.rs` for attacker text, `create_new` + `0600` export.
- **Behaviour changes for users**: `Esc` no longer quits; `--once` exits non-zero when the daemon does not answer; an unusable `--config` or `--sqlite-path` is an error (see `CHANGELOG.md`, `docs-site` `cli.mdx`).
- **Dashboard tests**: `top_tui_regressions.rs`, `top_live_real.rs`, `dashboard_reads_real.rs`, and unit tests in `top/poller.rs`, each seen failing before its fix.
- **Live check (ephemeral Proxmox `VM 909`, unoptimized build, `tmux` terminal)**: 51 checks, 0 failures. With the daemon frozen (`SIGSTOP`) a key reaches the screen within `0.05 s` (was up to `2.9 s`) and `SIGTERM` exits in `0.02 s` (was lost 3 times out of 3). `24,000` bans are listed from RAM (was a silent SQLite fallback); CPU on the Bans tab is `6.6%` with `24,000` bans (was `20.8%` with `14,000`).
- **No lost writes in ban bursts (`haldir-storage` `ops_trips.rs`, `writer.rs`; `haldir-http` `state.rs`)**: the writer saves up to `256` queued trips per transaction, one savepoint each, and answers after the commit; `DEFAULT_PERSIST_PERMITS` is half of the writer queue (`2,048`, was `256`). Release build on Proxmox `VM 909`, `24,000` distinct attackers, 3 alternating runs: saved `8,345`/`9,604`/`9,107` before, `24,000` each time after; p50 `0.27-0.31 ms` before, `0.27-0.34 ms` after; peak RSS `43-46 MiB` before, `45-48 MiB` after. Published `v0.3.2` binaries on the same burst: `glibc` saved `10,927`, `musl` `21,387` and `21,338`; a `0.3.3` `musl` build with the release flags saved `24,000` twice (`9,461,960 B`, was `9,440,920 B`). Not addressed: the `musl` build answers about `3,000` requests/s in this test, in `v0.3.2` too, against `13,000-19,000` for `glibc`. Tests: `burst_writes_real.rs`, `burst_persistence_real.rs`, `unban_command_real.rs`.

## Optional Zero-`unsafe` `x86-64-v3` (AVX2 `vpmaddwd`) Build Target for `haldir-sentinel`

- **Release Matrix Addition (`.github/workflows/release.yml`)**:
  - Added optional **`haldir-sentinel-linux-x64-v3-musl`** (`-C target-cpu=x86-64-v3`) alongside existing portable `haldir-sentinel-linux-x64-musl` (SSE2) and `haldir-sentinel-linux-arm64-musl` — zero `unsafe`, zero Rust code changes, same `< 512,000 B` (`500 KiB`) hard size gate, ELF hardening checks (`GNU_RELRO`, NX, `DYN`, `0 INTERP`, `0 NEEDED`), `objdump` `vpmaddwd > 0` CI verification, `SHA256SUMS`, and Sigstore provenance attestation.
- **Proxmox KVM BEFORE vs AFTER Verified (`VM 906`, Ryzen 9 9950X, `--cpu host --balloon 0`, ASLR off; purged cleanly)**:
  - Stripped static musl PIE: `378,024 B` (`x64`) -> **`392,232 B` (`383.04 KiB < 500 KiB` PASS)**, `.tar.gz` `167,719 B`, `pmaddwd=0` -> **`vpmaddwd=7`**, `ymm_ops=10,434`, `13/13` `haldir-sentinel` unit tests passing under `-C target-cpu=x86-64-v3`.
  - Hardware vPMU `perf stat` (`--workers 1` pinned core `0`, `8k` infs): **`-49.3%` CPU cycles** (`7.72B -> 3.91B`), **`-45.1%` instructions** (`28.10B -> 15.41B`), IPC `3.64 -> 3.94`, user CPU `1.300s -> 0.621s` (**`2.09×`**).
  - Live 8-client Unix socket (`sentinel-v3.hmdl`, Landlock `ABI::V5` ON, `idle_ticks=0`): `1w` **`5,742 -> 10,962 inf/s`** (`0.0912 ms/inf`, **`1.91×`**), `4w` **`20,509 -> 39,491 inf/s`** (**`1.93×`**), `8w` **`39,398 -> 72,138 inf/s`** (**`1.83×`**) — **100% bit-exact verdict SHA-256 parity** on `1w`/`4w`/`8w`; `auto` (`16w`) **`63,129 -> 89,707 inf/s`** median / **`97,141 inf/s`** peak (**`538k–583k events/s`**, **`1.42×`**, `Pss 8.95 -> 23.96 MiB`).

## Haldir Sentinel v3 Full-Fleet Calibration & Stealth Tarpit v2 + Anti-`webfetch` Hardening

- **Zero-PII Behavioral Signal Upgrades (`haldir-sentinel-proto`, `haldir-core`, `haldir-http`) — 100% wire & `.hmdl` v1 compatible**:
  - Added `FLAG_UA_COHERENCE_MISMATCH` (`1 << 4`), post-response HTTP status flags (`FLAG_STATUS_4XX`/`FLAG_STATUS_404`/`FLAG_STATUS_AUTH_ERR`, `bits 5..=7`) wired into `haldir-http` inline responses (`sentinel_hook.rs`, `inline_proxy.rs`) and `caddy_extract.rs`, semantic path buckets (`/wc-api/`, `/webhook` -> `4`; `/?wc-ajax=` -> `2`), WooCommerce query API auth presence (`consumer_key`+`consumer_secret`), and social/uptime crawler bucketing (`facebookexternalhit`, `UptimeRobot` -> `6`).
- **Trainer Calibration, Real Attacker Extraction & Full 7-Server `sentinel-v3.hmdl` (`haldir-sentinel-train`)**:
  - Added label smoothing (`0.04`, finite-difference verified across all 38 tensors), `50%` status-bit dropout augmentation (zero `forward_auth` skew), post-training validation-NLL temperature scaling (`calibrate.rs`, folded into `cls_head` prior to INT8 quantization at zero runtime cost), `extract-caddy --mode attack` + `train --attacks`, empty `haldir_decision: ""` fix for passive Caddy nodes (`funer24`), spoofed-Chrome benign filtering, and upgraded synthetic generators (`sim_benign.rs`, `sim_attacks.rs`, `sim_attacks_web.rs`).
  - Trained & verified `~/.haldir-mesh-pki/sentinel-v3.hmdl` (`model_id=56d8072d01791796fad17d9accc6aa88`, `ML-DSA-65` verified; temp `.hds` wiped) on **all 7 servers' historical logs** (`2,663,288` real reqs -> `150,247` real benign + `1,189` real confirmed attacks) + `84,000` synthetic = **`235,436` windows** (`193,181` train / `42,255` val, zero session overlap):
    - Held-out val `tarpit (>= 0.9200)`: **`0.0034%` benign FPR** (`1/29,368`), **`99.75%` attack recall**; `anomaly_mse_q16 = 43179` (`0.6589`).
    - Blind live unseen tail across all 7 servers (`594` sessions): **`0.00%` FP** (including `WooCommerce API Client-PHP` & payment webhooks).
    - 19-scenario OOD A/B (`v2 -> v3`, `570` windows + 20-user CGNAT, bit-exact `1w` vs `4w` parity `b587decdd5e8275b`): Benign FPR **`4.81% -> 0.00%` (`0/270`, `B9` PASS)**, Precision **`89.76% -> 100.00%`**, F1 **`57.43% -> 88.89%`** (`100.0%` tarpit recall on `R1`/`R3`/`R5`/`R6`/`R7a`/`R7b`/`R8`/`R9`).
  - *Next recommended validation*: run the independent `scripts/eval-sentinel-proxmox.sh` suite against `sentinel-v3.hmdl` (without training on its scenarios) before promoting any production node out of `mode = "shadow"`.
- **Haldir Stealth Tarpit v2 & Anti-`webfetch` Decoy (`haldir-core`, `haldir-http`, `haldir-cli`)**:
  - Replaced obvious LLM tarpit tells (`revision archive`, `paginated cursor`, `ref-...`, fake `Reference|Section|Status|Revision` table) in `tarpit/{maze,camouflage}.rs` with site-native `<article class="entry-card">` cards and realistic cache comments.
  - Added path-aware polymorphic exploit decoys (`exploit_traps/decoy.rs`, `waf_bridge.rs`, `standalone.rs`) emitting distinct realistic WordPress `readme.txt`/`changelog.txt` per plugin slug with unique per-path stateless bearer canaries, plus per-`(session, path, chunk)` tarpit jitter (`0.35×..1.65×`).
  - Added opt-in hot-reloadable `http.wp_users_decoy` (enabled in `haldir init --profile wordpress`) intercepting unauthenticated `/wp-json/wp/v2/users` (`webfetch` clean-IP recon) with realistic synthetic WordPress user JSON + verifiable `/author/...` route canaries while letting authenticated WP admins (`Cookie`/`Authorization`) pass untouched (`0%` FP).

## Haldir Sentinel Independent Behavioral Eval (`fc842f3` + `sentinel-v2.hmdl`) — Gate FAILED

- **New suite**: `scripts/eval-sentinel-proxmox.sh` + `scripts/sentinel_eval/` (30 scenarios written without `gen-sim`, real `haldir` + `haldir-sentinel`, real-time HTTP, ephemeral `VM 908`, purged). Exit `3` = gate failed. Reports go to `tmp/e2e/<label>/` (git-ignored).
- **Result** (1,208 sessions, 42,966 requests per lane, `mode = "tarpit"`, gates: benign `<= 1%`, attacks `>= 95%`):
  - Caddy header order: benign diverted `65/528` (`12.3%`), attacks diverted `122/480` (`25.4%`). Nginx header order: `88/528` (`16.7%`) and `162/480` (`33.8%`).
  - `gen-sim`-style controls: `120/120` bots, `0/40` humans. The `19/19` audit does not generalize to these scenarios.
  - False positives (Caddy): `erp_sync` `40/40`, `mobile_app` `19/40`, `webhooks` `3/40`, `shopper` `2/40`, `shopper_private_mode` `2/40`. Nginx adds `forgot_password` (`42%`).
  - Missed at `0%` in every lane: `agent_no_assets`, `tls_impersonator`, `llm_fetcher`, `rotating_ua`, `rotating_ua_cookies`, `order_idor`, `coupon_bruteforce`.
  - Ablation: a `gen-sim` Playwright agent stays at `40/40` with real Chrome headers or any single behavior change; removing API calls, following referers, using `/prodotto/` slugs AND human-like jitter together drops it to `1/40`.
  - Runtime is healthy: `0` dropped events, `0` request errors, check p99 `1.25 ms`, sidecar PSS `<= 15.9 MiB`, fail-open PASS.
- **Not covered**: real production traffic, and the uncommitted response-status/trainer work present in the tree during this run.
- **Guidance**: keep `sentinel.mode = "shadow"`; re-run this suite against any retrained model without training on its scenarios.

## Haldir Sentinel `pmaddwd` SIMD Kernels, Linux `poll(2)` & Lock-Free Multi-Core Worker Pool

- **Pure-Safe `pmaddwd` SIMD & Branchless Quantization (`Cargo.toml`, `crates/haldir-sentinel/src/matmul.rs`)**:
  - Pinned `[profile.release.package.haldir-sentinel] opt-level = 3` and shaped `dot_row_i8` (`as_chunks::<32>()`/`<16>()` `i16*i16 -> i32`) so LLVM emits full 128-bit `movdqu` + `pmaddwd` + `paddd` on portable x86_64 SSE2 (`vpmaddwd` on AVX2/AVX-512) with zero `unsafe` and bit-exact `to_bits()` parity across 15 matrix shapes (`test_linear_i8_simd_bit_exact_across_all_shapes`).
  - Added branchless `round_clamp_i8` inside `quantize_activations_i8` (exhaustively verified `0` diffs across all 2.18B `f32` values in `[-128.0, 128.0]`, eliminating `2.66%` libm `roundf` overhead to `0.00%`).
- **Kernel `poll(2)`, `4 KiB` Buffered Reads & Optional Lock-Free IP-Sharded Worker Pool (`server_io.rs`, `workers.rs`, `server_multi.rs`, `server.rs`, `window.rs`, `main.rs`)**:
  - Replaced Linux `thread::sleep(2ms)` polling with `rustix::event::poll` (zero new crates, zero idle CPU ticks), upgraded `PeerSlot` to `4 KiB` buffered reads (up to 36 frames per `read(2)` syscall) and bounded `128 KiB/peer` `VecDeque<u8>` outbound queues.
  - Added `--workers <1..=32 | auto>` (default `1`; `auto` clamps `available_parallelism()` to `1..=16`): routes events by `shard_for_actor(&ip_or_v6_64(&actor_ip))` so Level A `(ip, session_fp)` and Level B `/64` windows stay serialized on one shard with zero cross-thread locks, shares one `Arc<SentinelModel>` across all workers, enforces exact `Heartbeat` multi-shard flush barriers, bounds per-shard LRU capacities, and spawns workers strictly after pre-thread Linux Landlock `ABI::V5` confinement.
- **Proxmox KVM 2-Round BEFORE vs AFTER Verified (`VM 906`, Ryzen 9 9950X, `--cpu host --balloon 0`, ASLR off; VM destroyed `--purge`)**:
  - Stripped `x86_64-unknown-linux-musl` Static PIE: **`378,024 B` (`369.16 KiB`)** (`< 512,000 B` hard CI gate, `GNU_RELRO`, NX, `Type: DYN`, `0 NEEDED`).
  - Live 8-client socket benchmark (exact bit-for-bit verdict parity across all worker counts): `v0.3.0` `1w` `1,249.1 inf/s` -> Round 1 `1w` `3,835.0 inf/s` -> **Round 2 `1w` `5,781.9 inf/s` (`0.173 ms/inf`, `4.63×`)** -> `4w` **`22,814.2 inf/s` (`18.26×`)** -> `8w` **`25,958.9 inf/s` (`20.78×`)** -> `auto` (`16w`) **`43,753.5` burst / `54,658.9 inf/s` (`327,954 events/s`, `43.76×`, `-47.5%` `perf` cycles vs Round 1)**, with `Landlock NoNewPrivs=1` on `17/17` threads, `idle_cpu_ticks_1s = 0`, and peak Linux `Pss = 23.75 MiB`.

## Haldir Sentinel (`v0.3.0` Release) — Model Hardening (`sentinel-v2.hmdl` 19/19 Heavy + OOD Pass), Full Docs & Proxmox Release Verification

- **Model Hardening & Blind Generalization (`crates/haldir-sentinel-train/src/{caddy_extract,sim_benign,sim_attacks}.rs`)**:
  - Split `sim_benign.rs` (desktop/mobile browsers, iOS/Android PWA AJAX polling, authenticated cached-asset SPAs, single-section & mixed good crawlers, payment webhooks) and generalized `sim_attacks.rs` (desktop Chrome/Firefox/Safari Playwright AI agents, human-jitter rotating-browser-UA scrapers across custom URL structures, single-UA CLI harvesters, full-browser-header ultra-slow credential stuffers across Chrome/Firefox/Safari, and weird-method 0-day API loops); filtered empty-UA non-GET auth POST bots in `caddy_extract.rs` so live login bots never poison benign training sets.
  - Trained & verified `sentinel-v2.hmdl` (`model_id=cf8d389c218c007fccf621c166a3a4db`, `2,140,493 B`, `ML-DSA-65` verified; `2,380` strictly held-out real 6-server benign windows + `12,000` hardened sim windows, `11,490` train / `2,890` val): `tarpit (>= 0.9200)` `benign_fpr=0.0000%`, `attack_recall=100.00%`.
  - **Heavy Adversarial + Blind OOD Generalization Audit (`19/19 PASS`)**: `0.0%` FP on `B1..B7`, `OOD_B1..B3`, and 10-shopper Corporate CGNAT; `100.0%` tarpit recall on `R1..R5` and `OOD_R1..R4`; `0.35%` (`7/1,974`) across 6 servers' unseen tail logs; `29,086 events/sec` on 50,000-event / 10,000-IP saturation flood.
- **Public Docs Site (`docs-site/`) & Version `0.3.0`**:
  - Added dedicated `docs-site/src/content/docs/docs/sentinel.mdx`, updated `astro.config.mjs`, `DOC_ORDER`, `HomeLanding.astro`, `llms.txt.ts`, `README.md`, `CHANGELOG.md`, and 6 docs pages to `v0.3.0` (`20` Kani proofs, `15` fuzz targets, `7` kill-chain layers, `8.95 MiB` + `203.7 KiB` Sentinel).

## Haldir Sentinel (`v0.3.0` target, `feat/haldir-sentinel`) — Release Packaging, Proxmox KVM Verification & Real Fleet Calibration

- **Release Packaging (`.github/workflows/release.yml`)**:
  - Added `build-sentinel` (`haldir-sentinel-linux-{x64,arm64}-musl.tar.gz`, nightly `build-std=std,panic_abort` + `optimize_for_size` + `panic=immediate-abort`, bundling `haldir-sentinel` + `deploy/systemd/haldir-sentinel.service`, hard CI gate `test "$SENTINEL_BYTES" -lt 512000`) and `build-sentinel-train` (`haldir-sentinel-train-linux-{x64,arm64}-musl.tar.gz`, stable `1.98` `-O3` release), automatically included in `SHA256SUMS`, Sigstore provenance attestations, and GitHub Release assets.
- **Proxmox KVM Linux `6.12.118` Verification (`AMD Ryzen 9 9950X`, `VM 906` purged cleanly)**:
  - `cargo test -p haldir-sentinel --locked` (`3 + 7` pass) and `cargo test -p haldir-cli --test sentinel_sidecar_e2e --locked` (`4` pass).
  - Stripped `x86_64-unknown-linux-musl` Static PIE `haldir-sentinel`: **`208,632 B` (`203.74 KiB`)** (`text=203,854`, `data=2,168`, `bss=4,280`, `.tar.gz`: `92,201 B`), `GNU_RELRO`, NX, zero `INTERP`/`NEEDED`; `haldir` (`--features ebpf`): **`9,388,304 B`** (`+53,752 B` / `+52.49 KiB` vs live `v0.2.25` `9,334,552 B`).
  - Live Landlock `ABI::V5` (without `--no-sandbox`): `NoNewPrivs=1`, `stderr=''`, `idle_cpu_ticks_1s=0`.
  - Single-core CPU inference (`300` windows, pinned core `4`): mean **`1.4183 ms`**, p50 `1.4012 ms`, p95 `1.4992 ms`, p99 `1.5224 ms`.
  - Live A/B `/_haldir/check` (`32,000` reqs, 16 threads): baseline `10,529.9 req/s` (p50 `1.223 ms`, p99 `4.964 ms`, PSS `12,564 kB`) vs streaming `32,300` events live to `haldir-sentinel` `10,497.4 req/s` (`-0.31%`, p50 `1.221 ms` / `-0.16%`, p99 `4.979 ms` / `+0.30%`, `haldir` PSS `12,600 kB`, `haldir-sentinel` live PSS **`4,680 kB` / `4.57 MiB`**).
- **Real 6-Server Fleet `sentinel-v1.hmdl` Calibration (offline `~/.haldir-mesh-pki/`, temp `.hds` deleted)**:
  - Streamed read-only zero-PII Caddy windows from `nowhopstore` (`2,926`), `dmluxurybrands-com` (`2,500`), `franzstore` (`783`), `modernist-shop-com` (`262`), `evbets` (`76`), and `evbets-staging` (`14`) = `6,561` real benign + `8,000` synthetic (`gen-sim --seed 42`) = `14,561` total (`11,684` train / `2,877` val, zero session overlap).
  - 12 epochs (`lr=0.002`, `batch=32`, `1m51s`): `cls_loss 0.0949 -> 0.0001`, `ae_loss 0.3396 -> 0.0176`; held-out `tarpit (>= 0.9200)` `benign_fpr=0.0000%`, `attack_recall=100.00%`; `shadow (>= 0.7500)` `benign_fpr=0.0596%`, `attack_recall=100.00%`; `anomaly_mse_q16=98683 (1.5058)`; verified `ML-DSA-65` `.hmdl v1` (`model_id=93aeaa099ac2fedc7823539f408c96a3`, `2,140,493 B`).
  - *Note*: Attack validation classes are synthetic (`gen-sim`), so deploy in `mode = "shadow"` first to gather real attacker traces before enabling `tarpit`.
- **Mandatory Gate (`./scripts/verify-all.sh`)**: **PASS** (exit `0`, 8/8 invariants across `328` files/`15` entrypoints, shell syntax, `test-install.sh`, Clippy `-D warnings`, full `cargo test --workspace`, `everystate` TLA+, 200-seed DST `0` violations, `haldir eval` `F1=0.9091` / `0.0000` FP; Kani skipped locally).

## Verified `v0.2.25` Ultra-Compact `build-std` + `panic=immediate-abort` Linux Releases

- **Zero-Loss Stdlib Size Compaction (`.github/workflows/release.yml`)**:
  - Enabled `-Z build-std=std,panic_abort -Z build-std-features=optimize_for_size` + `-Z unstable-options -C panic=immediate-abort -Z location-detail=none` (with `git diff --exit-code Cargo.lock`) across all 4 Linux release targets while keeping CI/tests/Clippy/TLA+/Kani 100% on Rust stable `1.98`.

## Verified `v0.2.24` Zero-Loss Linux Binary Size & RSS Optimization (`-45.5%` ELF, `+2.0%` HTTP RPS)

- **Proxmox KVM 16-vCPU A/B Profiling (`size-before-v0223` → `size-after-v0224`, `VM 906` purged)**:
  - Plain release ELF: `21,090,800 B` (`20.11 MiB`) → **`11,502,064 B` (`10.97 MiB`, `-45.5%`)**; full release-flags x86_64 GNU (`--features ebpf`, `lld --icf=safe`, `CFLAGS="-Os"`, `LIBSQLITE3_FLAGS`): **`11,406,096 B` (`10.88 MiB`, `4.88 MiB` `.tar.gz`, `.text` `-54.9%`)** with all Full RELRO/BIND_NOW/PIE/NX checks passing.
  - Hot path zero regression: live `/_haldir/check` `10,198 → 10,402 req/s` (`+2.0%`), `p50 1.25 → 1.22 ms` (`-2.8%`), `p99 5.24 → 5.11 ms` (`-2.4%`), `callgrind` Ir `473.1M → 473.1M` (`0.0%` delta).
  - Stripped redundant `.debug_*` from `haldir-ebpf.o` via `llvm-strip -g` while verifying `.maps`/`.BTF`/`xdp` preservation.

## Verified `v0.2.23` Atomic `uid:gid` Config Preservation & 100% 6-VM Proxmox KVM Autonomous Mesh

- **Promoted Proxmox KVM `C14` Finding (`peer_revoke.rs`, `peer_apply.rs`, `init.rs`)**:
  - Caught live on 6-VM Proxmox KVM `C14` (`sudo haldir peer revoke` replacing `0640 root:haldir` `/etc/haldir/haldir.toml` with `0640 root:root`, causing `User=haldir` `SIGHUP` reload `os error 13: Permission denied`). Hardened all three atomic config writers with symlink rejection, PID-unique `create_new(true)` + mode-at-creation, `fsync`, and `uid:gid` (`chown`) preservation, plus regression assertions in `autonomous_mesh_e2e.rs` and `request_queue_size = 256` in `scripts/e2e_suite/harness.py`.

## Verified `v0.2.22` Enterprise Autonomous Self-Healing Post-Quantum Mesh

- **Pillar 1 — Dead-Letter Local Ban Durability & Autonomous Self-Healing (`ops_ops.rs`, `peer_anti_entropy.rs`)**:
  - Updated `op_list_active_enforcements`, `op_unban_ip`, and `op_unban_cidr` to cover `status IN ('pending', 'delivered', 'dead_letter')` so unexpired local bans NEVER drop across restarts during remote sink outages. Added `op_requeue_unexpired_dead_letters` invoked autonomously when an offline peer recovers (`DOWN -> UP`), incrementing `haldir_peer_self_heal_requeued_total`.
- **Pillar 2 — Boot-Time & Periodic Anti-Entropy Snapshot Catch-Up (`peer_mesh.rs`, `peer_client.rs`, `peer_anti_entropy.rs`)**:
  - Added authenticated `GET /_haldir/ingest/peer-snapshot` and background anti-entropy loop (`enforce.peer_anti_entropy_secs = 300`, initial boot catch-up) so brand-new or wiped nodes converge automatically over PQ-mTLS + `ML-DSA-65` (`status = 'delivered'`, zero gossip storms, honoring local `allowlist_cidrs`, `peer_revoked_node_ids`, `shadow_mode`).
- **Pillar 3 & 4 — Federated Cluster Unban & Instant Compromised-Node Revocation (`peer_mesh.rs`, `peer_tls_verify.rs`, `peer_revoke.rs`)**:
  - Added `POST /_haldir/ingest/peer-unban` and `haldir unban <target> --cluster` (IP & CIDR). Added pure-Rust `RevokingClientCertVerifier` enforcing `http.peer_tls_revoked_serials` inside the PQ-TLS 1.3 handshake before HTTP bytes flow, plus `http.peer_revoked_node_ids` (`403 Forbidden`) and `haldir peer revoke` (`SIGHUP` zero-downtime reload, `0` restart!).
- **Pillar 5 & 6 — Fleet Health, Cert Expiry Guard, Cross-Server Kill-Chain Report & 19th Kani Proof (`peer_status_cmd.rs`, `report/fleet.rs`, `classifier/peer_mesh.rs`)**:
  - Added `GET /_haldir/ingest/peer-health`, `haldir peer status`, `haldir doctor` `peer_cert` expiry check (`< 30d` warn / expired fail), `GET /_haldir/ingest/peer-audit`, `haldir report --fleet` (cross-server stolen canary `CRITICAL` campaign correlation), `haldir top` PQ Mesh row, **19th Kani CBMC proof** (`verify_peer_revocation_and_anti_entropy_safety`), and 5-scenario Zero-Mock E2E suite (`autonomous_mesh_e2e.rs`).

## Verified `v0.2.20`–`v0.2.21` Universal Stack Zero-Touch Setup, OpenJDK `jspawnhelper` Fix & 2-Command PQ Mesh

- **Tetragon Universal Stack `--auto-detect` + OpenJDK `jspawnhelper` & Fileless `memfd` Hard-Kill (`tetragon_detect.rs`, `tetragon_policy.rs`)**:
  - Closed Linux 6.1/6.12 fileless `memfd` bypass (`sys_execve` `/proc/`+`/dev/fd/` + `sys_execveat` `CAP_SYS_ADMIN NotIn`, verified 17/17 single-node Proxmox KVM E2E).
  - Closed OpenJDK 13–25 `ProcessBuilder` / `Runtime.exec` bypass uncovered in 8-backend Proxmox soak `P06` via `expand_java_spawn_helpers` (auto-pairing `<jvm_home>/lib/jspawnhelper` alongside every `.../bin/java` entry) and added `--auto-detect` scanning live `/proc/*/exe` + symlinks while gating shared Python web workers (`gunicorn`/`uvicorn`/`django`/`fastapi`) with `CAP_SYS_ADMIN NotIn` for `0%` FP on root OS daemons.
- **Zero-Touch Universal Stack Installer (`stack_detect.rs`, `init.rs`, `scripts/install.sh`, `deploy/proxies/apache2.conf`)**:
  - Added `haldir init --auto` and `install.sh --systemd --auto` auto-detecting all 7 reverse proxies (**Nginx, Caddy, Apache2/httpd, Traefik, Envoy, HAProxy, K8s**) and major backend stacks (**WordPress, Laravel, PHP, Node.js, Next.js, Python, Java, Ruby, Go, .NET**), generating production-hardened `haldir.toml` (`forward_auth`, `waf.mode = "tarpit"`, `script_probe_threshold = 6`, `response_dlp_enabled = true`, `nat_safe_inline_blocking = true`, `ipv6_prefix_ban_len = 64`, `exploit_traps = true`) without mutating live proxy configs.
- **2-Command Offline-CA Post-Quantum Mesh (`peer_bundle.rs`, `peer_apply.rs`, `secrets.rs`, `install.sh --peer-bundle`)**:
  - Added `haldir peer pack` (mode-`0600` JSON bundle or `haldir-mesh-v1:...` token, strictly excluding `peer-ca.key`), `haldir peer apply` (atomic validated TOML update, `0600` keys, isolated `table inet haldir_peer_stealth` nftables, optional systemd `30-peer.conf`), and `<data_dir>/haldir-peer.key` fallback in `load_secrets_for_config`.

## Verified `v0.2.19` Self-Contained PQ-TLS 1.3 & mTLS Peer Federation (Zero VPN / Zero Tailscale)

- **Native PQ-TLS 1.3 + Optional Mandatory mTLS (`haldir-core`, `haldir-enforce`, `haldir-http`, `haldir-cli`)**:
  - Added `http.{peer_tls_cert_path, peer_tls_key_path, peer_tls_client_ca_path}` (`tls.rs`, `listener.rs`, `reload.rs`) wrapping `http.peer_listen_addr` in TLS 1.3-only `aws-lc-rs` (`X25519MLKEM768`), strict `WebPkiClientVerifier` mTLS, per-IP Slowloris caps, and zero-downtime `SIGHUP` peer certificate rotation.
  - Added `enforce.{peer_ca_cert_path, peer_client_cert_path, peer_client_key_path}` (`peer_tls.rs`) pinning `PeerSyncEnforcer` exclusively to the private Mesh CA with TLS 1.3 + mTLS client auth, and fail-closed rejection of plain `http://` targeting public IPs/DNS (`is_private_or_mesh_peer_ip`, verified in Kani).
  - Added zero-dependency pure-Rust Ed25519 RFC 5280 PKI CLI (`haldir peer init-tls` & `haldir peer issue-cert`, `peer_pki.rs` + `peer_asn1.rs`), mandatory NIST FIPS 204 `ML-DSA-65` dual-signing/verification (`http.peer_ml_dsa_verify_keys`, `X-Haldir-Signature-ML-DSA-65`), pre-TLS `http.peer_allowed_cidrs` gate, pre-Tokio Linux Landlock `ABI::V5` peer cert/secret allowlisting (`sandbox.rs`), `haldir doctor` `peer_tls` / `svc_perms` / `0600` diagnostics, and Zero-Mock 2-node PQ-mTLS + `ML-DSA-65` + `SIGHUP` cert-rotation E2E tests (`peer_federation_e2e.rs`).
- **Tetragon Anti-RCE `php-fpm8.4` Master Safety, Symlink Hardening & 15-Domain Proxmox Soak Suite**:
  - Removed `Sigkill` from `sys_memfd_create` even in `--mode enforce` (fileless `fexecve` remains hard-killed by `security_bprm_check` `/memfd:`, `/proc/self/fd/`, `/dev/fd/`), added `matchCapabilities` (`Effective` `NotIn`) exclusions for `CAP_SYS_ADMIN` / `CAP_SYS_PTRACE` / `CAP_SETUID` so privileged `php-fpm8.4` masters (`request_slowlog_timeout` `ptrace` + startup `memfd_create`) are never killed while unprivileged `www-data` workers (`CapEff=0`) remain killed, added symlinked `/python3.10..14` + `/nc.openbsd`/`/nc.traditional` + `/usr/sbin/php-fpm`, added Linux `< 5.14` `haldir doctor` warning, and extended `scripts/e2e_suite/` with real `php-fpm8.4` soak (`D11`) and 2-node PQ-mTLS+`ML-DSA-65` soak (`D15`).

## Verified `v0.2.18` Peer-to-Peer Threat Federation ("Herd Immunity")

- **Isolated Peer Listener & Outbound Mesh Sink (`haldir-core`, `haldir-enforce`, `haldir-http`, `haldir-cli`)**:
  - Added optional `http.peer_listen_addr` (serves ONLY `POST /_haldir/ingest/peer-sync` + `GET /healthz`, returning `404` on `/metrics`, `/_haldir/admin/*`, and `/_haldir/check`), `enforce.{peer_urls, peer_secret_env, peer_timeout_ms}`, strict timestamp-bound `v2` HMAC-SHA256 (`X-Haldir-Timestamp` ±300s, zero legacy fallback), and fail-closed `HALDIR_PEER_SECRET` / `HALDIR_PEER_SECRET_FILE` secret loading.
- **Loop-Free Durable Sync, Safety Invariants & 18th Kani Proof (`haldir-core`, `haldir-storage`, `haldir-cli`)**:
  - Persisted received peer bans directly into SQLite WAL (`op_record_peer_sync_durable`) as `status = 'delivered'` (`trip_id = NULL`, zero schema migration), guaranteeing zero gossip ping-pong loops while surviving restarts and supporting `haldir unban`.
  - Enforced receiver-local `allowlist_cidrs` precedence (`InvAllowlistProtected`), self-originated `origin_node_id` drop, disallowed node-local action rejection, `shadow_mode` parity, live `SIGHUP` `peer_secret` + `allowlist_cidrs` reload, `haldir doctor` `peers=` + `peer_bind` wildcard warning, Prometheus/TUI counters (`enforcer_peer_ok`, `peer_sync_applied`), the **18th Kani CBMC proof** (`verify_peer_sync_allowlist_and_action_safety`), and full 2-node Zero-Mock E2E coverage (`crates/haldir-cli/tests/peer_federation_e2e.rs`).

## Verified `v0.2.17` Zero-Dictionary Structural Webshell & Probe Traps

- **Layer 1 — Zero-Allocation Structural Webshell & Leak Grammar (`crates/haldir-core/src/exploit_traps/structural.rs`)**:
  - Catches arbitrary unnamed webshells and backup/dump probes on request #1 with `0.00%` FP across 29,969 replayed production requests: W^X non-executable directories (`wp-content/{uploads,upgrade,upgrade-temp-backup,cache,languages,ai1wm-backups,backups,backup}`, `wp-includes/{assets,images,css,js,fonts}`, `wp-admin/{images,css,js}`, `storage/{logs,media,framework}`, `uploads/`), path-stutter recursion (`cache/cache/…/*.php`, `includes/includes/*.php`), quarantine/backup/dump suffixes (`*.php.{suspected,bak,old,orig,save,swp,swo,dist,disabled,tmp,backup,txt}`, `*.php~`, `.env.*`, `.sql*`, `.sqlite*`), and hex-prefixed webshells (`0x<hex+>.php`).
- **Layer 2 & 3 — Pure Sans-IO `ScriptProbeGuard` + Inline Upstream `404` Probe Guard (`crates/haldir-core/src/waf/script_probe.rs`, `crates/haldir-http/src/waf_enforce.rs`)**:
  - Added `waf.script_probe_threshold = 6` (`0` disables, max `32`), `WafFindingKind::{ScriptProbeFlood, NotFoundProbeFlood}`, O(1)-bounded `ScriptProbeGuard` (`MAX_SCRIPT_PROBE_IPS = 8192`, 120s window, fixed `[u64; 32]` hash slots, zero per-IP heap strings), core CMS script & authenticated `/wp-admin/` (`wordpress_logged_in_`) zero-FP exemptions, IPv6 `/64` prefix keying, WAF NAT escalation parity, 17th Kani CBMC proof (`prove_script_probe_guard_bounded_no_overflow_and_dedup`), `fuzz_waf` coverage, and `haldir top` `Probe:` display.

## Verified `v0.2.16` IPv6 `/64` `TarpitCidr` Escalation, `haldir doctor` Service-User Perms & Full Docs Sync

- **End-to-End `EnforcementAction::TarpitCidr` & IPv6 `/64` Privacy-Rotation NAT Escalation (`haldir-core`, `haldir-enforce`, `haldir-storage`, `haldir-http`, `haldir-cli`, `haldir-sim`)**:
  - Updated `formal/tla/HaldirSafety.tla` (`EscalateTarpitCidr`, `XdpCidrMapValues`, 224.6M states verified via `everystate`), `crates/haldir-sim/examples/export_tla_trace.rs` (`HaldirSafetyTrace` 37/37 refinement states), and added the **16th Kani CBMC proof** (`verify_ipv6_prefix_tarpit_and_drop_cidr_invariants`).
  - Added `EnforcementAction::TarpitCidr { cidr, ttl_secs }`, `tarpit_action_for_actor`, `ipv6_prefix_cidr_for_ip`, deterministic LPM `active_cidr_verdict` + `BanTable::{active_session_count_for_cidr, has_active_cidr_rule, escalate_rehydrated_nat_sessions_with_ipv6_prefix}` (`ban_table/nat.rs`), XDP `ACTION_PASS_TO_TARPIT` planning, CrowdSec `Range` + OCSF `tarpit_cidr` delivery (while L3 firewalls & Cloudflare skip `TarpitCidr`), SQLite `op_unban_cidr`, and live NAT `/64` escalation in `haldir-http/src/persist.rs`.
- **Non-Root Service Config Permission Diagnostics in `haldir doctor` (`crates/haldir-cli/src/doctor_perms.rs`)**:
  - Promoted live Cycle-20 incident (`0600 root:root` `/etc/haldir/haldir.toml` causing `SIGHUP` `EACCES` for `User=haldir`) into zero-`unsafe` POSIX service-user checks (`svc_perms`) validating parent dir traversal (`+x`) and config/TLS readability (`+r`), plus symlink & world-writable (`0666`) warnings.
- **Full Documentation, Ledger & Docs-Site Alignment (`v0.2.7` → `v0.2.16`)**:
  - Synced `docs/PLANS.md`, `feature_list.json`, `docs/QUALITY_SCORE.md`, `docs/design-docs/index.md`, `README.md`, `CHANGELOG.md`, and `docs-site/` across all milestones from `v0.2.7` through `v0.2.16`.

## Verified `v0.2.15` Production Reboot-Race Fix (`auto-camouflage` Bounded Retry)

- **Auto-Camouflage Cold-Boot Retry (`crates/haldir-http/src/camouflage_probe.rs`)**:
  - Caught live on `modernist-shop-com` Cycle 35 (`04:00:45 UTC` daily OS reboot — all `22` bans rehydrated losslessly, but `camouflage_probe` timed out once before PHP-FPM warmed up `:8081` and never retried). Added bounded retry backoff (`[2s, 8s, 20s, 30s]`) with `Arc::ptr_eq` reload-cancellation and non-HTML short-circuit, proven via Zero-Mock TDD test `test_auto_camouflage_retries_after_transient_boot_503_and_activates`.

## Verified `v0.2.14` E2E-Discovered Linux 6.12 XDP Verifier Fix, Expired Outbox Re-Arming & 14-Domain Proxmox E2E Framework

- **Critical Linux 6.12 Kernel eBPF/XDP Verifier Fix (`crates/haldir-ebpf/src/main.rs`)**:
  - Caught live on Proxmox Debian 13 KVM (`6.12.118`) by the new `D12` E2E test (`R8 !read_ok` in `BLOCKLIST_V6` + `BLOCKLIST_CIDR_V6`). Split exact-match and CIDR-fallback evaluations cleanly so zero uninitialized registers cross `bpf_ktime_get_ns()` and exact hits skip the second LPM-trie lookup.
- **Critical Repeat-Offender Ban Persistence Fix (`crates/haldir-storage/src/store/ops_outbox.rs`)**:
  - Caught live on `modernist-shop-com` Cycle 19 audit (`6 -> 3` bans across restart): replaced `INSERT OR IGNORE` with conditional `ON CONFLICT(idempotency_key) DO UPDATE ... WHERE expired` (proven via TDD test `test_expired_outbox_idempotency_key_rearms_after_restart_without_losing_active_dedup`).
- **14-Domain Reproducible Proxmox KVM E2E Torture Suite (`scripts/e2e-proxmox.sh`, `scripts/e2e_suite/`)**:
  - Covers every single Haldir surface (D01..D14) with zero mocks, structured Markdown/JSON matrix output, and automatic `--purge`.

## Verified `v0.2.13` Tetragon Anti-RCE Linux 6.12 eBPF & Zero-FP Fix (Proxmox KVM Lab + Prod Soak)

- **Promoted 2 Real Findings from Proxmox Debian 13 KVM Lab (`6.12.118`) & Live Cycle 17 Prod Soak**:
  - Switched `matchBinaries` from `Prefix` to `In` (`tetragon_policy.rs`) — resolves Linux 6.12 `string_prefix_map_8` 8-map overflow with `--app-dir` + `--deny-egress` and slashes BPF RAM 5× (`4.95 MB -> 910 kB`), verified live with 6/6 kernel `SIGKILL (-9)` exploit kills + 0% FP benign worker pass on VM `906`.
  - Removed bare `/usr/bin/python` from `DEFAULT_BACKEND_BINARIES` (replaced with explicit `php-fpm8.{0..4}`, `gunicorn`, `uvicorn`, `node`, `nginx`, `apache2`, `httpd`, `caddy`, `java`, `ruby`) so root OS Python daemons never false-positive.

## Verified `v0.2.12` Backend-Agnostic Anti-0-Day RCE, Exfiltration DLP & Landlock Backend Sandbox

- **Inline Response Exfiltration / DLP Guard (`haldir-core`, `haldir-http`, `fuzz/`)**:
  - Pure Sans-IO `inspect_response_leak` (`response_dlp.rs`) + opt-in inline streaming interceptor (`haldir-http/src/response_dlp.rs`) blocking 0-day LFI (`/etc/passwd`, `/etc/shadow`), PEM private keys, `wp-config.php`/`.env`/AWS/DSN dumps, `/proc/*/environ`, and verbatim `uid=... gid=...` RCE output BEFORE reaching the client, plus `fuzz_response_dlp` (13th fuzz target), `haldir check --response-body`, `haldir doctor` `dlp=`, and `haldir top` `dlp=`.
- **Kernel eBPF Anti-RCE / Fileless / Privesc via Cilium Tetragon (`haldir-tetragon`, `haldir-cli`, `deploy/tetragon/`)**:
  - Added `haldir tetragon emit-rce-policy` (`detect`/`enforce` `Sigkill`, `--backend-binary`, `--app-dir` webshell-drop immutability, `--deny-egress`), bundled `deploy/tetragon/haldir-anti-rce-privesc.yaml`, and `[tetragon] detect_policies` ingestion with safe non-`DropIp` forensic correlation.
- **Pure-Rust Linux Landlock Backend Sandbox (`haldir sandbox -- <CMD>`)**:
  - Added zero-`unsafe` Landlock `ABI::V5` W^X + `PR_SET_NO_NEW_PRIVS` launcher (`crates/haldir-cli/src/sandbox_exec.rs`) confining any backend runtime (`php-fpm`, `node`, `python`, `java`, `go`, `ruby`) via safe `CommandExt::exec`.

## Verified `v0.2.11` Startup Rehydration NAT `Session -> IP` Escalation

- **Immediate IP Escalation on Boot for Pre-Existing Multi-Session Bans (`haldir-enforce`, `haldir-cli`)**:
  - Live re-test on `dmluxurybrands-com` showed that 5 session bans persisted prior to `v0.2.9` didn't escalate until a 6th session tripped, allowing a fresh `Chrome/136` UA through. Added `BanTable::escalate_rehydrated_nat_sessions` called during `HaldirRuntime::start` so any IP with `>= nat_escalation_sessions` active SQLite sessions immediately escalates to IP-level tarpit on boot (verified via Zero-Mock test `test_startup_rehydration_escalates_existing_multi_session_ip_to_ip_tarpit`).

## Verified `v0.2.10` Zero-FP WordPress & Env Recon Exploit Traps

- **Stop Plugin/Theme Version Fingerprinting on Request #1 (`haldir-core::exploit_traps`)**:
  - Promoted live pentest + scanner recon paths observed on `dmluxurybrands-com` (`/wp-content/plugins/*/readme.txt`, `/wp-content/themes/*/readme.txt`, `changelog.txt`, `/wp-content/debug.log`, `/wp-content/uploads/wc-logs/*`, `/wp-includes/wlwmanifest.xml`, `/.env.old`, `/.env.backup`) into zero-FP `ExploitTrapKind::WebshellProbe` (`exploit_traps/patterns.rs`) so even clean browser-header scanners get trapped on Request #1 before reading plugin `Stable tag:` versions.

## Verified `v0.2.9` NAT-Safe Automatic `Session -> IP` Escalation

- **Closed Live Pentest & Rotating-Bot Session Evasion (`haldir-core`, `haldir-enforce`, `haldir-http`)**:
  - Live pentest on `dmluxurybrands-com` (`2001:b07:6469:a5f6:...`) and live XML-RPC credential-stuffing bot (`119.156.99.158`, 28 rotated sessions) on `modernist-shop-com` showed that under `nat_safe_inline_blocking = true`, rotating User-Agent/headers creates fresh `ActorKey::Session` fingerprints that bypass prior session bans for the same IP.
  - Added `classifier.nat_escalation_sessions = 3` (`0` = disabled) in `ClassifierConfig`, lock-free `BanTable::{active_session_count_for_ip, has_active_ip_rule}`, and automatic IP-level `TarpitIp` escalation in `haldir-http/src/persist.rs` persisted durably to SQLite WAL (`haldir_nat_session_escalations_total`), preserving CGNAT isolation for 1–2 sessions and full `allowlist_cidrs`/`shadow_mode`/`unban_ip` invariants.
  - Verified live `v0.2.7 -> v0.2.8` binary upgrade zero-loss persistence on BOTH production servers (`dmluxury`: `12->12` bans, `allow 629->633`; `modernist`: `27->27` bans, `allow 1033->1043`, `webshell_probe 1->1`, `75/75` webshell scanner requests tarpitted).

## Verified `v0.2.8` Zero-FP Static-Asset Rate-Guard & Forward-Auth Method Fix

- **Zero-FP `AdaptiveRateGuard` Static-Asset Exemption (`haldir-core::waf`, `haldir-http`)**:
  - Promoted live Cycle 2 production study finding from `modernist-shop-com` (real Italian Fastweb shopper loading a WooCommerce gallery triggered 174 `adaptive_rate_limit` WAF detections due to Caddy v2 `not path /wp-content/*.jpg` not crossing `/`).
  - Implemented pure Sans-IO `is_clean_static_asset_request` (`crates/haldir-core/src/waf/anomaly.rs`) exempting only clean `GET`/`HEAD` static assets (and clean short `?ver=...` cache-busters) from `AdaptiveRateGuard` while still enforcing syntactic WAF, ban checks, and rate-limiting on dynamic pages, write methods, traversal, and PHP/JSP `PATH_INFO` spoofs (`/wp-login.php/fake.css`).
  - Fixed `/_haldir/check` (`auth_check.rs` + `proxy_headers.rs::select_check_method`) to honor trusted-proxy `X-Original-Method` / `X-Forwarded-Method` during WAF inspection instead of treating all reverse-proxy `forward_auth` subrequests as `GET`.
  - Verified live `v0.2.7` rollout & multi-restart persistence (`systemctl restart haldir`) on BOTH `dmluxurybrands-com` (`9 -> 9` bans, `allow: 19 -> 22`, `tetragon_grpc: 1021 -> 1349`) and `modernist-shop-com` (`19 -> 19` bans, `allow: 55 -> 60`, `tarpit: 1 -> 1`, `tetragon_grpc: 39 -> 52`).

## Verified `v0.2.7` Production Study Fixes & Fast CI/CD (`everystate` + Restart Persistence)

- **Full Ban & TUI Telemetry Persistence Across Restarts (`haldir-storage` V3, `haldir-cli`)**:
  - Added SQLite schema V3 `runtime_counters` (bounded at 512 keys, monotonic `MAX` upserts) and `PersistentMetrics` (`metrics_persist.rs`) flushing changed `haldir_*_total` counters every 10s and on graceful shutdown, merging SQLite baselines into `/metrics` on boot so `haldir top`, `haldir status`, and Prometheus counters survive restarts/upgrades seamlessly without resetting to 0.
  - Upgraded startup ban rehydration (`runtime.rs`) and `haldir top` (`top/discovery.rs`) to load BOTH `pending` and `delivered` unexpired enforcements (`list_active_enforcements_async`), and prevented `top/tui.rs` from wiping KPI cards to zero during a live daemon restart.
- **Live Production Fixes from `dmluxurybrands-com` (Linux 6.1) & `modernist-shop-com` (Linux 5.10)**:
  - Fixed `haldir doctor` Linux kernel check (`doctor_cmd.rs`) to inspect `/sys/kernel/security/lsm` instead of assuming Landlock on Linux < 5.13; fixed duplicate `Haldir haldir 0.2.x` header prefix in `status`/`doctor`; fixed duplicate RFC 8288 `Link` header in `wp_plugin.rs` behind `forward_auth`; added trailing POSIX newline to `haldir report --format json`.
- **CI/CD Speedup (-48% Critical Path: `4m 33s` -> `2m 22s`)**:
  - Switched `scripts/verify-tla.sh` and CI `formal-tla` to Rust `everystate v0.4.13` (SHA-256 verified, zero JVM, 117.2M states in `3s` local / `1m 20s` CI), adopted `cargo-nextest` + `mold`, parallelized `cargo kani -j`, split `DST/Honeyval/Installer` into a parallel job, and replaced Docker `cargo-deny-action` with prebuilt `cargo-deny` + `cargo-audit`.

## Verified `v0.2.6` Release Preparation (`protocols-waf-deception-xdp-reload-cli-013`) — 13/13 `feature_list.json` Passing

- **Critical Production Fix (POSIX `fcntl` SQLite WAL Lock Preservation)**:
  - Fixed `tighten_sqlite_file_permissions` in `crates/haldir-storage/src/store/mod.rs` (discovered on live `dmluxurybrands-com` `v0.2.5`) where `File::open()` + `close()` on already-open SQLite DB/WAL/SHM files released all process-wide POSIX `fcntl(F_SETLK)` `DMS` locks on `-shm`, allowing concurrent CLI invocations (`haldir report`, `haldir top`, `haldir bans`) to unlink `-wal`/`-shm` out from under the running daemon. Replaced with symlink-checked `chmod(2)` (`set_permissions`) only when mode != `0600`, guarded by red-green multi-process regression test `test_multiprocess_cli_reader_never_unlinks_active_daemon_sqlite_wal`.
- **Modern HTTP Protocols & Extended Zero-Rule WAF (`haldir-http`, `haldir-core::waf`)**:
  - Full HTTP/1.0, HTTP/1.1, HTTP/2 (`h2` ALPN + `h2c` cleartext via `hyper-util` `auto::Builder`), HTTP/3 (`h3` over `quinn` QUIC/UDP using `rustls-aws-lc-rs`, zero `ring`, with automatic `Alt-Svc` advertisement and `Body::empty()` GET/HEAD smuggling parity), and WebSocket (`101 Switching Protocols` bidirectional tunnel with pre-upgrade WAF/canary inspection).
  - Zero-Rule WAF extended with linear-time XML/XXE, SSTI, NoSQLi (`crates/haldir-core/src/waf/xxe_ssti_nosqli.rs`), and `multipart/form-data` text/filename inspection skipping binary upload parts (`crates/haldir-core/src/waf/multipart.rs`).
- **Deception Layer, PostgreSQL Decoy, Fuzzing & HTTP LLM Wiring (`haldir-decoy`, `haldir-http`, `haldir-ssh`, `haldir-storage`, `fuzz/`)**:
  - Added PostgreSQL wire protocol v3 decoy listener (`crates/haldir-decoy/src/postgres.rs`) aligned with Ubuntu VFS `billing_prod`, plus 4 new panic-free fuzz targets (`fuzz_decoy_{redis,mysql,elastic,postgres}`) bringing `fuzz/` to 12 targets verified in CI.
  - Wired `DeceptionLlm::simulate_http` into `haldir-http` (`crates/haldir-http/src/llm_tarpit.rs`) behind `RouterState` bulkheads + `PassiveOnlySanitizer` with seamless fallback to the Zero-LLM maze, and added SQLite schema V2 (`llm_call_events`) so `haldir report` (`defender_llm_calls`) and Prometheus (`haldir_llm_calls_total`) reflect real HTTP/SSH LLM usage.
- **Kernel XDP Telemetry, Multi-NIC & CIDR/Prefix Bans (`formal/tla/`, `haldir-ebpf-common`, `haldir-ebpf`, `haldir-enforce`, `haldir-cli`)**:
  - Updated `HaldirSafety.tla`, `HaldirSafetyTrace.tla`, and added 15th Kani proof (`verify_xdp_cidr_allowlist_and_tarpit_precedence`) for `DropCidr` & `evaluate_xdp_lookup_with_cidr` (`allowlist > exact PASS_TO_TARPIT > CIDR DROP`).
  - Added `XdpStats` `PerCpuArray<XdpStats, 1>` telemetry in `haldir-ebpf`, userspace reader + `xdp_stats_poller.rs` exporting `haldir_xdp_packets_total`, multi-NIC attachment (`enforce.ebpf_interfaces`), and end-to-end `EnforcementAction::DropCidr` + automatic `enforce.ipv6_prefix_ban_len` escalation across `BanTable`, XDP `LpmTrie`, `nftables`/`pf`, Cloudflare, CrowdSec (`Range`), OCSF (`subnet_uid`), SQLite, admin unban, and `haldir bans ban-cidr` / `haldir unban <ip|cidr>`.
- **Zero-Downtime `SIGHUP` Hot-Reload & Day-2 Operator CLI (`haldir-http`, `haldir-ssh`, `haldir-tetragon`, `haldir-decoy`, `haldir-cli`)**:
  - Lock-free live TLS certificate rotation (`ArcSwap<Option<TlsAcceptor>>` + `quinn::Endpoint::set_server_config`) with fail-closed PEM validation, plus lock-free `SshReloadHandle`, `DecoyReloadHandle`, and `TetragonReloadHandle` eliminating policy drift restarts.
  - Added `haldir update` (`--check`, `--rollback`, `--offline-dir`, SHA-256 verification, flat tar guard, atomic `.prev` swap), `haldir doctor`, `haldir status`, `haldir reload`, Zero-Rule WAF support in `haldir check`, and expanded `deploy/observability/prometheus-alerts.yml`.
- **Verified locally (macOS Apple Silicon, Rust `1.98.1`)**: `./scripts/check-agent-invariants.sh` (8/8), `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings), `cargo test --workspace --locked` (0 failures), `loom_concurrency` (3/3), `haldir sim --seeds 200 --ticks 1000` (200k events, 0 violations), `haldir eval` (`F1=0.9091`, `0.0000` FP), `./scripts/test-install.sh`, zero `ring`, 12 fuzz targets. CI-only Linux/Java/Kani gates (`formal-tla`, `formal-kani`, `linux-ebpf-check`, `cargo-deny`/`cargo-audit`) remain wired in `.github/workflows/ci.yml`.

## Verified `v0.2.5` Release — 12/12 `feature_list.json` Passing

- **Supply Chain, Binary Hardening & Linux Landlock**:
  - `deny.toml` (`cargo-deny` + `cargo-audit` in CI), deterministic CycloneDX 1.5 SBOM + Sigstore provenance + `readelf`-verified glibc Full RELRO/BIND_NOW/PIE & musl Static PIE in release builds.
  - Pre-Tokio pure-Rust Linux Landlock `ABI::V5` confinement (`crates/haldir-cli/src/sandbox.rs`, root `/` guard, `haldir_landlock_enforced = 1` verified live on Debian 13 Linux `6.12.121`), `PRAGMA temp_store = MEMORY`, 8 panic-free `libfuzzer-sys` targets (`fuzz/`).
- **Opt-In Zero-Rule Syntactic & Behavioral WAF (`[waf]`, `enabled = false` default)**:
  - Pure Sans-IO SQLi/XSS/Shell grammatical lexers, protocol anomaly checks, bounded `AdaptiveRateGuard` (`<= 8192` IPs), bounded streaming POST/PUT/PATCH body inspection, traversal-proof `exclude_paths` (defeats `..` and `%5c`/`\`), 7-header allowlist immune to header-padding blinding, `&`-padding and form-flood defenses.
- **Zero-Fingerprint Stealth Surface**:
  - Standard RFC 8288 `Link: <<stealth_path>>; rel="describedby"` + `X-Request-Id` across HTTP, all 6 reverse-proxy templates, `scripts/install.sh`, and `haldir emit-bait` / `emit-wp-plugin` (zero `X-Api-Schema-Ref`, `X-Request-Trace`, `x-haldir-*` client headers, `/_internal/audit/`, or `X-Haldir-Pad:`).
  - Per-node stealth path prefixes, 60s + path-scoped polymorphic BLAKE3+HMAC tokens, neutral HTML/JSON-LD, opt-in JSON `_trace` (`http.inject_json_canaries`), strict 2-cred constant-time SSH auth rejecting non-canary pubkeys, valid deterministic Base64 SSH decoy key (`deploy_prod.key` with zero `"haldir"`/`"decoy"` plaintext).
- **Parallel Deception Layer**:
  - Fake Ubuntu 24.04.1 LTS VFS (`sudo`, `ss`/`netstat`, `ip`, `hostname`, `/etc/hosts`, `~/.ssh/config`, `database.yml`) + passive SSH lateral-movement auditing (`haldir-ssh/src/lateral.rs`).
  - `haldir canary plant` (`0600` symlink-safe host decoys + Cilium Tetragon `TracingPolicy` YAML) + `deploy/tetragon/haldir-kernel-deception.yaml`.
  - Fake Internal APIs (`/admin/api/users`, `/internal/config`) + opt-in network deception crate `crates/haldir-decoy` (`[decoy_services]`: Redis RESP, MySQL v10 dynamic scramble/conn_id + ResultSet, Elasticsearch 8.13.2 per-node UUID) + Multi-Layer & Cross-IP Kill-Chain Correlator (`haldir report` + `haldir top` v0.2.5).
- **OpenAI Advanced Harness Engineering & Documentation**:
  - `ARCHITECTURE.md`, lean router `AGENTS.md`/`CLAUDE.md`, `docs/{SECURITY,RELIABILITY,QUALITY_SCORE,PLANS}.md`, `docs/design-docs/`, `docs/product-specs/`, `scripts/init.sh`, `feature_list.json` (`12/12`), Invariant #8 in `scripts/check-agent-invariants.sh`, and Starlight `docs-site/` (11 pages built cleanly).
- **Independent Security Audit, Bug-Elimination Levers & Live Linux 6.12 Proxmox KVM Hacking Campaign**:
  - Independent read-only audit found 0 Critical, 4 High, 3 Medium, 3 Low — **all 10 fixed with regression tests**.
  - Added 6 zero-overnight-fuzzing quality levers: diff-scoped `cargo-mutants` (`.config/mutants.toml`, `scripts/run-mutants.sh`, PR CI job), extended `proptest` invariants across `haldir-core` & `haldir-decoy`, 14 total `#[kani::proof]` CBMC harnesses, `loom` deterministic concurrency proofs (`haldir-enforce/tests/loom_concurrency.rs`), 6 versioned adversarial corpora (`crates/haldir-core/tests/corpus/`), and `scripts/shadow-soak-report.sh`.
  - Live 7-stage adversarial hacking campaign on ephemeral Proxmox KVM `VM 906` (`Linux 6.12.121`, 16 vCPU) passed **7/7 stages** (`haldir_landlock_enforced=1`, 0 fingerprint leaks across 10 surfaces, 9/9 WAF & evasion catches + 0.00% FP Italian WooCommerce, HoneypotBuster 0/6 & 0/3 random pubkeys, Redis/MySQL/ES decoys + 2 live cross-IP CRITICAL kill-chain campaigns, graceful SIGTERM exit 0); `VM 906` cleanly purged (`qm destroy 906 --purge`).
- **Release `v0.2.5` & Production Rollout (`dmluxurybrands-com`)**:
  - GitHub Release `v0.2.5` published **6/6 green** (`haldir-linux-{x64,arm64}{,-musl}.tar.gz`, `haldir-ebpf.o`, `haldir-sbom.cdx.json`, `install.sh`, `SHA256SUMS`, Sigstore build provenance; `readelf`-verified `GNU_RELRO` + NX across all 4 Linux targets).
  - Upgraded `dmluxurybrands-com` (`Debian 11`, Linux `6.1.180`, Caddy + Cloudflare Tunnel + WordPress + Cilium Tetragon) to `haldir 0.2.5` (`14.2 MiB` RSS), updated `/etc/caddy/Caddyfile` and WordPress `mu-plugin` to Zero-Fingerprint `Link` + `X-Request-Id` (`0` `X-Api-Schema-Ref`, `0` `/_internal/audit/`, `0` errors), verified `:9090` DNS Rebinding (`421`) & CSRF (`403`), `:9091` Hop-by-Hop (`400`), and `haldir_landlock_enforced = 1`.
  - Promoted production lesson from Debian 11 `systemd 247` (`SIGSYS` on `landlock_create_ruleset` under `@system-service`) into `scripts/install.sh` + `scripts/test-install.sh`: added `SystemCallErrorNumber=EPERM` and explicit `landlock_create_ruleset landlock_add_rule landlock_restrict_self` to `SystemCallFilter`.
