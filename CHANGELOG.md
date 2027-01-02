# Changelog

All notable changes to Haldir will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.31] - 2027-01-02

Blue-Team Supremacy Waves 1–3: full SOC/SIEM/CTI interoperability, native Blue-Team MCP server, SigmaHQ detection parity, inbound Threat-Intel EDL sync, tamper-evident PQ-signed forensic evidence bundles, and opt-in AI/LLM Prompt Injection & MCP Tool-Poisoning Guard — preserving 100% of existing modes, zero mocks, `unsafe_code = "forbid"`, zero `ring`, 24 Kani CBMC proofs, and 22 `cargo-fuzz` targets.

### Added

- **MITRE ATT&CK / ATLAS / D3FEND & Rich OCSF 1.1.0 (`crates/haldir-core/src/mitre.rs`, `crates/haldir-enforce/src/sinks/alerts_format.rs`, `crates/haldir-cli/src/report/mitre.rs`):**
  - Pure Sans-IO taxonomy mapping every Haldir audit event and enforcement action onto MITRE ATT&CK, MITRE ATLAS, and D3FEND IDs.
  - Enriched OCSF v1.1.0 Detection Finding (`class_uid: 2004`) alerts with structured `attacks[]`, `observables[]`, `finding_info.analytic`, and `unmapped.d3fend`.
  - Added `## MITRE ATT&CK, ATLAS & D3FEND` coverage matrix to `haldir report` (Markdown & JSON).
- **Native Defender-Facing Blue-Team MCP Stdio Server (`haldir mcp` — `crates/haldir-core/src/mcp_defender*.rs`, `crates/haldir-cli/src/mcp_cmd/`, `fuzz/fuzz_targets/fuzz_mcp_defender.rs`):**
  - Zero-dependency JSON-RPC 2.0 MCP stdio server exposing 9 read-only tools (`haldir_status`, `haldir_list_bans`, `haldir_explain_ip`, `haldir_search_audit`, `haldir_list_campaigns`, `haldir_mitre_summary`, `haldir_list_canaries`, `haldir_check_request`, `haldir_export_stix`) and 2 resources (`haldir://status`, `haldir://stix-bundle`) by default.
  - Opt-in policy-gated `--allow-actions --max-ban-ttl-secs <SECS>` enables reversible `haldir_ban_cidr` (rejecting allowlisted CIDRs, loopback, unspecified, link-local, supernets, and TTL > cap), live daemon `haldir_unban` (via `ops_cidr::unban_target_cmd`), and `haldir_canary_generate`.
- **Authenticated STIX 2.1 Feed & 7 Official SigmaHQ Rules (`crates/haldir-core/src/stix.rs`, `crates/haldir-http/src/stix_feed.rs`, `crates/haldir-cli/src/report/stix.rs`, `deploy/sigma/*.yml`):**
  - Added `GET`/`HEAD /_haldir/admin/stix-bundle.json` (`application/stix+json;version=2.1`, `ETag`/`304`, async SQLite audit reads, allowlist-filtered, authenticated via `http.blocklist_feed_token_env` or admin read auth) and `haldir report --format stix2` (including `--fleet`).
  - Shipped 7 schema-validated SigmaHQ YAML detection rules in `deploy/sigma/` covering canary trips, AI tarpit, zero-rule WAF, cross-IP credential replay, Tetragon kernel RCE, Beacon DOM canary, and AI Guard prompt injection.
- **Zero-FP Web/Proxy/Linux SigmaHQ Parity (`crates/haldir-core/src/exploit_traps/oast.rs`, `crates/haldir-core/src/waf/header_values.rs`, `crates/haldir-cli/src/tetragon_policy.rs`, `deploy/tetragon/haldir-anti-rce-privesc.yaml`):**
  - Added Teddy-SIMD-accelerated `ExploitTrapKind::OastCallbackProbe` (strict DNS label boundaries across OAST callback domains, including bare `oast.pro`), F5 BIG-IP `/mgmt/tm/util/bash`, and `WafFindingKind::SuspiciousUserAgent`.
  - Added Cilium Tetragon `sys_openat` write-only (`Mask: "67"`) Linux persistence guard (`/etc/ld.so.preload`, `/etc/sudoers*`, `/etc/cron.d/`, `/etc/crontab`, `/var/spool/cron/`, `/etc/systemd/system/`, `/root/.ssh/authorized_keys`).
- **Inbound Threat-Intel EDL Feed Sync (`[[enforce.threat_intel_feeds]]` — `crates/haldir-core/src/threat_intel.rs`, `crates/haldir-enforce/src/{threat_intel_sync.rs,ban_table/}`, `crates/haldir-cli/src/runtime_background.rs`, `fuzz/fuzz_targets/fuzz_threat_intel_feed.rs`):**
  - Polls FireHOL `.netset`, Spamhaus DROP, MISP, or plain IP/CIDR feeds into a dedicated lock-free `GlobalSnapshot.feed_rules` snapshot (`BanTable::replace_feed_rules` with atomic allowlist re-filtering, never interfering with or tombstoning local Haldir bans).
  - Added **24th Kani CBMC proof** (`prove_threat_intel_never_admits_allowlisted_or_loopback`) and strict URL/non-routable-supernet guards.
- **BLAKE3 Hash-Chained Audit Ledger & `ML-DSA-65` Signed Forensic Bundle (`crates/haldir-core/src/ledger.rs`, `crates/haldir-cli/src/report/bundle.rs`):**
  - Added `haldir report --bundle <DIR>` exporting `report.md`, `report.json`, `stix-bundle.json`, `events.json`, `ledger.json`, `manifest.json`, `manifest.sig` (NIST FIPS 204 `ML-DSA-65` over domain-separated `haldir-forensic-bundle-v1`), and `manifest.pub`.
  - Added `haldir verify-bundle <DIR> [--pubkey <PATH>]` offline fail-closed verifier rejecting symlinks, modified artifacts, broken hash chains, unexpected files/manifest keys, or invalid `ML-DSA-65` signatures.
- **Opt-In AI/LLM Prompt Injection, Unicode Smuggling & MCP Tool-Poisoning Guard (`[waf.ai_guard]` — `crates/haldir-core/src/waf/ai_guard.rs`, `crates/haldir-http/src/zero_rule_waf.rs`, `crates/haldir-edge-core/src/config.rs`, `packages/haldir-edge`, `fuzz/fuzz_targets/fuzz_ai_guard.rs`):**
  - Zero-LLM, bounded `<= 64 KiB` O(N) guard on configurable LLM/MCP endpoints (`/v1/chat/completions`, `/v1/messages`, `/v1/responses`, `/api/generate`, `/api/chat`, `/mcp`) across both native Linux and `@haldir/edge` WASM.
  - Detects raw UTF-8 **and** RFC 8259 JSON-escaped (`\uXXXX` + UTF-16 surrogate pairs `\udb40\udcXX`) Unicode Tag/BiDi smuggling (sparing UK subdivision flag emoji and normal RTL isolates), chat-template role-token smuggling, compound system-prompt exfiltration, and MCP `<IMPORTANT>` tool poisoning.
- **Fuzzing & Kani:**
  - Added 3 new `libfuzzer-sys` targets (`fuzz_ai_guard`, `fuzz_mcp_defender`, `fuzz_threat_intel_feed` — **22 targets total**, enforced in CI) and synced all **24 Kani CBMC proofs**.

## [0.3.30] - 2027-01-02

Four additive deployment & detection slices preserving 100% of existing Haldir server modes, zero-mock guarantees, `unsafe_code = "forbid"`, and TLA+/Kani invariants: **Haldir Edge (`@haldir/edge` WASM)**, **Haldir Beacon (`@haldir/beacon` passive micro-sensor)**, **Multi-Host SNI Reverse Proxy + Health-Checked Pools + Gzip + Automatic ACME v2 TLS**, and **`haldir watch` zero-proxy-edit access-log tailer**, plus Bun toolchain migration and 2 new fuzz targets (19 total).

### Added

- **Haldir Edge (`@haldir/edge` — `crates/haldir-edge-core`, `crates/haldir-wasm`, `packages/haldir-edge`, `scripts/build-wasm.sh`):**
  - Compiled `haldir-core` + pure-Safe `haldir-edge-core` to WebAssembly (`wasm32-unknown-unknown`, `~790 KiB` release `.wasm`) behind a zero-dependency Web Standard `Request`/`Response` TypeScript runtime (`createHaldirEdge`, `withCloudflareWorker`, `withNextMiddleware`, `withFetchHandler`, `withNodeMiddleware`).
  - Supports stateless canary detection + stealth bait headers, WordPress user-enumeration decoys, exploit traps, zero-rule WAF, per-node `SinkWords` cognitive tarpit sink, streaming Response DLP (including `image/svg+xml` and non-deadlocking WHATWG stream cancel), lossless v1 `behavior.kv` line emission, fail-closed rejection of spoofable `X-Forwarded-For`/`Forwarded`, and pluggable `BanStore` (`MemoryBanStore`, `EdlSyncBanStore` synced to a live daemon's EDL feed with RFC 5952 IPv6/mapped-IPv4 canonicalization + `ETag`/`304`, `CloudflareKvBanStore`, `CloudflareDoBanStore`).
- **Haldir Beacon (`@haldir/beacon` — `crates/haldir-core/src/{beacon.rs,beacon_js.rs,policy/beacon.rs}`, `crates/haldir-sentinel-proto/src/features.rs`, `crates/haldir-http/src/beacon.rs`, `crates/haldir-edge-core/src/beacon.rs`, `packages/haldir-beacon`):**
  - Pure Sans-IO signed stateless nonce (`HMAC`/`BLAKE3`, replay-window capped) + browser-automation & DOM-canary signal scorer feeding `flags` bits `8..=15` (`FLAG_BEACON_VERIFIED`..`FLAG_BEACON_ANOMALOUS_TIMING`, `BEACON_FLAGS_MASK`) with zero wire/KV `v=1` breaking changes.
  - Compact `3.48 KB` raw (`1.56 KB` gzip) zero-cookie, zero-PII, strictly passive browser micro-sensor (`GET /_haldir/b/b.js`, `GET /_haldir/b/n`, `POST /_haldir/b/t`) supported on both native `haldir-http` and `@haldir/edge` WASM, with safe default `action = "tarpit_on_canary"` (telemetry-only on automation heuristics, tarpit on invisible DOM honeypot fill, allowlist immune) and `haldir emit-bait --format beacon`.
- **Multi-Host SNI Reverse Proxy, Health-Checked Pools, Gzip & Automatic ACME v2 TLS (`crates/haldir-core/src/policy/proxy.rs`, `crates/haldir-http/src/{proxy_pool.rs,tls_sni.rs,acme_csr.rs,acme_store.rs,acme.rs,compress.rs,proxy_runtime.rs}`, `crates/haldir-cli/src/sandbox.rs`):**
  - Opt-in `[[http.proxy.routes]]` virtual-host routing (`exact > *.domain > *`), active + passive health-checked round-robin upstream pools, opt-in gzip response compression, and live `SIGHUP` route/TLS hot-reload while preserving 100% compatibility with legacy single `upstream_url` and `mode = "forward_auth"`.
  - Dynamic `SniCertStore` (`aws-lc-rs` TLS 1.3 `X25519MLKEM768`) + pure-Safe-Rust RFC 8555 ACME v2 HTTP-01 client & PKCS#10 DER CSR generator (`ES256` on `aws-lc-rs`, zero external CSR crates, zero `ring`), atomic `0600` PEM storage, live SNI hot-swap, and Linux Landlock `ABI::V5` RW allowlisting for `acme.storage_dir`.
- **Zero-Proxy-Edit `haldir watch` Access-Log Tailer (`crates/haldir-core/src/watch_log.rs`, `crates/haldir-cli/src/{watch_tail.rs,watch_detect.rs,watch_cmd.rs}`):**
  - Auto-detects Caddy JSON and Nginx/Apache Combined access logs with rotation-safe inode + copytruncate tailing, enforcing durable SQLite WAL bans while honoring `allowlist_cidrs`, `shadow_mode`, and `LoginPathClass::ObserveOnly` (`/xmlrpc.php`).
- **Fuzzing & Toolchain:**
  - Added 2 new `libfuzzer-sys` targets (`fuzz_beacon`, `fuzz_watch_log` — **19 targets total**, enforced in CI).
  - Standardized JS packages (`packages/haldir-edge`, `packages/haldir-beacon`) on Bun (`bun install`, `bun run build`, `bun test`).

## [0.3.29] - 2027-01-02

Anti-AI WordPress user-enumeration decoy fidelity (closing all 3 live red-team tells surfaced during a 45-technique DeepSeek V4.1 Flash evaluation on `modernist-shop.com`) and Kani `HttpConfig` harness sync.

### Security & Stealth

- **Root `rest_route` WP decoy parity (`crates/haldir-http/src/standalone.rs`):**
  - Wired `maybe_handle_wp_users_decoy` into `handle_root` so clean-IP `GET/HEAD /?rest_route=/wp/v2/users*` requests routed to the standalone tarpit listener return the WordPress REST JSON decoy instead of falling through to the generic `Page::Front` HTML page.
- **WordPress REST `/wp-json/wp/v2/users*` subpath fidelity (`crates/haldir-core/src/decoys/wordpress.rs`, `crates/haldir-http/src/internal_api_bait.rs`):**
  - Differentiated collection (`/users`, `200` array with `X-WP-Total: 2`), single author (`/users/{id}`, `200` single JSON object without `X-WP-Total` or `404 rest_user_invalid_id`), authenticated self probe (`/users/me`, `401 rest_not_logged_in`), and unknown subpaths (`404 rest_no_route`) consistently across path and `rest_route=` query forms for both clean and trapped actors.
- **Crawler-safe WordPress users sitemap blocking (`crates/haldir-http/src/internal_api_bait.rs`):**
  - When `http.wp_users_decoy = true`, unauthenticated `/wp-sitemap-users-*.xml` and `?sitemap=users` requests return a crawler-safe `404 Not Found` (`X-Robots-Tag: noindex`, zero canary links, zero IP bans) while keeping `/wp-sitemap.xml`, post/product sitemaps, and authenticated WordPress sessions untouched.

### Fixed

- **Kani CBMC harness compilation (`crates/haldir-core/src/{classifier,sentinel}/kani_proofs.rs`):**
  - Populated `blocklist_feed_token_env` and `blocklist_feed_allowed_cidrs` in explicit `#[cfg(kani)]` `HttpConfig` initializers so all 23 Kani CBMC proofs compile and verify cleanly.

## [0.3.28] - 2027-01-02

High-Traffic Scale Pack (`8×–16×` multi-core ban-storm & WAF storm scaling verified on Proxmox KVM), Universal Authenticated EDL / URL-Table Blocklist Feed for perimeter firewalls, and Anti-AI Red-Team Decoy Stealth Hardening.

### Added

- **Universal Authenticated EDL / URL-Table Blocklist Feed (`crates/haldir-core/src/edl.rs`, `crates/haldir-http/src/blocklist_feed.rs`, `crates/haldir-cli/src/{secrets,runtime,reload,sandbox}.rs`):**
  - Added `GET` & `HEAD /_haldir/admin/blocklist.txt` serving deterministic, allowlist-safe plain-text IP/CIDR blocklists consumable by OPNsense URL Table Aliases, pfSense pfBlockerNG, MikroTik `/tool/fetch`, Palo Alto EDL, FortiGate Threat Feeds, HAProxy ACLs, and Nginx `deny` includes.
  - Supports `?family=all|v4|v6`, `?verdict=drop|all` (defaults to `drop`, preserving `InvTarpitReachable` on upstream firewalls), `?format=plain|cidr|nginx|haproxy`, `?comments=0|1`, and `ETag` / `If-None-Match` (`304 Not Modified`) caching.
  - Added least-privilege read-only `http.blocklist_feed_token_env` (Bearer/Basic, `{VAR}_FILE` Landlock `ABI::V5` allowlisted, live `SIGHUP` rotatable, rejected with `401` on `/_haldir/admin/unban` and `/_haldir/ingest/*`) and `http.blocklist_feed_allowed_cidrs`.
  - Added **23rd Kani CBMC proof** (`prove_edl_never_emits_allowlisted_or_tarpit_by_default`) proving allowlisted hosts, IPv4-mapped IPv6 aliases, supernets containing allowlisted hosts, NAT session bans, and default-mode tarpit entries never appear in the EDL feed.
- **Configurable high-traffic `waf.rate_guard_max_tracked_ips` (`1024..=131072`, default `8192`, live `SIGHUP` resizable):**
  - Allows high-traffic sites with tens of thousands of concurrent unique IPs/minute to raise `AdaptiveRateGuard` tracking capacity without restart while preserving Kani CBMC bounded-capacity proofs across symbolic `cap`.

### Performance (Proxmox KVM 16-vCPU Ryzen 9 9950X, ASLR off, BEFORE `v0.3.27` -> AFTER `v0.3.28`, `VM 906` purged cleanly)

- **16-Shard Lock-Free CoW `BanTable` (`crates/haldir-enforce/src/ban_table/`):**
  - Sharded per-IP state (`ip_rules`, `session_rules`, `unbanned_ips`) across 16 cache-line-aligned (`#[repr(align(64))]`) `ArcSwap` shards with zero nested locks and zero-delay synchronous write visibility: **16-thread ban-storm (`16k` active bans + 12 writers + 4 concurrent readers)** jumped from `36,619 -> 290,445 bans/s` (peak `302,639 bans/s`, **`7.93×` / `+693%`**).
- **16-Shard WAF Guards (`crates/haldir-http/src/{waf_guards.rs,rate_guard.rs}`):**
  - Sharded `waf_script_probe_guard`, `waf_not_found_probe_guard`, and `waf_login_guard` across 16 cache-line-aligned shards:
    - **16-thread Live UDS `ScriptProbeGuard` Storm:** `22,778 -> 226,066 req/s` (peak `242,095 req/s`, **`9.92×` / `+892%`**).
    - **16-thread Live UDS `LoginAttemptGuard` Storm:** `16,335 -> 258,921 req/s` (peak `259,087 req/s`, **`15.85×` / `+1,485%`**).

### Security & Stealth

- **Anti-AI Red-Team Decoy Fidelity (`crates/haldir-core/src/decoys/{vcs.rs,env.rs,credentials.rs}`):**
  - Rendered distinct, format-faithful `.git/` sub-files (`/.git/index` binary `DIRC` v2 `application/octet-stream`, `/.git/refs/*` tip SHA-1 matching `/.git/logs/HEAD`, `/.git/packed-refs`, `/.git/objects/info/packs`, `/.git/FETCH_HEAD`, `/.git/ORIG_HEAD`, `/.git/description`, `/.git/info/exclude`) instead of falling back to `.git/config`.
  - Varied `.env`, `.env.local`, `.env.production`, `.env.staging`, and `.env.bak` deterministically per path without cross-node boilerplate so sibling `.env*` files never collide on SHA-256 while preserving reader canary tracking.
  - Upgraded `.htpasswd` decoy hashes from bcrypt cost `05` (`$2y$05$`) to standard cost `10` (`$2y$10$`).

## [0.3.27] - 2027-01-02

Refined the compressed Action|Reaction behavioral KV pipeline based on live 7-server production telemetry: exact 1:1 `waf_detect` row emission, ~2× tighter background gzip batching, zero-PII operator hard-negative mining (`haldir bans hard-benign` + `extract-kv --hard-benign-file`), and a per-node domain-balanced fleet pull script.

### Added

- **Zero-PII hard-negative mining from operator unbans (`crates/haldir-cli/src/ops_hard_benign.rs`, `crates/haldir-sentinel-train/src/kv_overrides.rs`):**
  - Added `haldir bans hard-benign [--config <path>] [--limit 5000]` exporting deduplicated `ip=<12-hex>` BLAKE3 hashes keyed with `haldir-node.key` from SQLite WAL `cidr_unbans` without ever emitting raw client IPs.
  - Added `--hard-benign-sid`, `--hard-benign-ip`, and `--hard-benign-file` to `haldir-sentinel-train extract-kv` so operator-unbanned sessions are promoted directly into `benign.hds` (`session_label = "hard_benign"`) and excluded from `attacks.hds`.
- **Fleet behavioral KV pull & balanced dataset builder (`scripts/pull-behavior-kv.sh`):**
  - Pulls rotated + active `.kv.gz*` files (oldest first) and `haldir bans hard-benign` hashes from a fleet (`--node`, `--fleet`, or `--local-node`), applies per-node `--max-windows` caps to prevent high-volume domain skew, writes per-node `.hds` + `ar_embeddings.jsonl.gz` datasets, and generates `REPORT.md` with a ready-to-run `haldir-sentinel-train train` command.

### Changed

- **Exact 1:1 `waf_detect` KV emission & tighter background `.kv.gz` compression (`crates/haldir-http/src/{zero_rule_waf.rs,auth_check.rs,inline_proxy.rs,behavior_log.rs,behavior_writer.rs}`):**
  - Eliminated duplicate `rx=allow` follow-up rows on the same request when `WafMode::Detect` fires on `/_haldir/check` or `inline`, preserving strict 1 HTTP request -> 1 Action|Reaction KV row parity.
  - Tuned background `haldir-bkv` periodic flush from `2s` to `10s` and switched `flate2` compression from `fast` (level 1) to `default` (level 6) strictly off the HTTP hot path for ~2× tighter multi-member `.kv.gz` storage on production nodes.

## [0.3.26] - 2027-01-02

Added proxy-agnostic, zero-PII compressed Action|Reaction behavioral KV logging (`[observability] behavior_kv_*`) and the closed-loop `haldir-sentinel-train extract-kv` pipeline for direct Sentinel `.hds` retraining and normalized `32+16` behavioral embedding export.

### Added

- **Pure Sans-IO Action|Reaction behavioral KV schema, codec, parser & LRU tracker (`crates/haldir-sentinel-proto/src/{behavior_kv,behavior_kv_codec,behavior_kv_parse}.rs`):**
  - Compact single-line `k=v` v1 format linking consecutive turns via keyed BLAKE3 `sid`, IP/`/64` `ip`, `seq`, `dt`, previous Haldir reaction (`prx`), external input features (`sf`, `m`, `ph`, `uh`, optional `ja4`, Goal-Sink `sub`, exact 24 Q8.8 `fv`, `fl`), and Haldir's reaction (`rx`, `why`, `bait`, `sink`, `sh`, `code`, `sc`, `sa`), plus lossless `to_sentinel_event_frame()` reconstruction and the **17th fuzz target** (`fuzz/fuzz_targets/fuzz_behavior_kv.rs`).
- **Non-blocking crash-safe rotating `.kv.gz` writer & full HTTP surface hooks (`crates/haldir-http/src/{behavior_log,behavior_writer,behavior_open,behavior_hook}.rs`):**
  - Opt-in via `[observability] behavior_kv_path` (default unset). Dedicated OS thread (`haldir-bkv`) fed by a bounded `sync_channel` (`+0 ms` hot path, drop-on-saturation counter), `0600` symlink-safe open (`O_NOFOLLOW | O_CLOEXEC`), crash-safe multi-member `flate2` gzip flushing every batch / 2s / shutdown, size rotation, Linux Landlock `rw_paths` wiring (`crates/haldir-cli/src/sandbox.rs`), and `SIGHUP` hot-reloadable session-consistent allow sampling (`behavior_kv_allow_sample_bps`, attacks always 100%).
  - Instrumented across `/_haldir/check`, `inline` reverse proxy (with real upstream HTTP status flags), Zero-Rule WAF, exploit traps, `wp_users_decoy`, interactive Goal-Sink steps, and accepted Edge Sentinel verdicts.
- **Closed-loop `haldir-sentinel-train extract-kv` (`crates/haldir-sentinel-train/src/{kv_extract,kv_export}.rs`):**
  - Streams `.kv`, multi-member `.kv.gz`, or `-` (stdin) oldest-first, retroactively labels full session trajectories into `--out-benign` / `--out-attacks` `.hds` Sentinel training sets, and exports `--out-embeddings <path.jsonl|.jsonl.gz>` with `action | reaction | next_actor_reaction` causal tuples plus normalized `step_embedding_32` and `window_embedding_16` vectors.

## [0.3.25] - 2027-01-01

Closed every documented code-fixable known limit across session fingerprinting, native inline TLS JA4 extraction, inline upstream timeouts, `forward_auth` `robots.txt` emission, real LLM token usage accounting, forward-compatible fleet reporting, opt-in signed webhook unbans, and Proxmox KVM profiling for `http.tarpit_sink` & JA4 parsing. Verified end-to-end on Debian 13 Linux `6.12.118` Proxmox KVM (`D01..D19` `32/32` PASS, `haldir-http` `158/158` PASS, `haldir-decoy` `17/17` PASS, live 6-feature E2E PASS, 4-pillar Proxmox KVM profiling PASS, TLA+ `everystate` PASS, DST 200 seeds `0` violations, Honeyval `0.0000` benign FP, 8/8 agent invariants).

### Added

- **Native inline TLS ClientHello JA4 extraction (`crates/haldir-core/src/ja4.rs`, `crates/haldir-http/src/{conn.rs,state.rs,context/mod.rs,tarpit_sink.rs,auth_check.rs}`):**
  - Pure Sans-IO, zero-`unsafe`, zero-allocation FoxIO JA4 parser (`parse_tls_client_hello_ja4(record: &[u8]) -> Option<[u8; 36]>`, GREASE filtering, SNI `d`/`i`, ALPN `h2`/`h1`/`00`, `supported_versions`, `signature_algorithms`, SHA-256 12-hex hashes) verified by the **22nd Kani CBMC proof** (`verify_ja4_client_hello_parser_never_panics_and_validates`) and `proptest`.
  - `haldir-http` peeks up to `4 KiB` of the raw TCP ClientHello via `MSG_PEEK` before the `rustls` PQ-TLS 1.3 handshake (`X25519MLKEM768` fits cleanly) and propagates `tls_ja4: Option<[u8; 36]>` (`Copy`, zero heap alloc) into `PeerInfo`, `RequestContext`, `compute_http_fingerprint`, `tarpit_sink`, and `haldir-sentinel` (preferring trusted proxy `X-JA4` when present, falling back to native TLS JA4 in direct inline TLS deployments).
- **Configurable inline upstream header timeout (`http.upstream_header_timeout_secs`) & `haldir emit-bait --format robots`:**
  - Replaced hardcoded `15s` inline upload-to-header timeout with validated `http.upstream_header_timeout_secs` (`1..=600`, default `15`, live `SIGHUP` hot-reloadable) in `crates/haldir-core/src/policy/{surfaces.rs,surfaces_validate.rs}` and `crates/haldir-http/src/inline_proxy.rs`.
  - Added `robots` as the 14th format to `haldir emit-bait` (`crates/haldir-cli/src/bait_emit.rs`), emitting only the node-derived `Disallow: <stealth_prefix>/` directive without leaking the canary token so `forward_auth` operators can copy/paste into `/robots.txt`.
- **Opt-in signed webhook unban delivery (`enforce.webhook_send_unbans`, default `false`):**
  - Implemented `EntryKeeper` (`crates/haldir-enforce/src/webhook_release.rs`, added `"webhook"` to `ENTRY_DRIVERS`) on `WebhookEnforcer` when `enforce.webhook_send_unbans = true`, delivering dual-signed (`X-Haldir-Signature-256` HMAC-SHA256 + optional `X-Haldir-Signature-ML-DSA-65` + `Idempotency-Key`) `{"event":"unban","target":"<cidr>","ip":"<host>","reason":"operator_unban"}` payloads through `OutboxWorker` / `ReleaseDesk` (`HaldirRelease.tla`). Existing webhook receivers stay unaffected when omitted (`false`).

### Changed

- **Order-invariant HTTP session fingerprinting (`crates/haldir-core/src/actor_fp.rs`):**
  - Bumped BLAKE3 session fingerprint domain to `haldir-http-fp-v3` and sorted filtered header names canonically on a zero-allocation `[&str; 64]` stack array (`Vec<&str>` overflow fallback `> 64`), eliminating Chromium wire-header-order session drift behind Nginx (`sentinel-v4` `18.0%` Nginx FP cause) at `342.4 ns/op` (`0` heap allocs).
- **Real LLM provider token usage accounting (`crates/haldir-llm`, `crates/haldir-http/src/llm_tarpit.rs`, `crates/haldir-ssh/src/shell.rs`):**
  - Deserialized provider `usage` envelopes (`total_tokens`, `prompt_tokens + completion_tokens`, or Anthropic `input_tokens + output_tokens`) in `OpenAiCompatLlm`, added `tokens_used: Option<u32>` to `ShellSimResponse` and `HttpSimResponse`, settled actual reported tokens into `RouterState::release(id, actual_tokens)` (falling back to estimates only when omitted), and persisted real counts in SQLite `llm_call_events`.
- **Forward-compatible `haldir report --fleet` (`crates/haldir-core/src/classifier/peer_mesh.rs`, `crates/haldir-enforce/src/sinks/peer_client.rs`, `crates/haldir-cli/src/report/fleet.rs`):**
  - Decodes peer `/_haldir/ingest/peer-audit` streams per-record without rejecting unknown future top-level fields or `EnforcementAction`/enum variants, preserving all readable records from newer peers and surfacing skipped counts on stderr and in the report source header.

### Profiling (Proxmox KVM `v0.3.25`, pinned core 0, ASLR off, `VM 906` purged cleanly)

- **`ja4_client_hello`:** **`137.3 ns/op`** (`7.28M parses/s/core`, `0` heap allocations).
- **`tarpit_sink_stealth` (`OverThink` + `CHeaT`):** **`3.73 µs/op`** (`3,730.6 ns/op`, `268k renders/s/core`).
- **`tarpit_sink_tetris` (`Hatetris` / `Burgiel`):** **`8.01 µs/op`** (`8,008.6 ns/op`, `125k evaluations+renders/s/core`).
- **`actor_fingerprint` (order-invariant v3, 15 headers):** **`342.4 ns/op`** (`0` heap allocations).
- **4-pillar totals:** `perf stat` `4.10 IPC`, `5.09%` cache-misses, `0` branch-misses; live HTTP `/_haldir/check` `10,603.6 req/s`, `p50 1.198 ms`, `p99 5.02 ms`.

## [0.3.24] - 2027-01-01

Zero-logic-change hot-path optimization pass across the inline reverse proxy, `/_haldir/check` data plane, Zero-Rule WAF lexers, exploit traps, and SQLite outbox—verified back-to-back BEFORE (`v0.3.23`) vs AFTER (`v0.3.24`) on an ephemeral 16-vCPU Proxmox KVM Linux 6.12 VM (`shadow_mode = false`, full prod config with WAF, Exploit Traps, Web Canaries, `wp_users_decoy`, and Landlock `ABI::V5`). Zero `unsafe` in userspace, zero behavior or security-invariant regressions.

### Performance (Proxmox KVM back-to-back A/B `v0.3.23` -> `v0.3.24`, 2 pinned cores, `shadow_mode = false`, 16t keep-alive)

- **Inline upstream URI fast-path & zero `reqwest::Response` wrapping (`crates/haldir-http/src/{upstream.rs,inline_proxy.rs,discovery_bait.rs,page_bait.rs,json_canary.rs,stealth_bait.rs,ws_proxy.rs,response_dlp/}`):**
  - Pre-parsed `(Scheme, Authority)` in `Upstream::build_request_uri` to avoid re-running WHATWG `reqwest::Url::parse` on clean relative paths (falling back to `reqwest::Url::parse` + `validate_upstream_base_path` on dot-segments, `%`, `\`, or non-standard bytes; verified by `fast_upstream_uri_matches_whatwg_url_parse`), and passed `axum::http::Response<Body>` directly through the inline pipeline instead of wrapping through `reqwest::Response::from` (`url::ParseOptions::parse` dropped from `4.94% -> 0.00%` live CPU).
  - **16 KiB HTML inline — Full (WAF + Canary + DLP):** `24,821 -> 26,936 req/s` (**`+8.5%`**, `p50 0.648 -> 0.597 ms` **`-7.9%`**, `p99 0.942 -> 0.866 ms` **`-8.1%`**, `-8.9%` instructions/req, `-13.2%` cache-misses/req, identical `16,462 B` HTML + JSON-LD canary).
  - **4 KiB JSON inline — Full (WAF + Canary + DLP):** `27,285 -> 29,807 req/s` (**`+9.2%`**, `p50 0.591 -> 0.540 ms` **`-8.7%`**, `p99 0.856 -> 0.785 ms` **`-8.3%`**).
- **Lazy session fingerprinting, zero-registry-lock counters & `/_haldir/check` fast paths (`crates/haldir-enforce/src/ban_table/mod.rs`, `crates/haldir-http/src/{auth_check.rs,context/mod.rs,decisions.rs,state.rs,internal_api_bait.rs,http_guards.rs}`):**
  - Added `check_ip_or_session_lazy` and `resolve_request_context_lazy` so BLAKE3 `session_fp` is computed only when session bans are active or an actor must be materialized; collapsed `resolve_trusted_client_ip` into a single `HeaderMap::get_all` lookup per header (`ClientIpHeader`).
  - Cached decision `metrics::Counter` handles per `HttpState` via `OnceLock` (identical `/metrics` labels, zero per-request Prometheus registry lock/hashing), checked path/query before header lookups in `is_wp_users_enum_request` (eliminating 4 `normalize_path_cow` heap allocs/req on clean queries), and fast-skipped exact `Connection: keep-alive` / `close` in `has_malicious_hop_by_hop_connection`.
  - **UDS `/_haldir/check` (prod Chrome/Safari headers + Referer + 3 Cookies + 4 query params):** `66,264 -> 71,831 req/s` (**`+8.4%`**, `p50 0.239 -> 0.222 ms` **`-7.1%`**, `p99 0.381 -> 0.351 ms` **`-7.9%`**, `-10.4%` instructions/req, **`-38.0%` cache-misses/req** `7.14% -> 4.71%`).
  - **UDS `/_haldir/check` (static JS asset):** `66,346 -> 70,635 req/s` (**`+6.5%`**, `p50 0.238 -> 0.224 ms`, `p99 0.380 -> 0.358 ms`).
- **SIMD Zero-Rule WAF, exploit-trap & SQLite statement-cache fast paths (`crates/haldir-core/src/{waf/,exploit_traps/secret_files.rs}`, `crates/haldir-storage/src/store/{files.rs,ops_outbox.rs}`):**
  - Added `flags == 0` short-circuit and single `memchr(b'=')` in `waf/mod.rs`, deferred `Chrome/`/`Firefox/`/`text/html` anomaly scans unless prerequisite flags hold, switched `xss_shell_lexer`/`xss_string`/`shell_lexer` to SIMD `memchr`/`memchr2`/`memchr3` (with `#[cfg(not(kani))]` scalar fallbacks), replaced 127-element linear shell-command lookup with `binary_search` over `KNOWN_CMDS_SORTED`, added dotless fast paths in `script_probe.rs` and `secret_files.rs`, and enabled SQLite prepared-statement caching (`capacity = 64`) with static SQL strings in `ops_outbox.rs`.
  - **Micro-harness 4-pillar:** `callgrind` `617,005,254 -> 616,511,094 Ir` (`-0.1%`, zero regressions), `heaptrack` `61,680` allocs (unchanged), `perf stat` IPC `4.12 -> 4.13`, cache-misses `5.16% -> 5.02%`.

## [0.3.23] - 2027-01-01

Profile-guided inline Response DLP (`3.60×` speedup), Zero-Rule WAF hot-path (`+14%` `/_haldir/check` throughput, `-51%` cache-misses), bounded 60-second stealth bait cache, zero-DOM streaming JSON canary validator, and SIMD `PassiveOnlySanitizer` optimization—verified BEFORE (`v0.3.22`) vs AFTER (`v0.3.23`) on an ephemeral 16-vCPU Proxmox KVM Linux 6.12 VM (`shadow_mode = false`, full prod config with Landlock `ABI::V5`). Also includes two post-`v0.3.22` fixes (delayed Response DLP 256 B sliding tail holdback and per-node Elasticsearch decoy index variation). Zero `unsafe` in userspace, zero security-invariant regressions.

### Performance (Proxmox KVM `v0.3.22` -> `v0.3.23`, 2 pinned cores, `shadow_mode = false`, full prod)

- **SIMD Response DLP prefilter & zero double-buffering (`crates/haldir-core/src/waf/response_dlp_prefilter.rs`, `crates/haldir-http/src/{response_dlp/mod.rs,discovery_bait.rs,page_bait.rs,stealth_bait.rs}`):**
  - Replaced 14+ sequential scalar byte-window and line-splitting scans per clean response with a single SlimAVX2/NEON `AhoCorasick` anchor prefilter + `memchr(0)` + `memchr::memmem::find` (exact priority and parity verified across every leak category; Kani-compatible fallback preserved).
  - Eliminated inline double-buffering and redundant `reqwest::Response` stream re-wrapping via `InspectedUpstream::Buffered(Bytes)` and a single-chunk zero-copy fast path in `buffer_bounded_stream`.
  - **16 KiB HTML inline — Solo Response DLP (`WafMode::Block`):** `7,471 -> 26,912 req/s` (**`+260.2%` / `3.60×`**, overhead vs pure proxy reduced from `-71.6%` to **`-0.6%`**), `p50` `4.272 -> 1.194 ms`, `p99` `6.080 -> 1.693 ms`.
  - **16 KiB HTML inline — Full (Response DLP + Web Canary + WAF + Exploit Traps):** `7,158 -> 25,765 req/s` (**`+259.9%` / `3.60×`**), `p50` `4.504 -> 1.246 ms`, `p99` `6.458 -> 1.793 ms` (**`-72.2%`**).
  - **4 KiB JSON inline — Full (DLP + JSON Canary):** `16,177 -> 21,926 req/s` (**`+35.5%` / `1.36×`**); **POST JSON — Full (WAF body + DLP + Canary):** `15,004 -> 20,574 req/s` (**`+37.1%` / `1.37×`**).
- **Zero-Rule WAF hot path (`crates/haldir-core/src/waf/{sqli_prefilter.rs,sqli_lexer.rs,header_values.rs,anomaly.rs,mod.rs}`, `crates/haldir-http/src/{rate_guard.rs,zero_rule_waf.rs,auth_check.rs}`):**
  - Added sound single-pass `sqli_prefilter::has_sqli_trigger` (verified by `proptest` and corpus parity), dropping `sqli_lexer::scan_context` (`4.96%` CPU) and `sqli_shape::cut_off_expression` (`1.09%` CPU) to **`0%`** on clean traffic.
  - Eliminated redundant `Referer` double-scan on `?` URLs without `%`/`+`, skipped `2.5 KiB` `detect_hpp` stack zero-init when a query has `< 4` `&` bytes, sharded `AdaptiveRateGuard` into 16 canonical-IP shards (`ShardedRateGuard`, exact `MAX_RATE_TRACKED_IPS = 8192` cap preserved), and removed duplicate `is_allowlisted`/`is_path_excluded`/`now_unix_ms` work.
  - **Saturated `/_haldir/check` (`shadow_mode = false`, 14 headers, full WAF + exploit traps + web canaries):** UDS `8t` `60,139 -> 68,521 req/s` (**`+13.9%`**, `p99 0.214 -> 0.189 ms`), UDS `16t` `58,729 -> 67,324 req/s` (**`+14.6%`**), UDS `64t` `59,828 -> 67,747 req/s` (**`+13.2%`**), TCP `8t/16t/64t` **`+14.2%`–`+14.7%`**, UDS Mixed 90% clean + 10% attacks `61,356 -> 70,704 req/s` (**`+15.2%`**, `p99 2.480 -> 1.399 ms` **`-43.6%`**), hardware cache-misses **`8.24% -> 4.00%`**.
- **Bounded 60-second stealth bait cache & zero-DOM JSON canary (`crates/haldir-http/src/{bait_cache.rs,json_canary.rs,state.rs}`):**
  - Cached deterministic `(bucket_60s, path)` `Link` header and already-sanitized `html_suffix_bytes` (`<= 256` entries, 64 shards, auto-invalidated on reload and bucket rotation) while keeping `X-Request-Id` strictly unique per request: `allow_response_with_bait` CPU **`4.88% -> 1.95%` (`-60.0%`)**, 16 KiB HTML solo Web Canary `20,919 -> 26,013 req/s` (**`+24.4%`**).
  - Replaced `serde_json::Value` DOM parsing in `inject_json_body_canary` with a zero-allocation streaming `Visitor`.
- **SIMD `PassiveOnlySanitizer`, single-scan `exploit_traps` & request-context fast paths:**
  - Switched `commands_prefilter`, `url_scan`, and `escape` to `memchr`/`memchr2` + reusable quote-stripping scratch buffer (preserving single `SafeDeceptionPayload(` constructor): `sanitizer_passive` **`24,920 -> 20,089 ns/op` (`-19.4%`)**, `callgrind` total **`735.0M -> 617.0M Ir` (`-16.1%`)**, `heaptrack` total allocs **`67,980 -> 61,680` (`-9.3%`)**.
  - Batched URI + headers into one `FatAVX2<4>` scan in `exploit_traps` (`232.2 -> 216.3 ns/op`), added zero-case-fold `compute_http_fingerprint_lower_iter` (`actor_fp.rs`) and raw-bytes equality fast path in `resolve_trusted_client_ip` (`resolve_request_context_with_policy` CPU **`6.20% -> 1.85%` / `-70.2%`**), plus length fast-skip in `scan_cookie_header` (`canary_scan_clean` **`115.3 -> 96.6 ns/op` / `-16.2%`**).

### Fixed

- **Delayed Response DLP streaming holdback (`crates/haldir-http/src/response_dlp/stream.rs`):** Held back a 256-byte sliding tail during delayed post-timeout chunk inspection so leak signatures straddling chunk boundaries cannot slip past `inspect_delayed_tail`.
- **Per-node Elasticsearch decoy fingerprint (`crates/haldir-decoy/src/elastic_data.rs`):** Varied synthetic secrets index bytes and overhead per node to avoid static cross-node fingerprints.

## [0.3.22] - 2026-12-31

Data-plane `/_haldir/check` throughput doubled (`1.68×` over TCP loopback, `1.98×` over Unix Domain Socket) via profile-guided hot-path optimizations, hardened Unix Domain Socket listener support, and native Profile-Guided Optimization (PGO) in Linux release builds—verified back-to-back on an ephemeral 16-vCPU Proxmox KVM Linux 6.12 VM with full Zero-Rule WAF, exploit traps, polymorphic web canaries, and Linux Landlock `ABI::V5` enabled. Zero behavior or security-invariant regressions.

### Added

- **Hardened Unix Domain Socket listener for `/_haldir/check` (`http.check_unix_socket`):**
  - Optional absolute Unix path (e.g. `http.check_unix_socket = "/run/haldir/check.sock"`, `<= 100` bytes) usable standalone or alongside `http.check_listen_addr` for zero-downtime migration while preserving strict data-plane vs control-plane `admin_listen_addr` isolation.
  - Hardened binding in `crates/haldir-http/src/check_unix.rs`: refuses to overwrite non-socket files/symlinks or live listening sockets (Linux non-blocking `rustix` probe), creates the socket under a serialized `umask(0o007)` at mode `0660`, tracks `(dev, ino)` in `UnixSocketGuard` for safe drop cleanup, and shares the exact synchronous HTTP/1.1 `CheckService` (`Semaphore` connection cap, `header_read_timeout`, `HTTP1_BUFFER`, `no-store`, graceful drain).
  - Wired into Linux Landlock `ABI::V5` (`sandbox.rs` / `sandbox_landlock.rs` creates group-traversable `0750` parent dirs and grants `rw_paths`), `scripts/install.sh` (`RuntimeDirectory=haldir`, `RuntimeDirectoryMode=0750` in `haldir.service`), `deploy/proxies/nginx.conf`, and `crates/haldir-http/tests/check_unix_real.rs`.
- **Native Profile-Guided Optimization (PGO) in Release CI (`.github/workflows/release.yml`, `scripts/pgo-train.sh`):**
  - All 4 Linux `haldir` release targets (`x64`/`arm64`, `glibc`/`musl`) now run a native two-stage PGO pipeline (`-C profile-generate` -> `scripts/pgo-train.sh` exercising 18,000 TCP+UDS keep-alive checks, WAF/exploit attacks, `sim`, and `eval` -> `llvm-profdata merge` -> `-C profile-use` with `-Z build-std=std,panic_abort -Z build-std-features=optimize_for_size` and Full RELRO/PIE/static hardening).

### Performance (Proxmox KVM `v0.3.21` -> `v0.3.22`, 2 pinned cores, WAF + exploit traps + web canaries)

- **Dedicated synchronous HTTP/1.1 `CheckService` (`crates/haldir-http/src/check_service.rs`):** Eliminated per-request `axum::Router`, `BoxFuture`, `Extensions` maps, and HTTP/2 connection accounting on `/_haldir/check`; static `HeaderName::from_static` lookups, pre-reserved `allow_response_with_bait` headers, and `opt-level = 3` on `haldir-http`, `hyper`, `http`, `httparse`, and `bytes`.
- **Single-pass Zero-Rule WAF & SQLi/Cookie fast paths (`crates/haldir-core/src/waf/`):** Added a single-pass `u16` `byte_flags::scan` bitmask eliminating ~25 redundant byte scans per clean header, lazy `is_only_words` (computed only on `UNION SELECT`), `TokenRing::has_trigger` guard skipping `match_sqli_tokens` when no SQL trigger token was seen, `(len, first|0x20)` jump table in `classify_word`, and zero-allocation borrowed fast path in `visit_cookie_values`.
- **Single-pass UTF-8 header decoding & `exploit_traps` fast paths:** Decoded `HeaderMap` into a stack `[(&str, &str); 32]` slice once per request (`with_readable_pairs`) instead of 4× `from_utf8` + `HeaderMap` walks; deferred `is_file_browser_path` until after webshell match; added dotless fast paths in `classify_secret_path`/`matches_structural_webshell` and direct-into-batch ASCII lowercasing.
- **Measured A/B results (`x86_64-unknown-linux-musl` static PIE, `wrk -t8 -c64` / compiled C `AF_INET` vs `AF_UNIX` keep-alive):**
  - **TCP loopback (`v0.3.21` -> `v0.3.22` PGO):** `39,957 -> 67,036 req/s` (**`+67.8%` / `1.68×`**), `p50` `1.64 -> 0.98 ms` (`-40.2%`), `p99` `2.43 -> 1.45 ms` (`-40.3%`), cycles/req `-42.4%`, cache-misses `-52.1%`, daemon RSS `20.0 -> 18.1 MiB` (`-9.3%`), stripped release ELF `14.69 MiB`.
  - **Unix Domain Socket (`v0.3.22` PGO TCP -> UDS):** `67,419 -> 79,053 req/s` (**`+17.3%` over TCP; `+97.8%` / `1.98×` over `v0.3.21`**), `p50` `0.974 -> 0.832 ms`, `p99` `1.439 -> 1.228 ms`, cache-misses `-59.1%`. Verified end-to-end behind live Nginx `auth_request` (`3,768,952` allows, SQLi tarpit, `/.env` decoy, Landlock `ABI::V5`).
- **Rejected after A/B measurement:** `-C target-cpu=x86-64-v3` on `haldir` (`+0.65%`–`+1.17%`, already hardware-dispatched in `blake3`/`aho-corasick`) and `tokio`/`hyper-util`/`haldir-enforce` `opt-level = 3` (`+1.89%` RPS at `+25.8%` cache-misses and `+396 KiB` RSS).

## [0.3.21] - 2026-12-31

Profile-guided hot-path optimizations (verified BEFORE vs AFTER across all 4 hardware pillars on an ephemeral 16-vCPU Proxmox KVM Linux 6.12 VM) and two CLI correctness fixes uncovered during 16-core Linux testing. Zero behavior or security-invariant regressions.

### Performance (Proxmox KVM `before-0320` -> `after-0321-v2`)

- **`PassiveOnlySanitizer` `2.31x` faster (`57,360.6 -> 24,829.1 ns/op`, `-56.7%`):**
  - Switched `commands_prefilter::PREFILTER` from `find_overlapping_iter` (scalar DFA) to `MatchKind::LeftmostLongest` + `find_iter` (hardware AVX2 Teddy SIMD) over the 24 canonical forbidden-command patterns with exact parity across the full attack corpus.
  - Replaced quadratic rescans in `escape::decode_blanks_from`, `url_scan::check_protocol_relative_urls`, and `commands_prefilter::strip_token_quote_pairs_once` with O(N) cached SIMD `memchr` cursors, O(1) nested-quote pass-2 skipping, and deduplicated `\`/`&` scans across escape passes.
  - Borrowed lowercase origins/authorities zero-alloc via `Cow<'a, str>` in `tarpit::urls::{parse_origin, parse_authority}` (eliminating `2,000 / 2,000` `parse_origin` heap allocations) and fast-pathed `AuthorityTail::other_host` on normal `https://host/path` URLs.
  - Micro-harness `perf stat` hardware vPMU delta: **cycles `-44.5%`** (`4.41B -> 2.45B`), **instructions `-30.6%`**, **branches `-48.6%`**, **IPC `3.82 -> 4.77`**, **user CPU `-46.3%`** (`0.777s -> 0.417s`); deterministic `callgrind` **Ir `-25.7%`** (`1,006.2M -> 747.3M`).
- **Live HTTP per-request `HttpState` overhead eliminated:** Wrapped all 40 fields of `HttpState` inside a single `Arc<HttpStateInner>` (`Deref<Target = HttpStateInner>`), removing per-request `drop_glue<HttpState>` (`1.65% -> 0.00%`) and ~1.2 KiB `memcpy`/atomic refcount churn on every Axum request (`-2.7%` live daemon CPU cycles, `-0.5%` RSS).

### Fixed

- **CLI `haldir bans ban-cidr` same-millisecond re-ban race:** When `haldir unban` and `haldir bans ban-cidr` executed inside the same wall-clock millisecond on fast multi-core hosts, `is_overtaken_by_unban` (an intentional `HaldirRelease.tla` invariant) could mask the newly created ban. `ops_cidr.rs` now inspects existing unban tombstones via `SqliteStore::load_unbans` and waits past the conflicting millisecond before issuing the new CIDR ban.
- **CLI `haldir check` `#` fragment parity with live ForwardAuth:** Aligned `haldir check` URI splitting (`split_uri_path_query`, `strip_http_origin`) and raw `#`-containing canonical fallback with `haldir-http/src/auth_check.rs`, backed by a Zero-Mock regression test (`audit_v0320_cli_top.rs`).

## [0.3.20] - 2026-12-31

Full multi-agent production hardening audit across all 15 Rust crates, reverse-proxy templates, installer, Docker Compose, fuzz targets, TLA+ trace refinement, and CI/release workflows, followed by an independent adversarial second-pass review of every change. Over 90 verified defects closed, each backed by Zero-Mock regression tests.

### Upgrade notes

- **Traefik:** take over `X-Real-IP: ""` in `haldir-strip-untrusted` (`customRequestHeaders`) and the updated `forwardAuth.authResponseHeaders` (`["X-Request-Id"]` only; Traefik copies `authResponseHeaders` to the upstream request rather than the visitor response). `sh install.sh --print-proxy traefik` prints the updated template.
- **HAProxy:** take over `check-send-proxy` on `server tarpit1 127.0.0.1:8080 send-proxy-v2 check check-send-proxy` to stop false `haldir_proxy_v2_rejected_total` increments every 2 seconds from TCP health checks.
- **Docker Compose:** port `2222` now binds IPv4-only (`0.0.0.0:2222:2222`), matching port `8080`, so IPv6 SSH visitors are not SNAT'd to the trusted bridge gateway.
- **Peer mesh:** `POST /_haldir/ingest/peer-sync` is no longer mounted on plaintext `admin_listen_addr` whenever dedicated `http.peer_listen_addr` is configured.
- **Tetragon configuration:** `tetragon.canary_path_prefixes` now fails closed on startup/reload for non-absolute or empty-normalized paths (such as `"."` or `"./"`).
- **Response DLP (`waf.response_dlp_mode = "block"`):** refusal responses now return an empty `502 Bad Gateway` with `Connection: close` (matching `v0.3.19`'s zero-fingerprint refusal contract).

### Fixed: Security, WAF, Sanitizer & Perimeter Hardening

- **ForwardAuth URI `#` truncation bypass (P0):** `split_uri_path_query` no longer strips `#...` from raw `X-Original-URI` / `X-Forwarded-Uri` (including origin-form and `http://host#...` absolute-form URIs), closing a full bypass of Zero-Rule WAF, query canaries, `wp_users_decoy`, and path guards on raw HTTP/1.1 request targets.
- **`PassiveOnlySanitizer` hardening:** Closed reverse-shell and off-origin URL bypasses across HTML5 numeric whitespace entities (`&#9;`/`&#x09;`/`&#10;`/`&#13;`), WHATWG `&vert;`/`&verbar;`/`&VerticalLine;`/`&UnderBar;` entities, ES6 `\u{...}` escapes, protocol-relative space-prefixed userinfo (`// @evil.test/x`) and JSON source-comment newline/path smuggling, zero-padded octal IPv4 literals (`//0000030614662001/x`), and both intra-token and cross-token shell quote splices (`bash -'i'`, `python3 -c 'import s'ocket`). Also stopped passing untrusted client `Host`-derived origins as `allowed_origin` to LLM tarpit sanitization.
- **Zero-Rule WAF & Exploit Traps:**
  - Dialect-aware MySQL 5-digit vs MariaDB 6-digit conditional comment parsing (`/*!1=1*/`, `/*!1*/`, `/*!100001=1*/`, `/*M!1001001=1*/`).
  - `is_path_excluded` now rejects percent-encoded slashes (`%2f`/`%252f`) across decode passes so encoded-slash paths cannot bypass WAF exclusions.
  - Closed XSS bypasses on post-operator newlines (`';\nalert(1)//`), JS unary/declaration keywords (`void`/`throw`/`var`/etc.), obfuscated `javascript:` schemes (`java\tscript:`, `javascript&colon;`), and `/*...*/` / `//...\n` comments in `javascript:` URIs.
  - Closed `exploit_traps` bypass via encoded `?`/`#` + double-slash/backslash dot segments (`/x%3f/..//.env`, `/x%3f/..%5c.env`), hardened `is_file_browser_path` against W^X upload directories and `..%5c` traversals while eliminating false positives on legitimate code-forge/Nextcloud `WebshellProbe` filenames, and closed multi-pass nested percent-encoded NUL bypasses (`/%ZZ/%25%32%3500`) in `contains_encoded_or_raw_null`.
- **Credential revocation & rotated canaries:** `extract_all_credential_hashes` now covers all 6 API-key headers (`X-Api-Key`, `Api-Key`, `X-Auth-Token`, `X-Access-Token`, `Private-Token`, `X-Vault-Token`), `Authorization: Token` / bounded `Basic`, and up to 256 cookies; rotated stateless canary verification now checks all 12-bit mask candidates in `KeyRing` instead of short-circuiting (~1/4,096 failure rate fixed).
- **Response DLP & `robots.txt` / WordPress decoy:** Added `maybe_escalate_nat_sessions` on Response DLP tarpits, treated `Content-Encoding: identity` as inspectable, captured `Request-Range` and HTTP/2 `:authority`, fixed the exact-range `416` off-by-one (`bytes=0-65535`), added O(N) coalesced inspection of delayed passthrough tails after `DLP_BUFFER_TIMEOUT`, extended truncated PEM detection to JSON-escaped newlines and OpenSSL/PGP armor headers, fixed `robots.txt` group flushing across blank lines / `Crawl-delay` / `Sitemap` / `Host`, expanded `wp_users_decoy` to cover `/wp-json/wp/v2/users/<id>`, `/?rest_route=wp/v2/users`, and `/index.php/wp-json/wp/v2/users`, stripped `ETag`/representation digests on mutated inline bodies + `Edge-Control` on decoys, and invalidated `Stage::archive` immediately on `SIGHUP` key rotation.
- **Peer mesh isolation:** Removed `/_haldir/ingest/peer-sync` from plaintext `admin_listen_addr` when `peer_listen_addr` is configured, gated admin fallback with `peer_allowed_cidrs`, and closed existing unauthenticated keep-alive peer TLS connections when `SIGHUP` enables `peer_tls_client_ca_path`.

### Fixed: HTTP/3, WebSocket, Storage, Enforcement & Concurrency

- **WebSocket & HTTP/3 DoS/framing fixes:** Kept connection permits, `max_connections_per_ip`, PROXY v2 guards, and graceful shutdown wired across `101 Switching Protocols` WebSocket upgrades; enforced HTTP/1.1 + bodyless `Content-Length`/`Transfer-Encoding` validation on WebSocket upgrades (blocking illegal HTTP/3 `:status: 101` and framing desync); disabled `AppSocket` write-discard on WebSocket tunnels so upstream-initiated closes terminate immediately and release `InlinePermit`; bounded HTTP/3 `h3::server::builder().build()` and QPACK `HeaderTooLong` `head.resolve()` awaits with `header_read_timeout` and shutdown racing.
- **SQLite WAL & Outbox durability:** Eliminated an unbounded reopen loop in `SqliteStore` degraded full-disk/RO recovery (`no_room.rs`/`writer.rs`) that could deadlock the writer thread and graceful shutdown; set `busy_timeout` before `PRAGMA journal_mode = WAL`; fixed expired `TarpitIp` commands deleting active longer-lived `DropIp`/`TarpitIp`/`IsolateWorkload` bans in `BanTable::apply`; cleared `trip_id`/`tried_for_ms`/`accepted_by` on peer-sync conflict overwrites and ignored peer-only rows in `ops_renew` so local bans are never suppressed; filtered poison-pill and already-peer-synced rows out of dead-letter self-heal and gated self-heal on boot/actual peer recovery; preserved leftover `self.known` entries in `keep_this_host_told` (`InvAcceptedOnce`); stopped `CloudflareListEnforcer` from emitting empty `POST .../items` `[]` batches.

### Fixed: VFS, SSH, Network Decoys, Tetragon, Sentinel & CLI / `haldir top`

- **VFS & Decoy safety:** Bounded VFS `date` output/cost and cached `%N` to eliminate `find -exec` memory/CPU amplification DoS; replaced unchecked arithmetic in `free`/`df`/`last`/`pid_at`/`uptime`, MariaDB decimal division, `decoys::chain::copies`, and 1970-clock timestamp math across all 4 network decoys; clamped VFS forward clock jumps and Epoch-0 `week_of`; sanitized reflected client fields in Elasticsearch status lines and PostgreSQL/MySQL handshakes; prevented false `given_keys` attribution in PostgreSQL `Parse`/`Describe`; fixed `sudo cat /etc/shadow` sanitizer stealth fallback and root `sudo /bin/*` + mutating builtins; added bounded timeouts/shutdown select to SSH slow-banner tarpit and classified `haldir-llm` chunk timeouts as `LlmError::Timeout`.
- **Tetragon & Sentinel:** Replaced predictable `.tmp` position checkpoint writes in `haldir-tetragon` with atomic `0600` `O_CREAT|O_EXCL` unique temp files + `(dev, ino)` read checks, persisted `read_until_ms` & same-offset rotations cleanly with throttled retry on initial write failure, fixed equal-mtime `.1`/`.2` logrotate sorting, and rejected relative `canary_path_prefixes`. Fixed single-worker `POLLIN` busy-spin in `haldir-sentinel`, serialized Linux socket-bind `umask(0o007)` + `0660` permissions, prevented `has_listener` from unlinking `EACCES`/`EPROTOTYPE` live sockets, redacted `SentinelServerConfig` `Debug` output, hardened `haldir-sentinel-train` atomic `.sk` writes (`create_new`, fd `fchmod`, `(dev, ino)`, `0o007` check), and made `extract-caddy` skip invalid UTF-8 lines as parse errors.
- **CLI, `haldir top`, Installer & CI:** Added timestamp-bound `v2` HMAC auth to `haldir top`, `haldir bans list`, `haldir doctor` shadow check, and `haldir unban`; streamed `haldir update` downloads with incremental byte caps (`1 MiB` `SHA256SUMS` / `128 MiB` archive) and checked running unit exe before `--restart-systemd`; hardened `RotatingAuditWriter` with Linux `O_NOFOLLOW | O_NONBLOCK` and preserved backup `.1` on post-rename reopen failure; canonicalized IPv4-mapped IPv6 CIDRs in `bans ban-cidr` / `unban`; fixed `doctor` POSIX ACL (`setfacl`) handling, custom `ssh.host_key_path`, and key readability checks; fixed `haldir reload` double-`SIGHUP` and cross-config targeting, Landlock missing socket-dir warnings, `report --fleet` cross-server `passed_keys`, `peer issue-cert` CA key/cert matching, and `haldir check` outdated-bait header rescan. In `haldir top`, fixed allowlisted-in-CIDR Story/unban handling, Tetragon kernel event wording, expired ban filtering in `ALL BANS`, covering-CIDR unban prompt wording, truncated HTTP body rejection, and `--once` live `haldir_shadow_mode`. Hardened `scripts/install.sh` (`--auto`, `--doctor`, shell RC quoting, BusyBox `wget`, `haldir.prev` rollback, macOS fail-fast), pinned `bpf-linker` SHA-256 in CI/release workflows, narrowed `pages.yml` permissions, extended `check-agent-invariants.sh` to all 17 userspace entrypoints, and expanded `fuzz_canonical` + `HaldirSafetyTrace` (`PropNothingOutlivesItsBan`, `Unban`, `SentinelVerdict`).

## [0.3.19] - 2026-12-31

The decoys no longer say that they are Haldir's. Everything they make up follows from the secret of the node, every visitor finds planted keys of their own, and whoever uses them gets a little further each time instead of walking in circles. The ideas came from reading the source of another honeypot with the eyes of an attacker, and then our own.

### Upgrade notes

- **The visual check has another address.** `/_internal/verify` is gone. Each node has a path of its own: `check_path` in the answer of `GET /_haldir/admin/bait-snippet`. If a page of yours links to the old one, change it. A right answer now leads to `/` with `303`.
- **A planted key that a clean address uses is refused at every path in `standalone` mode** (`403`, and the address is banned). Until now `/` and the discovery files there did not notice it.
- **A trap link leads into the maze instead of to a `403`.** Whoever follows one may be a careless crawler. A planted key that somebody *uses* is still answered with a ban.
- **What decoys say has changed**: names, fields of the Goal-Sink answers, `Link` relations, the object in JSON answers and file contents differ per node. If a rule of yours (SIEM, alerting) looks for such a text, let it look for the reason in the event instead.
- **Traefik:** take over the new lines in `haldir-strip-untrusted` (`customResponseHeaders`), or a refused visitor still sees two headers with Haldir's name. `sh install.sh --print-proxy traefik` prints them.
- **Refusals of Haldir have no text any more.** The reason is in the log. A proxy that does not name its visitor gets an empty `400`, and Haldir says once a minute what is missing.
- **SSH:** `ssh_host_ecdsa_key` and `ssh_host_rsa_key` appear beside `host_key_path`; the Ed25519 key stays. A configuration that names a banner keeps it: change `ssh.banner` to `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20` by hand. With a memory limit there are fewer SSH sessions at a time (48 instead of 70 with 512 MB), because clients may now ask for compression.
- **The trap folder of each node has moved** (now for example `/static/3f9ac1/`). If you put bait into your pages by hand, with `haldir emit-bait` or the WordPress snippet, print it again. Trap links of older versions trap nobody any more, because `robots.txt` no longer tells crawlers to keep away from them. To keep the old folder, name it in `http.bait_path_prefix`; a crawler may use its copy of `robots.txt` for up to a day.
- **Planted keys of older versions stay known**, and files of `haldir canary plant` stay valid. The other way round it is not so: after going back to 0.3.18, that version does not know the keys, trap links and snippets that this one gave out, and what visitors of the SSH decoy changed on their made-up disks is gone.
- **The WordPress user list** (`http.wp_users_decoy`) is left to your site if a page of the site itself asks for it (`Sec-Fetch-Site: same-origin`), or if a nonce, an `Authorization` header or the login cookie of WordPress comes with the request. Until now any cookie was enough.
- **New events.** Who reads a decoy with keys leaves a line in the history once an hour for each reader (reason `decoy_read:<what>`, decision `decoy_served`), without being banned for it. `haldir report` and your SIEM see it; `haldir top` lists the address only when it does something more, or when its key is used.
- **Database decoys** (`[decoy_services]`): the MySQL one says it is MariaDB, and no longer lets everybody in at the first attempt. Elasticsearch keeps connections open. A session ends after 90 to 260 commands, depending on the node.

### Added

- **One invented company per node.** The fake `.env`, source maps, OpenAPI and GraphQL answers, internal API, logs, `robots.txt` bait, the maze and the SSH machine speak of the same company with the same people, hosts and versions. Files of real programs have the exact format of those programs, and pages of the maze are what the links to them say.
- **Planted keys of one's own for each visitor** (for IPv6, each `/64`), in the HTTP and SSH decoys. Nothing is stored for them; the event says which ones were given out (`given_keys`). `haldir top` and `haldir report` join who took a key with who used it, and no longer those who only read the same page.
- **A way deeper in.** The token in `/.env` opens an internal API, that one a list of database copies, the newest copy is a real `openssl` archive with a PIN of six digits, and in it are keys that say who opened it. Metric: `haldir_decoy_chain_total{step}`.
- **A planted key used by a banned address is recorded**, once an hour for each address and key (`planted_key_used_while_banned`).
- **Databases that answer like the version they name**: Redis 6.0 or 7.0, PostgreSQL 12 or 13, MariaDB 10.5 or 10.11 and Elasticsearch 7.17 or 8, with the tables and rows of the invented company, simple queries, the error texts of the real programs, and writes refused as on a read-only replica. The first common password that somebody tries opens the door, and from then on only that one. Questions are computed beside the proxy and not in its place, and what one of them may cost in time and memory is limited.
- **An MCP server for each node**, with names, tools and documents of its own, whose answers follow the arguments. The old tool names are still traps.
- **`haldir canary plant` writes files of the invented company** of the node, with AWS keys of its account.
- **SSH: a machine of its own for each node**, whose uptime, logins, processes, file dates, permissions and logs agree with the clock and with each other. `ps`, `systemctl`, `w`, `last`, `df`, `free` and more formats of `date` are new, `sudo` asks for a password in a terminal, and a visitor with two connections finds the other one in `w`.
- **SSH: the server is the OpenSSH of its banner**: key exchange, ciphers, MACs and compression in the order of that version (9.6 to 10.x), with RSA, ECDSA and Ed25519 host keys. The tarpit sends random text without a counter.
- **SSH: few signatures before a login.** A client that has not logged in could ask for new keys again and again, and make the server sign each time. After 16 KiB of answers the connection is closed. Metric: `haldir_ssh_pre_auth_output_exceeded_total`.
- **SSH: an event names the keys that stood on the screen** (`given_keys`), whatever the command was.

### Changed

- `haldir top` says "a program that reads the source of a page" where it said "an AI agent": whether a language model drives it cannot be told from one request.
- A decoy has the headers of the site that was asked for, if several are behind one Haldir, and none of those that tell a cache or a web server what to do.
- A planted key counts at the visual check and at the MCP server as well.
- `X-Request-Id` is a new number for each request. It carried the same token as the trap link in `Link`, which gave both away.
- The program is 2 MB larger (12.9 MiB, static build) and takes about 2 MB more memory at rest. An ordinary request costs about 4 % more processor time (12 turns against 0.3.18 on a virtual machine: 51,800 instead of 53,800 pages per second).

### Known limits

- The wordings are in the public source, so whoever takes the time can collect them all. The set of paths that suddenly have an answer, the Tetris game and `X-Robots-Tag: noindex, nofollow` in the maze are recognisable too. The documentation says what to turn off.
- The databases answer a session with several `JOIN`s, `GROUP BY` or `pg_dump` with an error of a replica each time. Whoever tries long enough notices.
- `russh` knows no UMAC, and the classic Diffie-Hellman groups are left out because they cost up to 0.3 s of processor time before a login. A scanner that compares the complete list of an OpenSSH 9.6 finds the difference.

## [0.3.18] - 2026-12-30

`haldir top` is designed again: it says in words whether you have to do something, who touched a trap and why each one was stopped. And search engines that obey `robots.txt` no longer end in a trap, so update if your site is meant to be found.

### Upgrade notes

- **`http.bait_path_prefix`: crawlers are kept out of everything below it now.** If you set it to a path under which your site has real pages or files (`/assets`, for example), choose another one before you update, or search engines will not see them any more. Without the setting there is nothing to do.
- **In `forward_auth` mode Haldir does not see `robots.txt`**, so you add the rule yourself: see "Anti-Filter Discovery Bait" in the documentation.
- **`haldir top` has other keys, and its export (`e`) has other fields.** `haldir top --once`, which scripts read, prints the same as before.
- **`haldir report --format json` has one field less:** `estimated_attacker_time_wasted_secs`.

### Added

- **The request behind a ban is saved.** Until now the database said that an address had touched a trap, but not with which request. The method and the path are saved with the event now, as the log shows them: without tokens and without the query. The database stays at schema 6, and older versions read it as before, so a rollback needs nothing.
- **Metric `haldir_shadow_mode`:** `1` while Haldir only watches, `0` when it blocks. It follows a reload, so you see what the daemon does and not what the file says.
- **`GET /_haldir/admin/bans`: `allowlisted`.** `true` for a ban that blocks nobody at the moment, because the address or network is on the allowlist.

### Fixed

- **Crawlers that obey `robots.txt` could end in a trap.** Haldir forbade only one trap path there. The links in pages, in the `Link` header, in `sitemap.xml`, `llms.txt` and `agent.json` lead to other ones, which the file allowed. A crawler for which the site has a group of its own (`User-agent: Googlebot`) did not see even that one rule. Every group now has `Disallow: <prefix>/`, which covers all traps of the node, in front of the rules of the site, which stay as they are. The one trap path stays in the file as bait for those who go where it tells them not to.
- **A crawler with an older copy of `robots.txt`** was told by the site that the copy is still good, and never got the rules. Haldir always sends the whole file now.

### Changed

- **`haldir top` is new.** It had four tabs full of counters. Now the first line says in words whether you have to do something, and below it stands one row for each attacker of the last 24 hours. `Enter` opens the story: why they were stopped, how strong the evidence is, and the request that led to the ban. `b` shows all bans, `t` the totals, `u` lifts a ban, `?` explains the rest. The keys `1` to `4`, `Tab`, `f` and `c` are gone.
- **`haldir top`: `Enter` keeps a ban.** Only `y` lifts it, and the question stands below the evidence instead of covering it.
- **`haldir top`: export (`e`).** `attackers` replaces `filter` and `filtered_events`, and each ban has `expires_at_ms`.
- **`haldir top` remembers your last visit**, to mark who is new. The time is kept in `~/.local/state/haldir/top-visits.json` (or below `$XDG_STATE_HOME`), nothing else is.
- `haldir top --once` prints the same as before, with the same exit codes. `--demo` uses the new screens.

### Removed

- **`haldir report`: "Estimated Attacker Time Wasted"** and `estimated_attacker_time_wasted_secs` in the JSON output. It was the number of requests in the maze times three seconds, not a measurement.

### Documentation

- The documentation no longer promises "0.00% false positives". What was measured is 0 blocked of 150 benign requests from a script, which fits a true rate of up to about 2 % and says little about your site. The benchmark page explains that.
- The papers behind the Cognitive Goal-Sink were read again. The figures now say what they were measured on, `142.4×` is `4.3–20.3×` in the current version of its paper, and two conclusions that the papers do not support are corrected. None of the figures measures Haldir.
- `SECURITY.md` names `0.3.x` as the supported series instead of `0.1.x`.

## [0.3.17] - 2026-12-30

Update if you use the optional WAF (`[waf] enabled = true`), above all from 0.3.16: that version took some ordinary texts for attacks. Two reviewers who had not written the new rules read them, and found what the tests had not shown.

Addresses that 0.3.16 banned by mistake stay banned until their time is over. `haldir bans list` shows them, `haldir unban <address>` lifts a ban.

### Fixed

- **WAF, false alarms of 0.3.16.** File names such as `2024-document.pdf` or `3-location.jpg` counted as script, `1 or more div elements`, `2 or more in select colors`, `1 or 2--maybe` and a Markdown heading under `1 or 2` as SQL, `{name}|{id}`, `(pdf|eps|ps)`, `name;email;pwd` and `\ln x` as shell commands, and `${theme === 'system' ? …}` as a template injection. None of them is reported now, nor are `&lt;id&gt;` and `&lt;pod-name&gt; bash` in HTML, which older versions reported too. No attack of the lists for 0.3.16 is lost.
- **WAF: one request could take seconds of processor time.** With a text such as `2016$2016$…` each number was compared with everything in front of it. 64 KiB, the most that `waf.inspect_post_body_bytes` allows, took 1.7 s, the default of 8 KiB 27 ms. Now it is 5 ms and 1 ms. 0.3.15 and 0.3.16 are affected.
- **WAF, attacks that passed:** `${${lower:jndi}:…}`, `timeout 5s cat /etc/passwd` and `sudo -u root …` behind a separator, and SQL behind a leading tab or line break or with a keyword that touches a string (`name ilike'%'`).

## [0.3.16] - 2026-12-29

This version is about the optional WAF (`[waf] enabled = true`). If you use it, update. It is stricter than before: let it run with `shadow_mode = true` for some days if visitors of your site post shell commands or program code, or name those pages in `exclude_paths`.

### Fixed

- **WAF, injected shell commands:** the detector compared the word behind a separator as it was written, with a short list of names. It now reads a command the way a shell does, so quotes, backslashes, empty variables and wildcards no longer hide a name (`i''d`, `w\hoami`, `/???/c?t /etc/passwd`). It also finds commands that read files under `/etc`, `/proc` and `/root` whatever their name, `ls`, `ps`, `df` and similar ones without an argument, commands behind `sudo`, `nohup` or `timeout`, commands that only cost time (`sleep 5`), and commands put together from variables or piped into a shell. Of 6,494 injected commands that work in a real shell, 0.3.15 let 4,541 through, now 301 pass. Some still pass because they look like the names of fields or parameters: `;hostname`, `;env`, `;command id`, `1&ps`.
- **WAF, script injected into a string of the page:** `x";alert(1)//`, `'-alert(1)-'`, `1;alert(1)`, `${alert(1)}`, `javascript&colon;alert(1)` and `x onfocus=alert(1) autofocus` need no tag. Of 7,801 injections that run in Chromium, 0.3.15 let 381 through, now none passes. That list is ours, so it does not prove that no other form exists.
- **WAF, template injection:** of 166 injections that gave a command or a file in ten real template engines, 0.3.15 let 96 through, now none passes. New are names in two halves (`'__glob'+'als__'`), `child_process` in EJS and Nunjucks, `%x(id)` and `open('|id')` in ERB, filters of Twig (`filter('system')`), `?new()` of FreeMarker, code in `<% %>` and in `#set`, and probes such as `{%print(7*7)%}`. Expressions that only show a harmless value still pass.
- **WAF, Log4Shell in a body:** `${jndi:ldap://…}` was looked for only by the exploit traps, which read the address and the headers. The template detector finds it in bodies and parameters as well, also with nested lookups such as `${${env:X:-j}ndi:…}`.
- **WAF, XML:** XInclude is found under any prefix, and documents in EBCDIC are read, which libxml2 accepts as well.
- **WAF, NoSQL:** `$mod`, `$size`, `$jsonSchema`, `$bitsAllClear` and similar operators of MongoDB count as well.
- **WAF, SQL injection that logs in without a password:** every spelling of a true condition had to be known, and `' or 1==1 -- `, `x' or 1 is not null-- -`, `' or id -- ` or `0 or id in (1,2,3)` passed. Now the shape counts: the input leaves a quote or stands behind a number, a logical operator and any expression follow, and the rest of the query is cut off (also behind `;`, `limit`, `order by` or `group by`). We made 2.25 million variants that work in a real SQLite, PostgreSQL or MariaDB: 0.3.15 let 56 % through, now it is under 4 %. Most of what still passes looks like text; the documentation of the WAF names it. A parameterised query is the only full protection.

## [0.3.15] - 2026-12-29

The whole code was read once more, with the installer, the proxy snippets and the release pipeline. About forty defects are corrected.

### Upgrade notes

- **nginx and Kubernetes:** take over `client_max_body_size 0;` for the check, or uploads over 1 MB fail. The new installer puts the new snippets beside yours as `*.conf.new`.
- **A CDN or a caching proxy in front:** empty its cache once after the update.
- **Uploads of JSON files are inspected now**, also with the label of a file. If yours hold commands or SQL on purpose, such as notebooks, add the address of these uploads to `waf.exclude_paths`.
- **Decoys or SSH behind a proxy in `trusted_proxies`:** nobody is banned until the proxy names the client; the log says what to configure.
- The database keeps its format, and going back to 0.3.14 keeps the bans.

### Fixed: attacks on Haldir and through it

- **SSH honeypot: one line of an attacker could take gigabytes of memory**, and the proxy and the WAF run in the same process. `find` with very long paths and many `-exec` did it; `ls`, `cp` and filename patterns took less, but also more than they should. All of them count what they take before they take it.
- **SSH honeypot: names could be of any length and did not count towards the storage of a client.** Now a name has at most 255 bytes and a path 4,096, with the error message of Linux, and path names count. What clients stored before still loads.
- **A decoy could get into a shared cache in place of a file of your site, for everybody: the traps also look at headers that a cache does not tell answers apart by, such as `Referer`.** Everything that Haldir answers itself has `Cache-Control: no-store` now: decoys, the tarpit, blocks and error pages. Answers of your app keep what the app says. If a CDN or a caching proxy is in front, empty its cache once after the update.
- **Any website could have its visitors banned from yours, with a hidden form that sends a wrong answer to `/_internal/verify`.** A wrong answer that the browser says comes from another site is recorded and bans nobody.
- **Tetragon: an attacker could choose whom Haldir bans.** If an enforcing policy killed an outgoing connection (`emit-rce-policy --mode enforce --deny-egress`), its destination was banned, which could be a payment provider or your own proxy. The connection is still killed. Haldir records it with the destination and bans nobody. If you relied on these bans, block the destination with `haldir bans ban-cidr`.
- **Decoys: any web page could have its visitors banned from your site** by letting their browsers request `http://your-site:9200/` or `:6379`. What a page can send that way is only recorded now. `curl`, scripts, JSON bodies and Redis commands ban as before.
- **SSH and decoys: behind a proxy that does not name the client, the proxy itself was banned**, and with it all its visitors. If the address is in `trusted_proxies`, the event is recorded, nobody is banned, and the log says what to configure. That includes loopback, so a test with `ssh localhost` bans nobody any more.
- **WAF: SQL injections that passed.** Databases do not agree on what a comment is, and the WAF read each input in one way only. `1--1 union select …` (MySQL), `1#1 union select …` (PostgreSQL) and `1/*!99999-- */ union select …` got by, and so did MariaDB's `/*M!100100 … */`, `union ((select …))`, `admin' or username='admin'-- -`, `x' or name='x`, whose last string the quote of the app closes, and `1 or id>0-- -`.
- **WAF: `exclude_paths` could be used to get around it.** With `/wp-admin` in the list, `/index.php/%252e%252e/wp-admin/x` was not inspected, although the app runs `/index.php`. A path with `.` or `..` in it is always inspected now.
- **WAF: JSON labelled as a picture or a file was not read**, although many apps parse it all the same. A body that starts with `{` or `[` is, so JSON files that are uploaded that way are inspected too. Other uploads are passed on after their first bytes, as before.
- **WAF: the names of fields.** SQL, scripts and commands in the keys of JSON were not found, nor were NoSQL operators behind 256 list fields (`a[]=1&…&user[$ne]=1`) or without a value (`user[$ne]`).
- **HTTP/3: connections that waited for their turn on the processors could take up to 100 MiB that nobody counted, enough to have the service killed on a small machine.** They get at most 2 MiB together, and a client that has used too much processor time is refused at once instead of waiting with a place. Browsers go on over TCP.
- **HTTP/3: packets with forged senders could take all connections.** Once half of them are taken, a new client has to show that it receives what is sent to its address, which costs a visitor one round trip.
- **During a siege one machine with an IPv6 /64 could take all processors, because each of its addresses had a share of its own.** The processor time of IPv6 clients is counted by /64, or by a wider `enforce.ipv6_prefix_ban_len`.
- **`waf.rate_limit_rpm` and `http.max_connections_per_ip` counted each IPv6 address for itself, although `enforce.ipv6_prefix_ban_len` was set.** Both count by that prefix now, like the other guards. Nothing changes for IPv4 or without the setting.
- **A WebSocket was opened for a client that was banned while it waited for a place, and an open one went on for up to an hour after a ban.** The first gets the answer for banned clients, and an open one ends within about 3 s.
- **Cloudflare Worker and the Coraza example sign the time as well.** They signed the body alone, so a recorded request could be sent again at any time. Deploy the Worker again; its settings stay the same.
- **Envoy: the check did not get the headers `Referer`, `Origin`, `Accept`, `Content-Type` and others**, so attacks in them passed. They are in the snippet's list now.

### Fixed: visitors who were blocked, and uploads

- **WAF: ordinary text that was blocked:** a table with a column `id` (`| id | integer |`, `name;id;price`), `time.sleep(5)` and `Thread.sleep(1000)` in a post, `Go to step 2; select "Bank transfer"`, `European Union Select Committee 2016`, `JavaScript:ES6`, and templates with `{% import "macros.html" as macros %}`.
- **Visitors were banned because a page made their browser load `config.yml`**, as Homer (`/assets/config.yml`) and Decap CMS outside `/admin/` do. In directories such as `assets`, `static`, `public` and `cms` a `config.yml`, `.yaml` or `.toml` counts towards `waf.script_probe_threshold` now, and does not ban on one request. At the web root and elsewhere it still does.
- **Crawlers were banned for `/wp-includes/wlwmanifest.xml`**, although every page of WordPress before 6.3 links to it. Only the form with a doubled slash that scanners use, such as `//blog/wp-includes/wlwmanifest.xml`, bans now.
- **nginx and Kubernetes: uploads over 1 MB were answered with a 500** unless `client_max_body_size` was set for the whole server. Take over `client_max_body_size 0;` in `location = /_haldir/check` from the new snippet.
- **Apache: paths with `%2F` were a 404**, and other paths reached the app re-encoded. The snippet has `AllowEncodedSlashes NoDecode` and `nocanon` now.
- **Cloudflare Worker: events about visitors who were let through (`skip`, `allow`, a solved challenge) led to a tarpit.** They are ignored now.

### Fixed: bans and their delivery

- **Cloudflare: a ban that was accepted and then not put on the list, for example because it is full, was not reported.** The log has a warning with the reason now. The ban was and is in force on the machine itself.
- **Cloudflare: in a burst most bans were given up after about three minutes,** because Cloudflare makes one change at a time and refuses the others. All bans that are due go into one request now, and the next one waits until Cloudflare has finished. If something else is changing a list of the account, Haldir tries again and gives no ban up for it.
- **Cloudflare: an address stayed blocked for too long** if it was banned while the clock was ahead, up to the wrong date, or if an unban did not reach Cloudflare and the address was banned again for a shorter time.
- **A new ban reached the firewall and XDP only after up to 15 seconds or more** while a webhook, a peer or another remote service did not answer. It takes less than a second now. Until then the ban was in force for HTTP only.
- **A ban that was repeated while it lasted, as by a second WAF alert, ended too early** in the firewall, in Cloudflare and CrowdSec, and after a restart. All of them follow the later end now.
- **Decoys: a ban that became stronger could be lost at the next restart**, when a client that had been slowed down was blocked after many requests.
- **`haldir unban --cluster` reported a peer as OK although it still blocked the address** through a wider ban that only the peer has. The peer counts as failed now, with the network to lift. Peers with an older version do not tell yet.

### Fixed: operation

- **The installer keeps a proxy configuration that you have changed.** `--systemd` replaced `/etc/haldir/proxies/*.conf` in each run, also with your names and addresses in it. The new snippet is now beside it as `*.conf.new`.
- **`systemctl reload haldir` no longer succeeds when nobody knows the result**, except with metrics switched off. `haldir doctor` finds a closed directory anywhere above a certificate, not only the last one.
- **`haldir canary revoke`, `generate` and `plant` say that a running Haldir needs `haldir reload`.** Until then a revoked canary goes on banning.
- **`haldir report` finds the events of one address behind thousands of others**, and says from when on it is complete.
- **`haldir peer apply`:** applying the firewall file again now replaces its rules (a new peer stayed blocked), and a relative `--config` no longer leaves paths that keep the service from starting.
- **`haldir top`:** an unban while Haldir is stopped names the firewall and the lists that go on blocking.
- **The documentation said that all signed `POST`s to the control plane are bound to their time.** They are only with `X-Haldir-Timestamp`. Without it a signature over the body alone is accepted, as before, and a recorded request can be sent again. Send the header to prevent that; the page on WAF sinks shows how.

## [0.3.14] - 2026-12-29

A renewed certificate that Haldir cannot use is noticed at once, instead of when the old one expires or at the next restart.

### Upgrade notes

- **Run the new installer with `--systemd` once** if Haldir ends the TLS connections of your site. `haldir update` does not change the unit, and with the old one `systemctl reload haldir` reports success even if Haldir refuses the certificate.
- **Certificates of certbot:** the service cannot read `/etc/letsencrypt`, although the documentation used that path. It has a script now that hands each renewed certificate over, see [Renewing the certificate](https://egeominotti.github.io/haldir/docs/proxies/#renewing-the-certificate).

### Fixed

- **`systemctl reload haldir` said nothing when the daemon refused** a new certificate or configuration and went on with the old one. It fails now, so certbot and other scripts notice.
- **`haldir doctor` reported the certificate of the site as OK although it had expired or did not belong to the key.** It tries the files as the daemon would at its next start, and warns when fewer than ten days are left.

### Added

- The metric `haldir_tls_certificate_expiry_timestamp_seconds`, the end of the certificate in use, and the alert `HaldirTlsCertificateExpires` ten days before.
- The whole test suite runs on ARM64 hardware for every change. The tests of `haldir update` are left out on systems without a release, such as FreeBSD, where another one checks that the command says so and changes nothing.

## [0.3.13] - 2026-12-29

Haldir was installed where it had never run before: Debian 10 and 11 with their old kernels, ARM64, FreeBSD with pf, a real CrowdSec, and Docker without root. This release corrects what went wrong there, and lets a sudden crowd in without a wait.

### Upgrade notes

- **Debian 10 with `firewall_backend = "nftables"`:** run the new installer with `--systemd` once. The old one did not give the service the right to change the firewall, so it did not start.
- **pf:** a ban now also ends the connections that the address has open. Haldir warns at the start when pf is switched off or has no rule for the table `haldir_blocked`.
- **CrowdSec:** new bans have the origin `crowdsec` instead of `haldir`. If you filter by origin, filter by the scenario `haldir/active-deception` instead. Bans from before are still lifted.

### Fixed

- **One in four of a thousand visitors who came in the same moment waited a second longer** than needed, because Haldir asked the kernel for a queue of only 128. The slowest one in a hundred now has a page after about 0.16 s instead of 1.08 s.
- **The installer on Debian 10** did not recognise the `nftables` backend and other settings, because the `awk` there does not know the character classes it used.
- **pf: an open connection survived the ban** of its address, such as an SSH session. With `nftables` it never did.
- **`haldir doctor` reported pf as OK without looking**, even when no rule used the table and banned addresses got in.
- **`haldir doctor` said that XDP is supported on kernels that refuse it.** The program needs Linux 5.10; 4.19 does not load it. The error at the start says so as well.
- **FreeBSD: a daemon that hangs with a full queue** was taken for a working one, so it was not ended.
- **CrowdSec 1.4, as in Debian 12 and 13, did not list the bans of Haldir** in `cscli decisions list`, although they were in force.

### Documentation

- Rootless Docker: how to give the data folder to the user of the container.
- FreeBSD: how to build Haldir there and which rule pf needs. `haldir update` does not work there, because there is no release for it.

## [0.3.12] - 2026-12-29

Haldir uses the memory there is. Until now a fixed limit of 512 MB decided how many visitors it could serve at a time, and in a large attack those places ran out while the processors were idle. Attacked over the network from 5,000 addresses, the installed service of 0.3.11 served 64 % of the pages that visitors asked for. With the same 512 MB it is 88 % now, and more than twice as many pages; with half of a machine with 4 GB it is 90 %. Visitors over HTTP/3 completed 43 % more visits with 512 MB. Without an attack the speed is the same. This version also corrects a number of cases in which Haldir banned ordinary visitors or got in the way of the site behind it.

### Upgrade notes

- **Run the new installer with `--systemd` once.** `haldir update` does not change the unit file. The new unit has `MemoryMax=50%`, half of the machine, instead of 512 MB. Changes of your own belong into `systemctl edit haldir`; the old file stays beside the new one as `haldir.service.prev`. If you keep the old unit, Haldir uses its 512 MB better than before, but not more. `MemoryMax` is read once at the start.
- **LXC containers, as on Proxmox:** 50 % would be half of the host there, so the installer writes half of the container's memory as a number. Run it again when you change the size of the container.
- **Docker:** `HALDIR_MEMORY=2g docker compose up -d` allows more than the 512 MB of the Compose file. After a change of `haldir.toml` use `docker compose restart haldir`: a reload can still see the old file, and now says so.
- **Behind a proxy that you configured yourself,** make sure that it overwrites or removes `X-Haldir-Client-IP`, `X-Forwarded-For` and `X-Real-IP`, or set the new `http.client_ip_header`. The configurations that come with Haldir do that already.
- **Shadow mode** bans nobody new, but the bans in force go on, as before. The log and `haldir doctor` say so now, and how to let everybody in at once.
- **`haldir init --auto` behind Apache** no longer has request bodies inspected, because editors were banned for posts with a video. New installations there do not see attacks in bodies; the generated file says how to turn that on. Existing configurations are not changed.
- **Before a rollback** to 0.3.11, remove `http.client_ip_header` from the configuration if you have set it. The database stays as it is.

### Added

- **The number of places follows the memory.** While there is memory, Haldir takes in more requests and connections at a time. When its own memory, that of its slice or container, or that of the whole machine runs short, there are fewer, so that your site keeps what it needs. What all of them can take at worst always fits into the limit. The start logs both numbers.
- **`http.client_ip_header`** names the only header that Haldir believes for the address of a visitor. If the headers of a trusted proxy name different visitors, Haldir says so in the log and counts it in `haldir_client_ip_headers_differ_total`.

### Fixed

- **Visitors who were banned by mistake:**
  - Queries in GraphQL printed over several lines, as Apollo sends them, were taken for a shell command.
  - Editors of a WordPress in a subdirectory (`/blog/wp-admin/`, Bedrock, multisite) were taken for scanners.
  - When an office or a mobile network went over the request or sign-in limit, its whole address was banned, although `nat_safe_inline_blocking` was on, and again after a restart. Now only the sessions that go on are banned.
  - Forms with more than 64 fields counted as an attack. Up to 256 are fine now, and each one is inspected.
  - A page of your own named `/server-status` banned its visitors at the first request.
  - Searches such as `status = "In Progress" AND "Story Points" > 3` were taken for SQL injection.
- **With a full or read-only disk, Haldir did not start,** and the site behind it stayed down after a restart. It starts now, with the saved bans, and goes back to normal by itself when there is room.
- **A second `Content-Type` header, or one named in `Connection`, hid a request body from the WAF.**
- **DELETE, OPTIONS and POST requests without a body reached the app as chunked uploads,** which some servers refuse.
- **Response DLP that only reports held streamed answers back** for up to 5 s.
- **`inject_web_canaries` added HTML to fragments and to JSON sent as `text/html`.** It goes into whole pages only. The hidden trap link also stays hidden on sites with a strict Content-Security-Policy.
- **`haldir unban --cluster`** reported success for nodes in shadow mode, but left the ban in force there.
- **Bans of addresses taken off the allowlist** did not count again after a reload if the daemon had been started with them on it.
- **Haldir did not start in a container or unit with a limit of threads on machines with more than about 120 processors.**

### Known limits

- A site that redirects old `.php` or `.aspx` addresses can get visitors with many old links banned, search engines too. Set `waf.script_probe_threshold = 0` there; the documentation says so now.

## [0.3.11] - 2026-12-29

Haldir holds out much better against a large attack. In a siege with 24 kinds of attack at once from 2,000 addresses, on four processors with 512 MB, visitors got 97 % of their pages instead of 76 %, in half the time. Attacked over the network from 5,000 addresses, the installed service with its 512 MB gains nothing (64 to 65 %, as before), because there it runs out of places before processors. With 2 GB it is 93 % instead of 82 %, and over HTTP/3 two fifths more visits. (Corrected with 0.3.12: the first numbers rested on two rounds, these on five and more.)

### Upgrade notes

- **Nothing to configure.** The database and the unit file stay as they are, and a rollback to 0.3.10 needs no steps.
- **Give Haldir more memory if you expect large attacks,** or update to 0.3.12, which does it by itself. The number of places for visitors follows from the limit of the service. In a drop-in of the unit (`systemctl edit haldir`), `MemoryMax=2G` below `[Service]` gives three times as many with HTTP/3, and twice as many without. In our attack Haldir used up to 600 MB of them.
- **Memory:** at rest Haldir takes about 1.5 MB more than before. With less than 512 MB (`MemoryMax`, or the limit of a container) a large attack still costs visitors many pages: 256 MB gives too few places for them, and 128 MB hardly any.
- **If you build Haldir yourself** from another directory than that of the repository, or for ARM, see *Allocator* in `docs/RELIABILITY.md`. For musl, the linker needs `libgcc`, which comes with `gcc`.

### Added

- **During an attack, whoever costs most waits behind everybody else.** Haldir now measures how much processor time each address uses. When the processors are full, those that use far more than the others have to wait for their turn, and visitors go first. That needs no rule for the kind of attack, and nobody is banned for it. Without an attack nothing changes. If a proxy in front of Haldir is not in `trusted_proxies`, all its visitors count as one address here too. New metrics: `haldir_http_processor_share_per_client`, `haldir_http_processor_wait_seconds`, `haldir_http_turns_put_off_total`.

### Changed

- **Another allocator on Linux.** During a heavy attack, two fifths of the processor time went to waiting for memory, because the allocator of musl lets only one thread in at a time. Haldir has `jemalloc` built in now, and refuses the huge pages of Linux. Large downloads are also faster: eight at once on four processors had about 3,000 MB/s instead of 800.

### Fixed

- **With `firewall_backend = "nftables"`, the bans of a large attack reached the kernel too slowly.** Haldir started `nft` once for each ban, one after the other, and paused after every 64. With 2,000 attackers banned at once, the kernel had about 200 of them after 6 seconds, and meanwhile the others still reached Haldir, which had to turn them away itself. Each batch is one transaction now, and the next one follows at once. XDP no longer waits between batches either.

## [0.3.10] - 2026-12-29

All but one of the corrections concern HTTP/3, which is off unless `http.enable_http3` is set.

### Fixed

- **During a heavy attack, most visitors over HTTP/3 did not even get a connection.** For TCP the system takes new connections, however busy Haldir is. For HTTP/3 one task of Haldir takes the packets of everybody, and among those of all requests it had its turn too seldom: the system threw a third of the packets away. That task now has a thread of its own. In a siege from 2,000 addresses, visitors over HTTP/3 completed about 280 visits in a minute instead of about 20; with two processors 167 instead of 16. Without an attack the speed is the same, except on a machine with a single processor, where HTTP/3 carries about 40 % less (420 MB/s in our test).
- **Uploads over HTTP/3 could stand still for ever on a full site**: with more than four large files at a time from one visitor, one that waited for its turn could take all of the room that the others needed. All that wait are counted now.
- **A request over HTTP/3 whose headers found no room could end the whole connection** with all other requests on it, instead of being refused alone.
- **Over HTTP/3, a client that was still sending a request that Haldir refused did not always hear that it may send it again.** The answer said so (`H3_REQUEST_REJECTED`), but the end of the upload had the code 0, which has no meaning in HTTP/3. Both say it now.
- **One canary token in 51,000 stayed readable in the audit log**, because it looked like words with hyphens. Now it is about one in 400 million, and random tokens of other kinds are also recognised more often. About 10 more ordinary names in 100,000 are replaced by `[redacted]` in the log.

## [0.3.9] - 2026-12-28

Corrects defects that attacks and tests on real machines found in 0.3.8. **One address could stop the daemon:** with its 64 allowed connections it made Haldir exceed the memory limit of its own unit. Update as soon as you can.

### Upgrade notes

- **Unit file:** run the new installer with `--systemd` once. It replaces the file `haldir.service` and keeps yours as `haldir.service.prev`. If you changed that file yourself, move the changes into a drop-in with `systemctl edit haldir` first, or the service may not start. The unit now has `MemoryMax=512M`, `Restart=always` and `Type=exec`; `haldir update` alone does not change it. Under a memory limit Haldir handles only as many inline requests at a time as fit into half of it: 512 with 512 MB, 256 with the 256 MB of the old unit. One address gets a quarter of that. The number of connections from visitors (832 with 512 MB instead of 1,344) and of SSH sessions follows as well. Raise `MemoryMax` if your site needs more, for example for many event streams.
- **Rollback:** the database moves to schema 6, which adds an index. Commands of an older version that check the schema, such as `haldir top`, refuse to open it. Remove `http.preserve_host` from the configuration before a rollback.
- **More is inspected**, so WAF counts can rise: 64 KiB of a query or header instead of 8, every decoding of a value, and packed bodies. `/_haldir/check` answers `400` to an address over 64 KiB where the WAF or the exploit traps would block.
- **Existing sites with plain PHP or JSP pages:** set `waf.script_probe_threshold = 0` if ordinary pages have script names such as `/checkout.php`. The generated configuration does so now, also for such a site beside a WordPress; yours is not changed.
- **Docker and Kubernetes:** add the proxy's network to `trusted_proxies` as the instructions now say, and run `docker compose down` once. The compose file publishes port 8080 on IPv4 only. It now allows 512 MB instead of 128 (`mem_limit`), as the systemd unit does: if you keep 128 MB, Haldir handles 64 inline requests at a time, 16 for one address, and 17 SSH sessions.
- **Proxy templates:** generate your configuration again with `install.sh --print-proxy <name>`, or WebSockets stay broken. Apache needs 2.4.47 and Caddy 2.10.2 or newer.
- **`https://` upstreams** must speak HTTP/1.1. A remote app sees up to one connection per request in progress. Haldir no longer adds `Accept: */*`, and no longer uses `HTTP_PROXY` to reach the app.
- **Sites on which each visitor keeps a WebSocket or an event stream open:** each of them holds one of `http.inline_proxy_permits`, of which there are at most 512 with the 512 MB of the unit. Once all are in use, one on which nothing has happened for 20 s ends for the next visitor, and the page connects again. Before, that visitor got `503`. If you have more visitors at a time, allow more memory (`MemoryMax`).
- **Heads of HTTP/1.1 requests** may have 96 KiB and those of the app's answers 32 KiB, instead of about 400.
- **Scripts:** `haldir reload` exits with 1 if the daemon refuses the file or does not say, which is always so with `http.enabled = false` or without metrics. `haldir update --restart-systemd` exits with 1 if the service does not stay up. `version` in `haldir status --json` is that of the daemon.
- **nftables:** entries with a timeout in `inet haldir` that no ban is for are removed at each start.
- **Alerts:** reload `prometheus-alerts.yml`.
- **HTTP/3:** a connection may have 100 requests open at a time instead of 128, which is what browsers use. If `http.enable_http3` is on and the service has a memory limit, there are fewer places for requests: 341 with 512 MB, 128 with 256 MB. There are also at most 512 connections over HTTP/3 with 512 MB, 102 with 256 MB and 64 with 128 MB, of which one address may have an eighth. Browsers that are refused go on over TCP.
- **Requests that a visitor gives up** go on at the app for up to 5 s, until it answers. Before, Haldir closed the connection to the app at once. It still does if another visitor needs the place. Answers that have begun, such as event streams, also end at once.
- **Sentinel:** if you installed `haldir-sentinel.service`, copy the new one, which starts the sidecar again whatever ended it.
- **Idle HTTP/2 connections** are closed after 60 s without a request, also if the client answers pings.

### Security

- **One address could have the daemon killed, again and again.** Linux counts what waits in sockets towards the memory limit of a service, and each connection could hold several megabytes: 64 downloads that nobody reads were enough, also over HTTP/2, and so were unfinished HTTP/2 uploads. So were connections that read fast and then vanished: the kernel keeps their last megabytes for many minutes after the end, where no limit saw them. SSH sessions and the decoy services had the same gap. Each connection now holds little, in the kernel and in Haldir, what goes beyond comes from one common room, an ended connection counts until the system has forgotten it, and the number of requests at a time follows the memory limit. Only eight times as many may wait for their turn; beyond that, whoever would come last gets `503` at once.
- **One address could have the daemon killed with small HTTP/2 requests.** A head of 2 KB on the line takes 110 KB of memory if it is all tiny headers, and each connection brings 128 of them at once: with 240 connections, 0.3.8 is killed four times within 15 s at a limit of 512 MB. One address was enough for `/_internal/verify` and the other traps that read a body: 60 connections took 625 MB while they waited for one that never came, and had 0.3.8 killed four times within 15 s too. All of them are counted now, each connection has its turn, and the visitors get their pages meanwhile. Over HTTP/3, a request with more than 480 headers gets `431`.
- **A few addresses could have the daemon killed over HTTP/3**, if `http.enable_http3` is on: with requests that never end, with answers that they did not take, or with heads sent one byte at a time, of which each byte kept a whole packet in memory. With 60 connections, 0.3.8 is killed at a limit of 512 MB by several of the nineteen floods that we tried, and with 700 by most. Now none of them stops the daemon with 512, 256 or 128 MB, and a visitor over HTTPS gets the page meanwhile. Uploads that wait for their turn no longer stop those under way on the same connection.
- **One address could have the daemon killed with answers that it did not take.** With `inject_json_canaries`, a JSON list of 200 KB was held without being counted: 60 connections over HTTP/2 took 477 MB, and had 0.3.8 killed at a limit of 256 MB; `robots.txt` with `inject_web_canaries` took 257 MB. Each answer now holds its place until it has been sent, and one that nobody takes is ended after a minute. The MCP decoy repeats an `id` only if it is a number or a short text.
- **One address could keep visitors out by giving up its requests**, also those for a WebSocket, with the WAF off, which is the default. It asked for something and took that back at once or some milliseconds later, tens of thousands of times. Haldir opened a connection to the app for each, and the app was still busy with them when visitors came: with 20 connections, most visitors waited for seconds or got nothing. Requests that are given up at once no longer reach the app, and one that has reached it keeps its place until the app is done with it or another visitor needs the place.
- **Bans of many IPv6 prefixes slowed down every request.** Whoever has a /48 can get 65,536 prefixes banned, and Haldir went through all of them each time, which took 0.24 ms. It takes 1 µs now.
- **Four addresses could keep everybody else out.** They needed to hold the places of `http.inline_proxy_permits` and do nothing. With 21 addresses the same worked for the 1,344 connections. When places run short, the client that keeps Haldir waiting longest now makes way, then the one that holds most. Of those who wait, whoever holds least comes next: a visitor does not queue behind the thousands of requests that an attacker still wants. The same goes for many addresses with several slow pages or uploads each, once they have stayed for ten to twenty seconds, also if they take turns; before that, some visitors get `503`. About as many addresses as there are places still fill a site, even with one slow page each: nobody can tell them from its visitors. New TCP connections wait a moment for a place instead of being dropped at once, those of whoever has fewest come first, and each has time to ask for something before it can lose its place. A request that comes while Haldir takes an HTTP/2 connection away is refused before it reaches the app, so that the browser can send it again. In a test with 35 kinds of attack from up to 2,000 addresses and a limit of 256 MB, 99 % of the pages reached the visitors; with 0.3.8 it was 51 %, and the daemon was killed 21 times.
- **Padding and encodings hid attacks from the WAF:** 8 KiB of padding in a query or header, percent-encoding in several layers such as `1%23 union select`, 512 bytes of padding before a nested tag, a harmless `retrieval(` before `eval(`, request bodies in gzip, deflate, UTF-16, UTF-32 or UTF-7, and JSON escapes such as `\u0027` in a form field, a cookie, a query value or a body that was not labelled as JSON. Brotli, Zstandard and bodies packed twice are still not unpacked: refuse them in the web server in front if your backend accepts them.
- **The WAF did not look at values in the path.** `/product/1' OR '1'='1` and `/search/<script>` passed, while `?id=1' OR '1'='1` was found. The path is inspected like a query value now, with the location `path`.
- **First questions of scanners and people that the WAF did not know:** `price AND 8859=8859` behind a word, `-1' OR 2+872-872-1=0+0+0+1 --`, `1 and length(database())=5`, `(SELECT (CASE WHEN …`, `order by 10-- -`, `admin'--`, and `DBMS_PIPE.RECEIVE_MESSAGE(…)`. New fingerprints: `sqli:nested_query`, `sqli:column_count` and `sqli:cut_off_query`. The exploit traps know calls of ThinkPHP (`s=/index/\think\app/invokefunction`) and `win.ini`.
- **Cross-site scripting without a tag was not found:** `" onfocus=alert(1) autofocus="`, which leaves the attribute that a page puts it into.
- **With the documented Docker and Kubernetes setup, one attacker could get every customer banned.** The instructions never added the proxy to `trusted_proxies`, so attacks in the URL were not seen and all visitors counted as one address. Haldir now also logs once a minute when a check comes from such a proxy. The same happened on Kubernetes without `externalTrafficPolicy: Local`, because the cluster hides the addresses of the visitors. The config now says so, and Haldir warns when it bans an address of `trusted_proxies`.
- **The SSH honeypot could stop the daemon or keep it busy:** with output that nobody reads, tiny packets, files left behind, or one short line for `find`, `grep` or the output sanitizer. All of them are bounded now, and honeypot lines use at most half of the processors. How many sessions there are follows the memory limit: 70 with 512 MB, and 256 without a limit.
- **The path in the log of Response DLP** is shortened like everywhere else, so that a token in it does not reach the log.

### Added

- `http.preserve_host = true` passes the visitor's `Host` on to the app. In inline mode the app now gets `X-Forwarded-Host` and, if Haldir ended the TLS connection, `X-Forwarded-Proto`. Behind a proxy in `trusted_proxies` it gets both only as that proxy sent them.
- Metrics `haldir_build_info`, `haldir_config_restart_required`, `haldir_persist_waiting`, `haldir_log_lines_left_out_total`, `haldir_landlock_skipped_for_firewall`, `haldir_inline_reclaimed_total`, `haldir_inline_given_up_total`, `haldir_http3_heads_not_read_total` and `haldir_http_connections_reclaimed_total`.
- `haldir doctor` reports a missing Tetragon source or log, an unreadable `haldir-peer.key`, and `waf.exclude_paths` that switch the WAF off for the whole site. The log does the last one too.
- `haldir sim` fails if a ban or a revoked credential is lost, also when the simulated node is killed.

### Fixed

- **The Kubernetes config stopped the ingress controller from accepting any further change, for all sites of the cluster.** It repeated `proxy_buffering`, which nginx refuses, and with the newest controllers also `proxy_intercept_errors`, so that they did not even start. Apply the new file if you use the old one. Tested now in a real cluster with ingress-nginx 1.14.1 and 1.15.1, including WebSockets, a Haldir that hangs, and a restart under load. The header names the two settings of the controller that the file needs.

#### Staying up

- **A reload during the start ended the daemon.** Until Haldir had installed its handler, `SIGHUP` had its default effect. It is now installed first, and with `Type=exec` systemd waits for it.
- **A log that nobody reads stopped everything.** Log lines now have a thread and a queue of their own.
- **A daemon that hung, or whose web server had ended, stayed there.** It now ends after a minute without an answer from its own health check, and the unit starts it again whatever the reason. A stop also ends when a call to the system never returns, for example to a network disk: before, systemd had to kill the daemon after 90 seconds.
- **A page with many pictures was not complete over HTTP/2**, although nobody else was on the site: the browser asks for all of them at once, and what went beyond a quarter of `http.inline_proxy_permits` got `503`. These requests now wait for up to 2.5 s until others of the same client are done.
- **On a busy site, visitors get whole pages.** When more of them came than the app could serve, everybody got some parts of a page and hardly anybody all. Whoever has begun with a page now comes before those who have only just come, and nobody loses a request to others in its first second.
- **Behind a proxy that speaks HTTP/2 to Haldir, visitors lost what they waited for when others gave up their requests.** More than twenty at once ended the connection that all of them share.
- **Behind a TCP load balancer with the PROXY protocol**, a few addresses with idle connections could keep everybody else out, because all connections counted as those of the load balancer. Each now belongs to the client that the load balancer names.
- **A client that says nothing for some seconds keeps its connection.** An answer that was cut and has no length no longer looks like a whole one to a client of HTTP/1.0: its connection is reset.
- **On macOS, connections that were reset at once stopped the listener** for as long as they kept coming.
- **Requests that were answered early leaked their connection to the app.** Unfinished uploads kept it open for ever; the count had no limit.
- **Over HTTP/3, an event stream that the visitor had left kept its place** until the app sent something or the connection ended. Whoever went from page to page on a site with event streams got nothing any more after enough pages. The place is free at once now, as over HTTP/2.
- **An answer before the end of an upload**, such as `413`, reaches the client instead of a connection reset. It also does so if the app closes the connection at once, as servers in Python and Rust do; before, visitors got a `502`. Over HTTP/3, a page in Chrome waited for ever.
- **`install.sh --uninstall` without `--systemd`** says that it leaves the service behind.

#### Bans

- **A reload of the host firewall removed the kernel bans until Haldir was restarted.** The usual `/etc/nftables.conf` starts with `flush ruleset`, so `systemctl restart nftables` also deletes the table `inet haldir`, and no ban reached the kernel after that. Haldir answered banned clients over HTTP only. It now looks for its table every 10 seconds, and one second after a refused command, makes it again and brings all bans in force back.
- **Bringing many bans back into nftables was slow.** Each ban was one call of `nft`, so after a start with 3,000 bans only 472 were in the kernel after 12 seconds. Up to 500 now go into one transaction, and all 3,000 are back in less than a second.
- **`haldir unban` failed while the table was gone.** It answered that the address was still blocked and exited with 1, although no kernel ban existed any more.
- **`haldir unban <address>` did not name a network ban made in the same moment.** It answered `not_banned` with an empty `still_covered_by` and exit code 0 although the ban of the network was saved and about to apply.
- **A saved firewall file brought old bans back.** `nft list ruleset` also saves the table of Haldir, with the bans and the allowlist of that day. Haldir notices the foreign table within about 10 seconds and writes its own.
- **Bans in force did not reach the kernel when a reload ended `shadow_mode`**, and a reload of Haldir and the host firewall at the same moment could leave the table empty. If `nft` refuses a new allowlist, Haldir tries again, and what was banned while it was allowlisted reaches the kernel once it leaves the allowlist.
- **A ban made while the database was locked or the disk full was never saved.** No firewall, edge list or peer got it, a restart forgot it, and a kernel event of Tetragon did not ban at all. Such bans are now in force at once and are saved as soon as that works, those of peers too.
- **The same alert was sent several times a second** while the result of its delivery could not be saved, and the bans after it had to wait.
- **A ban made while the system clock was ahead lasted for the difference as well**, up to years. After the clock was set back, ordinary visitors ran into the rate limit.
- **Removing old history held up bans for many seconds.** It works in small steps now, and also removes old rows of `llm_call_events`.

#### Visitors and apps

- **Compressed request bodies were taken for an SQL injection**, about 1 in 150 with a text label and 1 in 16 with a form label: analytics and error reports in gzip or protobuf. GraphQL variables named `$in` or `$ne`, and texts such as `3 or 4 -- whichever you have`, were contained as well. So were visitors who looked for `The Big Sleep (1946)` or `European Union Select Committee`.
- **Traps and WAF took ordinary visitors of real sites for attackers.** Found by checking 21.7 million addresses of 550,000 sites from a public web crawl, 36.5 million titles of Wikipedia and 70 million random values:
  - `/wp-content/cache/autoptimize/autoptimize_<hash>.php`, the style sheets that some WordPress caches serve through PHP to each visitor, and pages below a repeated section such as `/blog/blog/article.php` or below a product named `Mini` or `Alfa`, were webshells.
  - Several choices of one filter (`size=S&size=M&size=L&size=XL&size=XXL`) and forms with more than 64 fields in lists, such as a menu of WordPress, were parameter pollution. Copies count now if the parameter is `id` or if a value holds `/*` or `*/`.
  - Links written with `&amp;id=` were a shell command.
  - One of 250 long random values, such as an encrypted token or a generated password (`x"^9Kd…`), was an SQL injection.
- **Images of Next.js, Vercel and Astro sites counted towards `waf.rate_limit_rpm`.** Their addresses (`/_next/image?url=...`) have no file extension, so two pages of a catalogue within a minute could get a visitor contained.
- **With an `https://` upstream, a few visitors who stopped reading could freeze the site for everybody.** WebSockets to such an upstream now trust the certificates of the system.
- **Fewer `502`:** Haldir no longer sends a request on a connection that Node or Apache is just closing. While it stops, it refuses new connections at once, so that a front proxy can use its fallback, and answers HTTP/3 requests in progress.
- **Client addresses with a port**, as Azure Application Gateway sends them, are understood. Before, the proxy was taken for the visitor and could be banned.
- **Hardly any visitor could resume a TLS session** once more than 128 had come, so each new connection cost a whole handshake. Haldir hands out session tickets now.
- **A visitor whose network disappeared** during a quiet event stream or WebSocket kept a place until the next restart. It is noticed after about 2 minutes.
- **On a host with Apache, `haldir init --auto` and `install.sh --auto` wrote a configuration that did not fit the Apache file beside it:** visitors saw a decoy page instead of the site. With HAProxy, contained clients got an error instead of the decoy. If you have such a configuration, set `mode = "inline"` and `http.upstream_url` for Apache, or `http.proxy_protocol_v2 = true` for HAProxy.
- **Visitors whose mobile browser names Indonesian as its language** (`; id;` in the User-Agent) were contained in WooCommerce shops, because the shop copies the User-Agent into a cookie and the checkout form.
- **The proxy templates broke the WebSockets of the site**, and the nginx bait snippet removed the site's own headers.

#### Operating

- **`haldir reload` said `reloaded` when the daemon had refused the file.** `haldir status` showed its own version as that of the daemon. `haldir reload --pid 0`, the `MainPID` of a stopped service, ended the script that called it; it is refused now.
- **`haldir update`** replaced a newer version by an older `latest`, could destroy `haldir.prev` when interrupted, did not restart an already updated service, and reported success although the daemon did not stay up. `install.sh` no longer replaces a working rollback copy by a broken binary, nor by the same version when it is run twice.
- **`install.sh --uninstall --systemd` left the bans in the kernel.** Banned addresses stayed shut out for the rest of their ban, and `haldir unban` was gone. The same happened when you changed `firewall_backend` away from `nftables` and ran the installer. It now removes the table `inet haldir` in both cases.
- **`install.sh --systemd` changed `/dev/null` when `haldir.service` was masked:** after that, programs without root could not write to it. The installer now asks you to unmask the service.
- **`haldir peer apply` as root left keys that the daemon could not read**, and the documented reload after it was not enough. `haldir peer revoke` removed all comments from `haldir.toml`.
- **`haldir top | head` left a process behind**, and `haldir init` and `haldir peer` ended with a panic when nobody read their output. `haldir report --fleet` names the peers that did not answer.
- **The audit log stopped for good when its file could not be renamed**, left half an event on a full disk, and kept the daemon from starting if the file was append-only. A warning on standard error that nobody reads no longer stops it.
- **Tetragon detection that received nothing said nothing**, and neither did a Sentinel sidecar that hung. A second `haldir-sentinel` no longer takes the socket from the first.
- **The shadow soak report** could suggest switching the WAF off for the whole site, and said GO although bans had been held back. It also said GO for a shop with a script for each page, where the default `waf.script_probe_threshold` takes every customer who opens six pages for a scanner.
- **The Landlock alert fired for ever** with a firewall backend, and `haldir_xdp_packets_total` was never exported while the sandbox was on.
- **One attacker could fill the disk in shadow mode and at the TCP decoys.** Each request was a trip and an audit row, about 3 MB per second from a single address. Of the events of one client (an IPv6 /64) that ban nobody, the database now gets the first 256 and then one in ten seconds. Bans, offences and revoked credentials are always saved, the log still has every event, and `haldir_events_not_saved_total` counts the others.
- **After a clock that was ahead had been corrected, an address unbanned meanwhile could not be banned for up to ten minutes.** The daemon now corrects this ten seconds after the clock was set back.
- **A database that a command of root created first could not be opened by the service.** `sudo haldir canary generate` before the first start left files of root in the directory of the service user. A new database now belongs to the owner of its directory; an existing one keeps its owner.

## [0.3.8] - 2026-12-26

Corrects about 190 defects found by a review of the whole code base. **Haldir could be bypassed:** one byte outside ASCII hid a header value from every check, and with Traefik a visitor could replace the URL that Haldir judged.

### Upgrade notes

- **`firewall_backend = "nftables"` with `firewall_dry_run = false`** never worked, because nothing created its table. Haldir now creates `inet haldir` itself and **does not start** without `nft` and `CAP_NET_ADMIN`. With systemd, run the new installer with `--systemd` (it adds the drop-in `40-nftables.conf`); `haldir update` alone is not enough. Remove a hand-made `inet haldir` table first, and put your own address and your load balancers in `allowlist_cidrs`.
- **Start with `waf.mode = "detect"`** if your clients send unusual requests. The WAF now reads header values, multipart parts and long inputs that it used to skip, so counts shift and more is contained.
- **Proxy templates:** generate your proxy configuration again with `install.sh --print-proxy <name>`. The new Traefik, nginx, Kubernetes, Caddy and HAProxy templates overwrite or strip `X-Original-URI` and `X-Forwarded-Uri`. The fix in the daemon also works with the old ones.
- **Rollback:** the database moves to schema 5 at the first start. The `v0.3.7` daemon runs on it, but its commands that check the version, such as `haldir top`, refuse to open it.
- **IPv4-mapped networks** (`::ffff:10.0.0.0/104`) in `allowlist_cidrs`, `trusted_proxies` and `http.peer_allowed_cidrs` had no effect and now match IPv4 addresses. Review these lists before upgrading; `::ffff:0:0/96` in `trusted_proxies` trusts `X-Forwarded-For` from everyone.
- **Inline mode:** one client address holds at most a quarter of `http.inline_proxy_permits`. Visitors behind a proxy that is missing from `trusted_proxies`, or that sends no client address, count as one client. A download that a client pauses for more than 60 seconds is cut.
- **Scripts around `haldir unban`** must handle a non-zero exit: it is returned while a wider ban or a driver still blocks the target, and when the daemon is stopped while a driver is configured. Upgrade all mesh nodes and the CLI together.
- **NoSQL operators** `[$in]`, `[$not]` and `[$type]` in query strings are now contained. If your API accepts them (Feathers, Strapi), add its path to `waf.exclude_paths` or set `waf.syntactic_nosqli = false`.
- **Cloudflare:** the API token must be allowed to read the list as well as edit it. Redeploy the Worker, and check for bans of Cloudflare's own addresses that the old one created.
- **CrowdSec:** a plain API key logs a warning; use `machine_id:password` from `cscli machines add`.
- **Observability:** reload `prometheus-alerts.yml` and name the scrape job `haldir`; `HaldirRuntimeDown` could not fire before. Trips of `haldir-anti-privesc-enforce` move to `kind="anti_privesc"`. `haldir_xdp_packets_total` drops once to the true total.
- **Tetragon:** a policy listed only in `tetragon.detect_policies` no longer isolates a workload; list it in `sigkill_policies` if you relied on that. Copy `haldir-kernel-deception.yaml` and generate `canary plant` policies again. A configuration with its own `detect_policies` or `canary_path_prefixes` must add `haldir-planted-canaries` and `/srv/haldir-canary` itself.
- **Relative `storage.sqlite_path`** is resolved next to the configuration file. A daemon that already has its database in the working directory keeps it and logs a warning; set an absolute path.
- **Sentinel:** before `sentinel.mode = "tarpit"`, set `sentinel.tarpit_threshold` to the value that `haldir-sentinel` prints for its model (0.9606 for `sentinel-v4.hmdl`). It is not applied by itself.
- **Mesh CA:** `peer-ca` and `haldir-peer` are reserved node names. If you ever packed a node called `peer-ca`, its bundle contains the CA key: issue a new CA.
- **Automation:** `install.sh --systemd` exits 1 when the service does not come up, and `haldir-sentinel-train keygen` refuses to replace keys.
- Generate `haldir emit-bait` output for Django, FastAPI and Express again.

### Security

- **Request inspection:** every value of a repeated header is read, also with bytes outside ASCII. When the URI or method headers of `/_haldir/check` disagree or are repeated, all of them are checked, and more than nine different URIs get 400. Text behind a `Bearer` token no longer disguises a canary or a revoked credential.
- **Paths:** requests that the backend would resolve to another path than the one inspected get 400: backslashes and unresolvable `..` in inline mode, and paths that cannot be normalised on `/_haldir/check`, also in shadow mode.
- **WAF:** padding, nested `$( )`, a single `&`, quoted `>` in tags, HTML character references, repeated JSON keys, odd multipart framing, and base64 or quoted-printable parts no longer hide a payload. `waf.exclude_paths` cannot be left through `..;` or `;/../`.
- **Response DLP:** MCP, SSE, refused WebSocket upgrades and static-looking paths are inspected. Byte ranges that could hide the start of a leak get 416.
- **Deception output:** the URL check rejects hosts disguised with userinfo, punctuation, entities or missing slashes, and more URL schemes.
- **Resource limits:** quarter share and 60-second limit for inline permits, 32 SSH sessions per address, 120 seconds to log in, bounded output of stalled SSH clients, and 4 MiB read per honeypot command line.
- **Mesh:** a revoked peer is refused on open connections, `peer revoke --remove-cidr` no longer opens the listener to everybody, and a ban dated in the future cannot outlast `max_ttl_secs`.
- `haldir sandbox` no longer leaves a `--rw` directory executable below a system path.

### Added

- Metrics `haldir_inline_shed_per_ip_total`, `haldir_inline_unread_closed_total`, `haldir_enforcer_releases_total` and `haldir_ssh_stalled_sessions_closed_total`.
- `haldir doctor` checks the nftables table and drop-in, a relative database path, and scanner thresholds that cannot take effect.
- `haldir report` counts `unreadable_events`; the unban answer has `not_lifted`, `still_covered_by` and `bans_inside`.
- Models `HaldirOutbox.tla` and `HaldirRelease.tla`, and a test that sends every inspecting layer raw bytes, repeated headers and conflicting URIs in both deployment modes.
- The SSH honeypot has `/proc`, `/dev`, redirections, `||`, variables, globs, and working `grep`, `find`, `ls`, `head` and `tail` options.

### Changed

- **An unban reaches every driver:** nftables, pf, XDP, the Cloudflare list and CrowdSec, with retries. Unban times survive a restart, and a ban on its way no longer comes back.
- `haldir bans list` shows all saved bans, and `haldir status` says where its count comes from.
- Decoy bans follow `enforce.ipv6_prefix_ban_len`. `POST /_haldir/ingest/canary-trip` respects `shadow_mode`.
- Campaign counts in reports go down: peer copies and manual network bans are no longer an attack layer.

### Fixed

- **Ban delivery:** a sink that does not answer no longer delays new bans in the ban table, firewall and XDP. Late bans last only for the time left, alerts are not repeated, expired bans leave pf, Cloudflare and XDP, and bans in force return to the kernel after a reboot. A network that contains an allowlisted address is not sent to nftables, pf, Cloudflare or CrowdSec.
- **False positives:** `Backend | Python developer`, `Java; PHP 8`, `Click "Settings" and select "Privacy"`, Markdown code blocks, SVG and HTML doctypes, the WordPress editor script, Decap CMS, Indonesian browsers, and browsers behind an HTTP/1.0 proxy.
- **Inline proxy:** long uploads no longer end in 504, broken HTTP/3 responses are reset, refused WebSocket upgrades keep their answer, IPv6 upstreams work, split cookies are joined, and `inject_json_canaries` keeps the original JSON text.
- **Reload:** turning on HTTP/2 or TLS no longer breaks a running listener. Peer, webhook and ML-DSA keys for outgoing requests are replaced, and settings that need a restart are named until it happens.
- **Storage:** a row that cannot be read (outbox, canaries, offence history, audit events) is skipped and counted instead of stopping the daemon, an unban or a report.
- **Tetragon:** the log reader survives a missing or unreadable log and several rotations, and a dead gRPC server is noticed.
- **SSH and decoys:** no more "blocked by policy" messages, all pasted lines run, root stays root in pipelines, planted SSH keys trip when offered, and the PostgreSQL decoy speaks the extended protocol.
- **CLI:** `haldir update` repairs a broken binary, `peer apply` changes nothing when it fails, and `canary plant` keeps the permissions of an existing directory.
- **Release checks** for executable stacks, static linking and eBPF debug data could never fail; now they do.

### Known limits

- If the Tetragon log directory does not exist when Haldir starts, a restart can be needed once it does.
- LLM budgets count a fixed estimate per call, not the tokens that the endpoint reports.
- Unbans reach peers only with `--cluster`, and webhook receivers not at all.

## [0.3.7] - 2026-12-24

Corrects defects found by surveying seven production servers and by replaying them on a Proxmox KVM VM.

### Upgrade notes

- **Proxy configuration is not updated by upgrading Haldir.** Copy the new fail-open part of your proxy's template from `deploy/proxies/`; until then a stopped Haldir still takes the site down (Caddy `502`, nginx and Traefik `500`, Apache `503`).
- **Installed Tetragon policies are not updated either.** Generate them again with `haldir tetragon emit-rce-policy`; `haldir doctor` lists the outdated ones.
- **More is contained by default** where `[waf] enabled = true` or `exploit_traps = true`: more than 150 sign-in `POST`s per client in 24 hours, requests for secret files, and longer bans for repeat offenders. Put large shared offices and scripts that sign in often in `allowlist_cidrs`, or raise `waf.login_attempt_limit`.
- **Metrics and logs:** hits on `.git`, `.env.*`, `*.sql` and similar move from `kind="webshell_probe"` to `kind="secret_file_probe"`. In `detect` mode add up `waf_count` instead of counting `waf_detection` lines.
- **Rollback:** the database moves to schema 4. `v0.3.6` runs on it, but its `haldir top` refuses to open it. `v0.3.6` also rejects config keys it does not know, so remove the new ones first; `haldir init` writes them as comments.

### Added

- **Slow login guard** (`waf.login_attempt_limit`, default `150` per client in 24 hours; `login_paths`, `login_extra_paths`, `login_observe_paths`): brute force far below the per-minute limit. `/xmlrpc.php` is only reported by default. Attacks spread over many addresses are not caught.
- **Offence history per address** (`classifier.offense_decay_secs`, default 24 hours): WAF findings now lengthen the next ban as exploit traps did, also with a new `User-Agent` under `nat_safe_inline_blocking` and after a restart. An unban clears it. Volume limits (`adaptive_rate_limit`, `login_brute_force`) keep the base length. New model `formal/tla/HaldirOffense.tla`.
- **Secret-file traps** (`secret_file_probe`): `/.env` at any depth, `.npmrc`, SFTP and deployment settings, VCS and credential directories, whole-site backups.
- `method` and a sanitized `path` in `security_audit` and `waf_detection` events.
- `storage.max_event_rows` (off by default) caps `audit_events` and `canary_trips`.
- `haldir doctor` warns about one-way peer meshes and outdated Tetragon policies.

### Changed

- **Proxy templates fail open** when Haldir is stopped, hangs or answers `5xx` (Caddy, nginx, Envoy, HAProxy, Kubernetes). Apache does so only when Haldir is stopped, not when it hangs. Traefik `forwardAuth` cannot; its template has an alternative.
- Operator commands without `--config` use `./haldir.toml`, then `/etc/haldir/haldir.toml`.
- Repeated `detect`-mode findings of one client are logged as summaries, and repeated Tetragon trips are stored as one row plus summaries.

### Fixed

- **Generated Tetragon policies could apply a rule to the wrong programs.** With Tetragon v1.8.0, the hooks of one policy share their binary lists by selector position. From the layout of the files, `v0.3.6` is affected when it covers a shared Python next to dedicated servers (not tested on a kernel). Every position now has one list in the whole file.
- Enforcing policies no longer kill a `php-fpm` master that lacks `CAP_SYS_PTRACE`, Python servers starting their own workers, or shells that `npm start` needs.
- Retention deleted bans that were still in force once they were older than `storage.retention_days`.
- The Tetragon JSON log was read again from the start after every restart.
- A `haldir unban` gives the address its sign-in allowance back.
- Query strings of upstream URLs and of external WAF alerts no longer reach the logs.
- The HAProxy template did not start, because it referenced a Lua action that was never shipped. The Apache template sent `(null)` as the client address over plain HTTP.
- `scripts/e2e-proxmox.sh` waits for cloud-init before using `apt`. New domain `D19` replays the production findings.

## [0.3.6] - 2026-12-22

### Changed

- **Proxmox KVM Verified Zero-Behavior-Change Hot-Path Optimizations (`haldir-core`, `haldir-http`, `haldir-storage`, `haldir-enforce`, `haldir-tetragon`)**:
  - **Stealth-Bait & `PassiveOnlySanitizer` Fast Paths**: Added zero-alloc `CanaryEngine::mint_stateless_bytes`, cached `bait_prefix` on `CachedWebBait`, and split header-only `mint_stealth_headers_with_prefix` + JSON-only `mint_polymorphic_core` so `/_haldir/check`, compressed HTML, and JSON responses never build dead HTML/JSON-LD or invoke `PassiveOnlySanitizer` (eliminating `check_segment_commands` from live HTTP `perf report`: `2.14% -> 0.00%`). Added `#[cfg(not(kani))]` `AhoCorasick` command prefilter (`commands_prefilter.rs`) and lazy `Cow` HTML-entity / escape decoding (`-18.8%` `sanitizer_passive`).
  - **HTTP Fingerprinting, Exploit Traps & Canary Scan**: Single `512 B` stack-buffered `blake3::hash` (`compute_http_fingerprint_iter` with streaming overflow fallback, eliminating `1 KiB` stack copy + `Vec<&str>` in `haldir-http/src/context.rs`, `-15.5%` `actor_fingerprint`), `\n`-batched header `aho_corasick::packed::Searcher` prefilter (`-45.5%` `exploit_traps_clean` / `-30.4%` `exploit_traps_hit`), no-`%` fast path (`normalize.rs`), `'.'` short-circuit (`structural.rs`), `normalize_path_cow` (`decoy.rs`), and exact length-gates (`-39.9%` `canary_scan_clean`).
  - **Storage, `BanTable` & Tetragon**: Streaming zero-`Content`-buffer `Deserialize` for `EnforcementAction` (`enforcement_de.rs`, eliminating `4,200` `serde::Content` `grow_one` calls), `op_list_active_enforcements` direct `rowid` reverse scan (`-19.7%` `sqlite_count_and_active`), `BanTable::apply_batch` guarded removal + `reserve_batch_maps` (`-58.3%` `ban_table_rehydrate_2k`), and zero-alloc `Cow` lexical normalization + compact `JsonEventEnvelope`/`JsonKprobeArgument` (`-68.0%` `tetragon_proto_ignored_kprobe`, `-27.7%` `tetragon_json_ignored_kprobe`).
  - **Verified Proxmox KVM 5-Pillar A/B (`before-v035 -> after-v035-v2`, Debian 13 Linux `6.12.118`, Ryzen 9 9950X, ASLR off, pinned cores, 0 regressions across all 15 functions)**: `callgrind` Ir **`-28.1%`** (`503.9M -> 362.4M`), vPMU hardware `instructions` **`-35.8%`**, `branches` **`-37.8%`**, `cycles` **`-21.8%`**, `heaptrack` allocations **`-18.5%`** (peak **`-8.3%`**), live HTTP `/_haldir/check` RSS **`-3.5%`**.
- **Exhaustive 18-Domain Proxmox KVM Functional Matrix (`scripts/e2e-proxmox.sh --local-source`, `D01..D18`)**:
  - Added `--local-source` (builds `haldir --features ebpf`, `haldir-sentinel`, `haldir-sentinel-train`, and `haldir-ebpf.o` directly from the local tree) and 3 new E2E domains (`D16` Cognitive Goal-Sinks + 11 `v0.3.5` decoys + `shadow_mode`, `D17` full `haldir-sentinel-train` + live `haldir-sentinel` Landlock/`SO_PEERCRED`/`SIGKILL` fail-open, `D18` Autonomous PQ-Mesh `pack`/`apply`/anti-entropy/`status`/`report --fleet`/`unban --cluster`/`revoke` + complete CLI surface), passing **`23/23` (`0` failed)** on Linux `6.12.118`.

### Fixed

- **macOS Keychain TLS Test Timeout (`crates/haldir-http/tests/tls_and_check_separation.rs`)**: Switched test `reqwest::Client` builders from `.add_root_certificate(ca_cert)` to `.tls_certs_only([ca_cert])` (matching `peer_federation_e2e.rs`), trusting only the ephemeral test CA and eliminating parallel macOS `Security.framework` root-store contention.

## [0.3.5] - 2026-12-22

### Added

- **Haldir Sentinel Trainer v4 Peer-Reviewed Scientific Upgrades (`haldir-sentinel-train`)**:
  - **Outlier Exposure Margin Loss (`--oe-weight`)**: Trains against real and synthetic OOD benign/attack outliers without sacrificing ID calibration.
  - **Anti-Shortcut Feature Dropout + 12-Cohort GroupDRO (`--feature-dropout`, `--groupdro-eta`)**: Prevents shortcut reliance on single header/timing cues and equalizes worst-group loss across benign/attack cohorts (crawlers, shoppers, mobile APIs, webhooks, ERP, agents, scrapers, stuffers).
  - **Positive-Unlabeled (PU) Trimmed Loss (`--pu-trim-frac`, warmup `--pu-warmup-epochs`)**: Automatically trims top-loss contaminated benign windows from noisy production logs so unblocked scanners never poison benign training cohorts.
  - **INT8 Quantization-Aware Training with Straight-Through Estimator (`--qat-epochs`)**: Simulates symmetric INT8 quantization during final epochs before exporting `ML-DSA-65`-signed `.hmdl` v1 weights, plus fail-closed v4 CLI/config argument validation (`nn_train_cfg.rs`).
  - **Controlled Proxmox KVM A/B (`sentinel-v3.hmdl` vs. `sentinel-v4.hmdl`, 1,208 real-time sessions, seed `20261222`)**: On `caddy` (`nat_safe=true`, sorted headers), OOD attack recall jumped from `31.7%` (`152/480`) to **`49.4%` (`237/480`, `+17.7 pp` / `+85` attacks**: `llm_fetcher 5% -> 90%`, `rotating_ua 0% -> 100%`, `coupon_bruteforce 75% -> 100%`) at `0.2%` benign FP (`1/528`, passing `<= 1%` gate; `0%` on shoppers/Googlebot/mobile/ERP/office NAT), `-9.5%` sidecar CPU, `-12.6%` PSS. Documented honest open limitation: `sentinel.mode` stays `"shadow"` (`< 95%` OOD recall gate) and `nginx` unsorted Chromium header-order drift (`6.2% -> 18.0%` FP) is queued for order-invariant / JA4-keyed session fingerprinting.
- **Stack-Agnostic Artifact Decoys & GET-Navigable Cognitive Goal-Sink (`haldir-core`, `haldir-http`)**:
  - **Format-Faithful Passive Artifact Decoys (`crates/haldir-core/src/exploit_traps/decoy_artifacts.rs`)**: Renders authentic timestamped runtime log lines for `*.log`, `*/actuator/logfile`, and `/wp-content/uploads/wc-logs/*` (PHP/WordPress, Laravel, Spring, generic services — eliminating `.env` header tells), zero-URL `/.git/config` INI (`git@internal-git.local:platform/app.git` + `[s3]`/`[credential]` canaries), `/.aws/credentials` INI, structured YAML/TOML, `/actuator/env` and `/rails/info/properties` JSON, XML `/web.config`, and modernized 2025–2026 `readme.txt` with strictly ordered changelog versions — every branch gated by `PassiveOnlySanitizer::sanitize`.
  - **GET-Navigable Goal-Sink Links (`sink_overthink_render.rs`)**: Embeds `?sync_token={esc_tok}` in HTML `<nav><a href>` and adds `"next_url"` alongside `"next_endpoint"` in JSON so GET-only autonomous agents advance into `OverThink` puzzles and `?sink=challenge` Tetris without `POST`.
  - **Anti-Oracle Tarpit Routing & Natural REST Slugs (`standalone.rs`, `internal_api_bait.rs`)**: Suppresses plugin `readme.txt`/`changelog.txt` synthesis for already-tarpitted actors under `tarpit_sink != "off"` (routing nonexistent-slug probes uniformly into the Cognitive Goal-Sink) and switches `wp_users_decoy` slugs to natural `"editorial"` / `"catalog"` while preserving `/author/<slug>/<token>/` route-canary verification.
  - **Strictly Stack-Agnostic Constitution & Evidence-Backed Docs**: Codified **Strictly Stack-Agnostic Core** across `README.md`, `AGENTS.md`, `core-beliefs.md` (Belief #11), and `docs-site/`, updated homepage positioning for autonomous AI pentesting agents (Artex, Shannon, XBOW, Claude/Codex) with explicit defense-in-depth framing and benchmark-scoped FP claims.

### Fixed

- **Single-Host Native IPv6 `/128` UA-Rotation Closure (`crates/haldir-http/src/persist.rs`)**: Under `nat_safe_inline_blocking = true`, the first hard-canary hit from a native IPv6 address immediately locks that single `/128` (`TarpitIp`) against User-Agent rotation (guarded by `has_active_cidr_rule` so an already-active `/64` `DropCidr`/`TarpitCidr` is never shadowed or downgraded), while preserving neighboring `/128` hosts in the same `/64` and IPv4 CGNAT isolation below `nat_escalation_sessions`.
- **Live Production False-Positive Elimination (`patterns.rs`, `profiles.rs`)**:
  - Removed `/wp-content/{plugins,themes}/*/{readme,changelog}.txt` from global `exploit_traps` (`is_wp_recon_leak_path` now matches only `/wp-content/uploads/wc-logs/`), eliminating Automattic / WordPress.com (`GET /wp-content/plugins/jetpack/readme.txt`) false positives.
  - Removed `/xmlrpc.php` from default `--profile wordpress` route canaries (now 9 safe default routes / 11 canaries; `/xmlrpc.php` is strictly opt-in for sites with XML-RPC, `X-Pingback`, and `EditURI` disabled and no Jetpack), eliminating Meta (`meta-webindexer/1.1` on `/xmlrpc.php?rsd=`) and Jetpack false positives.

## [0.3.4] - 2026-12-22

### Added

- **Cognitive Goal-Sink Tarpit (`[http] tarpit_sink = "off" | "stealth" | "tetris" | "adaptive"`, hot-reloaded on `SIGHUP`)**:
  - **Stateless `O(1)`-RAM Cryptographic Progression (`haldir-core/src/tarpit/sink_state.rs`)**: Fixed-size `SinkToken` payloads (`40 B` / `54` base64url chars for `StealthState`, `52 B` / `70` chars for `TetrisState`) authenticated with keyed `BLAKE3` (`blake3::derive_key("haldir-tarpit-sink-v1", node_secret)`) + `subtle::ConstantTimeEq` and bound to fetch-stable IP-scoped `SinkActorId` (`canonical_ip_bytes(16)` + lowercased `User-Agent` + trusted `X-JA4`), preserving browser `GET -> fetch() POST` continuity while silently resetting cross-IP/tampered replays.
  - **Stealth Cognitive Sink (`mode = "stealth"`, default in `haldir init --auto` & `--profile wordpress|api|mcp|k8s`; `off` in `HttpConfig::default()`)**: Combines *AgentTrap* stateful field echo, *Narrative Coherence* site-native framing, *OverThink* finite self-verifiable constraint puzzles (4×4 Latin Quorum Matrix + 5-state integer MDP), and *CHeaT* 3-endpoint circular re-verification loops (`92%–97%` progress, rotating `audit_epoch`), plus cyclic MCP `read_secret_vault -> query_internal_db` metadata (`mcp_trap_cyclic.rs`) when `tarpit_sink != "off"`.
  - **3-Phase Impossible Tetris & Cryptographically Gated Adaptive Escalation (`mode = "tetris" | "adaptive"`)**: Pure-safe 10×20 bitboard engine (`+20`/piece + `[0, 200, 450, 750, 1100]`; Phase 0 fair 7-bag `< 7,200` → Phase 1 *Hatetris* depth-1 minimax `< 8,500` over `<= 240` valid placements → Phase 2 *Burgiel 1997* alternating S/Z lockout `>= 8,500` + Level-10 garbage rows `>= 9,300`, hard cap `<= 9,980 < 10,000`) serving inline HTML5+DOM (`<= 12 KiB`, zero external URLs) and JSON/ASCII. In `adaptive` mode, steps `0..=7` stay in `stealth` and only a valid `step >= 8` token unlocks `?sink=challenge`.
  - **HTTP Pre-Routing Interceptor, Bulkhead & Telemetry (`haldir-http/src/tarpit_sink.rs`, `tarpit_sink_parse.rs`)**: Standalone pre-routing middleware eliminates `405` on `POST /` for `BanVerdict::Tarpit` while preserving `GET`/`HEAD` recon decoy precedence and exempting `/mcp`, `/sse`, `/messages`, `/_internal/verify`; routes first-trip transitions (inline/WAF/DLP/internal-API/VLM) into Stage 0 with preserved inbound headers; bounds POST bodies to `<= 4,096 B`; forces zero defender LLM calls when `tarpit_sink != "off"`; sheds cleanly under `tarpit_permits` (`429`); validates 100% of outputs through `PassiveOnlySanitizer::sanitize`; exposes `haldir_tarpit_sink_steps_total{mode,stage}`, `haldir_tarpit_sink_overthink_solved_total`, and `haldir_tarpit_sink_invalid_tokens_total`; and adds `sink=<mode>` to `haldir doctor`.
  - **Formal Proof, Fuzzing & Academic Bibliography**: Added the **21st Kani CBMC proof** (`verify_tarpit_sink_token_tamper_and_tetris_unwinnable` in `crates/haldir-core/src/tarpit/kani_proofs.rs`), the **16th `cargo-fuzz` target** (`fuzz_tarpit_sink`), 7 Zero-Mock loopback E2E tests (`tarpit_sink_real.rs`), and public documentation citing all 7 foundational peer-reviewed/arXiv studies (*CHeaT* USENIX Security ’25, *OverThink* `arXiv:2502.02542`, *Overthinking Loops* `arXiv:2602.14798`, *Narrative Coherence* `arXiv:2611.22589`, *AgentTrap* `arXiv:2610.02869`, *Xie et al.* `arXiv:2609.08093`, and *Burgiel 1997* / *Hatetris*).

## [0.3.3] - 2026-12-22

### Changed

- `haldir top`: `Esc` no longer quits; it closes the open window or clears search and filter. Use `q` or `Ctrl-C`.
- `haldir top --once` exits with a non-zero status when the daemon does not answer.
- `haldir top` returns an error when the `--config` file cannot be used or the `--sqlite-path` database cannot be opened. It never creates or migrates a database.
- `haldir unban` exits with an error when the daemon does not answer, and when there is neither a running daemon nor a database.
- `haldir_check_decisions_total` also counts requests in `inline` mode, once each. It used to stay at `0`.

### Fixed

- **Bans lost during attacks**: when many new attackers arrived at once, most bans were enforced but not saved, so a restart forgot them (`haldir_persist_dropped_total`). Queued trips now share one SQLite transaction, each still saved completely or not at all, and up to `2,048` can wait instead of `256`. In a burst of 24,000 attackers the `v0.3.2` binaries lost 54% (`glibc`) and 11% (`musl`) of the bans; now none is lost, with no measurable change in response times.
- **`haldir unban`** deleted the saved ban before asking the daemon, even if the daemon then refused, and reported an unanswered request as done. The daemon is now asked first; if it refuses or does not answer, the command fails and leaves the saved ban alone. A daemon that was only slow may still apply the unban later.
- **Unban from `haldir top`**: an unban that the daemon refused or did not answer deleted the saved ban anyway and could be shown as a success. Now the saved ban is left alone and the error is shown. Network (`CIDR`) bans can be lifted too.
- **Wrong target**: new events moved the selection and changed the record shown in the open Inspector, so `u` could lift the ban of a different address. The selection now stays on its record.
- **Double click** in a scrolled list opened a different row, and a click on a message could press the button hidden behind it, including Quit.
- **Counters**: many trap hits were counted more than once, `req/s` was too high (about 150 for a real 50), the Live Maze tab always showed `0` LLM calls, and Response DLP was missing.
- **Long ban lists** (over 2 MiB, about 20,000 bans) silently fell back to the saved list, and the Bans tab built every row on each frame.
- **Unresponsive daemon**: requests ran on the interface loop, so keys waited for seconds and a `SIGTERM` could be lost. They now run in the background.
- **Small terminals**: at 80x24 some trap surfaces and counters could not be reached and numbers were cut. The Traps side panel now scrolls.
- **Display**: events from another day show their date, times are marked UTC, and the interface is readable on light terminal themes.
- **Terminal safety**: control and text-direction characters in attacker-supplied text are replaced before they reach the terminal, including in `--once` output. JSON export never writes through an existing file or symlink.

## [0.3.2] - 2026-12-22

### Added

- **Optional Zero-`unsafe` `x86-64-v3` (AVX2 `vpmaddwd`) Release Target for `haldir-sentinel` (`.github/workflows/release.yml`)**:
  - Added **`haldir-sentinel-linux-x64-v3-musl.tar.gz`** (`-C target-cpu=x86-64-v3`, compatible with Intel/AMD CPUs from ~2015+ supporting AVX2/FMA/BMI2) alongside existing portable `haldir-sentinel-linux-x64-musl.tar.gz` (SSE2) and `haldir-sentinel-linux-arm64-musl.tar.gz` — zero `unsafe`, zero Rust code changes, same `< 512,000 B` (`500 KiB`) hard CI gate (`392,232 B` / `383.04 KiB` stripped Static PIE), `objdump` `vpmaddwd > 0` CI verification, `SHA256SUMS`, and Sigstore provenance attestation.
  - Verified BEFORE (`x64` SSE2) vs AFTER (`x64-v3` AVX2) on ephemeral Proxmox KVM Debian 13 (`AMD Ryzen 9 9950X`, `--cpu host --balloon 0`, ASLR off, `sentinel-v3.hmdl`, Landlock `ABI::V5` ON): **`-49.3%` vPMU CPU cycles** (`7.72B -> 3.91B`), **`-45.1%` instructions**, `1w` **`5,742 -> 10,962 inf/s`** (`0.091 ms/inf`, **`1.91×`**), `4w` **`20,509 -> 39,491 inf/s`** (**`1.93×`**), `8w` **`39,398 -> 72,138 inf/s`** (**`1.83×`**) with 100% bit-exact verdict SHA-256 parity (`1w`/`4w`/`8w`), and `16w` **`63,129 -> 89,707 inf/s`** median / **`97,141 inf/s`** peak (**`538k–583k events/s`**).

## [0.3.1] - 2026-12-22

### Added

- **Haldir Sentinel `pmaddwd` SIMD Kernels, Linux `poll(2)` & Lock-Free Multi-Core Worker Pool (`haldir-sentinel`)**:
  - Pinned `[profile.release.package.haldir-sentinel] opt-level = 3`, shaped pure-safe `dot_row_i8` (`as_chunks::<32>()`/`<16>()` `i16*i16 -> i32`) to emit 128-bit `pmaddwd`/`vpmaddwd` SIMD instructions, and added branchless `round_clamp_i8` (eliminating `2.66%` `roundf` overhead, exhaustively bit-exact across 2.18B `f32` values): **`5,781.9 inf/s`** single-core (`0.173 ms/inf`, **`4.63×`** vs `v0.3.0`) while keeping the static Linux x64 musl PIE binary at **`378,024 B` (`369.16 KiB` `< 500 KiB` CI gate)**.
  - Replaced Linux `sleep(2ms)` with `rustix::event::poll` (`0` idle CPU ticks), upgraded `PeerSlot` to `4 KiB` buffered reads, and added optional lock-free IP-sharded `--workers <1..=32 | auto>` (default `1`): up to **`54,658.9 inf/s` (`327,954 events/s`, `43.76×`)** on 16 cores with bit-exact verdict parity, `Heartbeat` flush barriers, shared `Arc<SentinelModel>`, and inherited `Landlock ABI::V5` (`NoNewPrivs=1` across all worker threads).
- **Sentinel v3 Zero-PII Behavioral Signals & OOD Calibration (`haldir-sentinel-proto`, `haldir-http`, `haldir-sentinel-train`)**:
  - Added wire- & `.hmdl` v1-compatible `FLAG_UA_COHERENCE_MISMATCH` (`1 << 4`), post-response HTTP status flags (`FLAG_STATUS_4XX`/`FLAG_STATUS_404`/`FLAG_STATUS_AUTH_ERR`, `bits 5..=7`) wired into `haldir-http` inline proxy & `caddy_extract`, semantic `/wc-api/`/`/webhook`/`/?wc-ajax=` classification, WooCommerce query API auth presence, and social/uptime crawler bucketing (`facebookexternalhit`, `UptimeRobot`).
  - Added label smoothing (`0.04`, finite-difference verified across all 38 tensors), `50%` status-bit dropout augmentation (preserving `forward_auth` parity), validation-NLL Temperature Scaling folded into `cls_head` prior to INT8 quantization (zero runtime cost), confirmed real attacker extraction (`extract-caddy --mode attack` + `train --attacks`), spoofed-Chrome benign filtering, and passive Caddy empty `haldir_decision: ""` handling.
- **Haldir Stealth Tarpit v2 & Anti-`webfetch` Decoy (`haldir-core`, `haldir-http`, `haldir-cli`)**:
  - Eliminated LLM tarpit tells (`revision archive`, `paginated cursor`, `ref-...`, fake `Reference|Section|Status|Revision` admin tables) in `tarpit/{maze,camouflage}.rs` in favor of site-native `<article class="entry-card">` items and neutral cache metadata comments.
  - Added path-aware polymorphic exploit decoys (`exploit_traps/decoy.rs`, `waf_bridge.rs`, `standalone.rs`) emitting realistic per-plugin WordPress `readme.txt`/`changelog.txt` with unique per-path stateless bearer canaries instead of repeated `AWS_ACCESS_KEY_ID` dumps, plus widened per-`(session, path, chunk)` tarpit jitter (`0.35×–1.65×`).
  - Added opt-in hot-reloadable `http.wp_users_decoy` (enabled by default in `haldir init --profile wordpress`): intercepts unauthenticated `/wp-json/wp/v2/users` (`webfetch` clean-IP recon) on request #1 with realistic synthetic WordPress author JSON + verifiable `/author/...` route canaries while letting authenticated WP admins (`Cookie`/`Authorization`) pass transparently (`0%` FP).

## [0.3.0] - 2026-12-21

### Added

- **Haldir Sentinel — Isolated `< 500 KiB` Edge AI Behavioral Micro-Sidecar (`haldir-sentinel-proto`, `haldir-sentinel`, `haldir-sentinel-train`)**:
  - **Standalone Pure-Safe Rust Micro-Sidecar (`crates/haldir-sentinel`)**: compiles to a **`208,632 B` (`203.74 KiB`)** static Linux x86_64 musl PIE binary (`92.2 KiB` `.tar.gz`, enforced by a hard `< 512,000 B` CI release gate; zero `tokio`, `serde`, `clap`, `unsafe`, Python, ONNX, or PyTorch) running a custom from-scratch **`2,098,548`-parameter INT8 `DualHeadDilatedConvMlpV1`** neural network (4-block dilated causal TCN `d=1,2,4,8` + 3-layer residual MLP + 4-class behavioral head + benign-trained bottleneck anomaly autoencoder; `1.42 ms/window` single-core CPU inference, `4.57 MiB` live Linux PSS).
  - **Zero-PII Layer 0 Protocol & Exact Train/Serve Parity (`crates/haldir-sentinel-proto`)**: pure Sans-IO leaf crate (`blake3` + `subtle` only) defining 32 proxy-invariant `Q8.8` behavioral features, shared `RingWindow` (`W = 32`), fixed binary frames (`112 B` Event / `92 B` Verdict / `16 B` Heartbeat), keyed `BLAKE3` verdict MACs, and the `.hmdl` v1 binary envelope.
  - **Cryptographic Supply Chain, Kernel Isolation & Dual-Level CGNAT Guard**: verifies **NIST FIPS 204 `ML-DSA-65`** signatures (`HMDL_SIG_DOMAIN || header[0..112]`) and `BLAKE3` payload digests **before** parsing any tensor bytes; serves over an 8-slot non-blocking Unix domain socket (`0660`) with Linux `SO_PEERCRED` UID checking, pre-loop Linux Landlock `ABI::V5` (`NoNewPrivs=1`), systemd `PrivateNetwork=yes` + `RuntimeDirectoryPreserve=yes`, and dual-level O(1) `BoundedLru` (`4,096` session + `2,048` IP/v6-`/64`) with a strict CGNAT guard (`distinct_ua >= 3 && cookie_ratio <= 0.15 && referer_ratio <= 0.15`).
  - **Fail-Open `+0.00 ms` `haldir` Integration (`haldir-core`, `haldir-http`, `haldir-cli`, `deploy/systemd/haldir-sentinel.service`)**: opt-in `[sentinel]` config (`enabled = false`, `mode = "shadow"` default, hot-reloaded on `SIGHUP`), bounded non-blocking `try_emit` channel (`-0.31%` RPS / `-0.16%` p50 `/_haldir/check` delta across `32,000` reqs on Proxmox KVM), `KillChainLayer::EdgeSentinel` (7th correlation layer), `haldir doctor` socket `+w`/secret/heartbeat checks, `haldir top` `SENTINEL` row, Prometheus `haldir_sentinel_*` metrics, and Zero-Mock E2E suite (`sentinel_sidecar_e2e.rs`).
  - **Formal Proofs & Fuzzing**: TLA+ `HaldirSafety.tla` (`SentinelVerdict(a)`, `InvSentinelNeverBlocksDirectly`, compositional per-role `everystate` parity check), **20th Kani CBMC proof** (`verify_sentinel_never_blocks_directly_and_respects_allowlist`, proving Sentinel never emits `DropIp`/`DropCidr`, always honors `allowlist_cidrs`, and falls back from `/64` `TarpitCidr` to `TarpitIp` on narrower allowlist overlap), and 2 new libFuzzer targets (`fuzz_hmdl_parser`, `fuzz_sentinel_wire` — **15 total**).
  - **Offline Pure-Rust Trainer & Calibrator (`crates/haldir-sentinel-train`)**: standalone CLI (`keygen`, `extract-caddy` streaming plain/`.gz`/stdin Caddy logs while filtering probes and empty-UA auth POST bots, diverse `gen-sim`, multi-threaded pure-Rust AdamW + Dropout `train` with 38-tensor finite-difference gradient tests, per-channel INT8 calibration, and `verify-hmdl`), published alongside `haldir-sentinel` in GitHub Releases (`SHA256SUMS` + Sigstore provenance).

## [0.2.25] - 2026-12-21

### Changed

- **Ultra-Compact Zero-Loss Linux Releases via `build-std` + `panic=immediate-abort` (`.github/workflows/release.yml`)**:
  - Recompiles `core`, `alloc`, and `std` from source in Linux release CI (`-Z build-std=std,panic_abort -Z build-std-features=optimize_for_size` + `-Z unstable-options -C panic=immediate-abort -Z location-detail=none` + `git diff --exit-code Cargo.lock`), eliminating prebuilt `-O3` stdlib unwind tables (`.eh_frame`) and unreachable panic formatting strings while keeping workspace crates, CI, Clippy, TLA+, and all 19 Kani proofs 100% on Rust stable `1.98` and preserving 100% of runtime business logic.

## [0.2.24] - 2026-12-21

### Changed

- **Zero-Loss Linux Binary Size & RSS Optimization (`-45%` to `-47%` ELF, `~-44%` `.tar.gz`, faster HTTP hot path, 100% business logic intact)**:
  - **Hot-Path-Protected Size Profile (`Cargo.toml`)**: switched `[profile.release]` default to `opt-level = "z"` while pinning per-request hot-path crates (`haldir-core`, `blake3`, `aho-corasick`) to `opt-level = 3`, preserving full SIMD/Teddy throughput and improving live Proxmox KVM `/_haldir/check` throughput (`10,198 -> 10,402 req/s`, `+2.0%`, `p50 1.25 -> 1.22 ms`, `p99 5.24 -> 5.11 ms`, `callgrind Ir` `0.0%` regression) while cutting the plain release ELF by `-45.5%` (`20.11 -> 10.97 MiB`).
  - **Zero-Loss Dependency Pruning (`haldir-ssh`, `haldir-tetragon`, `haldir-cli`)**:
    - `russh`: `default-features = false` with `["aws-lc-rs", "cipher-aes-gcm", "cipher-aes-ctr", "kex-mlkem", "kex-sntrup", "key-rsa"]` — keeps 100% of Post-Quantum SSH KEX (`mlkem768x25519` + `sntrup761`), Ed25519 host keys, RSA/Ed25519 client auth, and AEAD/CTR ciphers while dropping unused duplicate pure-Rust `p256`/`p384`/`p521`/`primeorder`/`ecdsa`, PuTTY `.ppk` `key-encryption` (`scrypt`/`pbkdf2`/`salsa20`/`md5`), `key-mldsa`, `kex-dh`, and `flate2`.
    - `tonic`: disabled server `router`/`server` features in production `haldir-tetragon` (client-only gRPC; server kept in `dev-dependencies` for Zero-Mock tests).
    - `tracing-subscriber` (`telemetry.rs`): replaced regex-backed `EnvFilter` (`regex-automata`/`regex-syntax`/`matchers`) with zero-regex `tracing_subscriber::filter::Targets` preserving identical `RUST_LOG` module/level directive syntax.
    - `clap`: disabled unused `color` and `suggestions` defaults while keeping 100% of CLI subcommands, flags, and `--help`.
  - **Hardened Compact Linux Release Linker, C-Flags & `haldir-ebpf.o` DWARF Strip (`.github/workflows/release.yml`)**:
    - Enabled `-C force-unwind-tables=no`, `lld` with `--gc-sections,--icf=safe`, `CFLAGS`/`CXXFLAGS="-Os -fno-asynchronous-unwind-tables -fno-unwind-tables -ffunction-sections -fdata-sections"`, and `LIBSQLITE3_FLAGS` omitting unused SQLite FTS3/FTS5/RTree/JSON1/STAT4/DBSTAT/SOUNDEX extensions (preserving 100% of SQLite WAL + Full RELRO + BIND_NOW + PIE + NX hardening; verified `10.88 MiB` ELF / `4.88 MiB` `.tar.gz` on Linux x86_64).
    - Stripped redundant `.debug_*` DWARF sections from `haldir-ebpf.o` via `llvm-strip -g` while strictly verifying `.maps`, `.BTF`, and `xdp` preservation (`138.9 KiB -> ~14 KiB`, `-90%`).

## [0.2.23] - 2026-12-21

### Fixed

- **Non-Root Service Ownership Preservation on Atomic Config Updates (`crates/haldir-cli/src/{peer_revoke,peer_apply,init}.rs`)**:
  - Uncovered live during 6-VM Proxmox KVM autonomous mesh chaos testing (`C14`): running `sudo haldir peer revoke --config /etc/haldir/haldir.toml` (or `peer apply` / `init --force`) as `root` on a `0640 root:haldir` config previously renamed a `root:root` temporary file over it, causing subsequent `SIGHUP` reloads by `User=haldir` to fail closed with `os error 13: Permission denied` and retain the old unrevoked `TlsAcceptor`.
  - All three atomic config writers now reject symlinks fail-closed, create PID-unique hidden tempfiles directly with the target file's mode (`create_new(true)` + `OpenOptionsExt::mode`), `fsync` before swap, and preserve the original `uid:gid` (`chown`) so `haldir peer revoke` + `haldir reload` activates TLS 1.3 serial revocation instantaneously with zero downtime under `User=haldir` (verified with Zero-Mock regression test in `autonomous_mesh_e2e.rs`).
- **Proxmox E2E `D14` Test Backend Backlog (`scripts/e2e_suite/harness.py`)**:
  - Raised the Python stdlib `ThreadingHTTPServer` mock-origin `request_queue_size` from `5` to `256` (`allow_reuse_address = True`) so `D14`'s 64-thread torture flood no longer drops SYNs inside the Python test harness itself.

## [0.2.22] - 2026-12-21

### Added

- **Enterprise Autonomous Self-Healing Post-Quantum Mesh (`haldir-core`, `haldir-storage`, `haldir-enforce`, `haldir-http`, `haldir-cli`)**:
  - **Boot-Time & Periodic Anti-Entropy Catch-Up (`GET /_haldir/ingest/peer-snapshot`, `peer_anti_entropy.rs`, `enforce.peer_anti_entropy_secs = 300`)**: brand-new, wiped, or long-offline nodes automatically pull up to `1,000` active unexpired peer-syncable bans over PQ-mTLS (`X25519MLKEM768`) + `v2` HMAC-SHA256 + NIST FIPS 204 `ML-DSA-65` on startup and periodically, applying them into RAM `BanTable` and durable SQLite WAL (`status = 'delivered'`, zero gossip storms) while strictly honoring receiver `allowlist_cidrs`, `peer_revoked_node_ids`, and `shadow_mode` (`haldir_peer_anti_entropy_synced_total`).
  - **Autonomous Dead-Letter Self-Healing (`enforce.peer_self_heal_dead_letters = true`, `op_requeue_unexpired_dead_letters`)**: when an offline peer recovers (`DOWN -> UP`) and local `outbox_dead_letter > 0`, Haldir automatically requeues only still-unexpired dead-lettered rows (`haldir_peer_self_heal_requeued_total`) so bans sync seamlessly with zero operator intervention.
  - **Single-Command Federated Cluster Unban (`POST /_haldir/ingest/peer-unban`, `haldir unban <target> --cluster`, `haldir bans unban <target> --cluster`)**: unbans an IPv4/IPv6 address or CIDR prefix locally and fans out signed PQ-mTLS + `ML-DSA-65` unban directives across every configured peer (`haldir_peer_unban_received_total`).
  - **Instant Zero-Downtime Compromised-Node Revocation (`haldir peer revoke`, `http.peer_tls_revoked_serials`, `http.peer_revoked_node_ids`, `RevokingClientCertVerifier`)**: revokes a compromised peer's X.509 certificate serial (enforced during the PQ-TLS 1.3 mTLS handshake before any HTTP bytes flow!) and/or `origin_node_id` (`403 Forbidden`) with zero restart via `SIGHUP` / `haldir reload` (`haldir_peer_sync_revoked_rejected_total`), plus optional `--remove-cidr` / `--remove-url` pruning.
  - **Live Fleet Health, Certificate Expiry Guard & Cross-Server Kill-Chain Forensics (`GET /_haldir/ingest/peer-health`, `GET /_haldir/ingest/peer-audit`, `haldir peer status`, `haldir doctor` `peer_cert`, `haldir report --fleet`, `haldir top` PQ Mesh telemetry)**: probes all peers for latency, version, active bans, dead-letters, Landlock, and `NotAfter` certificate expiry days (`haldir doctor` warns `< 30d`, fails expired); `haldir report --fleet` merges authenticated peer audit streams into `correlate_audit_records` to detect cross-server stolen canary campaigns (`CRITICAL`); added the **19th Kani CBMC proof** (`verify_peer_revocation_and_anti_entropy_safety`) and 5-scenario Zero-Mock PQ-mTLS E2E suite (`autonomous_mesh_e2e.rs`).

### Fixed

- **Dead-Lettered Local Ban Restart Durability (`crates/haldir-storage/src/store/ops_ops.rs`)**:
  - Fixed a real production edge case where an unexpired local ban whose remote sink (e.g. an unreachable peer or Cloudflare outage) hit `status = 'dead_letter'` was skipped by `op_list_active_enforcements` on daemon restart and by `op_unban_ip` / `op_unban_cidr`. All three queries now cover `status IN ('pending', 'delivered', 'dead_letter')`, guaranteeing 100% local ban survival across restarts even during prolonged remote sink outages.
- **Proxmox KVM 6-VM Torture Harness Polish (`scripts/e2e-proxmox-backends.sh`, `scripts/e2e_suite/{polyglot_soak,monster_soak,cluster_soak}.py`)**:
  - Fixed systemd `StartLimitIntervalSec=0` on `poly-node`, rotated simulated benign browser IPs in `monster_soak.py` (`< 120 rpm/IP` realistic pool), and added `C11..C14` autonomous mesh chaos cases (live `peer status`, total node wipe -> boot anti-entropy catch-up, `unban --cluster`, live `peer revoke` + `SIGHUP`, and `report --fleet`) to `cluster_soak.py`.

## [0.2.21] - 2026-12-21

### Added

- **Zero-Touch Universal Stack Discovery & 1-Command Installer (`haldir init --auto`, `scripts/install.sh`, `deploy/proxies/apache2.conf`)**:
  - Added pure-Rust host stack & reverse-proxy discovery (`crates/haldir-cli/src/stack_detect.rs`) detecting **Caddy, Nginx, Apache2/httpd, Traefik, Envoy, HAProxy, and Kubernetes** plus **WordPress, Laravel, PHP, Node.js, Next.js, Python (Gunicorn/Uvicorn/Django/FastAPI), Java/Spring, Ruby/Rails, Go, and .NET**.
  - Added `haldir init --auto` and `install.sh --systemd --auto` generating production-hardened `haldir.toml` out of the box (`mode = "forward_auth"` when a proxy is present, `nat_safe_inline_blocking = true`, `exploit_traps = true`, `[waf] enabled = true / mode = "tarpit" / script_probe_threshold = 6 / response_dlp_enabled = true`, and `enforce.ipv6_prefix_ban_len = 64`), without mutating existing reverse-proxy configs.
  - Added hardened **Apache HTTP Server 2.4+** integration (`deploy/proxies/apache2.conf`, `install.sh --print-proxy apache`, auto-detected via `apache2`/`httpd`, bringing total bundled proxy snippets to **7**).
- **2-Command Offline-CA Post-Quantum Mesh Enrollment (`haldir peer pack` & `haldir peer apply`, `install.sh --peer-bundle`)**:
  - Added `haldir peer pack` (`crates/haldir-cli/src/peer_bundle.rs`) packing a node's `peer-ca.crt`, `<node>.{crt,key}`, shared `haldir-peer.key`, peer URLs, allowed CIDRs, and peer `ML-DSA-65` `.pk` files into a mode-`0600` JSON bundle or compact `haldir-mesh-v1:...` token while **strictly excluding `peer-ca.key`** so the Mesh CA remains offline.
  - Added `haldir peer apply` (`crates/haldir-cli/src/peer_apply.rs`) and `install.sh --systemd --peer-bundle <file>`: atomically installs `0600` private keys & `0644` public certs/ML-DSA keys, patches `[http]` & `[enforce]` in `haldir.toml` (pre-validated via `HaldirConfig::from_toml` before swap), and optionally emits isolated `table inet haldir_peer_stealth` `nftables` rules (`priority -20`, never calling `flush ruleset`) and systemd `30-peer.conf`.
  - Added automatic `<data_dir>/haldir-peer.key` fallback in `load_secrets_for_config` (`crates/haldir-cli/src/secrets.rs`), matching `haldir-node.key` so `haldir run` works immediately with zero env-var plumbing when `HALDIR_PEER_SECRET`/`*_FILE` is unset.
- **Universal Runtime Auto-Detection for Cilium Tetragon Anti-RCE (`haldir tetragon emit-rce-policy --auto-detect`)**:
  - Added `crates/haldir-cli/src/tetragon_detect.rs` scanning live `/proc/*/exe` + symlink-resolved system binaries (`php-fpm*`, `node`, `nginx`, `caddy`, `apache2`, `httpd`, `java`, `ruby*`, `dotnet`, `beam.smp`, `uwsgi`) and automatically isolating shared Python web workers (`gunicorn`, `uvicorn`, `fastapi`, `django`, `flask`, `celery`) into `CAP_SYS_ADMIN NotIn` selectors so root OS daemons (`unattended-upgrades`, `cloud-init`, `apt`) have `0.00%` FP while unprivileged web workers are still `SIGKILL`ed on RCE.

### Fixed

- **OpenJDK `jspawnhelper` Java RCE Bypass (`crates/haldir-cli/src/tetragon_policy.rs`, `tetragon_detect.rs`, `deploy/tetragon/haldir-anti-rce-privesc.yaml`)**:
  - Uncovered during our 6-VM 8-backend Proxmox KVM polyglot soak (`P06`): on Linux with OpenJDK 13–25, `ProcessBuilder("/bin/sh")` / `Runtime.exec` invokes `<jvm_home>/lib/jspawnhelper` before `execve("/bin/sh")`, bypassing policies matching only `bin/java`.
  - Fixed universally via `expand_java_spawn_helpers` (automatically pairing `<jvm_home>/lib/jspawnhelper` alongside every `.../bin/java` entry in `--auto-detect`, explicit `--backend-binary`, and `DEFAULT_BACKEND_BINARIES`), killing Java shell/dropper/fileless RCE with `0%` FP on JVM C2 JIT and benign non-shell helpers.

## [0.2.20] - 2026-12-21

### Fixed

- **Tetragon Fileless `memfd` Execution Hard-Kill (`crates/haldir-cli/src/tetragon_policy.rs`, `deploy/tetragon/haldir-anti-rce-privesc.yaml`)**:
  - Added `sys_execve` (`arg 0` `Prefix: ["/proc/", "/dev/fd/"]`) and `sys_execveat` (`matchCapabilities: Effective NotIn ["CAP_SYS_ADMIN"]`) kprobes to `haldir tetragon emit-rce-policy` (verified live on Linux 6.1/6.12 + Cilium Tetragon `v1.8.0`): because `linux_binprm` emits an empty `path` (`""`) on `MNT_INTERNAL` `memfd` inodes, hooking `sys_execve`/`sys_execveat` closes the fileless `fexecve` / `execve("/proc/self/fd/N")` bypass with instant kernel `SIGKILL` (`rc=137`) while keeping `memfd_create` 100% false-positive-free for PHP 8.4+, Node/V8, and JVM startups.
- **Multi-VM 6-Node Proxmox KVM `K_6` Cluster Torture & Soak Suite (`scripts/e2e-proxmox-cluster.sh`, `scripts/e2e_suite/cluster_soak.py`)**:
  - Added a reproducible 6-VM (`K_6` = 30 directed `X25519MLKEM768` PQ-mTLS + `ML-DSA-65` links) Proxmox KVM cluster soak framework testing `D01..D15` + `C01..C10` (dual independent `php8.4-fpm` + Tetragon `enforce` slowlog/RCE hosts, 6 stealth `nftables` firewalls, hard outage outbox replay, simultaneous 3-node rolling restart, Response DLP replication, and 60s concurrent mixed soak).

## [0.2.19] - 2026-12-21

### Added

- **Self-Contained Post-Quantum TLS 1.3 & mTLS Peer Federation (Zero VPN / Zero Tailscale Required) (`haldir-core`, `haldir-enforce`, `haldir-http`, `haldir-cli`)**:
  - **Inbound PQ-TLS 1.3, Mandatory mTLS & Pre-TLS IP Allowlist on `http.peer_listen_addr`**: added `http.{peer_allowed_cidrs, peer_tls_cert_path, peer_tls_key_path, peer_tls_client_ca_path}` (`crates/haldir-http/src/tls.rs`, `conn.rs`, `listener.rs`, `reload.rs`) dropping unauthorized source IPs BEFORE starting the TLS handshake (`haldir_peer_sync_tcp_rejected_total`), wrapping `:9092` in TLS 1.3-only `aws-lc-rs` (`X25519MLKEM768` preferred first, ALPN `http/1.1`), strict `WebPkiClientVerifier` mutual TLS (rejecting unauthorized peers during the TLS handshake before any HTTP bytes), per-IP Slowloris connection caps, and **zero-downtime `SIGHUP` peer certificate & CIDR rotation**.
  - **Outbound Mesh CA Pinning, mTLS & Fail-Closed Public Plaintext Guard (`[enforce]`)**: added `enforce.{peer_ca_cert_path, peer_client_cert_path, peer_client_key_path}` (`crates/haldir-enforce/src/sinks/peer_tls.rs`) pinning `PeerSyncEnforcer` exclusively to the private Mesh CA with TLS 1.3 + `X25519MLKEM768` + mTLS client auth, and rejecting plain `http://` `peer_urls` targeting publicly routable IPs or public DNS hostnames (`is_private_or_mesh_peer_ip`, formally verified in Kani).
  - **Zero-Dependency Built-In Ed25519 Mesh PKI CLI (`haldir peer init-tls` & `haldir peer issue-cert`)**: pure-Rust, zero-`unsafe`, zero-`ring` RFC 5280 X.509 v3 Ed25519 CA + per-node IP/DNS SAN certificate generator (`crates/haldir-cli/src/peer_pki.rs`, `peer_asn1.rs`, backed by `aws-lc-rs`) emitting symlink-safe mode-`0600` private keys + `serverAuth`/`clientAuth` node certs + optional shared `haldir-peer.key`.
  - **End-to-End NIST Post-Quantum Cryptography (`FIPS 203 X25519MLKEM768` + `FIPS 204 ML-DSA-65`)**: `PeerSyncEnforcer` automatically dual-signs every outbound peer-sync request with the node's NIST FIPS 204 `ML-DSA-65` private key (`X-Haldir-Signature-ML-DSA-65`, context `haldir-peer-sync-v1`), and receivers enforcing `http.peer_ml_dsa_verify_keys = ["/var/lib/haldir/peer-a-mldsa65.pk"]` verify the pure lattice signature (`haldir_peer_sync_pq_verified_total`, hot-reloaded on `SIGHUP`) in addition to `X25519MLKEM768` TLS 1.3, mTLS, and `v2` HMAC-SHA256.
  - **Linux Landlock & `haldir doctor` Parity**: added `peer_secret_env` (`*_FILE`), `peer_ml_dsa_verify_keys`, and all 6 peer TLS/CA/client PEM paths to pre-Tokio Linux Landlock `ABI::V5` (`sandbox.rs`), `haldir doctor` `peer_tls` verification (`PQ-mTLS 1.3 + ML-DSA-65`), `0600` key audit, and `svc_perms` non-root service readability checks.

### Fixed

- **Tetragon Anti-RCE `php-fpm8.4` Master Safety (`crates/haldir-cli/src/tetragon_policy.rs`, `deploy/tetragon/haldir-anti-rce-privesc.yaml`)**:
  - Removed `action: Sigkill` from `sys_memfd_create` even in `--mode enforce` (keeping it audit-only for unprivileged workers while actual fileless ELF execution via `fexecve` remains hard-killed by `security_bprm_check` prefix `"/memfd:"`), preventing false-positive kills of PHP 8.4 OPcache/JIT, Node/V8, and JVM startups.
  - Added `matchCapabilities` (`Effective` `NotIn`) exclusions for `CAP_SYS_ADMIN` (`sys_memfd_create`), `CAP_SYS_PTRACE` (`sys_ptrace`), and `CAP_SETUID` (`sys_setuid(0)`), preventing false-positive `SIGKILL` of privileged `uid=0` master processes (e.g., `php-fpm8.4` master calling `ptrace` for `request_slowlog_timeout` stack traces) while still immediately killing unprivileged `www-data` worker exploits (`CapEff=0`).
  - Closed `security_bprm_check` symlink-resolution bypasses (`/python3.10..14`, `/nc.openbsd`, `/nc.traditional`), added `/proc/self/fd/` and `/dev/fd/` alongside `/memfd:` for fileless `fexecve`/`execveat` kills, added unversioned `/usr/sbin/php-fpm` (RHEL/Alpine/Docker), and added a `haldir doctor` warning when Tetragon runs on Linux `< 5.14` (`bpf_generic_kprobe_v53` `matchBinaries` incompatibility).

## [0.2.18] - 2026-12-21

### Added

- **Peer-to-Peer Threat Federation / "Herd Immunity" (`haldir-core`, `haldir-storage`, `haldir-enforce`, `haldir-http`, `haldir-cli`)**:
  - **Isolated Peer Sync Listener (`http.peer_listen_addr`) & Outbound Mesh Sink (`enforce.peer_urls`, `enforce.peer_secret_env`, `enforce.peer_timeout_ms`)**: propagates confirmed `DropIp`, `TarpitIp` (both IP-level and node-independent NAT-safe `Session` fingerprints), `DropCidr`, and IPv6 `/64` `TarpitCidr` bans in real time across Haldir nodes over private/Tailscale WireGuard meshes without exposing `/metrics`, `/_haldir/admin/*`, or `/_haldir/check` on the peer port (`404`).
  - **Strict `v2` HMAC Replay-Protected Auth & Fail-Closed Secrets**: every `POST /_haldir/ingest/peer-sync` request requires `application/json`, `<= 16 KiB` body, mandatory `X-Haldir-Timestamp` (±300s window), and timestamp-bound `v2` HMAC-SHA256 (`HALDIR_PEER_SECRET` / `HALDIR_PEER_SECRET_FILE`, zero legacy body-only fallback, zero secrets in TOML/logs).
  - **100% Loop-Free Persistence & Per-Node Safety Invariants**:
    - Received peer bans persist atomically into SQLite WAL (`op_record_peer_sync_durable`) directly as `status = 'delivered'` with `trip_id = NULL` — **zero schema migration**, **zero gossip ping-pong loops** (`OutboxWorker` only claims `pending`), full survival across restarts/reboots, and full `haldir unban` support.
    - Enforces receiver-local `allowlist_cidrs` (`InvAllowlistProtected`), rejects self-originated `origin_node_id`, rejects node-local actions (`RevokeCredential`/`IsolateWorkload`/`AuditOnly`), respects `shadow_mode = true`, and adds the **18th Kani CBMC proof** (`verify_peer_sync_allowlist_and_action_safety`).
    - Wired live `SIGHUP` `peer_secret` & `allowlist_cidrs` updates, `haldir doctor` `peers=` + `peer_bind` wildcard (`0.0.0.0:`/`[::]:`) warning, and Prometheus/TUI counters (`haldir_enforcer_deliveries_total{enforcer="peer_sync",status="ok"}` and `haldir_peer_sync_received_total{status}`).

## [0.2.17] - 2026-12-21

### Added

- **Zero-Dictionary Structural Webshell & Probe Traps (`haldir-core`, `haldir-http`, `haldir-cli`, `fuzz/`)**:
  - **Layer 1 — Zero-Allocation Structural Webshell & Leak Grammar (`crates/haldir-core/src/exploit_traps/structural.rs`)**: catches arbitrary unnamed webshells and backup probes on request #1 with `0.00%` FP across 29,969 real production requests:
    - **W^X directory violations**: executable scripts (`.php`, `.phtml`, `.phar`, `.php3..8`, `.phps`, `.asp`, `.aspx`, `.jsp`, `.jspx`, `.cgi`) inside strictly non-executable upload/cache/backup/asset directories (`wp-content/{uploads,upgrade,upgrade-temp-backup,cache,languages,ai1wm-backups,backups,backup}`, `wp-includes/{assets,images,css,js,fonts}`, `wp-admin/{images,css,js}`, `storage/{logs,media,framework}`, or any `uploads/` directory segment).
    - **Path-stutter recursion**: adjacent identical directory segments (`seg[i] == seg[i+1]`, len `>= 2`) ending in an executable script extension (e.g., `/cache/cache/cache/cache/cache.php`, `/wp-admin/includes/includes/cache.php`).
    - **Quarantine, backup, SQL dump & hex-webshell grammar**: `*.php.{suspected,bak,old,orig,save,swp,swo,dist,disabled,tmp,backup,txt}`, `*.php~`, generic `.env.<backup/env/archive>`, `.sql`/`.sql.{gz,bz2,zip,bak,xz}`/`.sqlite`/`.sqlite3`/`.db.gz`, and `0x<hex+>.php`.
  - **Layer 2 — Pure Sans-IO `ScriptProbeGuard` (`crates/haldir-core/src/waf/script_probe.rs`, `WafFindingKind::ScriptProbeFlood`)**: O(1)-memory-bounded per-IP / IPv6 `/64` distinct non-core script enumeration guard (`waf.script_probe_threshold = 6` default, `0` disables, max `32`, 120s window, `MAX_SCRIPT_PROBE_IPS = 8192`, fixed `[u64; 32]` hash slots with zero per-IP heap strings). Automatically exempts core CMS scripts (`/index.php`, `/wp-login.php`, `/wp-cron.php`, standard `/wp-admin/*.php`) and authenticated `/wp-admin/` requests carrying a `wordpress_logged_in_` cookie, works in BOTH `forward_auth` and `inline` deployments, and adds the **17th Kani CBMC proof** (`prove_script_probe_guard_bounded_no_overflow_and_dedup`).
  - **Layer 3 — Inline Upstream `404` Probe Guard (`WafFindingKind::NotFoundProbeFlood`)**: tracks distinct real upstream `404 Not Found` hits on high-signal script/backup/config/VCS/secret extensions (`is_inline_404_probe_path`) in `inline` mode while ignoring normal `200 OK` routes and broken product/image slugs.
  - **WAF NAT-Escalation Parity & TUI Observability**: wired `maybe_escalate_nat_sessions` into `apply_waf_finding` (`crates/haldir-http/src/waf_enforce.rs`) so rotating-UA WAF/probe scanners escalate to IP or IPv6 `/64` `TarpitCidr`, extended `fuzz_waf.rs` to fuzz `ScriptProbeGuard`, and surfaced `Probe:` counters in `haldir top` Tab 3 (`metrics_parse.rs`, `tabs_detail.rs`).

## [0.2.16] - 2026-12-21

### Added

- **End-to-End IPv6 `/64` Prefix Escalation for Tarpit & NAT (`EnforcementAction::TarpitCidr`)**:
  - Added `EnforcementAction::TarpitCidr { cidr, ttl_secs }` (discriminant `7`, canonical truncated CIDR idempotency hashing) across `haldir-core`, `haldir-enforce`, `haldir-storage`, `haldir-http`, `haldir-cli`, and `haldir-sim`.
  - Extended `enforce.ipv6_prefix_ban_len` (e.g. `64`) beyond `DropIp -> DropCidr` to cover BOTH direct IPv6 tarpits (`tarpit_action_for_actor`) AND NAT-safe session escalation (`maybe_escalate_nat_sessions` + boot-time `BanTable::escalate_rehydrated_nat_sessions_with_ipv6_prefix`), closing IPv6 privacy-address rotation within the same `/64` prefix while keeping 1–2 sessions NAT-isolated, preserving strict `allowlist_cidrs` precedence (`InvAllowlistProtected`), and never emitting L3 firewall or XDP drops (`plan_xdp_update` maps `TarpitCidr` to `ACTION_PASS_TO_TARPIT`; deterministic LPM longest-prefix matching in `BanTable`; cleanly reversible via `haldir unban <cidr>`).
  - Updated `formal/tla/HaldirSafety.tla` (`EscalateTarpitCidr`, `XdpCidrMapValues`, 224.6M states verified via `everystate`), `crates/haldir-sim/examples/export_tla_trace.rs` (`HaldirSafetyTrace` 37/37 refinement states), and added the **16th Kani CBMC proof** (`verify_ipv6_prefix_tarpit_and_drop_cidr_invariants`).
- **Non-Root Service Config Permission Diagnostics in `haldir doctor` (`haldir-cli`)**:
  - Added zero-`unsafe` POSIX service-user readability checks (`crates/haldir-cli/src/doctor_perms.rs`): resolves `User=` from `haldir.service` (or non-root SQLite DB ownership mismatch) via `/etc/passwd` + `/etc/group` (including supplementary groups), checks both parent directory traversal (`+x`) and file readability (`+r`) for `haldir.toml` and TLS PEM files, fails `svc_perms` with an exact remediation command (`chown root:<user> ... && chmod 0640 ...`) when `0600 root:root` would break `SIGHUP` reload with `EACCES`, and warns on symlink or world-writable (`0666`) configs.

### Changed

- **System-of-Record Documentation & Docs-Site Sync (`v0.2.7` → `v0.2.16`)**:
  - Updated `docs/PLANS.md`, `feature_list.json`, `docs/QUALITY_SCORE.md`, `docs/design-docs/index.md`, `README.md`, `claude-progress.md`, and `docs-site/` to reflect all milestones shipped from `v0.2.7` through `v0.2.16` (V3 restart persistence, static-asset zero-FP rate guard, NAT `Session -> IP/CIDR` escalation, WP/env recon traps, inline Response DLP + 13th fuzz target, Tetragon Anti-RCE `emit-rce-policy`, `haldir sandbox` W^X confinement, Linux 6.12 XDP & expired outbox re-arming fixes, 14-domain Proxmox E2E framework, auto-camouflage boot retry, `TarpitCidr` + 16th Kani proof, and `haldir doctor` service-user permission checks).

## [0.2.15] - 2026-12-21

### Fixed

- **Auto-Camouflage Cold-Boot Startup Race (`haldir-http`)**:
  - Caught live on `modernist-shop-com` during its scheduled `04:00 UTC` bare-metal OS reboot: when `haldir.service` started before Caddy/PHP-FPM finished warming up the local upstream probe endpoint, `camouflage_probe::probe_and_apply` made a single 3s attempt and permanently gave up until manual `SIGHUP`.
  - Added bounded exponential retry backoff (`[2s, 8s, 20s, 30s]`, up to 5 total attempts) for transient upstream startup errors (`request_error`, `probe_timeout`, `non_2xx_status`, `body_stream_error`) while exiting immediately on `SIGHUP` reload replacement or deterministic non-HTML responses (`non_html_content_type`), guarded by Zero-Mock loopback test `test_auto_camouflage_retries_after_transient_boot_503_and_activates`.

## [0.2.14] - 2026-12-21

### Fixed

- **Linux 6.12 Kernel eBPF/XDP Verifier Rejection (`haldir-ebpf`)**:
  - Caught by the new Proxmox KVM 14-domain E2E torture framework (`D12`): evaluating `Option<BlockEntry>` for both exact `BLOCKLIST_V4/V6` and `BLOCKLIST_CIDR_V4/V6` simultaneously across `bpf_ktime_get_ns()` allowed LLVM to emit a speculative uninitialized register read (`R8 !read_ok`) rejected by Linux 6.12's eBPF verifier.
  - Refactored `handle_ipv4` and `handle_ipv6` (`crates/haldir-ebpf/src/main.rs`) to evaluate exact `BLOCKLIST_V4/V6` first and fall through to `BLOCKLIST_CIDR_V4/V6` only on miss/expiry — eliminating the uninitialized register read, passing the Linux 6.12 kernel eBPF verifier cleanly, and skipping a redundant LPM-trie lookup on every exact-match hit while preserving `InvXdpAllowlistPrecedence` and `InvTarpitReachable`.
- **Expired Outbox Idempotency-Key Re-Arming After Restart (`haldir-storage`)**:
  - Caught by live Cycle 19 ban-persistence auditing on `modernist-shop-com`: when an attacker repeated an offense after a daemon restart and after a previous outbox ban's TTL had already expired, `INSERT OR IGNORE` silently dropped the new ban due to `UNIQUE(idempotency_key)` colliding with the expired historical row, causing the new ban to exist only in RAM and vanish on the next restart.
  - Replaced `INSERT OR IGNORE` in `op_record_trip_and_enqueue_atomic` (`ops_outbox.rs`) with `ON CONFLICT(idempotency_key) DO UPDATE ... WHERE ttl_secs > 0 AND (created_at_ms + ttl_secs * 1000) <= excluded.created_at_ms`, preserving strict idempotent deduplication for all active bans while cleanly re-arming expired rows as `pending` so repeat offenses persist across restarts and re-deliver to all enforcers.

### Added

- **Reproducible 14-Domain Proxmox KVM E2E & Chaos Torture Framework (`scripts/e2e-proxmox.sh`, `scripts/e2e_suite/`)**:
  - Zero-mock reproducible E2E harness testing all 14 Haldir domains on ephemeral Debian 13 KVM VMs (`D01..D14`: CLI/profiles, forward-auth plane isolation, PQ-TLS 1.3 + HTTP/2 + HTTP/3 + WebSocket + PROXY v2, stealth canaries, VLM/MCP/internal decoys, Zero-Rule WAF + 150-req static asset 0% FP burst, NAT escalation + allowlist + unban, Response DLP, SSH + all 4 TCP decoys, Landlock W^X sandbox, Cilium Tetragon `detect` + 6/6 live `SIGKILL`, kernel eBPF/XDP on `veth`, SIGHUP zero-downtime TLS cert rotation + ML-DSA-65 PQ webhook, and 64-thread 1000-req chaos torture + SIGTERM/SIGKILL crash recovery) with structured `report.json` + `report.md` output and automatic VM `--purge`.

## [0.2.13] - 2026-12-21

### Fixed

- **Cilium Tetragon Anti-RCE Policy Linux 6.12 eBPF Verifier & Zero-FP Hardening (`haldir-cli`, `deploy/tetragon/`)**:
  - Switched `matchBinaries` in `haldir tetragon emit-rce-policy` (`tetragon_policy.rs`) and `deploy/tetragon/haldir-anti-rce-privesc.yaml` from `operator: "Prefix"` to `operator: "In"`, fixing the Linux `6.12` `bpf_multi_kprobe_v61.o` 8-map `string_prefix_map_8` limit when combining `--app-dir` and `--deny-egress` while cutting kernel BPF map memory by **5×** (`4.95 MB -> 910 kB`, verified live on Proxmox Debian 13 Linux `6.12.118`).
  - Replaced bare `/usr/bin/python` / `/usr/local/bin/python` in `DEFAULT_BACKEND_BINARIES` with explicit dedicated web/app server binaries (`php-fpm8.{0..4}`, `apache2`, `httpd`, `nginx`, `caddy`, `node`, `java`, `ruby`, `gunicorn`, `uvicorn`) after live production soak on `dmluxurybrands-com` and `modernist-shop-com` caught legitimate root Python daemons (`/usr/bin/python3`) tripping the policy (`0%` FP on `php-fpm8.4`/`php-fpm8.3`).

## [0.2.12] - 2026-12-21

### Added

- **Backend-Agnostic Inline Response Exfiltration / DLP Guard (`haldir-core`, `haldir-http`, `fuzz/`)**:
  - Added pure Sans-IO linear-time `inspect_response_leak` (`crates/haldir-core/src/waf/response_dlp.rs`) and opt-in `[waf]` controls (`response_dlp_enabled = false`, `response_dlp_mode = "block" | "tarpit" | "detect"`, `response_dlp_max_bytes = 65536`, hard cap `262144`) intercepting 0-day LFI, RCE, XXE, and secret dumps (`/etc/passwd`, `/etc/shadow`, PEM private keys including truncated leaks, `wp-config.php`/`.env`/AWS/DSN credentials, `/proc/*/environ`, and verbatim `uid=... gid=...` RCE output) before the response leaves the server, banning the actor in `BanTable` + SQLite WAL, emitting `haldir_response_dlp_blocks_total{kind,mode}`, and correlating `response_dlp:` into Kill-Chain Campaigns (`KillChainStage::CredentialHarvest`).
  - Added 13th `cargo-fuzz` target `fuzz_response_dlp`, offline `haldir check --response-body`, `haldir doctor` `dlp=` reporting, and `haldir top` `dlp=` metric tracking.
- **Backend-Agnostic Kernel eBPF Anti-0-Day RCE, Fileless & Privesc Suite (`haldir-core`, `haldir-tetragon`, `haldir-cli`, `deploy/tetragon/`)**:
  - Added `haldir tetragon emit-rce-policy` (`--mode detect|enforce`, `--backend-binary`, `--app-dir`, `--deny-egress`, `--output`) plus bundled `deploy/tetragon/haldir-anti-rce-privesc.yaml` generating Cilium Tetragon `v1alpha1` policies covering shell/dropper spawn and `/tmp`/`/dev/shm`/`/memfd:` execution (`security_bprm_check`), fileless `sys_memfd_create`, `sys_ptrace`, `sys_setuid(0)`, sensitive host credential/container-socket opens, optional webshell-drop immutability (`security_file_permission` `Mask: 2`), and optional non-loopback `tcp_connect` reverse-shell egress guards.
  - Added `[tetragon] detect_policies` (default `["haldir-kernel-deception", "haldir-anti-rce", "haldir-anti-privesc"]`) alongside `sigkill_policies` (`"haldir-anti-rce-enforce"`, `"haldir-anti-privesc-enforce"`) in `TetragonConfig` / `TetragonFilterConfig` so passive `detect` soak policies emit full process forensics (`binary`, `pid`, `uid`), SQLite audits, Kill-Chain correlation, and `haldir_tetragon_policy_trips_total{kind}` without risking false `DropIp` blocks.
- **Pure-Rust Zero-`unsafe` Linux Landlock Backend Confinement Launcher (`haldir sandbox -- <CMD>`)**:
  - Added `haldir sandbox [--ro <PATH>]... [--rw <PATH>]... [--exec-dir <PATH>]... [--strict] [--dry-run] [--json] -- <CMD> [ARGS...]` (`crates/haldir-cli/src/sandbox_exec.rs`), enforcing Linux Landlock `ABI::V5` W^X separation (read-only app code, no-exec writable upload/`/tmp` dirs, root `/` rejected in `--rw`) plus kernel-inherited `PR_SET_NO_NEW_PRIVS` (blocking `setuid(0)` escalation) before `execve(2)` via safe `CommandExt::exec` — confining PHP-FPM, Node, Python, Java, Go, or Ruby backends natively inside `haldir`.

## [0.2.11] - 2026-12-21

### Fixed

- **Immediate Startup Rehydration NAT `Session -> IP` Escalation (`haldir-enforce`, `haldir-cli`)**:
  - Added `BanTable::escalate_rehydrated_nat_sessions(threshold, now_ms)` (`ban_table/ops.rs`) invoked at boot in `HaldirRuntime::start` (`runtime.rs`) right after SQLite outbox rehydration, so any non-allowlisted IP that already accumulated `>= classifier.nat_escalation_sessions` active session bans prior to restart or upgrade is immediately promoted to an IP-level tarpit before serving the first request (respecting allowlist precedence, unban tombstones, and `max_entries`).

## [0.2.10] - 2026-12-21

### Added

- **Zero-FP WordPress & Secret-File Recon Exploit Traps (`haldir-core::exploit_traps`)**:
  - Extended `WEBSHELL_PATHS` and `matches_webshell_normalized` (`exploit_traps/patterns.rs`) with zero-FP scanner-only recon and leak targets observed in live production traffic and pentesting: `/wp-content/debug.log`, `/wp-content/uploads/wc-logs` (and any file under `/wp-content/uploads/wc-logs/`), `/wp-content/plugins/*/readme.txt`, `/wp-content/plugins/*/changelog.txt`, `/wp-content/themes/*/readme.txt`, `/wp-content/themes/*/changelog.txt`, `/wp-includes/wlwmanifest.xml`, `/.env.old`, and `/.env.backup` — immediately trapping version-fingerprinting scanners into Haldir's tarpit on Request #1 even when presenting full clean Chrome browser headers (`0%` FP on site-root `/readme.txt`, plugin JS/CSS assets, and query strings).

## [0.2.9] - 2026-12-21

### Added

- **NAT-Safe Automatic `Session -> IP` Escalation Against Rotating Scanners (`haldir-core`, `haldir-enforce`, `haldir-http`)**:
  - Added `classifier.nat_escalation_sessions` (`3` default, `0` disables) plus lock-free `BanTable::active_session_count_for_ip` / `has_active_ip_rule` (`ban_table/ops.rs`) and `maybe_escalate_nat_sessions` (`persist.rs`).
  - Under `nat_safe_inline_blocking = true`, single- or two-session canary trips stay strictly session-scoped (`ActorKey::Session`) so real shoppers behind shared CGNAT experience zero collateral impact; once the same canonical IP accumulates `>= nat_escalation_sessions` distinct active tripped sessions (closing User-Agent/tool rotation bypasses observed live during production pentesting on `dmluxurybrands-com` and XML-RPC bot rotation on `modernist-shop-com`), Haldir automatically escalates to a durable SQLite-backed IP-level `TarpitIp` (`haldir_nat_session_escalations_total`), cleanly reversible via `haldir unban <ip>`.

## [0.2.8] - 2026-12-21

### Fixed

- **Zero-FP Static-Asset Exemption in WAF `AdaptiveRateGuard` & Forward-Auth Method Resolution (`haldir-core::waf`, `haldir-http`)**:
  - Added pure Sans-IO `is_clean_static_asset_request(method, path, query)` (`haldir-core/src/waf/anomaly.rs`) so clean `GET`/`HEAD` static-asset bursts (`.css`, `.js`, `.jpg`, `.webp`, `.png`, `.woff2`, etc., including short cache-buster queries like `?ver=11.3.2`) never trip `AdaptiveRateGuard` (`rate_limit_rpm`) on real e-commerce/WooCommerce galleries, while continuing to enforce bans, canaries, syntactic WAF (SQLi/XSS/Shell/XXE/SSTI/NoSQLi), and rate limiting on dynamic routes, `POST`/`PUT`/`DELETE`, traversal/encoded escapes (`..`, `%2e`, `%2f`, `%5c`, `%00`), and PHP/JSP `PATH_INFO` spoofs (`/wp-login.php/fake.css`, `shell.php.jpg`).
  - Fixed `/_haldir/check` (`auth_check.rs`, `proxy_headers.rs`) to pass trusted-proxy `X-Original-Method` / `X-Forwarded-Method` (`select_check_method`) into `maybe_handle_check_waf` instead of always passing Caddy/Nginx's `GET` subrequest method.
  - Documented the Caddy v2 `not path_regexp` static-asset caveat (`*` does not match across `/`) in `scripts/install.sh` and `docs-site/src/content/docs/docs/proxies.mdx`.

## [0.2.7] - 2026-12-21

### Fixed

- **Full Ban & TUI Telemetry Persistence Across Restarts (`haldir-storage`, `haldir-cli`)**:
  - Added SQLite schema V3 (`runtime_counters` table, bounded to 512 keys, monotonic `MAX` upserts) and `PersistentMetrics` (`metrics_persist.rs`) that checkpoints changed `haldir_*_total` Prometheus counters every 10s and on graceful `SIGTERM` shutdown, merging SQLite baselines into `/metrics` on restart so `haldir top`, `haldir status`, and Prometheus counters (`DECISIONS`, `TRAPS HIT`, `Zero-Rule WAF`, `Exploit Traps`, `Tetragon`, `Decoys`, `SSH`, `XDP`, `H3`, `WS`, `LLM`) never reset to zero on restart or upgrade.
  - Updated startup ban rehydration (`runtime.rs`) and `haldir top` SQLite view (`top/discovery.rs`) to load BOTH `pending` and `delivered` unexpired enforcements (`list_active_enforcements_async`) instead of `delivered`-only rows, ensuring recently enqueued bans never drop across restarts.
  - Updated interactive `haldir top` (`top/tui.rs`) to retain last-known metrics while displaying the `OFFLINE` banner during a daemon restart (falling back seamlessly to SQLite active bans) instead of wiping KPI cards to zero.
- **Accurate Linux Landlock Kernel Detection in `haldir doctor` (`haldir-cli`)**:
  - Updated `check_kernel_platform` (`doctor_cmd.rs`) to inspect `/sys/kernel/security/lsm` for active `landlock` support instead of assuming every Linux kernel supports Landlock (discovered live on Linux `5.10.237-1` `modernist-shop-com` where `haldir_landlock_enforced = 0`).
- **Avoid Duplicate RFC 8288 `Link` Header Behind `forward_auth` (`haldir-cli`)**:
  - Updated `haldir emit-wp-plugin` (`wp_plugin.rs` v1.1.1) to skip emitting a second `Link: </cdn/meta/...>; rel="describedby"` header in PHP `send_headers` when `$_SERVER['HTTP_LINK']` is already populated by reverse-proxy `forward_auth` (`copy_headers Link`), while preserving the `<!-- manifest:... -->` footer comment and standalone WordPress behavior.
- **CLI Output Polish (`haldir-cli`)**:
  - Fixed duplicate binary prefix in `haldir status` (`Haldir v0.2.7 — UP`) and `haldir doctor` (`Haldir Doctor (v0.2.7) — HEALTHY`), and ensured `haldir report --format json` ends with a trailing POSIX newline (`\n`).

### Changed

- **Faster CI/CD & Rust `everystate` TLA+ Model Checker (`.github/workflows/`, `scripts/verify-tla.sh`)**:
  - Switched `scripts/verify-tla.sh` and CI `formal-tla` to Rust-native `everystate v0.4.13` (SHA-256 verified, zero JVM, bit-for-bit identical 117.2M-state / 7.1M-distinct verification in `3s` locally / `1m 20s` in CI vs `4m 33s` Java TLC), adopted `cargo-nextest` + `mold`, parallelized `cargo kani -j`, split `DST/Honeyval/Installer` into a parallel job, and replaced Docker `cargo-deny-action` with prebuilt `cargo-deny` + `cargo-audit` — cutting CI critical path by **48%** (`4m 33s` -> `2m 22s`).

## [0.2.6] - 2026-12-21

### Added

- **Full Modern HTTP Stack — HTTP/1.0, HTTP/1.1, HTTP/2, HTTP/3 (QUIC) & WebSocket (`haldir-http`, `haldir-core`)**:
  - Upgraded the HTTP listener (`conn.rs`, `tls.rs`) to `hyper_util::server::conn::auto::Builder` with `serve_connection_with_upgrades`, negotiating HTTP/2 (`h2` ALPN over PQ-TLS 1.3 and cleartext `h2c`) alongside HTTP/1.0 and HTTP/1.1 (`http.enable_http2 = true` default).
  - Added native **HTTP/3 (`h3`) over QUIC/UDP** (`http3.rs`) powered by `quinn` (`rustls-aws-lc-rs`, **zero `ring`**) + `h3`/`h3-quinn` (`http.enable_http3 = false` default, `http.http3_listen_addr`), advertising `Alt-Svc: h3=":<port>"; ma=86400`, enforcing `BanTable` refusal pre-handshake and `Body::empty()` smuggling parity on `GET`/`HEAD` (`haldir_http3_requests_total`).
  - Added bidirectional **WebSocket (`101 Switching Protocols`)** inline pass-through (`ws_proxy.rs`, `http.enable_websocket = true` default) over plain `ws://` and PQ-TLS `wss://`, enforcing canary and Zero-Rule WAF checks strictly before upgrading (`haldir_websocket_upgrades_total`).
- **Extended Zero-Rule WAF — XML/XXE, SSTI, NoSQLi & `multipart/form-data` (`haldir-core::waf`, `haldir-http`)**:
  - Added pure Sans-IO linear-time detectors (`xxe_ssti_nosqli.rs`) for XML/XXE (`<!ENTITY`, `SYSTEM`/`PUBLIC` external entities, `xi:include`), SSTI (template gadgets and tight arithmetic probes `{{7*7}}`/`${7*7}`/`#{7*7}` with zero FP on benign placeholders), and NoSQLi (JSON operator keys excluding `$schema`/`$id`/`$ref`, bracket query/form keys, inline JSON values), controlled via `waf.syntactic_xxe`, `waf.syntactic_ssti`, and `waf.syntactic_nosqli` (`true` default).
  - Added bounded `multipart/form-data` parser (`multipart.rs`, `waf.inspect_multipart = true` default) inspecting field names, filenames, and text parts while skipping binary upload payloads (`image/*`, `video/*`, `audio/*`, `application/octet-stream`, `pdf`, `zip`).
- **PostgreSQL Wire v3 Decoy, 4 Decoy Fuzz Targets & Live HTTP Deception LLM (`haldir-decoy`, `haldir-http`, `haldir-ssh`, `haldir-storage`, `fuzz/`)**:
  - Added **PostgreSQL wire protocol v3** decoy listener (`decoy/src/postgres.rs`, `decoy_services.postgres_listen_addr`) serving `SSLRequest` (`'N'`), `StartupMessage`, `AuthenticationCleartextPassword`, PostgreSQL `16.4` `ParameterStatus`, and `SimpleQuery` seeded with tracked `AKIA` canaries aligned with the Ubuntu VFS `billing_prod` database.
  - Added 4 panic-free `libfuzzer-sys` fuzz targets for network decoy parsers (`fuzz_decoy_redis`, `fuzz_decoy_mysql`, `fuzz_decoy_elastic`, `fuzz_decoy_postgres`), bringing `fuzz/` to **12 targets** verified in CI.
  - Wired `DeceptionLlm::simulate_http` into `haldir-http` (`llm_tarpit.rs`) behind `RouterState` bulkheads and `PassiveOnlySanitizer` with automatic fallback to the Zero-LLM maze, and added SQLite schema V2 (`llm_call_events`) + `haldir_llm_calls_total{surface,tier}` so `haldir report` reports real `defender_llm_calls` across HTTP and SSH.
- **Kernel XDP Telemetry, Multi-NIC Attachment & CIDR / IPv6 Prefix Bans (`formal/tla/`, `haldir-ebpf-common`, `haldir-ebpf`, `haldir-enforce`, `haldir-cli`)**:
  - Updated `HaldirSafety.tla` / `HaldirSafetyTrace.tla` and added the 15th `#[kani::proof]` harness (`verify_xdp_cidr_allowlist_and_tarpit_precedence`) proving `allowlist > exact PASS_TO_TARPIT > CIDR DROP`.
  - Added `PerCpuArray<XdpStats, 1>` packet counters (`pass`/`drop`/`tarpit_pass` for IPv4 & IPv6) in `haldir-ebpf`, userspace aggregation in `haldir-enforce`, and `xdp_stats_poller.rs` exporting `haldir_xdp_packets_total{action,ip_version}` on `/metrics` and `haldir top`.
  - Added multi-NIC XDP attachment (`enforce.ebpf_interfaces: Vec<String>` merged with `enforce.ebpf_interface`).
  - Added end-to-end **CIDR / prefix bans** (`EnforcementAction::DropCidr`, opt-in automatic IPv6 prefix escalation `enforce.ipv6_prefix_ban_len`, XDP `BLOCKLIST_CIDR_V4`/`V6` `LpmTrie`, `BanTable` CIDR rules + `unban_cidr` tombstones, `nftables`/`pf`, Cloudflare Lists, CrowdSec `Range`, OCSF `subnet_uid`, SQLite, `/_haldir/admin/unban`, and CLI `haldir bans ban-cidr` / `haldir unban <ip|cidr>`).
- **Zero-Downtime `SIGHUP` Reload Across TLS & All Subsystems (`haldir-http`, `haldir-ssh`, `haldir-tetragon`, `haldir-decoy`, `haldir-cli`)**:
  - Enabled lock-free live TLS certificate hot-reload (`ArcSwap<Option<TlsAcceptor>>` + `quinn::Endpoint::set_server_config`) on `SIGHUP` with fail-closed PEM validation.
  - Added lock-free `SshReloadHandle`, `DecoyReloadHandle`, and `TetragonReloadHandle` so `allowlist_cidrs`, `shadow_mode`, `trusted_proxies`, SQLite canaries, and SSH auth policy hot-reload live across every enabled subsystem without restart.
- **Day-2 Operator CLI & Expanded Prometheus Alerts (`haldir-cli`, `deploy/observability/`)**:
  - Added `haldir update` (`--check`, `--rollback`, `--offline-dir`, `--libc`, `--restart-systemd`, `--dry-run`, `--json`) with HTTPS-only release downloads, `SHA256SUMS` verification, strict flat 1-entry tar validation, pre/post `--version` smoke checks, and atomic `.prev` rollback.
  - Added `haldir doctor` (config, TLS PEM, `0600`/symlink file audit, Landlock/BPF kernel status, live `/healthz` + `/metrics`), `haldir status` (one-shot health, bans, outbox, XDP/H3/WS/LLM telemetry), `haldir reload` (pre-validates TOML before sending `SIGHUP`), and Zero-Rule WAF dry-run support (`--method`, `--body`) in `haldir check`.
  - Added 6 Prometheus alert rules (`HaldirLandlockDisabled`, `HaldirConfigReloadFailed`, `HaldirOutboxDeadLetters`, `HaldirZeroRuleWafBurst`, `HaldirLateralOrDecoyActivity`, `HaldirXdpDropSurge`).

### Fixed

- **Critical POSIX `fcntl` SQLite WAL Lock Preservation (`haldir-storage`)**: Fixed a production bug in `tighten_sqlite_file_permissions` where opening and closing `haldir.db`, `-wal`, and `-shm` via `File::open()` *after* `Connection::open()` caused POSIX `fcntl(F_SETLK)` to release all SQLite locks held by the process on those inodes — allowing external CLI readers (`haldir report`, `haldir top`, `haldir bans`) to unlink `-wal`/`-shm` out from under a running daemon. Permissions are now tightened via `chmod(2)` (`std::fs::set_permissions`, without opening/closing any fd) only when mode differs from `0600`, covered by a real multi-process regression test (`test_multiprocess_cli_reader_never_unlinks_active_daemon_sqlite_wal`).

## [0.2.5] - 2026-12-20

### Added

- **Zero-Fingerprint Stealth Surface (`haldir-core`, `haldir-http`, `haldir-ssh`, `haldir-cli`, `deploy/proxies/`)**:
  - Replaced custom `X-Api-Schema-Ref` / `X-Request-Trace` headers and static `/_internal/audit/` paths with standard RFC 8288 `Link: <<stealth_path>>; rel="describedby"` (appended without overwriting upstream `Link` headers) and `X-Request-Id` (inserted only when absent).
  - Added per-node BLAKE3-selected neutral prefixes (`/assets/v2/manifest`, `/api/v1/schema`, `/static/chunks/ref`, `/cdn/meta`, `/res/v2/spec`, `/media/meta`) with optional operator override `http.bait_path_prefix`, plus 60-second time-bucketed and per-path polymorphic stateless BLAKE3+HMAC canaries (rotating per route/minute while keeping all historical tokens verifiable forever).
  - Replaced static HTML comment / hidden-anchor / JSON-LD strings with node-varied neutral metadata (`<!-- v:... ref:... -->`, `manifest`/`schema`/`metadata`/`spec`, `urn:schema:org:` `PropertyValue`), and added opt-in `http.inject_json_canaries = false` (injecting sanitized `"_trace": { "id", "ref" }` into inline JSON object responses via a `256 KiB` / `5s` fail-open buffer).
  - Updated all 6 hardened reverse-proxy templates (`nginx.conf`, `Caddyfile`, `traefik.yml`, `envoy.yaml`, `haproxy.cfg`, `k8s-ingress.yaml`) and `haldir emit-bait` (13 stacks) to emit zero-fingerprint `Link` + `X-Request-Id` headers.
- **Opt-In Zero-Rule Syntactic & Behavioral WAF (`haldir-core::waf`, `haldir-http`)**:
  - Added strictly opt-in `[waf]` (`enabled = false` default, `mode = "tarpit" | "detect" | "block"`, hot-reloaded on `SIGHUP`) with pure Sans-IO grammatical tokenizers (zero regex rulesets, zero CRS maintenance) for SQLi (`UNION SELECT`, MySQL `/*!50000...*/` conditional comments, stacked queries, time/error functions, boolean tautologies), XSS (`<script>`/`<iframe>`, 60+ DOM `on*=` handlers, `javascript:`/`vbscript:`/`data:text/html` schemes, JS sink breakouts), and Shell injection (`${IFS}`, `$(...)`, backticks, `;`/`&&`/`||`/`|` chains), plus HTTP protocol anomaly checks (`Chrome/Firefox` over `HTTP/1.0`, spoofed headers, HPP) and bounded `AdaptiveRateGuard` (`MAX_RATE_TRACKED_IPS = 8192`, `rate_limit_rpm = 120` default).
  - Added bounded streaming `POST`/`PUT`/`PATCH` body peeking (`inspect_post_body_bytes = 8192` default, capped at `65536`; preserves multi-chunk bodies `> 8 KiB` byte-for-byte intact; parses form-urlencoded & JSON string leaves; skips binary MIME types) and canonicalized `exclude_paths` traversal protection (`normalize_path_cow` segment boundaries), emitting `haldir_waf_detections_total{kind,mode}`.
- **Parallel Deception Layer (`haldir-core`, `haldir-ssh`, `haldir-http`, `haldir-cli`, `deploy/tetragon/`)**:
  - Upgraded SSH decoy VFS to a realistic **Ubuntu 24.04.1 LTS** OS (`prod-app-01`, `sudo`, `ss`, `netstat`, `ip`, `hostname`, `/etc/hosts`, `~/.ssh/config`, `deploy_prod.key`, `database.yml`) with passive lateral-movement interception (`ssh`/`scp`/`psql`/`mysql`/`redis-cli`/`nc`, `haldir_ssh_lateral_movement_total{signal}`) logged durably to SQLite WAL without breaking interactive sessions.
  - Added `haldir canary plant --config <path> --dir <path> [--tetragon-out <path>] [--force]` writing symlink-safe `0600` decoy files (`.env.production.bak`, `database.yml`, `id_ed25519_prod.pub`), registering 4 canaries (`AwsAccessKey`, `ApiKey`, `BearerToken`, `SshPubKey`), and generating a matching Cilium Tetragon `TracingPolicy`.
  - Bundled Cilium Tetragon kernel telemetry pack `deploy/tetragon/haldir-kernel-deception.yaml` (`security_file_open` + `security_bprm_check`).
  - Added passive-sanitized fake internal API JSON decoys `/admin/api/users` and `/internal/config` (`haldir_internal_api_decoys_total{route}`) seeded with live canaries.
  - Added opt-in `[decoy_services]` policy schema (`enabled = false` default, bounded Redis `:6379`, MySQL `:3306`, Elasticsearch `:9200` listeners, `max_connections = 64`, `max_connections_per_ip = 8`, `idle_timeout_secs = 15`) and TUI/metric hooks (`haldir_decoy_service_events_total{service}`).
  - Added deterministic Disjoint-Set Multi-Layer & Cross-IP Kill-Chain Correlator (`haldir-core::correlator`) linking `http_canary`, `zero_rule_waf`, `internal_api_decoy`, `ssh_honeypot`, `decoy_service`, and `kernel_tetragon` events by canonical IP or shared stolen `canary_id`, surfaced in `haldir report` (`## Coordinated Kill-Chain Campaigns` / `coordinated_campaigns`) and `haldir top` (`CAMPAIGNS:` banner, `Zero-Rule WAF`/`Internal APIs`/`Decoy TCP`/`Landlock` panels, and `haldir top --once` `DECEPTION`/`SANDBOX/KC` rows).

### Security & Hardening

- **Pre-Tokio Linux Landlock `ABI::V5` & In-Memory SQLite Temp Store (`haldir-cli`, `haldir-storage`)**: Applied pure-Rust Landlock `ABI::V5` confinement in `main.rs` while single-threaded before constructing the Tokio runtime so all worker threads inherit the sandbox atomically on Linux `>= 5.13` (`haldir_landlock_enforced` gauge; skipped only when external `nftables`/`pf` CLI execution is enabled), paired with `PRAGMA temp_store = MEMORY` in SQLite.
- **Strict OpenSSH-Faithful SSH Authentication (`haldir-ssh`, `haldir-core`)**: Switched SSH auth to constant-time exact matching against operator-configured `ssh.accepted_credentials` or exactly 2 deterministic node-pinned weak credentials (`root` + 1 service account, max 1 password/user) with `ssh.allow_any_publickey = false` default, defeating HoneypotBuster probes.
- **Supply Chain, ELF Hardening & 8-Target Fuzzing (`deny.toml`, `.github/workflows/`, `fuzz/`)**: Added `cargo-deny` + `cargo-audit` CI enforcement (banning `ring` and mock crates), signed CycloneDX 1.5 SBOM (`haldir-sbom.cdx.json`) + Sigstore provenance, `readelf`-verified glibc Full RELRO/BIND_NOW/PIE and musl Static PIE release checks, and expanded `fuzz/` to 8 panic-free `libfuzzer-sys` targets (`fuzz_waf`).
- **Harness Engineering & Complete `v0.2.5` Documentation (`docs-site/`, `README.md`, `ARCHITECTURE.md`, `docs/`)**: Added system-of-record architecture/security/reliability/quality docs, `feature_list.json`, `scripts/init.sh`, and two new Starlight deep-dive pages (`Zero-Rule WAF` and `Parallel Deception & Hardening`).

### Compatibility & Safe Defaults

- All new behavioral capabilities (`[waf]`, `[decoy_services]`, `http.inject_json_canaries`, `ssh.allow_any_publickey`) default to `false` so existing configurations upgrade without unintended blocking or protocol changes.
- Operators using `forward_auth` should refresh reverse-proxy configs via `sh install.sh --print-proxy <nginx|caddy|traefik|envoy|haproxy|k8s>` to propagate standard RFC 8288 `Link` and `X-Request-Id` instead of the retired `X-Api-Schema-Ref` header.

## [0.2.4] - 2026-12-20

### Security

Full multi-wave Red-Team Security & Concurrency Hardening across all 10 workspace crates, Linux eBPF/XDP, reverse-proxy templates, and installer:

- **HTTP Smuggling, Hop-by-Hop Abuse & Forwarded-Header Hardening (`haldir-http`, `haldir-core`, `deploy/proxies/`, `scripts/install.sh`)**:
  - Blocked `GET`/`HEAD` request smuggling and keep-alive desync by rejecting non-zero `Content-Length`, `Transfer-Encoding`, or non-empty bodies on bodyless methods (`400` + `Connection: close`) and dynamically stripping `Connection`-nominated headers + `Proxy-Connection` before setting authoritative `X-Forwarded-For`/`X-Real-IP`.
  - Closed **Hop-by-Hop Header Abuse** (`Connection: X-Forwarded-For`, etc.): rejected requests nominating security-critical headers in `Connection` (`400`), added `X-Haldir-Client-IP` priority support, failed closed (`400`) when a trusted proxy omits/sends an empty or unparseable client IP on proxied `/_haldir/check*` requests, walked multi-header `X-Forwarded-For` right-to-left without non-UTF-8 `X-Real-IP` fallback, gave Envoy `suffix_uri` precedence over `X-Forwarded-Uri`, and hardened all 6 proxy templates (`Caddyfile`, `envoy.yaml`, `traefik.yml`, `nginx.conf`, `k8s-ingress.yaml`, `haproxy.cfg`) + embedded `scripts/install.sh` copies (`use_remote_address: true`, `trustForwardHeader: false`, stripping `Connection`/`X-JA4`/`X-Haldir-*`).
  - Closed Keep-Alive persistence bypass (`is_ignored_fingerprint_header` ignores `connection`/`keep-alive`/`proxy-connection`/`te`/`trailer`/`upgrade`/`x-haldir-client-ip`; `Connection: close` on `BanVerdict::Drop`) and pre-scanned raw paths for literal/encoded `%00` strictly before `MAX_PATH_BYTES`/`InvalidPercentEncoding` plus raw-segment canary fallback.
  - Closed inline untrusted forwarding header passthrough (`Forwarded`/`X-Forwarded-Host`/`X-Forwarded-Proto`), upstream base-path prefix escapes (`..`, `%5c`), and 24-slot header blinding via streaming `detect_exploit_with_source_iter`.
- **Connection Exhaustion, Slow-POST & Control-Plane Admin Defense (`haldir-http`, `haldir-core`)**:
  - Added RAII per-IP connection cap (`http.max_connections_per_ip`, default `64`, enforced at `accept()` and behind `PROXY protocol v2`, bypassed for `trusted_proxies`/`allowlist_cidrs`), early `BanVerdict::Drop` TCP close before TLS/HTTP, `50ms` `accept()` error backoff, and `5s` streaming body timeouts (`read_bounded_body`) on `/_internal/verify`, `/mcp`, `/messages`, `/_haldir/ingest/*`, and `/_haldir/admin/unban`.
  - Added control-plane `admin_security_guard` blocking DNS rebinding (`421` on non-`localhost`/non-IP `Host` or missing HTTP/1.1 `Host`), cross-origin CSRF (`403` on `Origin` / cross-site `Sec-Fetch-Site`, `415` on non-JSON unban), and static-MAC replay (timestamp-bound `v2` HMAC on `X-Haldir-Timestamp` and required on non-loopback admin reads).
  - Enforced `BanVerdict::Drop` across all 5 MCP routes + `GET /_internal/verify`, bounded MCP SSE streams with `tarpit_permits`/`tarpit_idle_timeout_secs`, and checked all `Authorization`/`X-Api-Key`/`Cookie` headers against `BanTable::revoked_credentials`.
- **SSH Honeypot, VFS OOM, Kernel XDP, Storage & Sanitizer Hardening (`haldir-core`, `haldir-ssh`, `haldir-ebpf`, `haldir-enforce`, `haldir-storage`, `haldir-tetragon`, `haldir-llm`)**:
  - Eliminated single-command SSH VFS pipeline/chain OOM DoS (`MAX_SHELL_OUTPUT_BYTES = 64 KiB`, `MAX_CHAIN_SEGMENTS = 16`), switched `russh` to inline `start_stream` (zero detached task/FD leaks on timeout/shutdown), capped channels (`4`/session) and lines/packet (`16`), and added realistic `auth_policy` defeating HoneypotBuster garbage probes (`MaxAuthTries = 6`).
  - Upgraded `haldir-ebpf` `BLOCKLIST_V4`/`BLOCKLIST_V6` to `LruHashMap` (`BPF_MAP_TYPE_LRU_HASH`), added 2-tag `0x8100`/`0x88A8` QinQ VLAN parsing, and reconciled pinned `ALLOWLIST_V4`/`ALLOWLIST_V6` on startup & `SIGHUP` (removing stale CIDRs) + `Enforcer::replace_allowlist` across firewall/XDP/Cloudflare/CrowdSec.
  - Hardened `PassiveOnlySanitizer` against WHATWG tab/CR/LF scheme smuggling, `///`/`/\`/`\\` protocol-relative variants, decimal/octal/hex IPv4, semicolon-less/zero-padded HTML5 numeric entities, `\xXX`, quoted command splitting, attached flags, `socat`/`pwsh`/`python3.x`/`zsh`, and quadratic scanning.
  - Enforced symlink-safe `0600` permissions on SQLite DB/WAL/SHM and `audit.jsonl*`, added expired unreferenced `actors` pruning, per-row poison-pill dead-lettering in `enforcement_outbox`, zero-TTL guards on Cloudflare/CrowdSec sinks, 16 KiB CrowdSec login body cap, `haldir-llm` sensitive/scrubbed API keys, and Tetragon lexical path normalization.

### Added & Fixed

- **Enterprise 10/10 SIEM Flat NDJSON Logging & Built-in `0600` Audit Rotation (`haldir-cli`, `haldir-http`, `haldir-enforce`, `haldir-core`)**:
  - Flattened JSON log output (`flatten_event(true)`, zero nested `fields` / duplicate keys), replaced all Rust `Debug` fields (`actor`, `action`, `mode`, `Some(...)`) with queryable SIEM fields (`event_kind`, `client_ip`, `session_fp`, `actor_class`, `containment`, `action_kind`, `decision`, `reason`), suppressed ASCII banner in `json`/non-TTY mode, and added symlink-safe built-in size rotation (`observability.audit_max_bytes` default 50 MiB, `audit_max_backups` default 5).
  - Decoded HTML numeric & named entities (`&#8230;`, `&#x2013;`, etc.) cleanly in Auto-Camouflage `<title>` extraction.
- **Concurrency & Zero-Deadlock Hardening**:
  - Added `BanTable` per-IP unban tombstones (preventing stale detached persist/outbox resurrection) + independent `revoked_credentials` cap, bundled atomic `ArcSwap<HttpConfigSnapshot>` + serialized `HttpReloadHandle::apply`, RAII `McpSessionCleanup` (`WeakSender`) on SSE disconnect, futex-serialized `PROM_HANDLE` init, non-blocking `SqliteStore::close_async` & `ops_cmd` async SQLite, `spawn_blocking` BPF reload, per-session SSH VFS locks, Tetragon `CorePipelineSink` serialization + rename-rotation EOF drain, double-checked CrowdSec JWT refresh, and clean shutdown task abort before final outbox drain.
- **Documentation (`docs-site/`, `README.md`)**: Updated all 10 developer docs pages, `llms.txt`, and `README.md` with `v0.2.0`–`v0.2.4` features, verified Proxmox KVM profiling metrics, and SIEM logging reference.

## [0.2.3] - 2026-12-20

### Added

- **SourceMap, JS Bundle & JSON-LD Canaries (`haldir-http`)**:
  - Added non-destructive synthetic SourceMap v3 decoys (`/_next/static/chunks/app.js.map`, `/static/js/main.chunk.js.map`, `/assets/app.js.map`) served on standalone/`:8080` and inline upstream `404` fallback (strictly preserving real upstream `200 OK` files and never injecting `//# sourceMappingURL=` into real JS bundles). Each SourceMap embeds live registered `AKIA` + stateless `BearerToken` + stateless route canaries.
  - Embedded a precomputed, strictly non-URL JSON-LD `<script type="application/ld+json">` (`PropertyValue` `x-api-key` canary under `urn:schema:org:`, zero clickable links for `0.00%` Googlebot FP) inside `ArcSwap<CachedWebBait>` (zero per-request allocations).
- **Computer-Use / OpenAPI / GraphQL Introspection & Stateful Multi-Step MCP Traps (`haldir-core`, `haldir-http`)**:
  - Added synthetic `/openapi.json`, `/swagger.json`, and `/graphql` (`GET` and `POST` `__schema` introspection) decoys on standalone/`:8080` and inline `404` fallback seeded with live stateless route and `ApiKey`/`BearerToken` canaries.
  - Added pure Sans-IO stateful multi-step MCP honeypot engine (`haldir_core::mcp_trap`) wired into `/mcp` and `/sse`: advertises `tools`, `resources`, and `prompts` capabilities; adds 3 chained operational tools (`query_internal_db`, `describe_cloud_iam`, `read_secret_vault`) alongside existing `MCP_BAIT_TOOLS`, 3 decoy resources (`config://prod/database.env`, `k8s://default/secrets/edge-tls`, `audit://internal/tokens.json`), and 2 decoy prompts (`incident_triage_audit`, `secret_rotation_checklist`) issuing live registered `AKIA`/`BearerToken`/`ApiKey` canaries with bounded `max_sessions` eviction, validated `1..=128`-byte session IDs, and static JSON-RPC errors.
- **Auto-Camouflage Maze (`haldir-core`, `haldir-http`)**:
  - Added opt-in `[http] auto_camouflage = true` and optional `camouflage_probe_url` (`HttpConfig`), plus pure Sans-IO `CamouflageProfile` extraction/rendering (`tarpit/camouflage.rs`, `CognitiveTarpit::with_camouflage`) and bounded non-blocking startup/`SIGHUP` async upstream probing (`camouflage_probe.rs`: `3s` timeout, `128 KiB` streaming cap, `Policy::none()` no-redirect SSRF guard, HTML-only root validation, strictly same-origin stylesheets, race-safe `ArcSwap::compare_and_swap`, fail-open to configured `maze_template`).

## [0.2.2] - 2026-12-20

### Performance

Verified BEFORE vs AFTER inside an isolated Proxmox KVM Linux VM (AMD Ryzen 9 9950X `--cpu host --balloon 0`, ASLR disabled, core-pinned) across all 5 profiling pillars (`-71.7%` `callgrind` CPU instructions, `-87.8%` `heaptrack` heap allocations, `-55.1%` vPMU hardware cycles, `-20.6%` live HTTP daemon CPU cycles, `-11.4%` RSS, `-16.6%` stripped release binary size):

- **Zero-Alloc Hot Path & SIMD Teddy Prefilter (`haldir-core`)**:
  - Added `FAST_PREFILTER_AC` (`LeftmostFirst`, `prefilter(true)`, 51 patterns `<= 64` activating AVX2/NEON `Teddy` SIMD), stack `[u8; 512]` ASCII normalization (`normalize_bounded_ascii_buf`), and single-pass URI normalization — cutting clean `detect_exploit_with_source` latency by **73.1%** (`1,552.9 -> 417.8 ns/op`, `3.72x` faster) and eliminating **100%** of its `200,000` heap allocations.
  - Short-circuited empty static canary kinds (`static_kind_counts`), deduplicated cookie hashing and stateless token base64 decoding, and added zero-alloc iterator scanning (`scan_http_headers_and_uri_iter`) — cutting clean `CanaryEngine` scan latency by **80.7%** (`721.7 -> 139.3 ns/op`, `5.18x` faster).
  - Added zero-alloc `normalize_path_cow` (`8.5 ns/op` on trailing-slash paths, `6.09x` faster than allocating `normalize_path`), single-pass stack `[&str; 64]` `compute_http_fingerprint` (**-42.3%**, `641.9 -> 370.2 ns/op`), zero-alloc `validate_ja4_trusted`, and reduced `PassiveOnlySanitizer` intermediate allocations (**-12.8%**).
- **O(N) BanTable Batch Rehydration & Zero-Alloc XDP Planning (`haldir-enforce`, `haldir-cli`)**:
  - Added `BanTable::apply_batch` (single `ArcSwap` publish instead of `O(N²)` per-entry `Arc::make_mut` cloning) — cutting 2,000-entry startup rehydration by **92.6%** (`1,708.5 -> 126.1 µs`, `13.55x` faster).
  - Added lazy credential hashing (`BanTable::check_with_credential_fn`), zero-alloc workload lookups, and zero-alloc `plan_xdp_update`.
- **SQLite WAL Cached Statements & Pre-Filtered Active Reads (`haldir-storage`)**:
  - Switched hot queries to `prepare_cached`, zero-copy `ValueRef` readers, SQL+Rust expiry pre-filtering before JSON deserialization, and aggregated `op_count_rows` — cutting `count_rows + list_active_enforcements` latency by **59.6%** (`148.2 -> 59.8 µs`, `2.48x` faster) and heap allocations by **90.0%** (`42,000 -> 4,200`).
- **Cached Web Bait, Zero-Clone Inline Proxy & Streaming Tarpit (`haldir-http`, `haldir-tetragon`)**:
  - Cached deterministic web canary bait in `ArcSwap<CachedWebBait>` (refreshed atomically on `SIGHUP`), moved `HeaderMap` in-place into upstream `reqwest::Request` without cloning, used zero-copy `Bytes::slice` in tarpit chunk streaming, and eliminated allocations on ignored Cilium Tetragon gRPC/JSON events (`tetragon_proto_ignored_kprobe` **-61.3%**, `18.5 -> 7.1 ns/op`).
- **Release Binary Shrink (`Cargo.toml`, workspace manifests)**:
  - Enabled `lto = "fat"` + `panic = "abort"` in `[profile.release]` and pruned unused crate features (`axum` default features, `reqwest/json`, `haldir-http` `rand_chacha` & `tls12`) — shrinking stripped release binary size by **16.6%** (`20.43 -> 17.03 MiB`) and live HTTP RSS by **11.4%** (`17.05 -> 15.11 MiB`).

### Added

- **Proxmox KVM Function-Level Profiling Sandbox & Skill (`scripts/profile-proxmox.sh`, `crates/haldir-sim/examples/profile_harness.rs`, `crates/haldir-tetragon/examples/profile_tetragon.rs`, `.agents/skills/haldir-proxmox-profiling/SKILL.md`, `AGENTS.md`, `CLAUDE.md`)**: Automated ephemeral KVM profiling harness (`--cpu host --balloon 0`, vPMU `perf`, `valgrind --tool=callgrind`, `heaptrack`, live HTTP load + PID `perf`, `--compare` diffing, automatic `--purge` cleanup) plus `[profile.profiling]` in `Cargo.toml`.

## [0.2.1] - 2026-12-20

### Added

- **Enterprise Mouse + Keyboard SOC TUI (`haldir top`)**:
  - Added full terminal mouse support (`EnableMouseCapture` with guaranteed `DisableMouseCapture` RAII cleanup): click tabs, single-click rows, double-click or right-click any row to open the Forensic Kill-Chain Inspector, mouse-wheel scroll smoothly, click modal buttons or click outside modals to dismiss, and click footer action shortcuts directly.
  - Added live operational SOC actions directly inside `haldir top`: press `u` (or click `[u: Unban]` in the Inspector) to unban the selected IP/session live via `POST /_haldir/admin/unban` + SQLite WAL with a `[y/N]` confirmation modal, and press `x` (in Traps tab) to requeue dead-letter outbox rows live.
  - Synchronized Tab 2 (`Active Bans`) with live in-memory `GET /_haldir/admin/bans` (`[LIVE RAM]` badge) with automatic SQLite WAL fallback.
  - Added `v0.2.0` telemetry panels to Tab 3 (`Traps & Canaries`) and `haldir top --once`: live Cilium Tetragon kernel event/trip/reconnect counters, per-signature SIMD exploit trap breakdown (`haldir_exploit_traps_total{kind}`), Enforcer delivery OK/Err + XDP/Cloudflare/CrowdSec/Alert breakdown, real production `HTML Comment` trap counts, and per-actor Forensic Kill-Chain summaries inside the Incident Inspector modal.

### Fixed

- **Newest-First Event Stream Ordering (`haldir top` & `haldir top --once`)**: Reversed the 60-event audit window in `read_store_view` so the latest attack always appears at the top of `LIVE EVENT STREAM` and `RECENT EVENTS`.

## [0.2.0] - 2026-12-20

### Added

- **SIMD Multi-Pattern Exploit Scanner & 1-Click XDP Loader (`haldir-core`, `haldir-enforce`, `.github/workflows/release.yml`)**:
  - Replaced linear exploit-trap scans with single-pass `aho-corasick` SIMD (`Teddy`/AVX2/NEON) multi-pattern automata (`exploit_traps/simd.rs`) in 100% safe Sans-IO Rust (`#![forbid(unsafe_code)]`).
  - Added integrated Linux XDP ELF loader (`EbpfXdpEnforcer::open_or_load` with `enforce.ebpf_program_path` + `enforce.ebpf_interface`, preferring native `DRV_MODE` with `SKB_MODE` fallback and automatic BTF map pinning) and bundled `haldir-ebpf.o` in GitHub Releases + `SHA256SUMS` + Sigstore provenance.
- **Universal Multi-Stack Backend Coverage (`haldir-core`, `haldir-http`, `haldir-cli`, `deploy/proxies/`)**:
  - Expanded zero-FP exploit traps to **10 classes** with 3-pass percent decoding (`8192`-byte scan window), adding Path Traversal/LFI, SSTI, XXE, MySQL `SLEEP`/`wp_users`, Spring Boot Actuator (`/actuator/env`, `heapdump`, `jolokia`), Laravel (`/_ignition/execute-solution`, `laravel.log`, `phpunit`), ASP.NET (`/elmah.axd`, `/web.config`), Rails (`/rails/info/properties`), and PHP webshell/secret probes.
  - Inline proxy mode now negotiates `Accept-Encoding: identity` on local HTML `GET` upstream requests when `inject_web_canaries = true` (enabling HTML bait injection behind gzip/brotli backends on every framework) and synthesizes `/sitemap.xml` on upstream `404`.
  - Forward-auth `/_haldir/check` emits `X-Api-Schema-Ref` when `inject_web_canaries = true` and all bundled proxy snippets (Nginx, Caddy, Traefik, Envoy, K8s Ingress) propagate it to client responses.
  - Added universal `haldir emit-bait --format <html|nginx|caddy|wordpress|laravel|express|nextjs|fastapi|django|go|spring|aspnet|rails>` (plus `haldir emit-wp-plugin` alias) generating passive, zero-dependency canary bait snippets signed with the live node keyring.
- **Day-2 Operator CLI, Live Admin API & Health Probes (`haldir-cli`, `haldir-http`, `haldir-storage`, `haldir-enforce`)**:
  - Added `GET /healthz`, `GET /readyz`, `GET /_haldir/admin/bans`, `POST /_haldir/admin/unban` (HMAC-SHA256 authenticated on control-plane `:9090`), and `GET /_haldir/admin/bait-snippet`.
  - Added `haldir canary list`, `haldir bans list`, `haldir unban <ip>`, `haldir bans dead-letters`, `haldir bans requeue-dead-letters`, `haldir check`, and `haldir test-alert`.
- **Cilium Tetragon Unix Socket gRPC & `process_lsm` (`haldir-tetragon`)**:
  - Added native `unix:///var/run/tetragon/tetragon.sock` gRPC transport, `process_lsm` proto/JSON ingestion (wire field `28`), forensic `(binary, pid, uid)` enrichment, and `haldir_tetragon_*` Prometheus metrics.
- **Alert Sink Secret Hygiene & SIEM Metrics (`haldir-enforce`, `haldir-cli`)**:
  - Added `enforce.alert_webhook_url_env`, `enforce.alert_auth_header_env` (Splunk HEC / Datadog / Elastic), `OutboxWorker` Prometheus delivery/dead-letter counters, and always-on structured `haldir::audit` SIEM logging.

### Fixed

- **NAT-Safe Fingerprint & `/%zz` / `/%00/` `forward_auth` Bypasses (`haldir-core`, `haldir-http`)**:
  - Ignored volatile per-request headers (`Referer`, `Authorization`, `Cookie`, `Origin`, `Sec-Fetch-*`, etc.) in `compute_http_fingerprint` and escalated `User-Agent`-borne exploit traps to `ActorKey::Ip`, eliminating UA-swap and header-drop containment bypasses.
  - Closed the `forward_auth` fail-open bypass on `/%00/` (`400 Bad Request`) and `/%zz` (scans headers & exploit traps before clean fail-open).
- **Tarpit Stealth Makeover (`haldir-core`, `haldir-http`)**:
  - Removed literal `"monitored honeypot"`, `"x-haldir-pagination"`, `"haldir_maze"`, and `"haldir-ref"` wire tells (now `"build-ref"` / `"x-cursor-pagination"` / `"cursor_meta"`), upgraded the WordPress maze DOM & REST JSON, and added deterministic chunk jitter + realistic headers.
- **Day-2 SQLite Audit Ordering, Duplicate Trips & Enforcer Fixes (`haldir-storage`, `haldir-http`, `haldir-cli`, `haldir-enforce`)**:
  - Fixed `op_list_audit_events` to select the newest `limit` rows (`ORDER BY id DESC LIMIT ?1` re-ordered chronologically), preventing `haldir top` and `haldir report` from freezing on oldest rows.
  - Fixed duplicate `canary_trips`/`audit_events` writes on `forward_auth` Hop 2 (`standalone.rs`), false `Tarpit Hops` counting on `deny_blocked` in `haldir report`, and CrowdSec NAT-safety + watcher JWT (`machine_id:password`) auth.

## [0.1.4] - 2026-12-20

### Added

- **Exploit Traps in `forward_auth` & Standalone Modes (`haldir-http`)**: Opt-in `http.exploit_traps = true` now evaluates high-confidence SSRF, Log4Shell JNDI, Shellshock, PHP wrapper, SQLi, and RCE probes on `/_haldir/check` (`:9091`) as well as `:8080`, serving passive-sanitized `AKIA` + `BearerToken` decoys on `:8080` with cross-IP SigV4/Bearer revocation and full allowlist + `shadow_mode` parity.

### Fixed

- **Vertical Maze Consistency on `GET /` for Tarpitted Actors (`haldir-http`)**: Already-tarpitted actors routed by reverse-proxy `forward_auth` to `GET /` on `:8080` now immediately enter the configured vertical Zero-LLM Maze (`maze_template = "wordpress"`, `openapi`, `graphql`, `admin`, `enterprise`) instead of the standalone `Internal Platform Portal` landing page, while hard-blocked actors receive `403 Forbidden`.
- **Nested WordPress Auto-Detection & Production Caddy Template (`scripts/install.sh`, `deploy/proxies/Caddyfile`, `docs-site/`)**: `--profile auto` now detects Debian/Ubuntu nested installs at `/var/www/html/*/wp-config.php`, and the Caddy `forward_auth` snippet uses `{client_ip}`, `X-Original-URI {uri}`, and `@haldir_check` static-asset skipping.

## [0.1.3] - 2026-12-20

### Changed

- **Universal Static Linux Installer Default (`scripts/install.sh`)**: Default Linux installs now select the statically linked `-musl` archive (`haldir-linux-x64-musl` / `haldir-linux-arm64-musl`) with zero glibc version dependency across Debian 11/12/13, Ubuntu 20.04–24.04, Rocky/RHEL 8/9, Alpine, and ARM64 IoT. Added `--libc auto|musl|glibc` (`HALDIR_LIBC`) with automatic `--offline-dir` glibc fallback.
- **Custom Multi-Page Developer Documentation (`docs-site/`)**: Redesigned from scratch as a zero-dependency custom static site with an interactive wire-level hero Honeypot Simulator, in-browser monochrome `haldir top` TUI simulator, interactive flow diagram, 5-template maze previewer, 6-proxy switcher, 6 concise multi-page guides (`/docs/*`), global `⌘K` search, `/llms.txt`, and WCAG AA Dark + Light themes.

### Fixed

- **`noexec` `/tmp` & Smoke-Check Diagnostics (`scripts/install.sh`)**: Run pre-install `--version` smoke check on the staged temporary binary inside `$BIN_DIR` (working cleanly on hardened servers with `noexec` `/tmp`) and surface the real OS/loader stderr diagnostic on failure.
- **Graceful `haldir top` SQLite Fallback (`crates/haldir-cli/src/top/mod.rs`)**: Non-root users running `haldir top` without read/write permission on auto-discovered `/var/lib/haldir/haldir.db` gracefully fall back to live Prometheus polling instead of exiting with a database permission error.

## [0.1.2] - 2026-12-20

### Changed

- **Unified Monochrome Logo-Style Identity (`haldir top`, `scripts/install.sh`, `docs-site/`, `README.md`, `assets/haldir-demo.gif`)**: Aligned the interactive 4-tab `ratatui` SOC TUI, plain-text `--once` dashboard, POSIX installer, GitHub Pages developer docs, concise 69-line README, and demo GIF to Haldir's monochrome `#0d1117` double-box (`╔═══╗` / `┌───┐`) visual identity with semantic status colors reserved for operational states.

### Fixed

- **Real-OS `SIGHUP` E2E Test Stability (`haldir-cli`)**: Allocated child-daemon test ports outside Linux/macOS ephemeral ranges (`24100..31900`) with bounded early-exit retry to eliminate parallel `EADDRINUSE` races.
- **`Haldir-Bench` Loopback Latency Accuracy (`bench/haldir-bench`)**: Enabled `TCP_NODELAY` (`disable_nagle_algorithm = True`) on the loopback upstream and webhook harnesses to remove Python HTTP/1.1 Delayed-ACK artifacts during benign latency measurement.

## [0.1.1] - 2026-12-20

### Added

- **All-in-One Enterprise POSIX Installer (`scripts/install.sh`)**: Zero-friction quickstart (`sh install.sh && haldir top --demo`, root defaults to `/usr/local/bin`, SHA-256 verified automatically), `--profile auto` (WordPress/K8s auto-detection), `--proxy auto|all|none` & `--print-proxy <nginx|caddy|traefik|envoy|haproxy|k8s>` with embedded hardened snippets, `--offline-dir` air-gapped install, atomic `--rollback`, `--doctor` preflight & `0600` key audit, `--json` Ansible/Terraform output, and `RemoveIPC=true` systemd hardening.
- **`Haldir-Bench` Quality Evaluation Framework (`bench/haldir-bench/`)**: Zero-dependency Python 3 live benchmark computing the 6-pillar **Haldir Quality Index (`HQI 0–100`)**, **Matthews Correlation Coefficient (`MCC`)**, cost asymmetry, deception fidelity, bulkhead resilience, and 5 hard disqualifiers.
- **GitHub Pages Developer Documentation (`docs-site/` + `.github/workflows/pages.yml`)**: Static zero-slop dev docs with instant search (`⌘K`/`/`), 1-click copy, interactive proxy/profile/WAF tabs, and Dark/Light themes.

### Fixed

- **Exploit-Trap `AKIA` Cross-IP Revocation (`haldir-http`)**: Register all 6 deterministic exploit-trap AWS keypairs in `CanaryEngine` at startup and `SIGHUP` reload so replaying harvested `AKIA` keys via AWS SigV4 from any fresh IP immediately triggers `403` and `RevokeCredential`.
- **Hybrid Reverse-Proxy Session Fingerprint Consistency (`haldir-core`)**: Ignore standard reverse-proxy forwarding headers (`X-Original-URI`, `X-Forwarded-Uri`, `X-Forwarded-Method`, `X-Forwarded-Host`, `X-Real-IP`, `Forwarded`, etc.) inside `compute_http_fingerprint` so `nat_safe_inline_blocking` stays consistent across `/_haldir/check` and inline `@haldir_denied`.
- **Inline VLM Trap & SSH Persona Fidelity (`haldir-http`, `haldir-ssh`)**: Mounted `/_internal/verify` in `inline` mode and aligned SSH decoy shell username/prompt/`whoami`/`id` with the authenticated username (`root` -> `uid=0(root)`).

## [0.1.0] - 2026-12-20

### Added

- **Zero-LLM Cognitive Tarpit, Vertical Mazes & Anti-Filter Discovery Bait**: Deterministic `blake3` + `ChaCha8Rng` deception graph with 5 realistic vertical templates (`enterprise`, `wordpress`, `openapi`, `graphql`, `admin` via `http.maze_template`) plus natural discovery bait (`<!-- haldir-ref:... -->`, off-screen `aria-hidden` `rel="nofollow"` anchor, `x-api-schema-ref` header, `/robots.txt` `Disallow:`, `/.well-known/agent.json`, `/llms.txt`, `/sitemap.xml`) that keep humans and Googlebot at `0.00%` FP while trapping autonomous AI agents at `0` LLM cost.
- **Zero-Downtime `SIGHUP` Hot-Reload**: Lock-free `ArcSwap` config reload (`systemctl reload haldir` / `kill -HUP`) updating `allowlist_cidrs`, runtime toggles, SQLite canaries, rotated secrets, and maze templates without dropping open connections (fail-closed on invalid TOML with `haldir_config_reloads_total` / `haldir_config_reload_failed_total`).
- **Dual-Mode HTTP, Inline Proxy & Native PQ-TLS 1.3**: Supports `standalone`, `inline`, and `forward_auth` deployment modes (`haldir-http`), optional native TLS 1.3 (`X25519MLKEM768` via `tokio-rustls` + `aws-lc-rs`), NAT-safe `ActorKey::Session` containment (`nat_safe_inline_blocking = true`), and fail-open bounded inline permits.
- **Separated Data-Plane & Control-Plane Listeners**: Dedicated data-plane forward-auth listener (`http.check_listen_addr`, default `127.0.0.1:9091` for `/_haldir/check`) isolated from the control-plane admin listener (`http.admin_listen_addr`, default `127.0.0.1:9090` for `/metrics`, `/_haldir/ingest/canary-trip`, and `/_haldir/ingest/waf-alert`), with ready-to-use templates in `deploy/proxies/` for Caddy, Nginx, Traefik, Envoy, HAProxy, and Kubernetes Ingress.
- **Multi-Surface AI & Protocol Deception**:
  - **MCP Bait Tools**: Unadvertised honeypot tools on `/mcp` and `/sse` (`haldir_mcp_bait_trips_total`).
  - **VLM Optical-Illusion SVG Traps**: Visual prompt-injection decoys on `/_internal/verify` (`haldir_vlm_trap_trips_total`).
  - **Post-Quantum SSH Honeypot**: `russh` server (`haldir-ssh`) negotiating `mlkem768x25519-sha256`, stateful decoy VFS shell with bounded Tier-0 Unix pipelines (`head`/`tail`/`grep`/`wc`/`cat`), pre-auth connection caps, and slow tarpit streaming.
- **Deceptive WAF Bridge & High-Confidence Exploit Traps**:
  - HMAC-SHA256 authenticated `POST /_haldir/ingest/waf-alert` endpoint on the admin listener (`haldir_waf_bridge_alerts_total`) routing confirmed WAF alerts into tarpit or drop enforcement, with ready-to-use Coraza/ModSecurity (`deploy/proxies/coraza-waf-bridge.conf`) and Cloudflare Worker (`deploy/proxies/cloudflare-waf-bridge.js`) templates.
  - Opt-in `http.exploit_traps` (`haldir_exploit_traps_total`) detecting high-confidence SSRF/JNDI/Shellshock/SQLi probes and serving passive-sanitized decoys seeded with live `AKIA` and `BearerToken` canaries.
- **Kernel XDP, Tetragon & OS Firewall Enforcement**:
  - Linux `aya-ebpf` BTF `LpmTrie` XDP program (`haldir-ebpf` / `haldir-ebpf-common`) with strict kernel-level allowlist precedence over blocklist drops.
  - Cilium Tetragon (`haldir-tetragon`) JSON log and gRPC ingestion for container/host canary paths (`deploy/tetragon/`).
  - `nftables` and `pf` firewall backends with dry-run support and lock-free `ArcSwap` `BanTable` hot-path lookups.
- **Outbound Enforcement Sinks & Durable Outbox**: SQLite WAL transactional outbox (`haldir-storage`) driving `CloudflareListEnforcer`, `CrowdSecLapiEnforcer`, `AlertSinkEnforcer` (Slack, Discord, OCSF v1.1 Detection Finding), and `ML-DSA-65` + HMAC-SHA256 signed SIEM webhooks.
- **Interactive Enterprise SOC CLI & Telemetry (`haldir`)**:
  - `haldir top` interactive 4-tab `ratatui` dashboard (`Overview`, `Active Bans`, `Traps & Canaries`, `Live Maze` in both demo and live production) with delta `req/s` sparklines, `/` search, `f` quick filter, `Enter` incident inspector modal, `e` JSON snapshot export, and WAF Bridge per-source breakdown.
  - `haldir report` reconstructing per-attacker chronological kill-chain timelines and SOC/CISO ROI reports (`--format markdown|json`, `--actor`, `--since-hours`, `--output`) directly from SQLite WAL.
  - `haldir init --profile` (`default`, `wordpress`, `api`, `mcp`, `k8s`) generating mode-0600 keys, starter config (with matching `maze_template`), and seeded canaries.
  - `haldir validate-config`, `haldir canary`, `haldir sim`, and `haldir eval`.
- **Hardened Packaging & Deployment**: Distroless non-root `Dockerfile` (`USER 65532:65532`), hardened `docker-compose.yml` (`read_only: true`, `cap_drop: [ALL]`), and POSIX `scripts/install.sh` supporting `--from-source`, `--systemd` (`1.1 OK` exposure score), `SHA256SUMS`, and `--verify-attestation` Sigstore provenance.

### Security & Verification

- **Strictly Passive Boundary**: `PassiveOnlySanitizer::sanitize` is the sole constructor for `SafeDeceptionPayload`, enforcing passive-only responses with zero outbound exfiltration URLs or hack-back commands across raw and escaped views.
- **Formal & Simulation Assurance**: Verified with TLA+ safety/router models (`HaldirSafety.tla`, `HaldirRouter.tla`), Rust-to-TLA+ code trace refinement (`HaldirSafetyTrace.tla`), 11 Kani CBMC proofs (`haldir-core` and `haldir-ebpf-common`), 200-seed Zero-Mock deterministic simulation (`haldir sim`), and the Honeyval adversarial benchmark (`haldir eval`).
