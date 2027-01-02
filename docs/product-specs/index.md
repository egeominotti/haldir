# Product Specifications Index — Haldir

Concise subsystem product specifications and acceptance criteria. Detailed security contracts live in [docs/SECURITY.md](../SECURITY.md); operational journeys live in [docs/RELIABILITY.md](../RELIABILITY.md); verified completion state lives in [feature_list.json](../../feature_list.json).

## 1. Deception Engine & Zero-LLM Cognitive Tarpit

- **Goal**: Trap autonomous AI agents, scanners, and exploiters at zero LLM inference cost without blocking legitimate humans and search crawlers (e.g., Googlebot).
- **Core Capabilities**:
  - Pure Sans-IO deterministic state machine (`haldir-core::classifier`) with strict allowlist precedence (`allowlist_cidrs`) and `shadow_mode` parity.
  - Zero-LLM deterministic graph (`blake3` + `ChaCha8Rng`) with 5 vertical maze templates (`enterprise`, `wordpress`, `openapi`, `graphql`, `admin`) plus opt-in `auto_camouflage` mirroring upstream branding without SSRF or redirect following.
  - Multi-surface AI & API decoys: SourceMap v3 (`app.js.map`), schema.org JSON-LD without links, OpenAPI/Swagger/GraphQL introspection, stateful multi-step MCP honeypot (`/mcp`, `/sse`), and VLM SVG traps (a page at an address of its own on each node). All of them speak for one invented company per node (`haldir_core::Company`) and hold keys that only one visitor is given (`ReaderKeys`).
  - Optional Tier-1/Tier-2 OpenAI-compatible LLM escalation (`haldir-llm`) behind strict concurrency/token bulkheads and `PassiveOnlySanitizer`.
- **Acceptance Criteria**:
  - `SafeDeceptionPayload` constructed exclusively via `PassiveOnlySanitizer::sanitize`.
  - `haldir sim --seeds 200 --ticks 1000` and `haldir eval` pass with zero invariant violations.
  - All TLA+ (`HaldirSafety`, `HaldirRouter`, `HaldirOutbox`, `HaldirRelease`, `HaldirOffense`, `HaldirSafetyTrace`) and Kani proofs pass.

## 2. Zero-Fingerprint Stealth Surface

- **Goal**: Eliminate static deployment signatures that allow red teams or scanners to identify Haldir before interacting with traps.
- **Core Capabilities**:
  - Standard RFC 8288 `Link: <<stealth_path>>; rel="…"` with one of four relations per node (appended without clobbering upstream `Link` headers) and `X-Request-Id` (a new number for each request, inserted only when absent); zero custom `X-Haldir-*` or `X-Api-Schema-Ref` tells on public responses.
  - Per-node deterministic stealth path prefix made of one of the `STEALTH_BAIT_FOLDERS` and a hash (or explicit `http.bait_path_prefix`), combined with 60-second time-bucketed + path-scoped polymorphic BLAKE3 + stateless HMAC-SHA256 tokens (`crates/haldir-core/src/canary/stealth.rs`).
  - Node-varied neutral HTML build comments, hidden `aria-hidden="true"` `rel="nofollow"` anchors, and neutral JSON-LD metadata; opt-in injection of a small object into JSON bodies, with names of its own on each node (`http.inject_json_canaries`, bounded 256 KiB / 5s fail-open buffer).
  - Strict 2-credential constant-time SSH authentication (`derive_ssh_default_credentials` or `ssh.accepted_credentials`) rejecting unknown public keys by default (`allow_any_publickey = false`) and emitting zero Haldir wire fingerprints.
- **Acceptance Criteria**:
  - Zero `haldir` / `_internal/audit` / fixed template fingerprints in public HTTP responses or SSH banners/auth behavior.
  - Tokens emitted in distinct 60s buckets or routes differ while all historical tokens still trip `CanaryEngine`.
  - Verified by `crates/haldir-http/tests/zero_fingerprint_real.rs` and `haldir-ssh` auth policy tests.

## 3. Opt-In Zero-Rule Syntactic & Behavioral WAF (`[waf]`)

- **Goal**: Detect SQLi, XSS, shell injection, HTTP protocol anomalies, and L7 burst abuse without maintaining brittle regex rulesets, while routing attackers straight into Haldir's passive deception maze or block actions.
- **Core Capabilities**:
  - Strictly opt-in (`waf.enabled = false` by default); configurable `waf.mode = "detect" | "tarpit" | "block"`.
  - Grammatical lexers in pure Sans-IO `haldir-core::waf` (`sqli_lexer`/`sqli_grammar`, `xss_shell_lexer`, `shell_lexer`, `xxe_ssti_nosqli`, `multipart`) with 3-pass bounded percent-decoding across query params, headers (`User-Agent`, `Referer`, `Cookie`), and bounded `POST`/`PUT`/`PATCH` bodies (`waf.inspect_post_body_bytes`, default 8 KiB, hard cap 64 KiB; form-urlencoded, JSON key+string walker, XML/XXE, `multipart/form-data` text fields & filenames while skipping binary upload parts).
  - Canonicalized `waf.exclude_paths` defeating `..` traversal bypasses (`is_path_excluded`), protocol anomaly detector, bounded per-client `AdaptiveRateGuard` (`waf.rate_limit_rpm`, default 120 RPM, clean static assets exempt, IPv6 by `enforce.ipv6_prefix_ban_len`), and bounded `ScriptProbeGuard` + inline `404` `NotFoundProbeFlood` (`waf.script_probe_threshold`, default `6`, zero-FP core/admin exemptions, IPv6 `/64` prefix keying).
  - Bounded `LoginAttemptGuard` (`waf.login_attempt_limit`, default `150` sign-in `POST`s per client in a rolling 24 hours, operator-defined path lists, `xmlrpc` observe-only by default); does not catch attacks spread over many addresses.
  - Panic-free libFuzzer harness in `fuzz/fuzz_targets/fuzz_waf.rs`.
- **Acceptance Criteria**:
  - Zero runtime impact when `waf.enabled = false`.
  - Zero panics across fuzzing and full coverage in `crates/haldir-core/tests/zero_rule_waf.rs` and `crates/haldir-http/tests/zero_rule_waf_real.rs`.

## 4. Parallel Deception Layer & Multi-Layer Kill-Chain Correlation

- **Goal**: Extend deception beyond the web perimeter into host filesystems, SSH post-exploitation, internal APIs, and internal TCP services, correlating attacker campaigns across layers and IPs.
- **Core Capabilities**:
  - **Fake Ubuntu 24.04 OS VFS & Lateral Movement (`haldir-core::vfs`, `haldir-ssh`)**: Realistic `/etc/hosts`, `/etc/os-release`, `/etc/passwd`, `/var/log/auth.log`, `~/.ssh/config` with a decoy key, and `.env`, `config/database.yml` and `README.md` of the app, all of them different on every node and with keys of their own for every visitor, bounded pipelines (`head`/`tail`/`grep`/`wc`/`cat`, 64 KiB cap; 4 stages in the core VFS, 16 in the SSH shell), and passive lateral-movement auditing (`haldir_ssh_lateral_movement_total`).
  - **Host File Canaries & Tetragon eBPF Pack (`haldir canary plant`, `deploy/tetragon/haldir-kernel-deception.yaml`)**: Symlink-safe `0600` decoy planting (`.env.production.bak`, `database.yml`, `id_ed25519_prod.pub`), SQLite registration, and generated Cilium Tetragon `TracingPolicy` (`security_file_open` + `security_bprm_check`).
  - **Fake Internal APIs (`crates/haldir-http/src/internal_api_bait.rs`)**: Passive-sanitized `/admin/api/users` and `/internal/config` JSON decoys seeded with live registered/stateless canaries and async SQLite audit persistence.
  - **Network Decoy Services (`[decoy_services]`, `crates/haldir-decoy`)**: Opt-in Redis RESP, MySQL v10, PostgreSQL wire v3, and Elasticsearch HTTP TCP decoy listeners wired to `DecoyServicesConfig`, `DecoyReloadHandle`, 4 `cargo-fuzz` targets, and `KillChainLayer::DecoyService`.
  - **Multi-Layer Kill-Chain Correlator (`crates/haldir-core/src/correlator.rs`)**: Disjoint-set correlation across 7 layers (`HttpCanary`, `ZeroRuleWaf`, `InternalApiDecoy`, `SshHoneypot`, `DecoyService`, `EdgeSentinel`, `KernelTetragon`) linking events by canonical IP or shared stolen `canary_id` into deterministic `CoordinatedCampaign` records.
- **Acceptance Criteria**:
  - Cross-layer and cross-IP campaigns render accurately in `haldir report` (`--format markdown|json`).
  - All planted host files enforce symlink rejection and `0600` permissions.

## 5. Operations, Containment & SIEM Observability

- **Goal**: Operate cleanly at production perimeters with zero downtime, strict listener separation, durable enforcement delivery, and drop-in SIEM compatibility.
- **Core Capabilities**:
  - Separated listeners: data-plane `check_listen_addr` (`:9091` `/_haldir/check*`) and optional local Unix domain socket `http.check_unix_socket` (`/run/haldir/check.sock`, mode `0660`) isolated from control-plane `admin_listen_addr` (`:9090` `/healthz`, `/readyz`, `/metrics`, `/_haldir/ingest/*`, `/_haldir/admin/*`) and optional peer-federation `peer_listen_addr` (`/_haldir/ingest/peer-sync` + `/healthz` only).
  - Durable SQLite WAL transactional outbox driving `BanTable` (IP + NAT `Session -> IP` + IPv6 `/64` `DropCidr`/`TarpitCidr` prefix bans), loop-free **Peer-to-Peer Threat Federation** (`PeerSyncEnforcer` with strict `v2` HMAC & receiver `allowlist_cidrs` precedence), multi-NIC Linux XDP (`aya-ebpf` + `PerCpuArray<XdpStats, 1>` telemetry), `nftables`/`pf`, Cloudflare Lists, CrowdSec LAPI, Slack/Discord/OCSF v1.1 alerts, and `ML-DSA-65` + HMAC-SHA256 webhooks.
  - Full HTTP/1.0, HTTP/1.1, HTTP/2 (`h2`/`h2c`), HTTP/3 (`h3`/QUIC over `aws-lc-rs`), and WebSocket (`101`) inline proxying with zero-downtime `SIGHUP` TLS certificate and policy hot-reload across HTTP, SSH, Tetragon, and Decoy listeners.
  - Flat SIEM NDJSON logging (`flatten_event(true)`, zero duplicate `"target"` key, zero Debug enum dumps) with symlink-safe `0600` size rotation (`RotatingAuditWriter`).
  - Day-2 CLI: `haldir top` (mouse + keyboard `ratatui` TUI with one row for each attacker + `--once` + `--demo`), `haldir report`, `haldir bans`, `haldir unban`, `haldir check`, `haldir test-alert`, `haldir emit-bait`, and zero-downtime `SIGHUP` hot-reload.
- **Acceptance Criteria**:
  - Verified by `crates/haldir-cli/tests/{e2e_full_stack,day2_ops,report_forensics,siem_logging,concurrency_stress,top_and_profiles}.rs` and `./scripts/test-install.sh`.

## 6. Edge WASM, Browser Micro-Sensor, Multi-Host ACME Proxy, `haldir watch`, EDL & Behavioral KV (`v0.3.26`–`v0.3.30`)

- **Goal**: Extend Haldir to serverless edge runtimes, browser-layer automation detection, standalone multi-host TLS hosting, zero-proxy-edit log watching, perimeter firewall feeds, and closed-loop ML dataset collection without modifying existing deployments.
- **Core Capabilities**:
  - **Haldir Edge (`@haldir/edge`, `crates/haldir-edge-core`, `crates/haldir-wasm`, `packages/haldir-edge`)**: Compiles pure-Safe `haldir-core` to WebAssembly (`~809 KiB` release `.wasm`, zero runtime deps, Bun build/test) for Cloudflare Workers, Vercel Edge, Next.js Middleware, Bun, Deno, and Node.js with fail-closed `X-Forwarded-For` rejection, streaming Response DLP, `behavior.kv` v1, and pluggable `BanStore` (`MemoryBanStore`, `EdlSyncBanStore`, `CloudflareKvBanStore`, `CloudflareDoBanStore`).
  - **Haldir Beacon (`@haldir/beacon`, `crates/haldir-core/src/{beacon,beacon_js}.rs`, `packages/haldir-beacon`)**: Passive `3.48 KB` (`1.56 KB` gzip) zero-cookie, zero-PII browser sensor (`[http.beacon]`, `GET /_haldir/b/{b.js,n}`, `POST /_haldir/b/t`, `FLAG_BEACON_*` bits `8..=15`) with safe default `action = "tarpit_on_canary"` and `haldir emit-bait --format beacon`.
  - **Multi-Host SNI Reverse Proxy & Pure-Safe ACME v2 TLS (`crates/haldir-core/src/policy/proxy.rs`, `crates/haldir-http/src/{proxy_pool,tls_sni,acme_csr,acme_store,acme,compress,proxy_runtime}.rs`)**: `[[http.proxy.routes]]` (`exact > *.domain > *`), health-checked round-robin pools + passive failover, opt-in gzip, `SIGHUP` route hot-reload, and RFC 8555 HTTP-01 + PKCS#10 DER CSR on `aws-lc-rs` with atomic `0600` PEMs and Landlock `ABI::V5` RW `acme.storage_dir`.
  - **Zero-Proxy-Edit `haldir watch` (`crates/haldir-core/src/watch_log.rs`, `crates/haldir-cli/src/{watch_tail,watch_detect,watch_cmd}.rs`)**: Rotation-safe Caddy JSON & Nginx/Apache Combined tailer enforcing durable SQLite WAL bans while honoring `allowlist_cidrs`, `shadow_mode`, and `/xmlrpc.php` (`ObserveOnly`).
  - **Universal EDL Feed & Action|Reaction Behavioral KV (`crates/haldir-core/src/edl.rs`, `crates/haldir-sentinel-proto/src/behavior_kv*.rs`, `crates/haldir-sentinel-train/src/kv_*.rs`)**: Authenticated `GET`/`HEAD /_haldir/admin/blocklist.txt` (23rd Kani proof), 16-shard lock-free `BanTable` & WAF guards, non-blocking compressed `.kv.gz` logger, `haldir bans hard-benign`, `haldir-sentinel-train extract-kv`, and `scripts/pull-behavior-kv.sh`.
- **Acceptance Criteria**:
  - Verified by `beacon_core_real`, `haldir-edge-core`, `beacon_http_real`, `reverse_proxy_multi_host_acme_real`, `wp_users_decoy_fidelity_real`, `scale_and_edl_real`, `watch_cmd_real`, 14/14 Bun Zero-Mock tests, 19 fuzz targets, and live Linux `6.12.118` Proxmox KVM E2E.
