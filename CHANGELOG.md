# Changelog

All notable changes to Haldir will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
