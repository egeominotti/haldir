# Security Architecture & Boundary Contract — Haldir

Authoritative security model for Haldir. Every claim below maps directly to verified implementation files and automated gates.

## 1. Threat Model & Strictly Passive Legal Boundary

Haldir operates on internet-facing and internal perimeters against autonomous AI recon/exploitation agents, vulnerability scanners, credential harvesters, and post-exploitation lateral movement.

- **Strictly Passive Boundary**: Traps waste attacker time/compute and collect high-fidelity forensic telemetry. Haldir **never** hacks back, never emits outbound exfiltration URLs, and never instructs commands targeting attacker infrastructure.
- **Compile-Time Sanitizer Gate**: `SafeDeceptionPayload(String)` has a private inner field and may **only** be constructed inside [crates/haldir-core/src/tarpit/sanitizer.rs](../crates/haldir-core/src/tarpit/sanitizer.rs) via `PassiveOnlySanitizer::sanitize` (enforced mechanically by `./scripts/check-agent-invariants.sh` Invariant #4).
- **Sanitizer Defenses**: Defends across raw and decoded views against WHATWG tab/CR/LF scheme smuggling, `///` / `/\` / `\\` protocol-relative variants, decimal/octal/hex IPv4 literals, semicolon-less and zero-padded HTML5 numeric entities, `\xXX` escapes, quoted command splitting, attached flags, `socat`/`pwsh`/`python3.x`/`zsh` payloads, and quadratic scanning.

## 2. Zero-Fingerprint Stealth Surface

Designed to defeat automated honeypot fingerprinting (e.g., HoneypotBuster, Shodan signature checks, AI agent pre-flight checks):

- **HTTP Response Headers (`crates/haldir-http/src/stealth_bait.rs`)**:
  - Appends standard RFC 8288 `Link: <<stealth_path>>; rel="describedby"` without clobbering upstream `Link` headers (e.g., WordPress `rel="https://api.w.org/"`).
  - Inserts `X-Request-Id` carrying a polymorphic `SemanticNonce` only when absent from upstream responses.
  - Emits zero custom Haldir wire tells (`x-haldir-*`, `haldir-ref`, `monitored honeypot`).
- **Per-Node Prefix & Polymorphic Tokens (`crates/haldir-core/src/canary/stealth.rs`)**:
  - Selects a node-specific neutral prefix from `STEALTH_BAIT_PREFIXES` (`/assets/v2/manifest`, `/api/v1/schema`, `/static/chunks/ref`, `/cdn/meta`, `/res/v2/spec`, `/media/meta`) or explicit operator override `http.bait_path_prefix`.
  - Derives 60-second time-bucketed + path-scoped `CanaryId`s via keyed `BLAKE3` (`derive_polymorphic_canary_id`) and mints stateless HMAC-SHA256 tokens so every route and minute rotates while all historical tokens remain cryptographically verifiable.
- **Neutral HTML, JSON-LD & Opt-In JSON `_trace`**:
  - Node-varied neutral HTML build comments (`format_stealth_html_comment`), off-screen `aria-hidden="true"` `rel="nofollow"` anchors (`stealth_anchor_label`), and non-URL JSON-LD `PropertyValue` blocks (`urn:schema:org:`, zero crawlable links for `0.00%` Googlebot FP).
  - Opt-in `http.inject_json_canaries = true` injects `"_trace": { "id", "ref" }` into top-level JSON objects via a bounded `256 KiB` / `5s` fail-open buffer (`handle_inline_json_canary`), sanitized through `PassiveOnlySanitizer`.
- **Strict SSH Authentication (`crates/haldir-ssh/src/auth_policy.rs`)**:
  - Enforces constant-time exact matching against either `ssh.accepted_credentials` or exactly 2 deterministic node-pinned weak credentials (`derive_ssh_default_credentials`: 1 `root` + 1 service account, max 1 password per username).
  - Rejects non-canary public keys by default (`allow_any_publickey = false`), enforces `MAX_AUTH_TRIES = 6`, and rejects malformed/control-char credentials.

## 3. Opt-In Zero-Rule Syntactic & Behavioral WAF (`[waf]`)

Configured in [crates/haldir-core/src/policy/waf.rs](../crates/haldir-core/src/policy/waf.rs) and implemented in pure Sans-IO [crates/haldir-core/src/waf/mod.rs](../crates/haldir-core/src/waf/mod.rs):

- **Strictly Opt-In**: `waf.enabled = false` by default so existing deployments are unaffected until explicitly enabled. Supports `waf.mode = "detect" | "tarpit" | "block"`.
- **Grammatical Lexers (Zero Regex Rulesets)**: Dedicated SQLi (`sqli_lexer`/`sqli_grammar`), XSS, Shell (`xss_shell_lexer`), XML/XXE, SSTI, and NoSQLi (`xxe_ssti_nosqli`) syntactic detectors scanning 3-pass bounded percent-decoded query parameters, headers (`User-Agent`, `Referer`, `Cookie`), and write bodies (`POST`/`PUT`/`PATCH`).
- **Bounded Body & Multipart Inspection**: `waf.inspect_post_body_bytes` defaults to `8192` bytes (hard config cap `65536` bytes), supports `application/x-www-form-urlencoded`, recursive JSON key+string walking (`application/json` / `*+json`), XML payloads (`application/xml`, `text/xml`), and `multipart/form-data` text fields & filenames (`waf.inspect_multipart = true`, skipping binary upload parts).
- **Path Exclusion Traversal Defense**: `is_path_excluded` canonicalizes both incoming paths and configured `waf.exclude_paths` via `normalize_path_cow` on clean path-segment boundaries to defeat `..` bypasses.
- **Behavioral Controls**: Protocol anomaly detection (`waf.protocol_anomalies`), bounded per-IP `AdaptiveRateGuard` (`waf.rate_limit_rpm`, default `120` RPM, capped tracked IP set `MAX_RATE_TRACKED_IPS`, clean static assets exempt), and zero-dictionary scanner probe traps (`waf.script_probe_threshold`, default `6`, `MAX_SCRIPT_PROBE_IPS = 8192`: `ScriptProbeGuard` distinct non-core script enumeration + inline upstream `404` `NotFoundProbeFlood`, with zero-FP WP core/admin exemptions and IPv6 `/64` prefix keying), paired with zero-allocation structural W^X / path-stutter / quarantine / backup / SQL-dump / hex-webshell grammar in `haldir-core::exploit_traps::structural`. Fuzzed continuously via `fuzz/fuzz_targets/fuzz_waf.rs` and `fuzz_exploit_traps.rs`.
- **Opt-In Inline Response Exfiltration / DLP Guard (`waf.response_dlp_enabled`, `crates/haldir-core/src/waf/response_dlp.rs`, `crates/haldir-http/src/response_dlp.rs`)**: Pure Sans-IO linear-time scanner (`inspect_response_leak`, fuzzed via `fuzz_response_dlp`) intercepting backend-agnostic 0-day LFI/RCE/credential leaks (`/etc/passwd`, `/etc/shadow`, PEM private keys, `wp-config.php`/`.env`/AWS/DSN dumps, `/proc/*/environ`, and verbatim `uid=... gid=...` RCE output) up to `waf.response_dlp_max_bytes` (default `64 KiB`, hard cap `256 KiB`) **before** leaving the proxy, blocking/tarpitting and persisting durable bans to SQLite WAL (`haldir_response_dlp_blocks_total`).
- **Backend-Agnostic Kernel Anti-RCE & Landlock Confinement (`haldir tetragon emit-rce-policy`, `haldir sandbox -- <cmd>`)**:
  - `haldir tetragon emit-rce-policy` (and bundled `deploy/tetragon/haldir-anti-rce-privesc.yaml`) generates Cilium Tetragon `v1alpha1` policies targeting web/app worker binaries (`security_bprm_check` shell/dropper/writable-dir/`/memfd:` fileless execution, audit-only unprivileged `sys_memfd_create`, unprivileged-worker `sys_ptrace` & `sys_setuid(0)` guarded by `matchCapabilities` `NotIn` so privileged `php-fpm` masters handling slowlog/startup are never killed, sensitive host credential/container-socket reads, optional `security_file_permission` webshell-drop immutability, and optional `tcp_connect` reverse-shell egress guards) in `detect` or `enforce` (`Sigkill`) mode, natively correlated by `haldir-tetragon` (`tetragon.detect_policies` & `sigkill_policies`).
  - `haldir sandbox --ro ... --rw ... -- <cmd>` applies pure-Rust zero-`unsafe` Linux Landlock `ABI::V5` W^X filesystem confinement (read-only app code, no-exec writable dirs, `PR_SET_NO_NEW_PRIVS` blocking setuid escalation) and execs any backend runtime directly (`CommandExt::exec`).

## 4. Parallel Deception Layer

- **Fake Ubuntu 24.04 OS VFS & Lateral Movement (`crates/haldir-core/src/vfs/seed.rs`, `crates/haldir-ssh/src/lateral.rs`)**:
  - Realistic decoy filesystem (`/etc/hosts`, `/etc/os-release`, `/etc/passwd`, `/var/log/auth.log`, `/home/deploy/.ssh/{config,deploy_prod.key}`, `/srv/app/{.env,config/database.yml,README.md}`) with bounded 4-stage Unix pipelines (`MAX_SHELL_OUTPUT_BYTES = 64 KiB`, `MAX_CHAIN_SEGMENTS = 16`).
  - Passively audits lateral-movement and credential-harvest commands (`haldir_ssh_lateral_movement_total`) into SQLite without breaking the interactive session.
- **Host File Canaries & Cilium Tetragon Pack (`crates/haldir-cli/src/canary_plant.rs`, `deploy/tetragon/haldir-kernel-deception.yaml`)**:
  - `haldir canary plant --dir <path>` writes symlink-safe `0600` decoy files (`.env.production.bak`, `database.yml`, `id_ed25519_prod.pub`), registers 4 cryptographic canaries in SQLite WAL, and generates a matching Tetragon `TracingPolicy`.
  - Bundled `deploy/tetragon/haldir-kernel-deception.yaml` monitors `security_file_open` (planted canaries, `/etc/shadow`, `/root/.ssh/`) and `security_bprm_check` (recon/pivot tooling).
- **Fake Internal APIs (`crates/haldir-http/src/internal_api_bait.rs`)**:
  - Passive-sanitized `/admin/api/users` and `/internal/config` JSON decoys seeded with live `AKIA`, `ApiKey`, `BearerToken`, and `Route` canaries, emitting `haldir_internal_api_decoys_total` and non-blocking SQLite audit records.
- **Network Decoy Services (`[decoy_services]`, `crates/haldir-decoy`)**:
  - Opt-in bounded Redis RESP, MySQL v10, PostgreSQL wire v3, and Elasticsearch HTTP decoy listeners (`enabled = false` default, `max_connections = 64`, `max_connections_per_ip = 8`, `idle_timeout_secs = 15`) with live `SIGHUP` reload (`DecoyReloadHandle`) and 4 dedicated `cargo-fuzz` targets (`fuzz_decoy_{redis,mysql,postgres,elastic}`).
- **Multi-Layer Kill-Chain Correlation (`crates/haldir-core/src/correlator.rs`)**:
  - Disjoint-set union links events by canonical IP or shared stolen `canary_id` across 7 layers (`HttpCanary`, `ZeroRuleWaf`, `InternalApiDecoy`, `SshHoneypot`, `DecoyService`, `EdgeSentinel`, `KernelTetragon`) into deterministic `CoordinatedCampaign` clusters.

## 5. Perimeter Hardening Matrix

| Surface / Threat | Defense Implemented |
| --- | --- |
| **HTTP Smuggling & Hop-by-Hop Abuse** | Rejects non-zero `Content-Length`, `Transfer-Encoding`, or body on `GET`/`HEAD` (`400` + `Connection: close`); rejects requests nominating security-critical headers in `Connection` (`400`); supports `X-Haldir-Client-IP` priority; fails closed (`400`) on missing/unparseable client IP from trusted proxy; hardens all 6 reverse-proxy templates (`deploy/proxies/`). |
| **Keep-Alive Persistence & Null-Byte Bypass** | Emits `Connection: close` on `BanVerdict::Drop`; ignores volatile/hop-by-hop headers in session fingerprints; pre-scans raw URIs for literal/`%00` null bytes before canonicalization (`400`). |
| **Slowloris & Slow-POST Exhaustion** | RAII per-IP connection cap (`http.max_connections_per_ip = 64`, bypassed for `trusted_proxies`/`allowlist_cidrs`), early `BanVerdict::Drop` TCP close pre-TLS/HTTP, `50ms` accept backoff, and `5s` bounded body reads (`read_bounded_body`). |
| **NAT-Safe Session Containment** | `nat_safe_inline_blocking = true` tracks `ActorKey::Session` (combining IP, normalized header fingerprint, and trusted `X-JA4`) so shared-NAT users are not collateral-blocked. |
| **Control-Plane (`:9090`), Data-Plane (`:9091`) & Peer Mesh (`peer_listen_addr`)** | Data-plane `/_haldir/check*` binds separately on `http.check_listen_addr` (`127.0.0.1:9091`). Control-plane `:9090` (`admin_security_guard` in `crates/haldir-http/src/admin_guard.rs`) blocks DNS rebinding (`421` on non-`localhost`/non-IP `Host` or missing HTTP/1.1 `Host`), blocks CSRF (`403` on `Origin` / cross-site `Sec-Fetch-Site`, `415` on non-JSON unban), and enforces timestamp-bound `v2` HMAC (`X-Haldir-Timestamp`, `+/- 300s` skew) on non-loopback admin reads and signed POSTs. Optional `http.peer_listen_addr` exposes ONLY `POST /_haldir/ingest/peer-sync` + `GET /healthz` (`404` on `/metrics`, `/_haldir/admin/*`, `/_haldir/check`), supports pre-TLS TCP IP allowlisting (`http.peer_allowed_cidrs`, hot-reloaded on `SIGHUP`), native PQ-TLS 1.3 (`X25519MLKEM768`) + mandatory mTLS (`peer_tls_{cert,key,client_ca}_path` with zero-downtime `SIGHUP` rotation) and pinned Mesh CA client auth (`enforce.peer_{ca_cert,client_cert,client_key}_path`), rejects plain `http://` to public hosts fail-closed, requires strict `v2` HMAC (no legacy fallback), rejects self-originated `origin_node_id` & node-local actions, persists received bans as `status = 'delivered'` (zero gossip loops), and enforces receiver-local `allowlist_cidrs` (`InvAllowlistProtected`, verified by the 18th Kani proof). |
| **Allowlist Precedence** | `allowlist_cidrs` unconditionally supersedes blocklists across classifier, `BanTable`, and kernel XDP `LpmTrie` (`ALLOWLIST_V4`/`ALLOWLIST_V6`), formally verified by TLA+ and Kani. |

## 6. Post-Quantum Cryptography (Zero `ring`)

- **TLS 1.3 & QUIC/HTTP/3**: `tokio-rustls` + `quinn` (`rustls-aws-lc-rs`) + `aws-lc-rs` (`X25519MLKEM768` hybrid key exchange; ALPN `h2`/`http/1.1` on TCP and `h3` on QUIC/UDP; live `SIGHUP` cert rotation; `tonic` `tls-aws-lc`).
- **Signatures**: `fips204` (`ML-DSA-65`) + HMAC-SHA256 for outbound SIEM webhooks **and** peer-to-peer federation (`X-Haldir-Signature-ML-DSA-65`, domain-separated `haldir-peer-sync-v1`, enforced via `http.peer_ml_dsa_verify_keys`).
- **SSH Honeypot**: `russh` negotiating `mlkem768x25519-sha256` / `sntrup761x25519-sha512`.
- **Policy Enforcement**: `ring` is explicitly banned in [deny.toml](../deny.toml) and `./scripts/check-agent-invariants.sh` Invariant #7.

## 7. Kernel Confinement, Supply Chain & Fuzzing

- **Pre-Tokio Linux Landlock (`crates/haldir-cli/src/sandbox.rs`, `main.rs`)**: Pure-Rust Landlock `ABI::V5` (`unsafe_code = "forbid"`) runs in `main.rs` while single-threaded **before** building the Tokio runtime so every worker and blocking thread inherits confinement atomically (reports `haldir_landlock_enforced` gauge; skipped only when external `nftables`/`pf` CLI execution is enabled; best-effort fail-open on kernels without Landlock).
- **In-Memory SQLite Temp Store (`crates/haldir-storage/src/store/mod.rs`)**: Configures `PRAGMA temp_store = MEMORY` so SQLite never writes temporary files outside the Landlock-permitted DB directory.
- **Supply Chain (`deny.toml`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`)**: `cargo deny --locked --all-features check advisories bans licenses sources` + `cargo audit`, deterministic CycloneDX 1.5 SBOM (`haldir-sbom.cdx.json`) recorded in `SHA256SUMS` and attested with Sigstore (`actions/attest-build-provenance`).
- **Binary Hardening**: `[profile.release]` (`lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = "symbols"`); every Linux binary is verified by `readelf` for `GNU_RELRO` and non-executable `GNU_STACK` (NX); Linux glibc builds enforce Full RELRO (`BIND_NOW`) + PIE (`Type: DYN`); Linux `x86_64` musl ships as Static PIE (`Type: DYN`, zero `INTERP`/`NEEDED`), and Linux `aarch64` musl ships fully static (`GNU_RELRO`, NX, zero `INTERP`/`NEEDED`; Static PIE automatically once `rustc >= 1.102` ships `rust-lang/rust@d1b11adef2`).
- **Coverage-Guided Fuzzing (`fuzz/fuzz_targets/`)**: 15 panic-free `libfuzzer-sys` targets (`fuzz_canonical`, `fuzz_proxy_v2`, `fuzz_sanitizer`, `fuzz_camouflage`, `fuzz_exploit_traps`, `fuzz_vfs_shell`, `fuzz_tetragon_json`, `fuzz_waf`, `fuzz_response_dlp`, `fuzz_decoy_redis`, `fuzz_decoy_mysql`, `fuzz_decoy_elastic`, `fuzz_decoy_postgres`, `fuzz_hmdl_parser`, `fuzz_sentinel_wire`).

## 8. Secret & File-Permission Hygiene

- Secrets are **never** stored as literals in TOML, tests, or logs — supply via `*_env`, `{VAR}_FILE`, or `haldir init` mode-`0600` key files.
- `SqliteStore` pre-creates DB files with `0600`, validates `(dev, ino)` identity against symlink swaps on primary DB and `-wal`/`-shm` sidecars.
- `RotatingAuditWriter` enforces `0600` and refuses symlinks on open, write, external unlink/reopen, and `.1..N` rotation slots.
- `haldir-llm` redacts/scrubs API keys from debug/log output.

## 9. Edge AI Behavioral Micro-Sidecar (`haldir-sentinel`, `v0.3.0`)

Haldir Sentinel runs an isolated, opt-in pure-safe Rust micro-sidecar (`crates/haldir-sentinel`, zero `tokio`/`clap`/`serde`/`unsafe`, static musl PIE `< 500 KiB` CI-gated) decoupled from the `haldir` data plane over a local Unix domain socket:

- **Signed `.hmdl` v1 Model Trust Boundary (`crates/haldir-sentinel/src/hmdl.rs`)**:
  - Offline models are trained via `haldir-sentinel-train` on zero-PII behavioral feature vectors and signed with NIST FIPS 204 `ML-DSA-65` over `HMDL_SIG_DOMAIN || header[0..112]` (empty FIPS 204 context `&[]`). Offline signing keys (`.sk`, mode `0600`), `.hmdl`, and `.hds` files are never committed to git.
  - On startup, `haldir-sentinel` rejects symlinks, non-regular files, world-writable files, inode swaps during open (`dev`/`ino` check), oversized files (`> MAX_HMDL_BYTES`), bad magic/version/length, invalid `ML-DSA-65` signatures (**verified before tensor parsing or binding the Unix socket**), invalid constant-time BLAKE3 payload digests, missing/mismatched tensors, non-finite `f32` values (`NaN`/`Inf`), and negative quantization scales fail-closed.
- **Socket Peer Authentication & Verdict MAC (`crates/haldir-sentinel-proto/src/wire.rs`, `crates/haldir-sentinel/src/server.rs`)**:
  - Linux `SO_PEERCRED` enforcement (`--allow-uid` / `--allow-gid`) gates connecting peers on the `0660` Unix socket (`MAX_CONCURRENT_PEERS = 8`, bounded non-blocking reads/writes and idle/frame timeouts).
  - Every `92 B` verdict frame carries a 32-byte keyed `BLAKE3` tag (`derive_key("haldir-sentinel-verdict-mac-v1", secret)` with domain `b"haldir-sentinel-verdict-v1"`), verified in constant time via `subtle::ConstantTimeEq`. Secret keyfiles reject symlinks, non-regular files, world-accessible bits (`mode & 0o007 != 0`), inode swaps, `< 16` bytes, and `> 4096` bytes.
- **Defense-in-Depth Confinement (`crates/haldir-sentinel/src/sandbox.rs`, `deploy/systemd/haldir-sentinel.service`)**:
  - Pre-loop Linux Landlock `ABI::V5` grants read-only non-execute access strictly to `.hmdl`, `.pk`, and the secret keyfile, and read-write non-execute access strictly to the Unix socket parent directory (zero execute rights, zero root `/` rule).
  - Bundled `deploy/systemd/haldir-sentinel.service` adds `PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `CapabilityBoundingSet=`, `MemoryDenyWriteExecute=yes`, `RestrictNamespaces=yes`, `LockPersonality=yes`, `SystemCallArchitectures=native`, and `MemoryMax=64M`.
- **Safe Operational Defaults & Precedence**:
  - Strictly opt-in (`sentinel.enabled = false` by default) and defaults to `sentinel.mode = "shadow"` (observe/log/metrics only, zero active enforcements).
  - Even in `mode = "tarpit"`, verdicts map strictly to reversible passive tarpit actions (`edge_sentinel:*`, `KillChainLayer::EdgeSentinel`) — **never** `DropIp` or `DropCidr` — and `allowlist_cidrs` unconditionally supersedes every sentinel verdict.
