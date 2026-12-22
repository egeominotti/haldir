# Quality Score & Verified Benchmark Ledger — Haldir

Honest, evidence-backed quality grades across every Haldir domain and architectural layer, plus verified Proxmox KVM profiling results. Update grades only after running real verification commands.

## 1. Grading Scale

| Grade | Meaning |
| --- | --- |
| **A** | Production-hardened, Zero-Mock E2E + property/fuzz/formal coverage, zero known P0/P1 gaps |
| **B** | Implemented and passing workspace tests, with targeted hardening, E2E, or docs follow-up remaining |
| **C** | Functional prototype or partial coverage; missing integration/stress verification |
| **D** | Config/spec scaffolded or planned; implementation not yet complete or unverified |

## 2. Product Domains Scorecard

| Domain | Grade | Key Verification Evidence | Remaining Gaps / Notes |
| --- | --- | --- | --- |
| **Core FSM & Canaries** (`haldir-core`) | **A** | TLA+ (`HaldirSafety`, `HaldirRouter`, `HaldirSafetyTrace` via `everystate`), 19 `haldir-core` + 2 `haldir-ebpf-common` (21 total) Kani proofs, `proptest`, 200-seed DST, Honeyval eval, SIMD Teddy prefilter, zero-dictionary structural W^X/stutter/backup/hex & WP/env recon traps, peer-sync allowlist/action & anti-entropy revocation validator | Keep hot path zero-alloc on clean traffic |
| **Cognitive Goal-Sink Tarpit** (`haldir-core::tarpit`, `haldir-http`, `haldir-cli`) | **B** | `http.tarpit_sink = "off" \| "stealth" \| "tetris" \| "adaptive"` (`O(1)` stateless `BLAKE3` tokens `40 B`/`52 B`, `subtle::ConstantTimeEq`), OverThink 4×4/MDP + CHeaT 3-endpoint loop + 3-phase Hatetris/Burgiel Tetris (`<= 9,980 < 10,000`, `<= 12 KiB`), adaptive `step >= 8` gate, cyclic MCP `read_secret_vault`, zero defender LLM calls, `proptest`, `tarpit_sink_real.rs` Zero-Mock E2E (incl. `SIGHUP`), 21st Kani proof, 16th fuzz target (`fuzz_tarpit_sink`) | Proxmox KVM `evaluate_tarpit_sink` latency profile not yet recorded |
| **Zero-Fingerprint Stealth** (`haldir-core`, `haldir-http`, `haldir-ssh`) | **A** | `zero_fingerprint_real.rs`, `auth_policy.rs`, Envoy stealth fix, cold-boot bounded `auto-camouflage` retry, live Linux 6.12 KVM 14-domain E2E audit (0 leaks across 10 surfaces) | Verified live on KVM & prod soak |
| **Opt-In Zero-Rule WAF & Response DLP** (`haldir-core::waf`, `haldir-http`) | **A** | `zero_rule_waf.rs`, `zero_rule_waf_real.rs`, `response_dlp_real.rs`, `fuzz_waf.rs`, `fuzz_response_dlp.rs`, SQLi/XSS/Shell/XXE/SSTI/NoSQLi + `multipart/form-data`, clean static-asset rate-guard exemption, `ScriptProbeGuard` + inline `NotFoundProbeFlood` (`script_probe_threshold`), inline 0-day LFI/RCE/secret DLP | Verified live on KVM & 2 prod servers |
| **HTTP Perimeter & Modern Protocols** (`haldir-http`, `deploy/proxies/`) | **A** | HTTP/1.0, HTTP/1.1, HTTP/2 (`h2`/`h2c`), HTTP/3 (`h3`/QUIC over `aws-lc-rs`), WebSocket (`101`), live `SIGHUP` TLS cert rotation, `DeceptionLlm::simulate_http`, NAT `Session -> IP` & IPv6 `/64` `TarpitCidr` escalation, red-team smuggling/CSRF/DNS-rebinding tests, `test-install.sh`, 7 proxy templates (incl. Apache2) | Keep `deploy/proxies/` and embedded `scripts/install.sh` snippets synced |
| **SSH Strict Honeypot & Fake OS VFS** (`haldir-ssh`, `haldir-core::vfs`) | **A** | Inline `start_stream` (zero FD leaks), 64 KiB pipeline cap, Ubuntu 24.04 VFS, live `SshReloadHandle`, HoneypotBuster 0/6 & 0/3 random pubkey immunity, lateral-movement tests, `fuzz_vfs_shell` | Verified live on KVM (`D09`) |
| **Network Decoy Services** (`[decoy_services]`, `haldir-decoy`) | **A** | `decoy_services_real.rs` (real TCP Redis/MySQL/PostgreSQL v3/ES + live `DecoyReloadHandle`), 4 `fuzz_decoy_*` targets, live Linux 6.12 KVM cross-IP AKIA replay campaign | Verified live on KVM (`D09`) |
| **Tetragon & eBPF/XDP** (`haldir-tetragon`, `haldir-ebpf`, `haldir-enforce`) | **A** | 2 Kani proofs (`evaluate_xdp_lookup`, `evaluate_xdp_lookup_with_cidr`), Linux 6.12 verifier-clean `LpmTrie` allowlist + exact/CIDR blocklists (`DropCidr` + `TarpitCidr` `PASS_TO_TARPIT`), `PerCpuArray<XdpStats, 1>`, multi-NIC attach, `haldir tetragon emit-rce-policy` (6/6 live `SIGKILL`, 0% FP), `TetragonReloadHandle`, QinQ VLAN, `fuzz_tetragon_json` | Keep BTF map ABI aligned with `haldir-ebpf-common` |
| **Storage & Outbox** (`haldir-storage`, `haldir-enforce`) | **A** | Real SQLite WAL single-writer, Schema V3 `runtime_counters`, expired outbox idempotency re-arming (`ON CONFLICT DO UPDATE`), loop-free `PeerSyncEnforcer` + `op_record_peer_sync_durable` (`status='delivered'`), pending+delivered boot rehydration, `PRAGMA temp_store = MEMORY`, `llm_call_events`, CIDR unban (`DropCidr`+`TarpitCidr`), `0600` symlink-safe DB/WAL/SHM, poison-pill dead-lettering, `O(N)` `apply_batch` | None known |
| **Supply Chain, Landlock & Fuzzing** (`deny.toml`, `sandbox.rs`, `sandbox_exec.rs`, `fuzz/`) | **A** | `cargo-deny`/`cargo-audit` CI (zero `ring`), CycloneDX 1.5 SBOM + Sigstore, `readelf` Full RELRO/BIND_NOW/PIE, pre-Tokio Landlock `ABI::V5` + `haldir sandbox -- <CMD>` backend W^X confinement, 16 libFuzzer targets | Verified live on KVM (`D10`–`D12`) |
| **CLI, TUI & Forensic Reports** (`haldir-cli`) | **A** | `siem_logging.rs`, `day2_ops.rs`, `report_forensics.rs` (real `defender_llm_calls`), `concurrency_stress.rs`, `update_doctor_status_real.rs` (`svc_perms` non-root reload check), `top_and_profiles.rs` (persistent V3 counters + DLP/XDP/H3/WS/LLM/PG), CIDR bans CLI, live `SIGHUP` across all subsystems | Verified live on KVM (`D01`–`D14`) |
| **Edge AI Behavioral Micro-Sidecar** (`haldir-sentinel-proto`, `haldir-sentinel`, `haldir-sentinel-train`) | **A** | Linux 6.12 musl Static PIE `378,024 B` (`369.2 KiB < 500 KiB` CI gate), pure-safe `pmaddwd` `dot_row_i8` + branchless `round_clamp_i8` (`-O3`), kernel `poll(2)` + `4 KiB` buffered reads, lock-free IP-sharded `--workers <N|auto>` (`5,782 inf/s` 1w **4.63×** -> `22,814 inf/s` 4w **18.3×** -> `43,754` burst / **`54,659 inf/s`** / **`327,954 events/s`** sustained 16w **43.8×**, bit-exact parity), Landlock `ABI::V5` (`17/17` threads `NoNewPrivs=1`, `0` idle CPU ticks), `sentinel_sidecar_e2e.rs` (4/4), 20th Kani proof + `fuzz_hmdl_parser`/`fuzz_sentinel_wire`, Proxmox KVM A/B `/_haldir/check` (`-0.31%` RPS), `sentinel-v2.hmdl` **19/19 PASS** | Deploy `mode = "shadow"` first to inspect any unblocked stealth bots in real server logs (`0.35%` across `1,974` unseen 6-server tail windows) before enabling `mode = "tarpit"`. `haldir` musl delta vs deployed `v0.2.25` (`9,334,552 B`) is `+53,752 B` (`+52.49 KiB`, `+0.58%`, incl. nightly stdlib delta; within amended `<= 64 KiB` Spec §2 limit) |

## 3. Architectural Layers Scorecard

| Layer | Crates | Grade | Notes |
| --- | --- | --- | --- |
| **Layer 0 — Pure Sans-IO Core & Kernel ABI** | `haldir-core`, `haldir-ebpf-common`, `haldir-sentinel-proto` | **A** | Zero I/O, zero async, zero panics, 21 Kani proofs, TLA+ trace refined |
| **Layer 1 — Persistence, LLM & Enforce** | `haldir-storage`, `haldir-llm`, `haldir-enforce`, `haldir-ebpf` | **A** | Lock-free `ArcSwap<BanSnapshot>` + LPM CIDR (`DropCidr`/`TarpitCidr`), multi-NIC Linux 6.12 XDP + `PerCpuArray` stats, strict `actors -> write_mu` order, V3 `0600` WAL |
| **Layer 2 — Surface Adapters** | `haldir-http`, `haldir-ssh`, `haldir-tetragon`, `haldir-decoy` | **A** | Zero sibling coupling enforced across all 4 surface adapters; HTTP/1.0-3 + WS + Response DLP + live `SIGHUP` reload |
| **Layer 3 — Verification & Composition Root** | `haldir-sim`, `haldir-sentinel`, `haldir-sentinel-train`, `fuzz/`, `haldir-cli` | **A** | Sole composition root, `< 500 KiB` isolated Edge AI sidecar (`208,632 B` musl PIE), 16 fuzz targets, 14-domain Proxmox E2E torture suite, Harness Engineering 8/8 checks wired & verified |

## 4. Proxmox KVM Verified Benchmark Snapshot (`v0.2.2` Baseline)

Measured identically BEFORE vs AFTER inside an ephemeral Proxmox KVM Linux VM (`AMD Ryzen 9 9950X`, `--cpu host --balloon 0`, ASLR disabled, core-pinned) via `scripts/profile-proxmox.sh` (documented in [CHANGELOG.md](../CHANGELOG.md)):

| Pillar / Metric | Verified Improvement | Detail |
| --- | --- | --- |
| **`callgrind` CPU instructions (`Ir`)** | **-71.7%** | SIMD `Teddy` prefilter + stack `[u8; 512]` ASCII normalization |
| **`heaptrack` heap allocations** | **-87.8%** | Eliminated 100% of clean `detect_exploit_with_source` allocations (`200,000 -> 0`) |
| **`perf` vPMU hardware cycles** | **-55.1%** | Micro-harness hot path |
| **Live HTTP daemon CPU cycles** | **-20.6%** | Real loopback HTTP load (`ArcSwap<CachedWebBait>`, zero-clone `HeaderMap`) |
| **Stripped release binary size** | **-16.6%** | `20.43 MiB -> 17.03 MiB` (`lto = "fat"`, `panic = "abort"`, pruned features) |
| **Live HTTP daemon RSS** | **-11.4%** | `17.05 MiB -> 15.11 MiB` |
| **`detect_exploit_with_source` (clean)** | **-73.1%** (`3.72x`) | `1,552.9 -> 417.8 ns/op` |
| **`CanaryEngine` HTTP scan (clean)** | **-80.7%** (`5.18x`) | `721.7 -> 139.3 ns/op` |
| **`BanTable::apply_batch` (2,000 entries)** | **-92.6%** (`13.55x`) | `1,708.5 -> 126.1 µs` |
| **SQLite `count_rows + list_active_enforcements`** | **-59.6%** (`2.48x`) | `148.2 -> 59.8 µs` (`-90.0%` heap allocs: `42,000 -> 4,200`) |

## 5. Simplification & Hardening Log

- **`v0.2.2`**: Verified 5-pillar KVM profiling pass (`-71.7%` Ir, `-87.8%` allocs, `-16.6%` binary size).
- **`v0.2.4`**: Full red-team & concurrency hardening across all 10 workspace crates, flat SIEM NDJSON with symlink-safe `0600` rotation, `BanTable` unban tombstones, `admin_security_guard` (`421`/`403`/`415`/v2 HMAC).
- **`v0.2.5`**: Added `deny.toml`/SBOM/Full RELRO/pre-Tokio Landlock `ABI::V5`/8th fuzz target (`fuzz_waf`), opt-in Zero-Rule WAF, Zero-Fingerprint Stealth surface, full Parallel Deception Layer (`haldir-decoy` Redis/MySQL/ES, Ubuntu VFS, `haldir canary plant`, Fake Internal APIs, Kill-Chain Correlator, TUI v0.2.5), OpenAI Advanced Harness Engineering system-of-record + Invariant #8, closed all 10 independent audit findings, and passed 7/7 live adversarial hacking stages on Linux 6.12 Proxmox KVM (`VM 906`, purged cleanly).
- **`v0.2.6`**: Added full HTTP/1.0-1.1/2 (`h2`/`h2c`), HTTP/3 (`h3`/QUIC over `aws-lc-rs`, zero `ring`), and WebSocket (`101`) inline proxy; Zero-Rule WAF XXE/SSTI/NoSQLi + `multipart/form-data`; PostgreSQL wire v3 decoy + 4 decoy fuzz targets (12 total); `DeceptionLlm::simulate_http` + durable SQLite V2 `defender_llm_calls`; XDP `PerCpuArray<XdpStats, 1>`, multi-NIC `ebpf_interfaces`, `DropCidr`/IPv6 prefix bans + 15th Kani proof; live `SIGHUP` TLS & SSH/Tetragon/Decoy reload; and `haldir update`, `doctor`, `status`, `reload`, and WAF `check` CLI commands.
- **`v0.2.7–v0.2.15`**: Added SQLite V3 persistent runtime counters + pending/delivered boot rehydration + `everystate` TLA+ CI (`-48%` critical path), zero-FP static-asset WAF rate-guard exemption + `X-Original-Method` check, NAT `Session -> IP` escalation (+ boot rehydration), WP/env recon traps, inline Response Exfiltration DLP (+ 13th fuzz target `fuzz_response_dlp`), Cilium Tetragon Anti-RCE `emit-rce-policy` (`In` matcher for Linux 6.12, 6/6 live `SIGKILL`, 0% FP), pure-Rust Landlock W^X `haldir sandbox -- <CMD>`, Linux 6.12 XDP verifier fix + expired outbox re-arming + 14-domain Proxmox KVM E2E torture framework (`15/15` PASS on Debian 13 Linux `6.12.118`), and bounded cold-boot `auto-camouflage` retry.
- **`v0.2.16`**: Added end-to-end `EnforcementAction::TarpitCidr` + IPv6 `/64` privacy-rotation NAT escalation (`BanTable` deterministic LPM, XDP `PASS_TO_TARPIT`, SQLite unban, boot rehydration, `HaldirSafety.tla` + 16th Kani proof), non-root service config/TLS permission diagnostics in `haldir doctor` (`svc_perms`), and full Harness/docs-site sync.
- **`v0.2.17`**: Added zero-dictionary structural W^X/path-stutter/quarantine/backup/SQL/hex webshell grammar (`structural.rs`), pure Sans-IO bounded `ScriptProbeGuard` (`waf.script_probe_threshold = 6`, `ScriptProbeFlood` with WP core/admin zero-FP exemptions & IPv6 `/64` prefix keying), inline upstream `404` `NotFoundProbeFlood`, WAF NAT escalation (`waf_enforce.rs`), 17th Kani proof, `fuzz_waf` coverage, and `haldir top` `Probe:` telemetry.
- **`v0.2.18`**: Added Peer-to-Peer Threat Federation ("Herd Immunity") with isolated `http.peer_listen_addr`, strict timestamp-bound `v2` HMAC `POST /_haldir/ingest/peer-sync`, `PeerSyncEnforcer` fan-out, loop-free `status = 'delivered'` SQLite WAL persistence (`op_record_peer_sync_durable`), receiver `allowlist_cidrs` precedence + 18th Kani CBMC proof, live `SIGHUP` reload, `haldir doctor` `peers=` / `peer_bind` diagnostics, and 2-node Zero-Mock E2E suite (`peer_federation_e2e.rs`).
- **`v0.2.19`**: Added self-contained Post-Quantum TLS 1.3 (`X25519MLKEM768`) + optional mandatory mTLS for peer federation (`http.peer_tls_*`, `enforce.peer_{ca_cert,client_cert,client_key}_path`, zero-downtime `SIGHUP` peer cert rotation), fail-closed rejection of plain `http://` to public hosts (`is_private_or_mesh_peer_ip` verified in Kani), pure-Rust zero-new-dep Ed25519 Mesh PKI CLI (`haldir peer init-tls` & `issue-cert`), Linux Landlock & `haldir doctor` `peer_tls`/`svc_perms` parity, and Zero-Mock 2-node PQ-mTLS E2E verification.
- **`v0.2.20`**: Closed Linux 6.1/6.12 Cilium Tetragon `linux_binprm` empty-path fileless `memfd` bypass (`sys_execve` `/proc/`+`/dev/fd/` + `sys_execveat` `CAP_SYS_ADMIN NotIn`), passing 17/17 single-node Proxmox KVM E2E domains and `2,652` benign requests / `0.00%` FP across 8 live backend runtimes under Tetragon `enforce`.
- **`v0.2.21`**: Added zero-touch universal stack setup (`haldir init --auto`, `install.sh --systemd --auto`, `deploy/proxies/apache2.conf` 7th proxy), universal Tetragon `--auto-detect` (`/proc/*/exe` + symlink resolution + OpenJDK `<jvm>/lib/jspawnhelper` auto-pairing closing Java `ProcessBuilder` RCE bypass + unprivileged Python `CAP_SYS_ADMIN NotIn`), and 2-command offline-CA PQ mesh (`haldir peer pack` / `haldir peer apply` + `install.sh --peer-bundle` + `<data_dir>/haldir-peer.key` auto-load).
- **`v0.2.22`**: Built Enterprise Autonomous Self-Healing PQ Mesh: fixed unexpired `dead_letter` local ban restart durability (`ops_ops.rs`), added boot-time & periodic anti-entropy ban snapshot catch-up (`GET /_haldir/ingest/peer-snapshot`, `peer_anti_entropy.rs`), autonomous `DOWN -> UP` dead-letter self-healing (`op_requeue_unexpired_dead_letters`), federated cluster unban (`POST /_haldir/ingest/peer-unban`, `haldir unban --cluster`), instant zero-downtime compromised-node revocation (`RevokingClientCertVerifier` TLS 1.3 handshake serial reject + `peer_revoked_node_ids` + `haldir peer revoke` + `SIGHUP`), live fleet health & cert expiry guard (`haldir peer status`, `haldir doctor` `peer_cert`), cross-server kill-chain forensics (`haldir report --fleet`), `haldir top` PQ Mesh telemetry, **19th Kani CBMC proof**, and Zero-Mock PQ-mTLS E2E suite (`autonomous_mesh_e2e.rs`).
- **`v0.2.23`**: Promoted 6-VM Proxmox KVM `C14` finding (`sudo haldir peer revoke` breaking `0640 root:haldir` ownership on `User=haldir` `SIGHUP` reload) into atomic symlink-safe `create_new` + `fsync` + `uid:gid` preservation across `peer_revoke.rs`, `peer_apply.rs`, and `init.rs`, and hardened `D14` Python test backend backlog (`request_queue_size = 256`).
- **`v0.2.24`**: Zero-loss Linux binary & RSS reduction verified BEFORE/AFTER on 16-vCPU Proxmox KVM (`20.11 -> 10.97 MiB` plain release ELF `-45.5%`; `20.70 -> 10.88 MiB` release-flags ELF / `4.88 MiB` `.tar.gz`; live HTTP `/_haldir/check` `+2.0%` RPS `10,198 -> 10,402 req/s`, `p50 -2.8%`, `p99 -2.4%`, `callgrind` Ir `0.0%` delta) via hot-path-protected `opt-level = "z"` (`haldir-core`/`blake3`/`aho-corasick` at `-O3`), `russh`/`tonic`/`clap`/`tracing-subscriber` (`Targets`) feature pruning, `lld --gc-sections --icf=safe` + `force-unwind-tables=no` + C `-Os` + `LIBSQLITE3_FLAGS`, and `llvm-strip -g` on `haldir-ebpf.o` (`138.9 KiB -> 15.6 KiB`, preserving `.BTF`/`.maps`/`xdp`).
- **`v0.2.25`**: Added `-Z build-std=std,panic_abort -Z build-std-features=optimize_for_size` + `-C panic=immediate-abort` + `-Z location-detail=none` to Linux Release CI (zero business logic change; CI/Clippy/Kani/TLA+ remain on Rust stable `1.98`).
- **`v0.3.0` (`feat/haldir-sentinel`)**: Added isolated `< 500 KiB` Edge AI behavioral micro-sidecar (`haldir-sentinel-proto`, `haldir-sentinel`, `haldir-sentinel-train`), `.github/workflows/release.yml` hard `< 512,000 B` CI gate, Proxmox KVM Linux `6.12.118` verification (`VM 906` purged), and first real 6-server fleet `sentinel-v1.hmdl` calibration.
- **`feat/cognitive-goal-sink-tarpit`**: Added pure Sans-IO `http.tarpit_sink = "off" | "stealth" | "tetris" | "adaptive"` (`O(1)` stateless `BLAKE3` `SinkToken` `40 B`/`52 B`, OverThink 4×4/MDP + CHeaT 3-endpoint loop, 3-phase Hatetris/Burgiel Impossible Tetris `<= 9,980 < 10,000`, adaptive `step >= 8` gate, cyclic MCP `read_secret_vault`, zero defender LLM calls, Prometheus `haldir_tarpit_sink_*` counters), `haldir doctor` `sink=<mode>`, **21st Kani CBMC proof** (`verify_tarpit_sink_token_tamper_and_tetris_unwinnable`), **16th libFuzzer target** (`fuzz_tarpit_sink`), Zero-Mock E2E suite (`tarpit_sink_real.rs`), and public docs with 7 academic citations. Proxmox KVM latency profile pending.

## 6. Proxmox KVM Verified Haldir Sentinel Benchmark & Real Fleet Calibration (`v0.3.0`)

Measured inside an ephemeral Proxmox KVM Debian 13 Linux `6.12.118` VM (`AMD Ryzen 9 9950X 16-Core`, `--cpu host --balloon 0`, ASLR off, `rustc 1.98.1` + `rustc 1.103.0-nightly 2026-12-20`; `VM 906` destroyed with `--purge`):

| Metric | Measured Value | Target / Gate |
| --- | ---: | --- |
| `haldir-sentinel` static musl PIE (`x86_64-unknown-linux-musl`) | **`208,632 B` (`203.74 KiB`)** (`text=203,854`, `data=2,168`, `bss=4,280`) | `< 512,000 B` (`500 KiB` hard CI gate) |
| `haldir-sentinel-linux-x64-musl.tar.gz` (binary + systemd unit) | **`92,201 B` (`90.04 KiB`)** | — |
| `haldir` static musl PIE (`--features ebpf`) | **`9,388,304 B` (`8.95 MiB`, `.tar.gz`: `4,369,687 B`)** | `+53,752 B` (`+52.49 KiB`, `+0.58%`) vs live `v0.2.25` (`9,334,552 B`) |
| Linux tests (`haldir-sentinel` + `sentinel_sidecar_e2e`) | `3 + 7 + 4` passed, `0` failed | All pass |
| `Landlock ABI::V5` (no `--no-sandbox`, `stderr=''`) | **`NoNewPrivs=1`**, `idle_cpu_ticks_1s=0` | Enforced cleanly |
| Single-core CPU inference (`300` windows, pinned core `4`) | Mean **`1.4183 ms`**, p50 `1.4012 ms`, p95 `1.4992 ms`, p99 `1.5224 ms` (`1.3732–1.5978 ms`) | `< 2.0 ms/window` |
| `/_haldir/check` A/B (`32,000` reqs, 16 threads, cores `0-1` vs `2-3`) | Baseline: `10,529.9 req/s`, p50 `1.223 ms`, p95 `3.494 ms`, p99 `4.964 ms` | — |
| `/_haldir/check` + live `haldir-sentinel` (`32,300` events streamed, core `4`) | `10,497.4 req/s` (**`-0.31%`**), p50 `1.221 ms` (**`-0.16%`**), p95 `3.530 ms` (`+1.03%`), p99 `4.979 ms` (`+0.30%`) | `~0.0%` regression |
| `haldir` memory (`VmRSS` / `Pss`) | Baseline `12,568` / `12,564 kB` -> Sentinel `12,604` / `12,600 kB` (`+36 kB`) | Minimal overhead |
| `haldir-sentinel` live memory under load | `VmRSS = 4,688 kB`, **`Pss = 4,680 kB` (`4.57 MiB`)** | `< 16 MiB` PSS |

### Real 6-Server Fleet `sentinel-v2.hmdl` Calibration & Heavy/OOD Audit (`v0.3.0`)

Extracted strictly held-out (excluding live tail logs) over read-only SSH pipes into zero-PII `.hds` windows (`nowhopstore`: 1,037; `franzstore`: 701; `dmluxurybrands-com`: 405; `modernist-shop-com`: 203; `evbets`: 30; `evbets-staging`: 4 = **`2,380` real benign windows**, filtering empty-UA auth POST bots in `caddy_extract.rs`) + `12,000` hardened synthetic windows (`gen-sim --seed 2026`, `sim_benign.rs` + `sim_attacks.rs`) = **`14,380` total** -> grouped split **`11,490` train / `2,890` val** (zero session overlap), trained 14 epochs (`lr=0.002`, `batch=32`), signed with offline `ML-DSA-65` (`model_id=cf8d389c218c007fccf621c166a3a4db`, `2,098,548` params, `53` tensors, `2,140,493 B`, verified via `verify-hmdl`; temp `.hds` deleted):

| Truth \ Predicted | `benign_human` | `stealth_ai` | `evasive_scrp` | `slow_attack` | Raw Recall |
| --- | ---: | ---: | ---: | ---: | ---: |
| `benign_human` (`1,090`) | `1,089` | `0` | `1` | `0` | `99.91%` |
| `stealth_ai` (`600`) | `0` | `600` | `0` | `0` | `100.00%` |
| `evasive_scrp` (`600`) | `0` | `0` | `600` | `0` | `100.00%` |
| `slow_attack` (`600`) | `0` | `0` | `0` | `600` | `100.00%` |

- **Calibrated `tarpit` (`>= 60292 / 0.9200`)**: `benign_fpr = 0.0000%` (`0 / 1,090`), `attack_recall = 100.00%` (`1,800 / 1,800`)
- **Calibrated `shadow` (`>= 49152 / 0.7500`)**: `benign_fpr = 0.0917%` (`1 / 1,090`), `attack_recall = 100.00%` (`1,800 / 1,800`)
- **Anomaly MSE threshold**: `anomaly_mse_q16 = 44652` (`0.6813`)
- **Heavy Adversarial & Blind OOD Audit (`haldir-sentinel` live Unix socket, `19/19 PASS`)**:
  - **7 Benign Edge Cases (`B1..B7`) + 3 Unseen OOD Benign (`OOD_B1..B3`: human login-then-shop, DuckDuckBot/YandexBot, Android `wc-ajax` checkout) + Corporate CGNAT (10 interleaved shoppers behind 1 IPv4)**: **`0.0%` FP (`0 / 180` windows + `0` CGNAT verdicts)**.
  - **5 Hard Red-Team Evasions (`R1..R5`: full-header Playwright AI, silent Python/Go/curl harvester, human-jitter rotating-UA scraper, ultra-slow full-header cred stuffer, weird-method 0-day API loop) + 4 Unseen OOD Red-Team (`OOD_R1..R4`: Firefox Playwright AI, residential rotating-UA custom-URL scraper, Firefox slow OAuth stuffer, Scrapy/axios/node-fetch/Wget)**: **`100.0%` tarpit recall (`195 / 195` windows)**.
  - **6-Server Unseen Tail Traffic (`1,974` windows)**: `0.35%` alert rate (`7 / 1,974`; `0.00%` on `evbets`/`evbets-stg`, `0.17%` on `dmluxury`, `0.27%` on `franzstore`, `0.43%` on `modernist`, `0.59%` on `nowhopstore`).
  - **50,000-Event / 10,000-Spoofed-IP Flood Soak**: drained in `1.72 s` (`29,086 events/sec`), bounded LRU, `0` crashes.
- **Rollout Guidance**: Start in `sentinel.mode = "shadow"` to audit real production alerts before promoting to `mode = "tarpit"`.

### Proxmox KVM Verified `pmaddwd` SIMD & Lock-Free IP-Sharded Multi-Core Scaling (Post-`v0.3.0`)

Measured identically BEFORE vs AFTER on the same ephemeral Proxmox KVM Debian 13 VM (`AMD Ryzen 9 9950X 16-Core`, `--cpu host --balloon 0`, ASLR off, `perf record`/`objdump`; `VM 906` purged cleanly) using the shipped `x86_64-unknown-linux-musl` Static PIE binary against `sentinel-v2.hmdl` across `8` concurrent Unix socket clients (prebuilt zero-overhead client payloads):

| Configuration | Binary Size (musl PIE) | Live `inf/s` (`events/s`) | Speedup vs `v0.3.0` | Linux `Pss` (idle -> peak) | Landlock `NoNewPrivs=1` | Idle CPU Ticks (`1s`) | Verdict SHA-256 Parity |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| **`v0.3.0` BEFORE** (`-Oz`, scalar, `1w`, `sleep(2ms)`) | `208,888 B` | `1,249.1` (`7,495`) | `1.00×` | `4.57 -> 17.54 MiB` | `1/1` | `0` | Exact (`fb4bc4690996d9bc`) |
| **Round 1** (`-O3` `dot4_rows_i8` `pmullw`, `poll(2)`, `--workers 1`) | `378,344 B` | `3,835.0` (`23,010`) | `3.07×` | `4.74 -> 17.71 MiB` | `1/1` | `0` | Exact (`284e098b067c243a`) |
| **Round 2 FINAL** (`-O3` `pmaddwd` `dot_row_i8` + branchless `round` + `4 KiB` read, `--workers 1`) | **`378,024 B`** | **`5,781.9`** (`34,692`) | **`4.63×`** | `4.75 -> 17.74 MiB` | `1/1` | `0` | Exact (`284e098b067c243a`) |
| **Round 2 FINAL** (`--workers 4`, `8k` infs / `48k` events) | `378,024 B` | **`22,814.2`** (`136,885`) | **`18.26×`** | `7.31 -> 20.30 MiB` | `5/5` | `0` | Exact (`284e098b067c243a`) |
| **Round 2 FINAL** (`--workers 8`, `8k` infs / `48k` events) | `378,024 B` | **`25,958.9`** (`155,753`) | **`20.78×`** | `7.86 -> 20.84 MiB` | `9/9` | `0` | Exact (`284e098b067c243a`) |
| **Round 2 FINAL** (`--workers auto`, `16w`, `8k` infs burst) | `378,024 B` | **`43,753.5`** (`262,521`) | **`35.03×`** | `8.93 -> 21.77 MiB` | `17/17` | `0` | Exact (`284e098b067c243a`) |
| **Round 2 FINAL** (`--workers auto`, `16w`, `32k` infs / `192k` events sustained; `-47.5%` `perf` cycles vs Round 1) | `378,024 B` | **`54,658.9`** (**`327,954`**) | **`43.76×`** | `11.10 -> 23.75 MiB` | **`17/17`** | **`0`** | Exact (`88d6f4ace3fed926`) |

### Proxmox KVM Verified Portable `x86-64` (SSE2) vs Optional `x86-64-v3` (AVX2 `vpmaddwd`) A/B

Measured identically BEFORE (`haldir-sentinel-linux-x64-musl`) vs AFTER (`haldir-sentinel-linux-x64-v3-musl`, `-C target-cpu=x86-64-v3`, zero `unsafe`, zero Rust code changes) on ephemeral Proxmox KVM Debian 13 (`AMD Ryzen 9 9950X 16-Core`, `--cpu host --balloon 0`, ASLR off; `VM 906` destroyed `--purge`) against `sentinel-v3.hmdl` over 8 concurrent Unix socket clients with Linux Landlock `ABI::V5` enabled (`13/13` `haldir-sentinel` unit tests passing under `-C target-cpu=x86-64-v3`):

- **Binary & Hardening**: `x64` `378,024 B` (`369.16 KiB`, `.tar.gz` `164,427 B`, `pmaddwd=8`, `vpmaddwd=0`) -> **`x64-v3` `392,232 B` (`383.04 KiB < 500 KiB` gate**, `.tar.gz` `167,719 B`, `pmaddwd=0`, **`vpmaddwd=7`**, `ymm_ops=10,434`, `Type=DYN`, `GNU_RELRO`, NX, `0 INTERP`, `0 NEEDED`).
- **Hardware vPMU `perf stat` (`--workers 1` pinned core `0`, `8,000` inferences)**: CPU cycles `7,719,780,432 -> 3,913,050,991` (**`-49.3%`**), instructions `28,097,745,463 -> 15,413,893,107` (**`-45.1%`**), IPC `3.64 -> 3.94`, user CPU time `1.300 s -> 0.621 s` (**`2.09×`**).

| Workload (`sentinel-v3.hmdl`, 3-run median) | Portable `x64` (SSE2) | Optional `x64-v3` (AVX2) | Speedup | Linux `Pss` (`x64-v3`) | Landlock / Idle Ticks | Verdict SHA-256 Parity |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| `--workers 1` (pinned core `0`, `8k` infs / `48k` ev) | `5,742.2 inf/s` (`0.1741 ms/inf`) | **`10,962.1 inf/s`** (**`0.0912 ms/inf`**, `65,772 ev/s`) | **`1.91×` (`+90.9%`)** | `4.76 -> 17.75 MiB` | `1/1` / `0` | **EXACT** (`8,000/8,000`, `bc22aca5421193df`) |
| `--workers 4` (`0-3`, `8k` infs / `48k` ev) | `20,509.1 inf/s` (`0.0488 ms/inf`) | **`39,491.2 inf/s`** (**`0.0253 ms/inf`**, `236,947 ev/s`) | **`1.93×` (`+92.6%`)** | `7.32 -> 20.36 MiB` | `5/5` / `0` | **EXACT** (`8,000/8,000`, `bc22aca5421193df`) |
| `--workers 8` (`0-7`, `16k` infs / `96k` ev) | `39,398.1 inf/s` (`0.0254 ms/inf`) | **`72,137.5 inf/s`** (**`0.0139 ms/inf`**, `432,825 ev/s`) | **`1.83×` (`+83.1%`)** | `7.87 -> 20.91 MiB` | `9/9` / `0` | **EXACT** (`16,000/16,000`, `c417418325a500a9`) |
| `--workers auto` (`16w`, `32k` infs / `192k` ev) | `63,129.4 inf/s` (`0.0158 ms/inf`) | **`89,707.0 inf/s`** (peak **`97,141.2`**, `538k–583k ev/s`) | **`1.42×` (`+42.1%`)** | `8.95 -> 23.96 MiB` | `17/17` / `0` | `31,998/32,000` (2 mid-flight sessions evicted from `256`-slot/shard LRU under 16-core host/client contention) |

### Full 7-Server `sentinel-v3.hmdl` Calibration, Signal Upgrades & Stealth Tarpit v2

- **Zero-PII Signal & Calibration Upgrades (wire- & `.hmdl` v1-compatible)**:
  - `haldir-sentinel-proto`: added `FLAG_UA_COHERENCE_MISMATCH` (`1 << 4`, spoofed desktop browser UAs missing all 5 standard browser headers), post-response status flags `FLAG_STATUS_4XX` / `FLAG_STATUS_404` / `FLAG_STATUS_AUTH_ERR` (`bits 5..=7`, wired into `haldir-http` inline proxy + `caddy_extract`), semantic path typing (`/wc-api/` & `/webhook` -> API `4`, `/?wc-ajax=` -> cart/checkout `2`), WooCommerce query API auth detection (`consumer_key` + `consumer_secret`), and social/uptime crawler bucketing (`facebookexternalhit`, `UptimeRobot` -> `6`).
  - `haldir-sentinel-train`: added label smoothing (`0.04`, finite-difference verified across all 38 tensors), `50%` status-bit dropout augmentation (preserving `forward_auth` parity), post-training validation-NLL temperature scaling (`calibrate.rs`, folded into `cls_head` prior to INT8 quantization at 0 runtime cost), confirmed real attacker extraction (`extract-caddy --mode attack` + `train --attacks`), empty `haldir_decision: ""` fix for passive Caddy nodes, and spoofed-Chrome filtering on benign extraction.
  - **7-Server Full Historical Training (`sentinel-v3.hmdl`, `model_id=56d8072d01791796fad17d9accc6aa88`, `ML-DSA-65` verified; temp `.hds` wiped)**: `2,663,288` historical requests across all 7 fleet servers (`150,247` real benign + `1,189` real confirmed attacks) + `84,000` synthetic = **`235,436` windows** -> zero-overlap grouped split **`193,181` train / `42,255` val**:
    - Held-out `tarpit (>= 60292 / 0.9200)`: **`benign_fpr = 0.0034%`** (`1 / 29,368`), **`attack_recall = 99.75%`** (`12,887` attacks; `100.00%` StealthAI, `99.98%` EvasiveScraper, `99.59%` SlowAttack); `shadow (>= 0.7500)`: `benign_fpr = 0.0136%`; `anomaly_mse_q16 = 43179` (`0.6589`).
    - Blind 7-server live unseen tail (`594` sessions): **`0.00%` FP** on human shoppers, webhooks, and `WooCommerce API Client-PHP` across all 7 sites (`0/69` `modernist`, `0/58` `franzstore`, `0/29` `nowhop`, `0/142` `funer24`, `0/7` `evbets`, `0/38` `evbets-stg`; `2` tarpit + `2` shadow on `dmluxury` all real probe/enum/empty-UA bots).
    - 19-scenario OOD & red-team A/B (`sentinel-v2` -> `sentinel-v3`, `570` windows + `160`-req 20-user CGNAT, bit-exact `1w` vs `4w` parity `b587decdd5e8275b`):
      - Hard Benign (`B1..B8`, `B10` ERP API, `B9` 20-user CGNAT): **`4.81% -> 0.00%` FPR (`0 / 270`, `B9 LvlA=0 LvlB=0 Anom=0 PASS`)**.
      - Precision @ TARPIT: **`89.76% -> 100.00%`**; F1 @ TARPIT: **`57.43% -> 88.89%`** (`100.0%` tarpit recall on `R1` Playwright fast, `R3` IPv6 `/64` rotating-UA, `R5` slow cred-stuffer `/wp-login.php`+`/my-account/`, `R6` WooCommerce card-testing, `R7a` GraphQL POST CLI, `R7b` REST GET CLI, `R8` L7 cache-bust search flood, and `R9` slow WP recon; `R2` human-mimic & `R4` CGNAT-safe fake-cookie rotating-UA remain covered by deterministic canaries & `wp_users_decoy`).
- **Haldir Stealth Tarpit v2 & Anti-`webfetch` Hardening**:
  - Removed LLM tarpit giveaways (`revision archive`, `paginated cursor`, `ref-...`, fake `Reference|Section|Status|Revision` table) in `tarpit/{maze,camouflage}.rs` in favor of site-native `<article class="entry-card">` + natural cache comments.
  - Added path-aware polymorphic exploit decoys (`exploit_traps/decoy.rs`, `waf_bridge.rs`): `/readme.txt` & `/changelog.txt` emit distinct per-plugin WordPress readme text with unique per-path stateless bearer canaries instead of repeated `AWS_ACCESS_KEY_ID` dumps; widened per-`(session, path, chunk)` tarpit jitter (`0.35×..1.65×`).
  - Added opt-in hot-reloadable `http.wp_users_decoy` (enabled in `haldir init --profile wordpress`): intercepts unauthenticated `/wp-json/wp/v2/users` (`webfetch` clean-IP recon) on request #1 with realistic synthetic WordPress author JSON + verifiable `/author/...` route canaries while allowing authenticated WP admins (`Cookie`/`Authorization`) transparently (`0%` FP).
