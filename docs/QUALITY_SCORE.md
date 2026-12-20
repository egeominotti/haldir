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
| **Core FSM & Canaries** (`haldir-core`) | **A** | TLA+ (`HaldirSafety`, `HaldirRouter`, `HaldirSafetyTrace`), 13 `haldir-core` + 2 `haldir-ebpf-common` (15 total) Kani proofs, `proptest`, 200-seed DST, Honeyval eval, SIMD Teddy prefilter | Keep hot path zero-alloc on clean traffic |
| **Zero-Fingerprint Stealth** (`haldir-core`, `haldir-http`, `haldir-ssh`) | **A** | `zero_fingerprint_real.rs`, `auth_policy.rs`, Envoy stealth fix, live Linux 6.12 KVM 7-stage audit (0 leaks across 10 surfaces, polymorphic paths, Base64 key clean) | Verified live on KVM (`proxmox-e2e-012`) |
| **Opt-In Zero-Rule WAF** (`haldir-core::waf`, `haldir-http`) | **A** | `zero_rule_waf.rs`, `zero_rule_waf_real.rs`, `fuzz_waf.rs`, SQLi/XSS/Shell/XXE/SSTI/NoSQLi + `multipart/form-data`, live Linux 6.12 KVM 9/9 evasion suite + 0.00% FP Italian WooCommerce | Verified live on KVM (`proxmox-e2e-012`) |
| **HTTP Perimeter & Modern Protocols** (`haldir-http`, `deploy/proxies/`) | **A** | HTTP/1.0, HTTP/1.1, HTTP/2 (`h2`/`h2c`), HTTP/3 (`h3`/QUIC over `aws-lc-rs`), WebSocket (`101`), live `SIGHUP` TLS cert rotation, `DeceptionLlm::simulate_http`, red-team smuggling/CSRF/DNS-rebinding tests, `test-install.sh`, 6 proxy templates | Keep `deploy/proxies/` and embedded `scripts/install.sh` snippets synced |
| **SSH Strict Honeypot & Fake OS VFS** (`haldir-ssh`, `haldir-core::vfs`) | **A** | Inline `start_stream` (zero FD leaks), 64 KiB pipeline cap, Ubuntu 24.04 VFS, live `SshReloadHandle`, HoneypotBuster 0/6 & 0/3 random pubkey immunity, lateral-movement tests, `fuzz_vfs_shell` | Verified live on KVM (`proxmox-e2e-012`) |
| **Network Decoy Services** (`[decoy_services]`, `haldir-decoy`) | **A** | `decoy_services_real.rs` (real TCP Redis/MySQL/PostgreSQL v3/ES + live `DecoyReloadHandle`), 4 `fuzz_decoy_*` targets, live Linux 6.12 KVM cross-IP AKIA replay campaign | Verified live on KVM (`proxmox-e2e-012`) |
| **Tetragon & eBPF/XDP** (`haldir-tetragon`, `haldir-ebpf`, `haldir-enforce`) | **A** | 2 Kani proofs (`evaluate_xdp_lookup`, `evaluate_xdp_lookup_with_cidr`), `LpmTrie` allowlist + exact/CIDR blocklists (`DropCidr`), `PerCpuArray<XdpStats, 1>`, multi-NIC attach, `TetragonReloadHandle`, QinQ VLAN, `fuzz_tetragon_json` | Keep BTF map ABI aligned with `haldir-ebpf-common` |
| **Storage & Outbox** (`haldir-storage`, `haldir-enforce`) | **A** | Real SQLite WAL single-writer, `PRAGMA temp_store = MEMORY`, `llm_call_events` tracking, CIDR unban, `0600` symlink-safe DB/WAL/SHM, poison-pill dead-lettering, `O(N)` `apply_batch` | None known |
| **Supply Chain, Landlock & Fuzzing** (`deny.toml`, `sandbox.rs`, `fuzz/`) | **A** | `cargo-deny`/`cargo-audit` CI (zero `ring`), CycloneDX 1.5 SBOM + Sigstore, `readelf` Full RELRO/BIND_NOW/PIE, pre-Tokio Landlock `ABI::V5` (`haldir_landlock_enforced=1` on Linux 6.12 + root `/` guard), 12 libFuzzer targets | Verified live on KVM (`proxmox-e2e-012`) |
| **CLI, TUI & Forensic Reports** (`haldir-cli`) | **A** | `siem_logging.rs`, `day2_ops.rs`, `report_forensics.rs` (real `defender_llm_calls`), `concurrency_stress.rs`, `top_and_profiles.rs` (XDP/H3/WS/LLM/PG telemetry), CIDR bans CLI, live `SIGHUP` across all subsystems | Verified live on KVM (`proxmox-e2e-012`) |

## 3. Architectural Layers Scorecard

| Layer | Crates | Grade | Notes |
| --- | --- | --- | --- |
| **Layer 0 — Pure Sans-IO Core & Kernel ABI** | `haldir-core`, `haldir-ebpf-common` | **A** | Zero I/O, zero async, zero panics, 15 Kani proofs, TLA+ trace refined |
| **Layer 1 — Persistence, LLM & Enforce** | `haldir-storage`, `haldir-llm`, `haldir-enforce`, `haldir-ebpf` | **A** | Lock-free `ArcSwap<BanSnapshot>` + CIDR, multi-NIC XDP + `PerCpuArray` stats, strict `actors -> write_mu` order, `0600` WAL |
| **Layer 2 — Surface Adapters** | `haldir-http`, `haldir-ssh`, `haldir-tetragon`, `haldir-decoy` | **A** | Zero sibling coupling enforced across all 4 surface adapters; HTTP/1.0-3 + WS + live `SIGHUP` reload |
| **Layer 3 — Verification & Composition Root** | `haldir-sim`, `fuzz/`, `haldir-cli` | **A** | Sole composition root, 12 fuzz targets, Harness Engineering 8/8 checks wired & verified |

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
