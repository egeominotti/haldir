---
name: haldir-rust-hardening
description: Use when hardening Haldir's Rust supply chain, binary build/linker flags, Linux kernel self-sandboxing (Landlock), coverage-guided fuzzing, or multithreaded concurrency and lock-ordering invariants.
---

# Haldir Rust Critical-Infrastructure Hardening

Apply these rules whenever touching dependencies, CI/release pipelines, untrusted parsers, Linux confinement, or concurrent runtime state.

## 1. Supply-Chain Gates

- **Policy file**: `deny.toml` enforces `[advisories]` (RustSec DB, `yanked = "deny"`, `unmaintained = "workspace"` so real CVEs always fail CI without transitive-notice flakes), `[licenses]` (explicit OSI/permissive SPDX allowlist), `[bans]` (`wildcards = "deny"`, explicit bans on `ring`, `mockall`, `mockito`, `wiremock`), and `[sources]` (crates.io only; unknown registries and git sources denied).
- **CI enforcement** (`.github/workflows/ci.yml` `supply-chain-and-security` job):
  ```bash
  cargo deny --locked --all-features check advisories bans licenses sources
  cargo audit
  ```
- **Signed CycloneDX 1.5 SBOM**: `.github/workflows/release.yml` generates a deterministic `haldir-sbom.cdx.json` from `Cargo.lock` (with `pkg:cargo/<name>@<version>` PURLs, SHA-256 hashes, and dependency edges), records it in `SHA256SUMS`, attests it with `actions/attest-build-provenance`, and publishes it with the GitHub Release.
- **Zero `ring` / NIST PQ crypto**: never enable a `ring` feature in any `Cargo.toml`; use `aws-lc-rs` (`X25519MLKEM768`), `russh` (`kex-sntrup` / `mlkem768x25519`), and `fips204` (`ML-DSA-65`).

## 2. Coverage-Guided Fuzzing (`fuzz/`)

- `fuzz/` is an excluded workspace crate (`Cargo.toml` `[workspace] exclude`) containing 7 `libfuzzer-sys` targets covering every untrusted parser and deception boundary:
  - `fuzz_canonical` (`normalize_path`, `normalize_path_cow`, `contains_encoded_or_raw_null` + cow/owned parity)
  - `fuzz_proxy_v2` (`parse_proxy_v2_header` + consumed-length bounds)
  - `fuzz_sanitizer` (`PassiveOnlySanitizer::sanitize`)
  - `fuzz_camouflage` (`CamouflageProfile::extract_from_samples` + `CognitiveTarpit::generate_http_node`)
  - `fuzz_exploit_traps` (`detect_exploit_with_source` + `render_exploit_decoy`)
  - `fuzz_vfs_shell` (`VirtualFs::execute_builtin` + pipeline dispatch + `MAX_SHELL_OUTPUT_BYTES` and VFS quota bounds)
  - `fuzz_tetragon_json` (`haldir_tetragon::map_json_event` / `map_json_event_with_forensics`)
- Run any target locally with nightly `cargo-fuzz`:
  ```bash
  cargo +nightly fuzz run <target> -- -max_total_time=60
  ```
- Whenever adding a new untrusted parser, decoder, or deception generator, add or extend a fuzz target in `fuzz/fuzz_targets/` and keep every target panic-free (no `.unwrap()` / `.expect()`; assert only true safety invariants).

## 3. Linux Binary Hardening

- **Release profile** (`Cargo.toml` `[profile.release]`): `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = "symbols"`.
- **glibc targets** (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`): build with Full RELRO + BIND_NOW + PIE:
  ```bash
  RUSTFLAGS="-C relocation-model=pic -C link-arg=-Wl,-z,relro,-z,now"
  ```
  Verify with `readelf -h -l -d "$BIN"` (`Type: DYN`, `GNU_RELRO`, `BIND_NOW` / `NOW`).
- **musl targets** (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`): build as Static PIE:
  ```bash
  RUSTFLAGS="-C target-feature=+crt-static -C relocation-model=pic"
  ```
  Verify `Type: DYN`, no `INTERP` segment, and no `NEEDED` shared libraries.

## 4. Kernel Self-Sandboxing (Linux Landlock)

- Implement process-level Linux filesystem confinement in `crates/haldir-cli/src/sandbox.rs` using a safe pure-Rust Landlock wrapper — **zero `unsafe`** (`unsafe_code = "forbid"` in workspace root).
- Apply Landlock ruleset **after** loading config, TLS PEM files, canary secrets, and binding listeners/eBPF maps, granting minimum required access only to:
  - SQLite WAL database directory (`storage.db_path` parent, read/write/create/remove for `-wal`/`-shm` sidecars)
  - Audit JSONL directory (`observability.audit_log_path` parent, if configured)
  - Tetragon JSONL log path (read-only, if configured)
  - Minimal system read paths required by TLS trust / runtime (`/etc/ssl`, `/etc/resolv.conf`, `/etc/hosts` where needed)
- Handle older kernels without Landlock gracefully (best-effort ABI negotiation with explicit structured warning/metric) without weakening `systemd` / container confinement (`NoNewPrivileges=true`, `ProtectSystem=strict`, `cap_drop: [ALL]`).

## 5. Concurrency, Lock Hierarchy & Stress Testing

- **Strictly acyclic lock order**: always acquire `actors` before `BanTable::write_mu` (`crates/haldir-http/src/persist.rs`, `crates/haldir-http/src/admin_ops.rs`, `crates/haldir-ssh/src/persist.rs`). Never acquire `actors` while holding `BanTable::write_mu`.
- **Lock-free hot path**: `BanTable` (`crates/haldir-enforce/src/ban_table/mod.rs`) serves O(1) lookups via `ArcSwap<BanSnapshot>::load()` and serializes CoW snapshots behind a single `write_mu: Mutex<u64>`.
- **Zero `std::sync::Mutex` across `.await`**: keep `std::sync::MutexGuard` scoped strictly inside synchronous blocks and drop before any `.await`. Use `tokio::sync::Mutex` only for genuine cross-await serialization (e.g., `CorePipelineSink::serialize_mu`).
- **Poison recovery without panics**: use `.lock().unwrap_or_else(PoisonError::into_inner)` — never `.unwrap()`.
- **Multithreaded stress tests**: test concurrent `BanTable` reads/writes, concurrent HTTP/SSH/admin revocation races, and SQLite WAL contention against real tempfiles and real loopback sockets (Zero Mocks).

## 6. Rationalizations to Reject

| Rationalization | Reality |
| --- | --- |
| "Unit tests cover the parser; fuzzing is overkill" | Hand-written tests miss multi-layer percent encodings, malformed UTF-8/JSON nesting, and slice-boundary panics. Fuzz every untrusted input boundary. |
| "Just ignore `cargo-deny` bans for one transitive dep" | `ring` or mock crates leak silently via default features. Inspect `cargo tree` and disable default features instead of weakening `deny.toml`. |
| "Static musl doesn't need PIE" | Static PIE (`-C target-feature=+crt-static -C relocation-model=pic`) gives ASLR with zero dynamic loader attack surface. |
| "Holding a `std::sync::Mutex` briefly across `.await` is fine" | Blocking a Tokio worker thread under contention deadlocks or stalls inline fail-open budgets. Drop the guard before `.await`. |
| "Systemd already sandboxes Haldir, Landlock is redundant" | Defense-in-depth protects bare-metal, container, and non-systemd deployments even when operators misconfigure host units. |

## 7. Red Flags Checklist

- [ ] `deny.toml` passes `cargo deny --locked --all-features check advisories bans licenses sources` and `cargo audit` finds 0 CVEs.
- [ ] Every new untrusted parser/decoder has a panic-free target in `fuzz/fuzz_targets/` and `cargo metadata --manifest-path fuzz/Cargo.toml --no-deps` succeeds.
- [ ] Release workflow builds glibc binaries with Full RELRO + PIE and musl binaries as Static PIE, verified via `readelf`.
- [ ] Release workflow attaches and attests `haldir-sbom.cdx.json` alongside `SHA256SUMS`.
- [ ] No `std::sync::MutexGuard` crosses `.await`, no cycle violates `actors -> BanTable::write_mu`, and zero `unsafe` exists in userspace crates.
- [ ] `./scripts/check-agent-invariants.sh` passes 7/7.
