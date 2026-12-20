---
name: haldir-proxmox-profiling
description: Use when profiling Haldir latency, CPU, heap allocations, instruction counts, or binary size, or before and after any performance optimization pass.
---

# Haldir Proxmox KVM Function-Level Profiling Sandbox

**Core principle:** Never optimize blind, never estimate speedups from reading code, and never profile Rust workloads on macOS. Every optimization claim requires fresh **BEFORE vs AFTER** evidence captured inside an isolated, ephemeral **Proxmox KVM Linux VM** with real hardware vPMU counters, deterministic instruction counts, and per-function heap allocation profiles.

## Hard Rules

1. **Always use an ephemeral Proxmox KVM VM** (`./scripts/profile-proxmox.sh`), never local macOS (`kqueue`/ARM64/laptop thermal jitter) and never a live production server.
2. **Preserve all `AGENTS.md` invariants**: zero `unsafe` in userspace, zero panics (`unwrap_used`/`expect_used`/`panic`), `<= 300` lines/file in `crates/**/src/**/*.rs`, pure Sans-IO `haldir-core`, zero mocks, and never weaken TLA+, Kani, or DST guarantees.
3. **Always run BEFORE and AFTER identically** on the same Proxmox VM configuration (same CPU pinning, ASLR disabled, same corpus & iteration count), then diff with `--compare`.
4. **Always `--purge` the ephemeral VM when done** (`qm stop <vmid> && qm destroy <vmid> --purge`) and confirm `qm list` leaves existing host LXCs untouched.

## Sandbox Specification (Why Each Knob Matters)

| Layer | Setting | Purpose |
| --- | --- | --- |
| **Proxmox KVM** | `--cpu host --balloon 0 --cores 16 --memory 16384` | Passes physical vPMU (`perfmon_v2`, AVX2/AVX-512, SHA-NI, LBR) into guest, disables host memory-balloon reclaim jitter, and compiles `-O3`/LTO in seconds |
| **Guest Sysctls** | `perf_event_paranoid=-1`, `kptr_restrict=0`, `randomize_va_space=0` | Unlocks kernel+user symbol resolution and removes ASLR iCache/TLB layout noise |
| **Build Profile** | `RUSTFLAGS="-C force-frame-pointers=yes" cargo build --profile profiling --locked` | Full `-O3` codegen + `debug = "line-tables-only"` + frame pointers without bloating `[profile.release]` |
| **Core Pinning** | `setarch $(uname -m) -R taskset -c 0-1` (target), `taskset -c 2-3` (load gen) | Eliminates scheduler migration and cross-core interference |

## 4-Pillar Per-Function Profiling Workflow

Run the automated Proxmox sandbox script from the repo root:

```bash
# 1. BEFORE baseline (keeps VM alive for immediate A/B reuse)
bash scripts/profile-proxmox.sh --label before --keep-vm

# 2. Implement minimal, profile-justified, zero-behavior-change optimizations
#    Verify: ./scripts/check-agent-invariants.sh

# 3. AFTER measurement on the exact same pinned VM, then auto-purge VM
bash scripts/profile-proxmox.sh --label after --reuse-vm

# 4. Generate exact BEFORE vs AFTER delta report
bash scripts/profile-proxmox.sh --compare tmp/profiles/before tmp/profiles/after
```

If an error aborts mid-session while `--keep-vm` is active, tear down immediately:

```bash
bash scripts/profile-proxmox.sh --destroy-only
```

### What the 4 Pillars Capture Per Function

1. **Micro-Harness Latency (`ns/op`)**: `haldir-sim --example profile_harness` + `haldir-tetragon --example profile_tetragon` (all inputs/outputs wrapped in `std::hint::black_box`, real SQLite WAL tempfile, zero mocks).
2. **Hardware vPMU CPU (`perf stat` + `perf record --call-graph fp -F 999`)**: true `cycles`, `instructions`, `IPC`, `cache-misses`, `branch-misses`, plus top self/inclusive Rust symbols.
3. **Deterministic Instruction Counts (`valgrind --tool=callgrind` + `callgrind_annotate`)**: exact `Ir` per function — immune to CPU frequency scaling noise.
4. **Per-Function Heap Allocations (`heaptrack` + `heaptrack_print`)**: exact total allocations, temporary allocations, bytes allocated, and hottest allocation call-sites.
5. **Live HTTP Load Profile**: real `haldir` binary pinned to cores `0-1` under concurrent `/_haldir/check` + `inline` traffic from cores `2-3` (`req/s`, `p50`/`p99` ms, RSS, live `perf report` on `haldir` PID, stripped release binary size).

## Rationalizations to Reject

| Excuse | Reality |
| --- | --- |
| "I can estimate the % speedup by reading the code" | Static estimates are frequently wrong due to LLVM inlining, branch prediction, and cache effects. Measure in Proxmox first. |
| "Let me quickly run `cargo bench` or `samply` on macOS" | macOS has different ABI, allocator, syscall layer (`kqueue` vs `epoll`), and CPU. Always use the Proxmox Linux KVM sandbox. |
| "Wall-clock `wrk` is enough; skip `callgrind` and `heaptrack`" | Wall-clock alone masks temporary allocation churn and hides small hot-path regressions behind socket overhead. Always collect all 4 pillars. |
| "Leave the VM running for later" | Orphaned VMs waste Proxmox RAM/ZFS. Always purge (`--destroy-only` or default cleanup trap) before finishing. |

## Red Flags — STOP

- Claiming `"~X% faster"` or `"eliminates N allocs"` without attaching BEFORE vs AFTER `tmp/profiles/` numbers from Proxmox.
- Optimizing a function that accounts for `< 1%` of `perf`/`callgrind`/`heaptrack` while ignoring the top hotspot.
- Weakening constant-time `subtle` comparisons, `PassiveOnlySanitizer`, `BanTable` RCU isolation, or `actor` offense-count retention to chase microbenchmark numbers.
- Running `perf` on a Proxmox VM created without `--cpu host` (hardware counters silently degrade or fail).
