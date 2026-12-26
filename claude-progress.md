# Haldir Session Progress & Handoff Log

Repository-local continuity log for autonomous agents and human operators. Update this file at the end of every bounded work slice before handing off.

## Whole-Codebase Bug Hunt (on `main` after `v0.3.7`, not released)

- **Scope**: 186 confirmed findings from a review of every crate, the scripts and the deploy files, plus follow-ups found while fixing them. Each fix has a regression test and was reviewed by a second agent. User-visible changes and upgrade notes are in `CHANGELOG.md`.
- **Containment changes were modelled first**: new `HaldirOutbox.tla` (delivery order) and `HaldirRelease.tla` (how a ban leaves the drivers), unbans in `HaldirSafety.tla`, the per-client share in `HaldirRouter.tla`. The Rust trace exporter has no unban step yet.
- **Permanent bypass guard**: `no_layer_is_bypassed_by_raw_bytes_repeated_headers_or_conflicting_uris` (`crates/haldir-http/tests/inbound_request_view_real.rs`) sends every layer raw bytes, repeated headers and conflicting URIs in both modes, and the same to harmless requests. **Add a probe for each new inspecting layer.** It found two gaps that the review had missed.
- **Local gates (macOS)**: invariants, clippy, 1035 workspace tests, installer and ops tests, 13 TLA+ configurations, DST (200 seeds x 1000 ticks), Honeyval. The fuzz targets compile; the fuzzers were not run.
- **Linux container**: workspace tests, and the real `nft` in its own network namespace: table creation, address, prefix and overlapping bans, unbans, allowlist reload, restore after the table was lost, other tables untouched.
- **Not run**: the Proxmox matrix `D01..D19`, real XDP, Tetragon, `pf`, Cloudflare and CrowdSec, and hot-path profiling. The WAF now inspects more bytes, so profile before claiming performance numbers.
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
