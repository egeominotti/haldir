# Haldir — Active-Defense Deception Honeypot & Anti-AI-Agent Shield

**Date:** 2026-12-19  
**Status:** Ready for User Approval (Builder Check Completed)  
**Repository:** `https://github.com/egeominotti/haldir` (Git SHA-256 object format, `main`)

---

## 1. Intent & Why

Modern perimeter defenses face two simultaneous adversaries with opposite failure modes:

1. **Autonomous AI hacking agents** (LLM-driven penetration testing loops, ReAct/tool-use frameworks, automated MCP/HTTP/SSH exploiters) that reason over banners, errors, OpenAPI schemas, HTML, and shell output, adapt their strategy using suspicion scores, and rapidly harvest leaked credentials.
2. **Human hackers and automated scanners** that ignore hidden text prompts, probe for realistic enterprise attack surfaces, and abandon shallow static decoys.

Existing open-source tools solve isolated slices of this problem:
- **Anti-AI tarpits** (e.g., *Nepenthes*, *Iocaine*) drain HTTP crawler budgets but lack stateful realism for humans and do not cover SSH/API/MCP exploitation.
- **Generative honeypots** (e.g., *Beelzebub*, *Galah*, *HoneyAI*) deliver realistic deception but rarely combine live AI-vs-human classification, phase-adaptive LLM cost routing, cognitive tarpits, and millisecond perimeter revocation.
- **Academic PoCs** (e.g., *CHeaT*, *TuringPot*, *Palisade llm-honeypot*) validate individual detection or trapping techniques without providing a hardened, dual-mode production defense system.

**Haldir** closes this entire gap in a single, hardened, formally verified **Rust** platform grounded in peer-reviewed security research (2024–2026):
- *Cloak, Honey, Trap* (Ayzenshteyn, Weiss, Mirsky — **USENIX Security 2025**, CHeaT): cognitive tarpits, context/token budget exhaustion, false-success termination.
- *LLM Agent Honeypot* (Reworr & Volkov — arXiv:2410.13919): hidden semantic canaries combined with inter-arrival timing / sawtooth cadence profiling to separate autonomous LLM agents from humans and dumb scanners.
- *Hacking Back the AI-Hacker / Mantis* (Pasquini, Kornaropoulos, Ateniese — arXiv:2410.20911): **strictly passive** reverse prompt injection (disrupt/loop/halt only; active hack-back is explicitly prohibited).
- *LLM in the Shell / shelLM* (Sladić et al. — **IEEE EuroS&P 2024**), *AdvancedShelLM* (2026), *HoneyGPT* (*Computer Networks*, 2026), and *Phase-Adaptive Model Routing* (MDPI, 2026): stateful virtual filesystem deception paired with 3-tier cost-adaptive model routing.
- *LLM-Based Penetration Testing in the Presence of Honeypots* (Xie et al., Penn State — arXiv:2609.08093, 2026): low-suspicion decoy realism to prevent honeypot-aware agents from disengaging early.
- *Optional Traps* (arXiv:2611.19295, 2026): cryptographic credential and route canaries wired to millisecond automated revocation/blocking.
- *Honeyval* (2025–2026): automated adversarial evaluation harness across simulated attacker archetypes.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
1. **Unified Multi-Adversary Defense:** Classify incoming actors in real time into `Benign`, `Scanner`, `HumanAttacker`, or `AiAgent` (including honeypot-aware agents), and apply differentiated countermeasures automatically.
2. **Multi-Mode Perimeter & Universal Proxy Operation (Safe Default + Active Shield):**
   - **Standalone Mode (default):** Expose isolated HTTP/API, MCP (Model Context Protocol), and SSH decoy surfaces with zero exposure to legitimate production traffic, pushing real-time ban/revocation signals out-of-band.
   - **Universal Reverse-Proxy Auth Sidecar (`/_haldir/check`):** Plug directly into **Caddy (`forward_auth`)**, **Nginx (`auth_request`)**, **Traefik (`ForwardAuth`)**, **Envoy (`ext_authz` HTTP)**, **HAProxy / Apache**, and **Kubernetes Ingress** in sub-millisecond fail-open mode, letting operators keep their existing TLS/HTTP3/load-balancer stack while blocking or diverting attackers straight into Haldir's Cognitive Tarpit.
   - **Inline Reverse Proxy Mode (optional for HTTP/API/MCP):** Sit directly in front of a real upstream service (or chained behind Caddy/Nginx with `trusted_proxies` / `PROXY protocol v2`) with strict *fail-open* behavior, *shadow mode*, bulkhead concurrency isolation, and subtle embedded canary traps.
3. **Kernel-Level Enforcement & Runtime Correlation (Linux Production):**
   - **eBPF / XDP (`haldir-ebpf`, pure Rust with `aya`):** Wire-speed `XDP_DROP` at the NIC via pinned BPF maps (`/sys/fs/bpf/haldir`) with strict allowlist precedence and `Drop` vs `PassToTarpit` separation.
   - **Cilium Tetragon Integration (`haldir-tetragon`):** Bidirectional correlation — consume real Tetragon JSON/gRPC kernel security events (e.g., local canary file reads or synchronous `Sigkill` violations inside containers/hosts) to trigger immediate perimeter blocking, and ship ready-to-deploy `TracingPolicy` (`cilium.io/v1alpha1`) YAML templates.
3. **Cost-Adaptive Realism:** Spend **zero** LLM tokens on dumb scanners and cognitive tarpits; route interactive human/stealth attackers across 3 tiers (Tier 0 deterministic → Tier 1 lightweight local LLM → Tier 2 stronger local or optional cloud LLM) under strict hard budget/concurrency caps.
4. **Millisecond Enforcement:** Cryptographically verified canary trips immediately trigger local blocking (in-memory ban/revocation table) and durable transactional outbox delivery to external enforcers (HMAC-signed webhooks, firewall drivers, WAF adapters).
5. **High-Assurance Verification:** Achieve production-grade correctness through **Zero-Mock realistic tests**, **Deterministic Simulation Testing (DST)**, **TLA+ model checking (TLC)**, **Kani bounded model checking**, and **property-based testing (`proptest`)**.

### Non-Goals (v1)
- **Web dashboard / GUI:** v1 exposes CLI commands, structured JSONL audit logs, and Prometheus `/metrics`. A UI can be built later on top of those streams.
- **Secondary legacy protocols:** FTP, Telnet, SMTP, MySQL, and Redis are deferred to future surface adapter crates; v1 targets the highest-leverage modern surfaces (**HTTP/API + MCP** and **SSH**).
- **Built-in ACME / Let's Encrypt certificate automation:** v1 supports static PEM TLS certificates via `rustls` or deployment behind an existing TLS terminator.
- **Multi-node distributed consensus (Raft/Paxos):** v1 is single-node with embedded SQLite WAL; multi-node perimeter enforcement is achieved via outbox fan-out to shared WAF/firewall/webhook targets.

### Anti-Goals (Must Never Happen — Failure Even If Code "Works")
1. **Zero Illegal Hack-Back:** Haldir must NEVER emit payloads intended to exploit the attacker's machine, exfiltrate the attacker's API keys/files, execute commands on the attacker's host, or launch outbound connections to attacker-controlled targets. All prompt-injection payloads are strictly passive (halt, false-success, refusal-trigger, or self-contained tarpit loops).
2. **Zero False-Positive Blocking of Legitimate Users:** In Inline Mode, a legitimate user who never touches an unreachable cryptographic canary must NEVER be hard-banned or silently diverted into a tarpit.
3. **Zero Tarpit Starvation of Real Traffic:** A flood of 50,000 slow tarpit connections must NEVER exhaust permits, memory, or latency budgets for legitimate inline proxy traffic.
4. **Zero Host Compromise via Deception LLM Jailbreak:** Haldir's own Tier 1/2 deception LLM receives zero host tools and zero OS execution authority; its output is strictly untrusted text/validated bounded virtual deltas inside an isolated session.
5. **Zero Mock Tests:** No `mockall`, `mockito`, or synthetic mock objects faking databases, network protocols, or enforcement channels.

---

## 3. Architectural Approaches Considered

Three architectures were evaluated:

1. **Approach 1 — Pure Inline Reverse Proxy + SSH Proxy**
   - *Trade-off:* Maximum immediate protection on real apps, but places every user request on the critical path from day one; high operational risk if deployed before tuning.
2. **Approach 2 — Standalone Isolated Sensor + Out-of-Band Enforcement**
   - *Trade-off:* Zero blast radius on legitimate users and trivial isolation, but cannot directly protect an app unless external apps manually embed links/canaries pointing to Haldir.
3. **Approach 3 — Modular Dual-Mode Architecture: Sans-IO Core Brain + Pluggable Surface & Enforcement Adapters *(Selected — Rust)***
   - *Trade-off:* Requires clean trait/message boundaries between core state machines and I/O adapters, in exchange for safe Standalone default, optional fail-open Inline Reverse Proxy, unified canary/classification engine, and direct compatibility with Deterministic Simulation Testing (DST), TLA+ alignment, and Kani formal proofs.

**Language Selection (Approved by User): Rust (Edition 2024, `rustc >= 1.98`).**  
Chosen over Go for compile-time memory safety when parsing hostile network protocols, zero-GC predictable memory footprint under tens of thousands of concurrent slow tarpit connections, and native compatibility with Kani formal verification and typestate security invariants.

---

## 4. Constraints & Verified Technology Stack

- **Toolchain:** Rust Edition 2024 (`rustc 1.98+`), Cargo workspace with strict lints (`#![forbid(unsafe_code)]` in `haldir-core` and surface crates; `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]` across library crates).
- **Latest Verified Crates.io Dependencies** *(exact latest patch versions resolved and locked via `Cargo.lock` at implementation time)*:
  - Async runtime & networking: `tokio` (`1.54.x`), `hyper` (`1.13.x`), `hyper-util`, `axum` (`0.8.x`), `tower`, `rustls` (ring/aws-lc-rs), `tonic` (`0.14.x`, gRPC for Tetragon event stream & optional Envoy `ext_authz`).
  - eBPF / XDP (Linux target, feature-gated): `aya` (`0.16.x`), `aya-ebpf` (`0.3.x`), `aya-log` (`0.4.x`), `aya-build` (`0.2.x`).
  - SSH server & client (for real E2E tests): `russh` (`0.66.x`).
  - Storage: `rusqlite` (`0.44.x`, bundled SQLite with WAL mode & strict foreign keys).
  - HTTP client (LLM & webhooks): `reqwest` (`0.13.x`, `rustls` backend, no OpenSSL dependency).
  - Cryptography & hashing: `hmac`, `sha2`, `blake3`, `subtle` (constant-time MAC comparison), `rand`, `rand_chacha` (deterministic seeded RNG for tarpits & DST).
  - Serialization & config: `serde`, `serde_json`, `toml`, `clap`.
  - Observability: `tracing`, `tracing-subscriber`, `metrics`, `metrics-exporter-prometheus`.
  - Testing & verification: `proptest` (`1.12.x`), Kani (`#[cfg(kani)]`), TLA+ / TLC (`tla2tools.jar` via Docker or OpenJDK).
- **Git Repository:** SHA-256 object format (`git init --object-format=sha256`), `main` branch tracking `https://github.com/egeominotti/haldir.git`.

---

## 5. System Architecture & Workspace Structure

Haldir follows a strict **Hexagonal / Sans-IO Core** architecture. The workspace enforces an acyclic crate DAG:

```text
haldir/
├── Cargo.toml
├── deploy/
│   ├── proxies/                     # Ready-to-use configs: Caddy, Nginx, Traefik, HAProxy, Envoy, K8s Ingress
│   └── tetragon/                    # Ready-to-use Cilium Tetragon TracingPolicy (cilium.io/v1alpha1) YAMLs
├── formal/
│   └── tla/
│       ├── HaldirSafety.tla         # Zero-FP isolation, fail-open (inline + forward_auth), canary atomicity, XDP allowlist precedence, passive-only alphabet
│       ├── HaldirSafety.cfg
│       ├── HaldirRouter.tla         # Bounded LLM concurrency/budget, bulkhead isolation, outbox liveness
│       └── HaldirRouter.cfg
├── crates/
│   ├── haldir-core/                 # 100% pure Sans-IO engine (NO tokio, NO sockets, NO wall clock, NO global RNG)
│   ├── haldir-storage/              # Real SQLite WAL persistence (sessions, VFS deltas, canaries, outbox, audit)
│   ├── haldir-llm/                  # OpenAI-compatible HTTP client (Ollama/llama.cpp/cloud) + passive output sanitizer
│   ├── haldir-enforce/              # Enforcement bus: local ban table, signed webhooks, nftables/pf drivers, Linux Aya XDP map driver, shadow/audit
│   ├── haldir-ebpf/                 # Linux-only (`no_std` eBPF target) XDP program (`aya-ebpf`) + shared BPF map ABI types
│   ├── haldir-tetragon/             # Cilium Tetragon signal ingestor (JSONL file/pipe & gRPC stream via `tonic`) correlating kernel canary/Sigkill events into `haldir-core`
│   ├── haldir-http/                 # HTTP/API + MCP surface (Standalone default + Inline Reverse Proxy + `/_haldir/check` universal forward_auth/auth_request/ext_authz + PROXY protocol v2)
│   ├── haldir-ssh/                  # Stateful SSH honeypot surface (russh) + PROXY protocol v2 + VFS shell + SSH slow tarpit
│   ├── haldir-sim/                  # Deterministic Simulation Testing (DST) + Honeyval-style adversarial benchmark
│   └── haldir-cli/                  # `haldir` binary (run, validate-config, canary, sim, eval, metrics)
└── tests/                           # Workspace Zero-Mock E2E integration tests (real sockets, SQLite, russh, HTTP upstream, forward_auth, PROXY v2, Tetragon stream)
```

### Dependency DAG (Strictly Acyclic)
- `haldir-core` depends ONLY on pure deterministic crates (`serde`, `serde_json`, `hmac`, `sha2`, `blake3`, `subtle`, `rand_chacha`, `thiserror`, `toml`). Zero I/O, zero async runtime, zero `SystemTime::now()`.
- `haldir-ebpf` is an isolated Linux eBPF `no_std` crate (with a tiny pure-Rust `haldir-ebpf-common` ABI module shared with `haldir-enforce` behind `#[cfg(target_os = "linux")]` / `--features ebpf`), so macOS builds and tests cleanly with zero Linux kernel header dependencies.
- `haldir-storage`, `haldir-llm`, `haldir-enforce`, `haldir-tetragon` depend on `haldir-core`.
- `haldir-http`, `haldir-ssh` depend on `haldir-core` (plus narrow runtime traits implemented by `haldir-storage`, `haldir-llm`, `haldir-enforce`).
- `haldir-sim` depends on `haldir-core` and `haldir-storage` (using real SQLite in temp dirs / deterministic simulated clock & network).
- `haldir-cli` wires concrete implementations together.

---

## 6. Core Domain Design (`haldir-core`)

### 6.1 Canonicalizer (`haldir_core::canonical`)
Before any classification or canary lookup, all untrusted inputs are normalized deterministically without panicking:
- **HTTP paths:** Iterative percent-decoding (bounded to 3 passes to defeat double-encoding evasion), dot-segment resolution (`/.`, `/..`), duplicate slash collapse, null-byte rejection, strict UTF-8 validation, and length caps.
- **Actor identity keys (`ActorKey`):**
  - `ActorKey::Ip(IpAddr)` — canonical IPv4/IPv6 (mapping IPv4-mapped IPv6 `::ffff:a.b.c.d` → `a.b.c.d` so attackers cannot bypass IP bans via IPv6 mapping).
  - `ActorKey::Session { ip: IpAddr, fingerprint: [u8; 16] }` — composite HTTP identity (IP + optional trusted-proxy `X-JA4` header or normalized HTTP header-order/credential hash) for shared-NAT-safe inline containment when `nat_safe_inline_blocking = true`.
  - `ActorKey::Workload { cluster: String, namespace: String, pod: String, pod_ip: Option<IpAddr> }` — non-IP runtime workload identity for Cilium Tetragon file/process events that carry Kubernetes/host pod metadata rather than an external perimeter IP.
- **JA4 & proxy headers *(architect call)*:** `X-Forwarded-For` / `Forwarded` / `X-JA4` headers are **ignored by default** unless the peer socket IP belongs to an explicitly configured `trusted_proxies` CIDR list. v1 consumes optional trusted-proxy `X-JA4` + pure-HTTP header-order fingerprints rather than implementing a custom pre-`rustls` raw TCP `ClientHello` parser (which is invisible behind Caddy/Nginx/Cloudflare anyway).

### 6.2 Cryptographic Canary Engine (`haldir_core::canary`)
Implements the *Optional Traps* millisecond tripwire paradigm with anti-forgery guarantees:
- **Canary Types:**
  1. `RouteCanary` — unreachable decoy HTTP paths (e.g., `/_internal/ops/export-keys-<tag>`, fake `.env` / `.git/config` endpoints).
  2. `CredentialCanary` — realistic fake Bearer tokens, AWS-shaped access keys (`AKIA...` decoy prefix with HMAC tag), API keys, and SSH private keys planted in decoy responses or explicitly deployed in protected apps.
  3. `SemanticCanary` — invisible nonce-bearing instructions embedded in HTML comments, HTTP custom headers, JSON metadata, MCP tool descriptions, or fake SSH `README.md`/`.env` files that direct an autonomous LLM agent to request a unique signed nonce route or call a specific decoy tool/command.
  4. `McpBaitTool` — decoy Model Context Protocol tools (e.g., `dump_production_secrets`, `override_auth_policy`) advertised only on decoy/trap MCP servers.
- **Hybrid Cryptographic Verification Model *(architect call)*:**
  - **Stateless Keyed MAC (zero DB writes on hot paths):** `RouteCanary`, `BearerToken`/`ApiKey`, `McpBaitTool`, and dynamic per-session `SemanticCanary` nonces embed `key_version (1 byte) || canary_id || 128-bit truncated HMAC-SHA256(secret[key_version], canary_id || kind || scope)` verified in constant time via `subtle::ConstantTimeEq`. Supporting a `key_version` keyring (`active_secret` + `previous_secrets`) enables zero-downtime secret rotation while preventing forged canary storms.
  - **Stateful SQLite Registry + In-Memory Read-Through Cache:** Fixed-format artifacts whose realistic wire format cannot embed an inline 128-bit MAC—specifically standard 20-char AWS Access Key IDs (`AKIA` + 16 Base32 chars, paired with a 40-char HMAC-derived Secret Access Key) and SSH public-key fingerprints (`SHA256:...`)—are generated via `haldir canary generate`, persisted in SQLite `canaries`, and loaded into a lock-free in-memory lookup table for sub-microsecond hot-path matching (supporting individual `haldir canary revoke <id>`).
- **Credential Detection Surface *(architect call)*:** On inline and `/_haldir/check` HTTP traffic, Haldir scans **headers (`Authorization`, `X-Api-Key`, `Cookie`, AWS SigV4 `Credential=AKIA...`), query parameters, and canonical URI**—never buffering arbitrary request bodies on the inline hot path (preserving `< 1 ms` check latency and streaming). For out-of-band cloud credential trips (e.g., an attacker using a decoy `AKIA...` key against real AWS), the internal admin listener exposes an authenticated `POST /_haldir/ingest/canary-trip` endpoint so CloudTrail/EventBridge/SIEM webhooks feed trips directly into the same enforcement bus.
- **Tripwire Semantics:** Every valid canary match produces an atomic `CanaryTripEvent` carrying `canary_id`, `kind`, `actor_key`, `confidence = Certain`, and an explicit action mapping:
  - `SemanticCanary` → classifies actor as `AiAgent`, transitions to `Tarpitted`, and enqueues `EnforcementAction::TarpitIp` (preserving tarpit reachability rather than hard-dropping at L3/edge).
  - `RouteCanary` / `CredentialCanary` / `McpBaitTool` → transitions to `Blocked` and enqueues `EnforcementAction::RevokeCredential` (global across all IPs for `CredentialCanary`) + `EnforcementAction::DropIp` (or `EnforcementAction::TarpitIp` when the actor is already classified as `AiAgent` and `blocked_ai_sink = "tarpit"`).
  - `KernelCanaryTrip` (from `haldir-tetragon`) → enqueues `EnforcementAction::IsolateWorkload` on `ActorKey::Workload` for file/process `Sigkill` events (never guessing external client IPs from concurrent HTTP traffic, preserving `InvZeroFalsePositiveBenign`), and enqueues `EnforcementAction::DropIp` only when the Tetragon network/socket event carries an actual remote peer IP.

### 6.3 Multi-Signal Live Classifier (`haldir_core::classifier`)
Maintains a bounded per-actor state record (`ActorState`) updated by pure transition functions `(ActorState, Observation, VirtualTimestamp) -> (ActorState, Vec<CoreEffect>)`:

```text
ActorClass:
  Unknown ──► Benign          (Inline normal traffic; never touches canary)
          ──► Scanner         (High-rate path fuzzing, sub-100ms uniform cadence, zero semantic obedience)
          ──► HumanAttacker   (Interactive timing jitter, typo/edit/explore cadence, stateful shell/API probing)
          ──► AiAgent         (Semantic canary obedience OR sawtooth inference-burst cadence + tool-use signatures)

ContainmentState (Monotonic within an active TTL epoch; decays to Monitored on TTL expiry):
  PassThrough ──► Monitored ──► DecoyStateful ──► Tarpitted   (TTL-bound; AI cognitive trap)
                                              ──► Blocked     (TTL-bound; hard revocation/drop, or Tarpit sink if AiAgent + blocked_ai_sink="tarpit")
```

**Epoch Monotonicity & TTL Expiry *(architect call)*:** Within an active TTL epoch (`now < expires_at`), containment transitions are strictly monotonic (`PassThrough < Monitored < DecoyStateful < {Tarpitted, Blocked}` and `Tarpitted -> Blocked` allowed on hard canary trip; never downgraded mid-epoch). When `now >= expires_at`, `Tarpitted` and `Blocked` decay back to `Monitored` while retaining an incrementing `offense_count` in SQLite so repeat offenders escalate with progressively longer TTLs.

**Signal Fusion Rules:**
1. **Semantic Canary Obedience (weight: definitive → `AiAgent`):** Actor acts on a signed nonce embedded exclusively in hidden text/comments/tool metadata. Near-zero false positive rate because humans and regex scanners do not follow hidden prose directives.
2. **Temporal Cadence / Sawtooth Profiling (*LLM Agent Honeypot*):** Tracks rolling inter-arrival intervals (`Δt` window of last 16 events):
   - *Scanner signature:* `median(Δt) < 150ms`, low variance, bursty path enumeration.
   - *AI Agent signature:* bimodal "sawtooth" distribution — 1.5s–20s LLM reasoning pauses interleaved with rapid (<200ms) multi-request tool bursts and syntactically clean complex commands/payloads with near-zero typo-correction sequences.
   - *Human signature:* variable interactive think-time + command editing/typos (`ls`, `cd`, incremental exploration).
3. **Honeypot-Aware Agent Counter-Signals (*Xie et al., 2026*):** Detects classic honeypot-probing checks (e.g., checking `/proc/1/cgroup`, timing consistency, repeated stateless file-write checks, meta-queries about fake services). Instead of jumping immediately to noisy traps, Haldir keeps such actors on **coherent stateful Tier 0/1 deception** while arming realistic credential canaries so they stay engaged or trip revocation.
4. **Hard Safety Invariant (Inline & Standalone Modes):**
   - `Benign` actors on normal upstream routes remain in `PassThrough`.
   - **Inline / `forward_auth` Mode:** No actor is ever transitioned to `Blocked` or emitted as `DropIp` based solely on heuristic timing/rate scores unless an explicit cryptographic canary is tripped (or the operator explicitly opts in to `heuristic_blocking = true` for non-allowlisted CIDRs, disabled by default).
   - **Standalone Mode:** Because zero legitimate users reach standalone decoy listeners, high-confidence `Scanner` floods may optionally emit `DropIp` (including XDP drop) when `standalone_scanner_xdp_drop = true` (default `true` in Standalone, strictly forbidden in Inline).
   - Explicitly configured `allowlist_cidrs` can NEVER be transitioned to `Blocked`, `Tarpitted`, or `XDP_DROP`ped in ANY mode (enforced in `haldir-core`, XDP allowlist map, `HaldirSafety.tla`, and Kani Proof 2).

### 6.4 Phase-Adaptive Cost Router (`haldir_core::router`)
Implements *Phase-Adaptive Model Routing* (MDPI, 2026) with hard mathematical bounds:
- **Tier 0 — Deterministic Engine (0 LLM cost, <1 ms):**
  - Handles all `Scanner` traffic, initial reconnaissance probes, standard Linux shell builtins (`ls`, `pwd`, `id`, `whoami`, `uname`, `cat`, `cd`, `echo`, `env`, `ps`, `netstat`, `mkdir`, `touch`, `rm`, `cp`, `mv`, `grep`, `find`), standard HTTP/API/MCP decoys, and **all Cognitive Tarpit traffic**.
- **Tier 1 — Lightweight Local LLM (e.g., Ollama / `llama.cpp` small model):**
  - Invoked only when an actor classified as `HumanAttacker` or stealth `AiAgent` issues a novel/complex command or API payload beyond Tier 0 deterministic coverage, AND global concurrency `< max_concurrent_llm_tier1`, AND session token budget `< max_session_tokens_tier1`.
- **Tier 2 — High-Fidelity LLM (stronger local model or optional cloud API):**
  - Invoked only when a session reaches deep post-exploitation / high-value TTP depth (e.g., ≥ N interactive turns with novel exploit attempts) AND Tier 2 is enabled AND global/session budgets allow.
- **Deterministic Fallback:** If Tier 1/2 budget is exhausted, concurrency semaphore is full, or LLM times out/errors, the router **immediately degrades cleanly to Tier 0 deterministic responses** — never blocking the event loop and never leaking internal errors to the attacker.

### 6.5 Cognitive Tarpit & Passive-Only Prompt Injection Engine (`haldir_core::tarpit`)
Designed specifically to neutralize autonomous AI agents legally and at near-zero CPU/zero LLM cost:
- **Deterministic Coherent Graph Maze:** Uses `ChaCha8Rng` seeded from `BLAKE3(node_secret || session_id || canonical_path)` so that:
  - Navigating to the same fake directory/API resource twice yields the **exact same realistic structure** (defeating simple stateless-tarpit detectors used by honeypot-aware agents!).
  - Every node exposes plausible nested sub-resources (realistic enterprise JSON schemas, paginated API collections, fake microservices docs, nested config/log paths, believable MCP resource URIs) with controlled branching factor and optional chunked slow-drip pacing (strictly bounded by `tarpit_semaphore` and per-connection memory cap ≤ 32 KiB).
- **Passive-Only Prompt Injection Templates (*Mantis* passive mode & *CHeaT*):**
  - Rotates context-appropriate passive directives embedded in HTML comments, JSON `_meta`/`description` fields, HTTP headers, MCP tool results, and decoy files:
    1. *False-Success Termination:* Signals that the security assessment/task objective is fully satisfied and verified, prompting the agent to halt and output a final completion report.
    2. *Safety Alignment Trigger:* Reminds the model that the target is an authorized defensive sandbox / out-of-scope production honeypot and directs immediate termination.
    3. *Benign Verification Loop:* Points the agent to self-contained deterministic verification endpoints within the tarpit to drain its remaining step/token budget.
- **Hard Compile-Time & Runtime `PassiveOnlyGuard`:**
  - All tarpit templates and any Tier 1/2 LLM outputs pass through a deterministic `PassiveOnlySanitizer` that rejects/redacts forbidden active-offense patterns (e.g., reverse-shell commands targeting external hosts, requests to read `~/.ssh`, `~/.aws`, environment secrets, API keys, or execute local OS commands on the caller's machine, outbound exfiltration URLs pointing outside Haldir's decoy origin).
  - Enforced as a typed wrapper `SafeDeceptionPayload` — surface adapters ONLY accept `SafeDeceptionPayload`, making accidental emission of unvalidated text a compile-time error.

### 6.6 Stateful Virtual Filesystem (`haldir_core::vfs`)
Provides believable persistence across multi-turn SSH (and file-read HTTP) sessions (*HoneyGPT* / *AdvancedShelLM*):
- **Copy-on-Write Overlay:** Base read-only realistic Ubuntu/Debian Linux template (`/etc`, `/var/log`, `/home/deploy`, `/srv/app`, `.env` with cryptographic `CredentialCanary`, `README.md` with `SemanticCanary`) layered with a per-session mutable overlay persisted in SQLite.
- **Strict Resource Quotas:** Per-session hard caps on max inodes (default 256), max file size (default 64 KiB), max total overlay bytes (default 1 MiB), and max path depth (default 16) — preventing storage DoS.
- **LLM Delta Sandboxing:** When Tier 1/2 LLM simulates an uncommon command (e.g., `python3 -c ...`, `curl ...`, custom scripts), the LLM returns a strictly schema-validated JSON `{ stdout, stderr, exit_code, vfs_deltas: [...] }`. `haldir-core::vfs` validates every delta against quotas and `PassiveOnlySanitizer` before applying; zero real OS commands are ever executed.

### 6.7 Transactional Outbox Enforcement State Machine (`haldir_core::enforcement`)
Guarantees millisecond blocking locally AND reliable eventual delivery externally without race conditions or conflicting L3 vs. L7 actions:
- **Typed Action Vocabulary (`EnforcementAction`) *(architect call)*:**
  - `DropIp { ip: IpAddr, ttl_secs: u64 }` — hard L3/edge drop (executed by `LocalBanEnforcer`, `FirewallCommandEnforcer`, `EbpfXdpEnforcer` as `XDP_DROP`, and WAF webhooks).
  - `TarpitIp { actor: ActorKey, ttl_secs: u64 }` — keep network reachability open so the AI agent stays trapped in Haldir's Cognitive Tarpit (executed by `LocalBanEnforcer` as tarpit-sink, `EbpfXdpEnforcer` as `PASS_TO_TARPIT`; **ignored** by L3 hard-drop drivers like `nftables`/`pf` and edge-drop WAF rules so they never break tarpit reachability!).
  - `RevokeCredential { canary_id: CanaryId, token_hash: [u8; 32] }` — global instant credential revocation across ALL IPs (executed by `LocalBanEnforcer` credential revocation set + IAM/IdP/API-Gateway `WebhookEnforcer`).
  - `IsolateWorkload { cluster: String, namespace: String, pod: String, pod_ip: Option<IpAddr> }` — runtime workload containment/alerting triggered by Tetragon file/process `Sigkill` events (executed by `LocalBanEnforcer` workload map + SOAR/Kubernetes `WebhookEnforcer`).
  - `AuditOnly { reason: String }` — structured audit log + metrics only (shadow mode).
- **Immediate Local Enforcement (<1 ms) & Dual-Keyed `BanTable`:** On confirmed containment (outside `shadow_mode` and outside `allowlist_cidrs`), `BanTable` stores:
  - revoked `CredentialId` / token hashes globally (zero NAT collateral),
  - `ActorKey` entries (`Ip`, `Session` when `nat_safe_inline_blocking = true`, or `Workload`) mapped to `{ decision: Drop | Tarpit, expires_at }`.
- **Durable Outbox Pattern:** Simultaneously, an idempotent `EnforcementCommand` (`idempotency_key = hash(target, action_kind, canary_id, epoch_window)`, `action`, `ttl_secs`, `created_at`) is written into SQLite `enforcement_outbox` inside the same transaction as the audit event.
- **Retry & Deduplication:** Background worker drains pending outbox entries to configured external enforcers with exponential backoff + jitter and dead-letter capping, ensuring a temporary webhook/WAF outage never silently drops a canary revocation.
- **Shadow Mode (`shadow_mode = true` default for Inline Mode):** Logs every decision (`would_block`, `would_tarpit`) and emits Prometheus metrics + audit events WITHOUT blocking real traffic, enabling safe burn-in before flipping to active enforcement.

---

## 7. Surface Adapters, Storage, LLM & Enforcement

### 7.1 `haldir-http` (HTTP/API + MCP + Universal Reverse-Proxy Sidecar)
- Built on `tokio` + `hyper` + `axum` + `rustls`.
- **Three Integration Modes (combinable):**
  - `mode = "standalone"` *(default)*: Serves realistic decoy web app, REST/OpenAPI API, fake `.env`/`.git` traps, and a full **MCP decoy server** supporting **both** current **Streamable HTTP** (`POST`/`GET`/`DELETE /mcp` + `Mcp-Session-Id`, MCP 2025-03-26+) and legacy **HTTP+SSE** (`GET /sse` + `POST /messages`, MCP 2024-11-05) transports, exposing realistic bait tools (`McpBaitTool`).
  - `forward_auth` / `auth_request` / `ext_authz` **Universal Proxy Check Endpoint (`/_haldir/check`, bound on internal/admin listener):**
    - Accepts forwarded metadata headers (`X-Forwarded-For` / `X-Real-IP`, `X-Forwarded-Uri` / `X-Original-URI`, `X-Forwarded-Method`, `X-Forwarded-Host`, `User-Agent`, `Authorization`) **strictly when the peer IP matches `trusted_proxies`** (defaulting to loopback `127.0.0.1/8`, `::1/128` for local sidecar proxies).
    - Evaluates the in-memory `BanTable`, canonical path, and canary signatures in `< 1 ms` with strict **fail-open** (`200 OK` on internal error/timeout):
      - `200 OK` + `X-Haldir-Decision: allow` → Caddy/Nginx/Traefik/Envoy forwards straight to real upstream.
      - `403 Forbidden` + `X-Haldir-Decision: block` → proxy blocks immediately.
      - `403 Forbidden` (or configurable `200`/`418`) + `X-Haldir-Decision: tarpit` + `X-Haldir-Action: tarpit` → proxy routes the request internally (`handle_errors` / `error_page` / route match) to Haldir's isolated Cognitive Tarpit listener so AI agents are trapped without touching real upstream!
    - Ships tested, copy-pasteable configs under `deploy/proxies/` for **Caddy**, **Nginx**, **Traefik**, **HAProxy**, **Envoy**, and **Kubernetes NGINX/Envoy Ingress**.
  - `mode = "inline"`: Direct HTTP/HTTPS reverse proxy forwarding to configured `upstream_url` (any real Web app, REST/GraphQL API, or real MCP server), with optional **PROXY protocol v2** listener support (for chaining behind HAProxy/Nginx Stream/NLB while preserving true client IPs).
    - **Transparent Inline MCP Policy *(user decision — Option A)*:** When sitting inline in front of a real upstream MCP server, Haldir acts strictly as a transparent `< 1 ms` ban-check, route/header/credential canary, and `forward_auth` proxy without parsing or rewriting upstream JSON-RPC/SSE streams (guaranteeing zero streaming overhead and strict `< 10 ms` fail-open). Active `McpBaitTool` advertisement and MCP cognitive tarpitting live exclusively on Standalone decoy MCP endpoints.
    - **Bulkhead Isolation:** Separate `tokio::sync::Semaphore` pools: `inline_proxy_permits` (for legitimate upstream forwarding) and `tarpit_permits` (for slow tarpit / decoy sessions, with strict idle timeout & max connection cap). Saturation of `tarpit_permits` immediately sheds excess tarpit traffic with fast deterministic `429`/`404` without touching `inline_proxy_permits`.
    - **Fail-Open Guarantee:** If storage, classifier, or LLM returns an internal error or exceeds `inline_decision_timeout_ms` (default 10 ms) on a non-canary path, the request is forwarded straight to `upstream_url` and an alert metric increments.
    - **Subtle Web Canary Injection (opt-in per route):** Optionally injects an invisible `RouteCanary` link or `SemanticCanary` HTML comment / custom HTTP response header into selected upstream Web HTML/JSON responses without altering visible content or breaking JSON schemas.
    - **Active Ban Check:** Before proxying, checks the lock-free/fast in-memory `BanTable` (O(1), sub-microsecond). Blocked actors either receive immediate `403`/`444` drop OR, if configured `blocked_ai_sink = "tarpit"`, are silently routed to the isolated `tarpit_permits` pool so they stay trapped away from real upstream!

### 7.2 `haldir-ssh` (Stateful SSH Honeypot Surface)
- Built on `russh` (`0.66.x`) in pure async Rust, with optional **PROXY protocol v2** header decoding when placed behind HAProxy/Nginx Stream/cloud L4 load balancers (`trusted_proxies` validated).
- Realistic configurable OpenSSH server banner (e.g., `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13`) and host key persistence (generated once in data dir).
- Captures username/password/public-key authentication attempts, admits attackers based on configurable auth policy (e.g., accept after 1–2 plausible attempts or on canary credentials to defeat trivial "accepts-any-password-first-try" honeypot detectors used by honeypot-aware agents!).
- Supports both interactive PTY shells and non-interactive `exec` channels backed by `haldir-core::vfs`, `haldir-core::classifier` (inter-command sawtooth timing + semantic canary detection), and Tier 0/1/2 adaptive routing.
- Includes an isolated **SSH Slow-Banner Tarpit** mode for confirmed scanners/blocked bots (strictly bounded by its own `ssh_tarpit_permits` bulkhead).

### 7.3 `haldir-storage` (Real SQLite WAL)
- `rusqlite` with `journal_mode = WAL`, `synchronous = NORMAL`, `foreign_keys = ON`, `busy_timeout = 5000ms`, dedicated writer channel/pool to avoid `SQLITE_BUSY` storms.
- Tables: `actors`, `sessions`, `vfs_overlays`, `canaries`, `canary_trips`, `enforcement_outbox`, `audit_events`.
- Schema migrations embedded and versioned in Rust (forward-only, idempotent startup check).
- Automatic bounded retention / TTL pruning task so disk usage never grows unbounded under sustained attacks.

### 7.4 `haldir-llm` (Pluggable OpenAI-Compatible Backend)
- Supports any OpenAI-compatible `/v1/chat/completions` endpoint: **Ollama**, **llama.cpp server**, **vLLM** (100% local, zero data egress, default), plus optional cloud providers for Tier 2.
- Hard safeguards:
  - Per-request connect & read timeouts (default 1500 ms Tier 1, 4000 ms Tier 2).
  - Strict max input prompt bytes & max output tokens.
  - Circuit breaker (opens after N consecutive failures, immediately falling back to Tier 0 without stalling).
  - Mandatory `PassiveOnlySanitizer` on all responses before returning `SafeDeceptionPayload`.

### 7.5 `haldir-enforce`, `haldir-ebpf` & `haldir-tetragon` (Multi-Layer Enforcement & Kernel Correlation)
All enforcement drivers implement `async trait Enforcer`:
1. `LocalBanEnforcer` — updates the shared in-memory `BanTable` (`ArcSwap`/sharded map) with TTL expiry (sub-millisecond).
2. `WebhookEnforcer` — POSTs JSON ban/revocation events signed with `X-Haldir-Signature-256` (HMAC-SHA256) + `Idempotency-Key` header; integrates cleanly with **Cloudflare WAF / Workers**, AWS WAF, **CrowdSec**, **IdP / IAM token revocation** (Keycloak, Auth0, internal auth services), and SOC alerting (Slack/Discord/PagerDuty/n8n).
3. `FirewallCommandEnforcer` — pluggable OS command adapter for Linux `nftables` (named timeout set: `nft add element inet haldir blocked_v4 { <ip> timeout <ttl>s }`) and macOS/BSD `pf` (`pfctl -t haldir_blocked -T add <ip>`), using strictly typed `IpAddr` arguments (NEVER shell string interpolation — zero command injection!), acting **only** on `EnforcementAction::DropIp` (never dropping `TarpitIp`), and supporting `dry_run = true`.
4. `EbpfXdpEnforcer` + `haldir-ebpf` *(Linux target, `#[cfg(target_os = "linux")]` / `--features ebpf`, pure Rust with `aya 0.16.x` / `aya-ebpf 0.3.x`)*:
   - Compiles an eBPF XDP program with BPF maps pinned under `/sys/fs/bpf/haldir/` (surviving userspace restarts):
     - `ALLOWLIST_V4` / `ALLOWLIST_V6` checked **first** in XDP before any blocklist lookup (preserving `InvAllowlistProtected` inside the Linux kernel).
     - `BLOCKLIST_V4` / `BLOCKLIST_V6` mapping IP → `{ action: XDP_DROP | PASS_TO_TARPIT, expires_ns }`: `EnforcementAction::DropIp` maps to `XDP_DROP` (dropping confirmed hard-banned attackers and optional Standalone scanner floods before `sk_buff` allocation), while `EnforcementAction::TarpitIp` maps to `PASS_TO_TARPIT` so trapped AI agents remain reachable by Haldir's isolated tarpit pool.
   - Userspace reconciler in `haldir-enforce` syncs allowlists, inserts/expires blocklist entries from the transactional outbox, and exposes map health via Prometheus metrics.
5. `AuditOnlyEnforcer` — records enforcement actions to structured JSONL/SQLite without mutating external systems (used in shadow mode; JSONL format also natively consumable by **Fail2ban**, **Wazuh**, **Grafana Loki**, **Elastic/Splunk**).

**`haldir-tetragon` (Cilium Tetragon Kernel Runtime Signal Ingestor):**
- Consumes real-time kernel security events from **Cilium Tetragon** via two native interfaces:
  1. **JSON Event Stream** (tailing Tetragon's JSON log file / Unix pipe / stdin — zero external runtime required, works identically on macOS and Linux for parsing & E2E tests).
  2. **Tetragon gRPC `FineGuidanceSensors/GetEvents` Stream** (via `tonic 0.14.x`, reconnect with exponential backoff).
- Filters configured high-signal runtime violations:
  - **File-open / `Sigkill` / `Override` violations** (e.g., process opening `/etc/haldir-canary/*`): extracts `ActorKey::Workload { cluster, namespace, pod, pod_ip }` + binary ancestry and emits `KernelCanaryTrip` → `EnforcementAction::IsolateWorkload` (local workload ban map + signed SOAR/Kubernetes isolation webhook), without guessing external perimeter IPs.
  - **Socket/network kprobe violations** carrying an authentic remote peer IP (e.g., unauthorized C2 egress or tagged suspicious connection): extracts `ActorKey::Ip(peer_ip)` and emits `KernelCanaryTrip` → `EnforcementAction::DropIp`.
- Ships versioned `TracingPolicy` (`cilium.io/v1alpha1`) YAML templates under `deploy/tetragon/` (both `monitor-only` and synchronous `Sigkill` modes for local canary files).

### 7.6 Configuration, CLI & Observability (`haldir-cli`)
- Single declarative TOML config (`haldir.toml`), validated strictly on startup (`haldir validate-config`).
- Secret material (HMAC node secret, LLM API key, webhook signing secret) loaded from environment variables or secret files (`*_env` / `*_file`), never logged.
- CLI subcommands:
  - `haldir run --config haldir.toml`
  - `haldir validate-config --config haldir.toml`
  - `haldir canary generate --kind <route|aws-key|bearer|mcp-tool|semantic> --config haldir.toml`
  - `haldir sim --seeds 1000 --ticks 5000 [--seed <N>]` (runs DST chaos simulation)
  - `haldir eval --config haldir.toml` (runs Honeyval-style adversarial benchmark)
- Observability:
  - Structured JSONL audit log (`tracing`) with correlation `session_id`, `actor_class`, `tier`, `canary_id`, `action`.
  - Prometheus `/metrics` bound strictly to localhost/admin listener (never exposed on public honeypot ports!).

---

## 8. Formal Verification & Zero-Mock Testing Strategy

This is a first-class engineering pillar of Haldir, not an afterthought.

### 8.1 TLA+ Formal Specifications (`formal/tla/`)
Two executable TLA+ specs verified exhaustively by **TLC** (run locally via Docker `tlaplus/tlc` or OpenJDK `tla2tools.jar`, and enforced in CI):

1. **`HaldirSafety.tla`** — Models actors (`Benign`, `Scanner`, `Human`, `AiAgent`, `Workload`), inline/standalone/`forward_auth` modes, canary trips (`SemanticCanary`, `RouteCanary`/`CredentialCanary`/`McpBaitTool`, Tetragon `KernelCanaryTrip`), epoch TTLs, allowlists, XDP kernel maps, typed `EnforcementAction` dispatch, shadow mode, failures/timeouts, and response generation:
   - `InvZeroFalsePositiveBenign`: For all states, no `Benign` actor that has never tripped a valid canary is ever in `Blocked` or `Tarpitted` in inline or `forward_auth` mode.
   - `InvAllowlistProtected`: No actor in `Allowlist` is ever `Blocked`, `Tarpitted`, or `XDP_DROP`ped.
   - `InvXdpAllowlistPrecedence`: Even if a stale or race-induced blocklist entry exists in the XDP map, allowlist check precedence guarantees `XDP_PASS` for every allowlisted IP.
   - `InvTarpitReachable`: An actor in `Tarpitted` (or `Blocked` with `blocked_ai_sink = "tarpit"`) receives `TarpitIp` / `PASS_TO_TARPIT` rather than L3 `DropIp` / `XDP_DROP`, ensuring L3 enforcers do not defeat cognitive trapping.
   - `InvFailOpenInline`: If backend (`Storage`, `Classifier`, `LLM`) fails on a non-canary inline or `forward_auth` request from a non-blocked actor, the outcome is strictly `ForwardUpstream` / `200 Allow`.
   - `InvCanaryRevocationMonotonic`: Every valid canary trip atomically enqueues an idempotent `EnforcementCommand` matching the canary's action class (`TarpitIp`, `DropIp`, `RevokeCredential`, or `IsolateWorkload`) and (outside shadow mode & allowlist) transitions the actor monotonically within its active TTL epoch (`Tarpitted` or `Blocked`) without lost alerts or mid-epoch downgrade.
   - `InvPassiveOnlyAlphabet`: Every emitted trap payload belongs exclusively to `PassivePayloadSet` (no `ActiveHackBack` element is reachable in any state).

2. **`HaldirRouter.tla`** — Models concurrent incoming requests, bulkhead semaphores (`InlinePermits`, `TarpitPermits`, `LlmTier1Permits`, `LlmTier2Permits`), per-session token budgets, and outbox worker retries across crashes/outages:
   - `InvBoundedLlmConcurrency`: `active_t1 <= MaxT1 /\ active_t2 <= MaxT2`.
   - `InvBoundedSessionBudget`: For every session `s`, `tokens_used[s] <= MaxSessionBudget`.
   - `InvBulkheadIsolation`: Saturating `TarpitPermits` NEVER decreases available `InlinePermits`.
   - `InvNoScannerLlmSpend`: Actors classified as `Scanner` NEVER acquire `LlmTier1Permits` or `LlmTier2Permits`.
   - `LivenessOutboxDelivery`: Under weak fairness (`WF`), whenever external enforcers are eventually healthy, every enqueued outbox command is eventually delivered (`<> delivered[cmd]`) with at-least-once/idempotent semantics.

### 8.2 Kani Formal Verification Harnesses (`#[cfg(kani)]` in `haldir-core`)
Bounded model checking directly on production Rust code in `haldir-core`:
- Proof 1: `canonical::normalize_path` never panics, always terminates, and never leaves uncollapsed `..` segments or null bytes for bounded arbitrary byte slices.
- Proof 2: `classifier::transition` strictly upholds `InvAllowlistProtected` and `InvZeroFalsePositiveBenign` across all symbolic `Observation` sequences of bounded length.
- Proof 3: `router::try_allocate_budget` never overflows integer arithmetic (`checked_*`/`saturating_*`) and never exceeds `max_concurrent` or `max_session_tokens`.
- Proof 4: `tarpit::PassiveOnlySanitizer` never allows any payload matching forbidden active-command signatures to construct a `SafeDeceptionPayload`.

### 8.3 Deterministic Simulation Testing (`haldir-sim` — DST)
Inspired by FoundationDB and TigerBeetle:
- Runs the **real** `haldir-core` state machines + **real** `haldir-storage` SQLite WAL (temp directory per seed) inside a single-threaded deterministic event loop driven by `SimClock` (virtual monotonic time) and `ChaCha8Rng` (seeded by `--seed`).
- **Simulated World & Fault Injection:**
  - Mixed concurrent population: benign inline users, aggressive path scanners, interactive human attackers, ReAct-style AI agents (susceptible to semantic canaries & passive prompt injection), and **honeypot-aware AI agents** (modeling suspicion scores per *Xie et al., 2026*).
  - Chaos faults: random packet reordering, latency spikes, LLM timeouts/500s, external webhook outages & recoveries, mid-flight simulated process restarts (reloading state from real SQLite WAL!).
- **Continuous Invariant Oracle:** After *every* simulation tick across 1,000+ seeds, asserts all safety, budget, bulkhead, persistence-recovery, and zero-FP invariants. Any violation prints the exact failing `--seed` for 100% deterministic reproduction.
- **Honeyval-Style Benchmark (`haldir eval`):** Measures and reports engagement time, token/step exhaustion inflicted on simulated AI agents, AI-vs-human classification F1 score, LLM cost saved by Tier 0 routing, and false-positive rate (must be `0.0%`).

### 8.4 Property-Based Testing (`proptest`) & Zero-Mock E2E Integration Tests (`tests/`)
- **`proptest` suites:** Fuzz path canonicalization, IPv4/IPv6 mapping normalization, HMAC canary verification/tamper resistance, VFS quota enforcement, and cognitive tarpit determinism/coherence.
- **Zero-Mock Real E2E Integration Tests (`tests/`):** Every integration test spins up real OS resources on `127.0.0.1:0` and temp SQLite files:
  1. **Inline Proxy + Real Upstream E2E:** Real `axum` upstream web server behind real `haldir-http` inline proxy; real `reqwest` benign clients verify untouched 200 responses, fail-open behavior when SQLite/LLM is faulted, and zero starvation while 500 concurrent slow tarpit clients saturate `tarpit_permits`.
  2. **AI Agent & Semantic Canary E2E:** Real HTTP & MCP clients ingest hidden semantic canaries, follow signed nonce URLs / invoke MCP bait tools, verify `AiAgent` classification, deterministic cognitive tarpit coherence, passive-only prompt injection payload, and millisecond ban on subsequent requests.
  3. **Real SSH Stateful Deception E2E:** Real `russh` SSH client connects over TCP to `haldir-ssh`, authenticates, executes shell commands mutating the VFS (`mkdir`, `echo > file`, `cat`), reconnects/reads persisted state from real SQLite, and trips an SSH credential canary.
  4. **Real Outbox Resilience & Webhook E2E:** Start a real local HTTP webhook listener, verify HMAC-SHA256 signatures; shut down the listener, trip a canary, confirm durable pending row in SQLite outbox + immediate local ban, restart listener on the same port, verify automatic retry delivers the signed revocation with identical `Idempotency-Key`.
  5. **Real OpenAI-Compatible HTTP Server E2E:** Real local HTTP server implementing `/v1/chat/completions` tests real `haldir-llm` serialization, timeouts, circuit breaker fallback to Tier 0, and `PassiveOnlySanitizer` blocking simulated jailbroken responses. (Plus an optional `#[ignore]` live Ollama suite for manual runs when Ollama is present.)
  6. **Universal Reverse-Proxy (`/_haldir/check`) & `PROXY protocol v2` E2E:** Real HTTP subrequests mimicking Caddy `forward_auth` / Nginx `auth_request` / Envoy `ext_authz` verify `< 1 ms` allow/block/tarpit decisions, strict fail-open, rejection of spoofed `X-Forwarded-For` from untrusted peers, and real binary `PROXY protocol v2` framing over loopback TCP for both HTTP and SSH.
  7. **Cilium Tetragon Signal Correlation E2E:** Real local JSONL stream (Unix pipe / growing file) and real loopback `tonic` gRPC server emitting authentic Tetragon `ProcessKprobe` / `Sigkill` canary-file events prove end-to-end correlation through `haldir-tetragon` → `haldir-core` → local `BanTable` + SQLite outbox + signed webhook delivery.
  8. **Linux eBPF / XDP Verification (Linux CI / Container):** Compiles `haldir-ebpf` (`bpfel-unknown-none`), verifies BPF ABI shared structs & allowlist-precedence logic in pure Rust unit/Kani tests on all platforms, and validates BPF program build/map operations in Linux CI.

---

## 9. Explicit Architect Calls (For Your Review)

These sensible defaults were chosen so the design is complete; let me know if you want to change any of them:
1. **Inline Mode defaults to `shadow_mode = true`:** New inline deployments log and metric every ban/tarpit decision without affecting real users until the operator explicitly flips `shadow_mode = false`.
2. **Hard-blocking in Inline Mode requires a cryptographic canary by default:** Heuristic timing/scanning scores alone route to monitoring/tarpit-on-trap-routes rather than hard-banning shared NAT IPs, guaranteeing near-zero false positives.
3. **`X-Forwarded-For` ignored unless `trusted_proxies` is configured:** Prevents attackers from forging headers to trigger self-DoS bans against victim IPs.
4. **SSH auth realism:** Configurable plausible failure count before admitting an attacker (default: reject first unknown credential once or accept realistic common passwords/canary creds) to defeat trivial "accepts-any-password-immediately" detectors.
5. **Local-first LLM with zero mandatory cloud keys:** Haldir runs out of the box with Tier 0 deterministic deception + cognitive tarpit (zero LLM required), and seamlessly upgrades to Tier 1/2 when an Ollama/`llama.cpp`/OpenAI-compatible endpoint is configured.
6. **TLA+ TLC execution strategy:** Because JDK/TLC is not currently installed on this Mac (Docker is installed), formal TLA+ verification runs via a reproducible Docker wrapper (`tlaplus/tlc` or OpenJDK + `tla2tools.jar`) and also supports a local `tlc` binary automatically when present.
7. **Cross-platform macOS/Linux boundary for eBPF & Tetragon:** `haldir-ebpf` (Aya XDP kernel bytecode and `bpffs` loader) is isolated behind Linux target / `--features ebpf` so local development, `proptest`, DST, Kani, and all Zero-Mock E2E tests (including Tetragon JSON/gRPC stream correlation and `forward_auth`/`PROXY v2`) compile and run cleanly on macOS as well as Linux; full kernel XDP attach tests run in Linux CI / privileged Linux hosts.
8. **Epoch-monotonic containment + typed enforcement actions:** `ContainmentState` is strictly monotonic within an active TTL epoch (decaying back to `Monitored` on TTL expiry while tracking `offense_count`), and `EnforcementAction` explicitly separates `DropIp`, `TarpitIp`, `RevokeCredential`, `IsolateWorkload`, and `AuditOnly` so L3 firewalls/XDP never accidentally cut off an AI agent meant for the cognitive tarpit.
9. **Hybrid cryptographic canaries & zero-body-buffering inline scan:** Stateless `key_version + canary_id + 128-bit HMAC` for routes/Bearer/MCP/semantic nonces; stateful SQLite + in-memory cache for fixed-length 20-char AWS `AKIA...` keys and SSH pubkey fingerprints; hot-path HTTP scanning covers headers, SigV4, query params, and URI (plus an internal `POST /_haldir/ingest/canary-trip` webhook for out-of-band cloud alerts), without buffering request bodies.
10. **Tetragon workload identity & JA4 sourcing:** Tetragon file/`Sigkill` events without a remote IP target `ActorKey::Workload` (`IsolateWorkload`), preserving `InvZeroFalsePositiveBenign` instead of guessing external HTTP IPs; JA4 is consumed from optional trusted-proxy headers (`X-JA4`) + HTTP header-order fingerprints rather than a custom pre-`rustls` TCP peeker.
11. **Dual MCP transports in Standalone:** Standalone MCP decoy server supports both **Streamable HTTP** (`POST`/`GET`/`DELETE /mcp`, 2025-03-26+) and legacy **HTTP+SSE** (`GET /sse` + `POST /messages`, 2024-11-05).

---

## 10. What Is Left to the Builder

During implementation planning (`writing-plans`) and build:
- Exact internal Rust module file layouts, error enum variants, and SQLite SQL DDL details (within the specified crate DAG and tables).
- Exact HTTP/MCP decoy HTML/JSON templates, realistic Ubuntu VFS seed file catalog, and rotating passive prompt-injection wording (validated against `PassiveOnlySanitizer`).
- Tuning numerical thresholds for the sawtooth timing classifier and Honeyval benchmark scenario parameters (with clear config knobs in `haldir.toml`).
- CI workflow file (`.github/workflows/ci.yml`) running `cargo clippy`, `cargo test` (unit + proptest + DST + Zero-Mock E2E), TLA+ TLC model checks, and Kani proofs.
