```text
 ╔═══════════════════════════════════════════════════════════════════════════╗
 ║  ██╗  ██╗  █████╗  ██╗      ██████╗  ██╗ ██████╗    // ACTIVE DECEPTION   ║
 ║  ██║  ██║ ██╔══██╗ ██║      ██╔══██╗ ██║ ██╔══██╗   // ANTI-AI HONEYPOT   ║
 ║  ███████║ ███████║ ██║      ██║  ██║ ██║ ██████╔╝   // COGNITIVE TARPIT   ║
 ║  ██╔══██║ ██╔══██║ ██║      ██║  ██║ ██║ ██╔══██╗   // PQ-CRYPTO · eBPF   ║
 ║  ██║  ██║ ██║  ██║ ███████╗ ██████╔╝ ██║ ██║  ██║   // TETRAGON · PROXY   ║
 ║  ╚═╝  ╚═╝ ╚═╝  ╚═╝ ╚══════╝ ╚═════╝  ╚═╝ ╚═╝  ╚═╝   // TLA+ · KANI · DST  ║
 ╠═══════════════════════════════════════════════════════════════════════════╣
 ║  [>] GUARDIAN OF THE PERIMETER  ::  TRAP AI AGENTS  ::  DROP WIRE-SPEED   ║
 ╚═══════════════════════════════════════════════════════════════════════════╝
```

> **How do you tell an AI agent from a scanner? Hide an instruction in a comment and see who obeys.**
>
> **Haldir then sends it into a maze of fake pages that never ends. No LLM behind it.**
>
> **90 requests in, 260 links left to explore. None are real.**

Haldir is a self-hosted Rust active-deception proxy and perimeter honeypot (`HTTP`, `MCP`, `VLM`, `SSH`, optional Linux `XDP` / `Tetragon`) for teams protecting web apps, APIs, and servers against autonomous AI agents and automated scanners without blocking real users.

`Rust 1.98` · `Apache-2.0` · `TLA+ & Kani` · `PQ-Crypto (aws-lc-rs / ML-DSA-65)` · `eBPF / XDP`

![Haldir live demo — AI agent trapped in zero-LLM maze](assets/haldir-demo.gif)

## See It Trap an Agent

Reproduce the real in-process animation above in one second (no config, no LLM key, real loopback upstream + `HaldirHttpServer`):

```bash
haldir top --demo                 # interactive 4-tab ratatui TUI: hidden HTML comment -> AiAgent -> 90-hop maze
haldir top                        # live dashboard (auto-discovers ./haldir.toml or /etc/haldir/haldir.toml)
haldir top --demo --demo-steps 90 --once   # single-shot CI/script output
```

Interactive `haldir top` (`ratatui 0.30` + `crossterm 0.29`) includes **`[1] Overview`**, **`[2] Active Bans`**, **`[3] Traps & Canaries`**, and **`[4] Live Maze`**.

1. Haldir appends an invisible `<!-- haldir-ref:... -->` comment to HTML responses (`inject_web_canaries = true`).
2. Humans, browsers, Googlebot, and normal crawlers ignore HTML comments and keep reaching your real upstream (`upstream_hits = 1`).
3. An AI agent obeys the hidden `/_internal/audit/...` instruction, is classified `AiAgent`, and enters a deterministic `blake3 + ChaCha8Rng` maze (`90` requests in, `271` unexplored fake links left, `0` LLM calls, `0` extra upstream hits).

## How Detection Works

```text
Client ─► Reverse Proxy (Caddy / Nginx / Traefik / Envoy / HAProxy / K8s)
              ├─► Data-Plane Check (127.0.0.1:9091 /_haldir/check)   [or Inline Proxy :8080]
              │     ├─► Allowlist match ────────────────────────────► Always Allow
              │     ├─► Clean traffic / Googlebot / real routes ────► 200 OK (heuristic_blocking = false)
              │     └─► Trips explicit trap:
              │           • hidden HTML comment instruction           • MCP bait tool (/mcp, /sse)
              │           • decoy /.env, AKIA, or route canary        • VLM optical-illusion SVG (/_internal/verify)
              │           • SSH decoy shell                           • Tetragon kernel canary
              │                 ├─► AiAgent ────────────────────────► Endless zero-LLM Cognitive Tarpit (:8080)
              │                 └─► Human / Scanner / Stolen Cred ──► 403 drop + RevokeCredential
              │                                                       + optional nftables/pf/XDP + signed webhook
              └─► Upstream App (:3000)
```

**What happens to Googlebot, real users, or shared corporate/mobile NATs?**

- **Googlebot & normal crawlers:** plain-text HTML comments and unadvertised MCP bait tools are never followed or invoked, so clean crawlers stay untouched (`0.0000` benign false-positive rate across 200,000 simulated events and Honeyval).
- **Shared NATs (`nat_safe_inline_blocking = true`):** inline containment keys on `ActorKey::Session { ip, fingerprint }` instead of blanket IP drops. Verified live on VM 900 with an attacker and legitimate user behind the same NAT IP: the attacker stays trapped across `GET`→`POST` while the legitimate user keeps receiving `200 OK`.
- **Honest boundary:** Haldir is **not** a full signature WAF. Raw payloads on real non-canary routes pass through by default; pair Haldir with parameterized queries and a WAF (optionally bridged via the **Deceptive WAF Bridge** below).

### Deceptive WAF Bridge & Opt-In Exploit Traps

- **Deceptive WAF Bridge (`POST /_haldir/ingest/waf-alert`):** Instead of returning a noisy `403` that teaches scanners to rotate payloads, forward HMAC-SHA256-signed alerts (`X-Haldir-Signature-256`) from Coraza, ModSecurity, or Cloudflare to control-plane `127.0.0.1:9090` to silently route offending IPs into the tarpit maze or drop list (see [`deploy/proxies/coraza-waf-bridge.conf`](deploy/proxies/coraza-waf-bridge.conf)).
- **High-Confidence Exploit Traps (`http.exploit_traps = true`, opt-in):** Detects SSRF cloud metadata (IMDS), Log4Shell JNDI, Shellshock, PHP wrappers, structural SQLi, and command-injection/RCE gadgets on non-allowlisted inline traffic (`haldir_exploit_traps_total`), serving passive-sanitized decoys seeded with live `AKIA` keypairs and `BearerToken` canaries for cross-IP revocation with zero false positives on benign inputs.

## Measured Performance & Stability

Measured on a Proxmox Linux VM (`Ubuntu 24.04`, kernel `6.8.0`, 8 vCPUs, `wrk -t4 -c64`, commit `b6c03d6`):

| Workload | Throughput | Latency | Reliability / Notes |
| --- | --- | --- | --- |
| `/_haldir/check` (banned lock-free `ArcSwap` Drop) | `288,969 req/s` | `p50 182 µs` / `p99 1.27 ms` | `0` errors |
| `/_haldir/check` (allow, data-plane `:9091`) | `269,393 req/s` | `p50 192 µs` / `p99 1.28 ms` | `0` errors |
| Inline Reverse Proxy (`text/plain` -> Nginx static) | `111,961 req/s` | `p50 534 µs` (`+490 µs`) / `p99 1.43 ms` | `0` errors |
| Inline Proxy under 100% tarpit saturation | `100,318 req/s` | `p50 579 µs` | `15,644` shed `429`; `0` errors / `1.01M` reqs |
| Nginx streaming tarpit (`@haldir_denied`) | streaming | `0.61 ms` TTFB (`proxy_buffering off`) | `403` drop in `0.34 ms` |
| 30s mixed hostile + benign soak | — | `SIGTERM` drain `69.1 ms` | `14.5–26.0 MiB` idle/bench RSS; `38.4 MiB` flat soak (`3.3×` under `128 MiB`), `10` threads, `0` FD leaks |
| Kernel BTF `LpmTrie` XDP (`bpftool prog run`, Linux `6.8` / `6.12`) | — | `1,080 ns` `XDP_PASS` · `1,581–2,280 ns` `XDP_DROP` | Loaded directly by `bpftool v7.5` / `libbpf v1.5`; `196` BPF insns (`1568B` xlated / `936B` jited); `/24` & `/48` allowlists beat force-inserted blocklist entries |

Live post-quantum handshakes verified end-to-end on Debian 13: **`OpenSSL 3.5.10`** negotiated **`X25519MLKEM768`** over native TLS 1.3 (`http.tls_cert_path` / `http.tls_key_path`), and **`OpenSSH 10.0p2`** negotiated **`mlkem768x25519-sha256`** over Haldir's PQ-SSH honeypot.

## Quickstart

**Option 1 — Build & run from source (recommended for auditing):**

```bash
git clone https://github.com/egeominotti/haldir.git && cd haldir
./scripts/install.sh --from-source
haldir init --profile default && haldir run --config haldir.toml   # profiles: default|wordpress|api|mcp|k8s
haldir top                                                          # 4-tab interactive TUI (auto-discovers config)
```

**Option 2 — Pinned release tag with SHA-256 + Sigstore provenance (never pipe `main` into `sudo sh`):**

Prebuilt releases target **Linux `x64` / `arm64` (glibc & static `musl` for servers, containers, and ARM64 edge/IoT)** with `SHA256SUMS` and Sigstore provenance:

```bash
TAG=v0.1.0   # replace with the release tag you audited
curl -fsSLO "https://github.com/egeominotti/haldir/releases/download/${TAG}/install.sh"
less install.sh
sh install.sh --version "$TAG" --verify-attestation   # requires GitHub CLI (`gh`)
# On Linux, add `--systemd` with sudo (verified 1.1 OK exposure score on Debian 13 systemd 257 & Ubuntu 24.04 systemd 255).
```

**Option 3 — Hardened Docker Compose (`USER 65532`, distroless `16.9 MB` content, `read_only: true`, `cap_drop: [ALL]`):**

```bash
haldir init --output ./haldir.toml --data-dir ./haldir-data
# In ./haldir.toml: set paths to /var/lib/haldir/... and bind 0.0.0.0:{8080,2222,9090,9091}
chown -R 65532:65532 ./haldir-data
docker compose up --build
```

Host port bindings in [`docker-compose.yml`](docker-compose.yml) keep `9090` and `9091` bound to `127.0.0.1` only.

### Reverse Proxy Integration

Control-plane admin (`127.0.0.1:9090` for `/metrics`, `/_haldir/ingest/canary-trip`, and `/_haldir/ingest/waf-alert`) is strictly separated from data-plane checks (`127.0.0.1:9091` for `/_haldir/check`). Native TLS 1.3 (`X25519MLKEM768` via `tokio-rustls` + `aws-lc-rs`) is also supported on `http.listen_addr` by setting both `http.tls_cert_path` and `http.tls_key_path`.

**Caddy** ([full template](deploy/proxies/Caddyfile)):

```caddyfile
forward_auth 127.0.0.1:9091 {
    uri /_haldir/check
    copy_headers X-Haldir-Decision X-Haldir-Action
    @tarpit header X-Haldir-Action tarpit
    handle_response @tarpit { reverse_proxy 127.0.0.1:8080 { flush_interval -1 } }
    @blocked header X-Haldir-Decision block
    handle_response @blocked { respond "Forbidden" 403 }
}
```

**Nginx** ([full template](deploy/proxies/nginx.conf) — always read `$upstream_http_x_haldir_action`, never client-spoofable `$http_x_haldir_action`; `drop` returns `403` while `tarpit` streams the maze):

```nginx
location = /_haldir/check {
    internal;
    proxy_pass http://127.0.0.1:9091/_haldir/check;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
}
location @haldir_denied {
    if ($haldir_action != "tarpit") { return 403 "Forbidden\n"; }
    proxy_buffering off;
    proxy_pass http://127.0.0.1:8080;
}
location / {
    auth_request /_haldir/check;
    auth_request_set $haldir_action $upstream_http_x_haldir_action;
    proxy_intercept_errors off;
    error_page 403 = @haldir_denied;
    proxy_pass http://127.0.0.1:3000;
}
```

All 6 proxy templates in [`deploy/proxies/`](deploy/proxies/): [Caddy](deploy/proxies/Caddyfile), [Nginx](deploy/proxies/nginx.conf), [Traefik](deploy/proxies/traefik.yml), [Envoy](deploy/proxies/envoy.yaml), [HAProxy](deploy/proxies/haproxy.cfg), and [Kubernetes Ingress](deploy/proxies/k8s-ingress.yaml). Kernel policies live in [`deploy/tetragon/`](deploy/tetragon/).

## Security Guarantees & Formal Verification

- **Memory & safety boundary:** `unsafe_code = "forbid"` across all userspace Rust crates (`clippy::unwrap_used`, `expect_used`, and `panic` denied outside tests). Kernel BTF `LpmTrie` XDP (`crates/haldir-ebpf`, `196` BPF instructions, `1568B` xlated / `936B` jited, verified and JIT-compiled on Linux `6.8` / `6.12` via `bpftool v7.5` / `libbpf v1.5`) runs in kernel-verified `aya-ebpf`. TLS 1.3 (`X25519MLKEM768`) uses `aws-lc-rs` via FFI (no `ring`).
- **Plug-and-play enforcement sinks:** outbound connectors for **Cloudflare WAF IP Lists**, **CrowdSec LAPI**, **Slack**, **Discord**, and **OCSF v1.1 Detection Finding** SIEM webhooks ([`crates/haldir-enforce/src/sinks/`](crates/haldir-enforce/src/sinks/)) — secret-free via `*_env` / `{VAR}_FILE` with redacted error previews and `ML-DSA-65` + HMAC signing on native webhooks.
- **Prompt-injection defense on optional LLM escalation:** `>90%` of deception stays on deterministic **Tier-0** (zero LLM calls). Optional Tier-1/2 escalation (bounded by concurrency/token bulkheads and circuit breakers) wraps attacker input inside a data-only `untrusted_attacker_input` JSON field ([`crates/haldir-llm/src/prompt.rs`](crates/haldir-llm/src/prompt.rs)) with zero tool access, zero shell, and zero network. Every output (`stdout`, `stderr`, and every VFS file delta) must pass `PassiveOnlySanitizer::sanitize` into the opaque `SafeDeceptionPayload` type (sole constructor in [`crates/haldir-core/src/tarpit/sanitizer.rs`](crates/haldir-core/src/tarpit/sanitizer.rs)), rejecting outbound URLs, reverse shells, and active commands — failing closed to a static Tier-0 fallback.
- **TLA+ models** ([`HaldirSafety.tla`](formal/tla/HaldirSafety.tla), [`HaldirRouter.tla`](formal/tla/HaldirRouter.tla) — `40.55M` + `525k` states, `0` errors): allowlisted actors are never dropped or tarpitted; XDP allowlist strictly precedes blocklist; inline fails open on faults; tarpit saturation cannot starve inline permits; transactional outbox delivers after recovery.
- **TLA+ code-to-model trace refinement** ([`HaldirSafetyTrace.tla`](formal/tla/HaldirSafetyTrace.tla)): TLC validates real execution traces exported directly from `haldir-core::classifier::evaluate` (`34` states across Inline, Shadow, Standalone, and ForwardAuth) against `HaldirSafety.tla` (`[][Next \/ UNCHANGED]`), proving the Rust state machine conforms to the spec.
- **Kani CBMC code proofs (`haldir-core` & `haldir-ebpf-common`, 11 harnesses):** path canonicalizer bounds / no-`..` / no-`\0`, PROXY v2 bounds / no-panic, stateless canary framing & constant-time MAC equality, classifier allowlist & zero-FP invariants, router concurrency & token budget caps, passive-only sanitizer rejection of active commands & origin/escape parsing, VFS inode/byte quotas, and XDP allowlist precedence / `ACTION_PASS_TO_TARPIT` non-drop.
- **Deterministic simulation (`haldir sim --seeds 200 --ticks 1000`):** `200,000` events, `200` SQLite WAL crash restarts, `0` invariant violations (`benign_fp_rate = 0.0000`).

## Comparison with Alternatives

| Tool | Trade-off vs. Haldir |
| --- | --- |
| **Cloudflare AI Labyrinth** | Cloudflare-hosted edge HTML maze; Haldir is self-hosted, open-source, covers `HTTP` + `MCP` + `VLM` + `SSH` + kernel `XDP`/`Tetragon`, and plugs into any reverse proxy. |
| **Anubis** | PoW browser challenge that gates scrapers upfront; Haldir adds zero JS/PoW friction for real users and Googlebot, trapping only actors that touch explicit traps or canaries. |
| **Nepenthes / iocaine** | HTTP Markov/tarpit mazes for scrapers; Haldir adds cryptographic canaries, NAT-safe `forward_auth`, `MCP`/`VLM`/PQ-SSH surfaces, active firewall/`XDP`/webhook enforcement, and TLA+/Kani proofs. |
| **Cowrie** | Python SSH/Telnet honeypot; Haldir is a single Rust binary covering `HTTP`/API/`MCP`/`VLM` + PQ-SSH + `Tetragon`/`XDP` in `14.5–26.0 MiB` RAM at `100k–288k req/s` HTTP throughput. |

## Verify Locally & Links

```bash
./scripts/verify-all.sh   # 9 gates: invariants, shell syntax, installer tests, clippy, cargo test, TLC, Kani, DST, Honeyval
```

[`SECURITY.md`](SECURITY.md) · [`CHANGELOG.md`](CHANGELOG.md) · [`LICENSE`](LICENSE) · [`deploy/observability/prometheus-alerts.yml`](deploy/observability/prometheus-alerts.yml) · [`deploy/proxies/coraza-waf-bridge.conf`](deploy/proxies/coraza-waf-bridge.conf) · [`docs/superpowers/specs/2026-12-19-haldir-design.md`](docs/superpowers/specs/2026-12-19-haldir-design.md) · [`haldir.example.toml`](haldir.example.toml) · [`deploy/proxies/`](deploy/proxies/) · [`deploy/tetragon/`](deploy/tetragon/) · [`AGENTS.md`](AGENTS.md)
