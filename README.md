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

Zero-`unsafe` Rust active-deception perimeter that traps AI agents in a strictly passive cognitive tarpit while dropping scanners at wire speed.

`Rust 1.98` · `Apache-2.0` · `Zero Mocks` · `TLA+ & Kani` · `PQ-Crypto (aws-lc-rs / ML-DSA-65)` · `eBPF / XDP`

## 60-Second Quickstart

```bash
curl -fsSL https://raw.githubusercontent.com/egeominotti/haldir/main/scripts/install.sh | sh
haldir init
haldir run --config haldir.toml
```

Linux hardened systemd service (non-root `haldir` user, `ProtectSystem=strict`, `/var/lib/haldir` `0750`):

```bash
curl -fsSL https://raw.githubusercontent.com/egeominotti/haldir/main/scripts/install.sh | sudo sh -s -- --systemd
```

Or build from a local checkout:

```bash
./scripts/install.sh --from-source
```

Or run hardened in Docker (non-root distroless, read-only FS, `cap_drop: ALL`, loopback admin port):

```bash
haldir init --output ./haldir.toml --data-dir ./haldir-data
# In ./haldir.toml: set paths to /var/lib/haldir/... and bind 0.0.0.0:{8080,9090,2222}
# inside the container ("127.0.0.1:9090:9090" keeps admin loopback-only on the host).
chown -R 65532:65532 ./haldir-data
docker compose up --build
```

## Plug Into Your Reverse Proxy in 5 Lines

Assumes your app is on `127.0.0.1:3000`, Haldir admin (`/_haldir/check`) is on `127.0.0.1:9090`, and Haldir tarpit is on `127.0.0.1:8080`.

**Caddy** ([full config](deploy/proxies/Caddyfile)):

```caddyfile
forward_auth 127.0.0.1:9090 {
    uri /_haldir/check
    copy_headers X-Haldir-Decision X-Haldir-Action
    @tarpit header X-Haldir-Action tarpit
    handle_response @tarpit { reverse_proxy 127.0.0.1:8080 { flush_interval -1 } }
}
```

**Nginx** ([full config](deploy/proxies/nginx.conf) — always use `$upstream_http_x_haldir_action`, never client-spoofable `$http_x_haldir_action`):

```nginx
auth_request /_haldir/check;
auth_request_set $haldir_action $upstream_http_x_haldir_action;
proxy_intercept_errors off;
error_page 403 = @haldir_tarpit_route;
```

More templates in [`deploy/proxies/`](deploy/proxies/): [Traefik](deploy/proxies/traefik.yml), [HAProxy](deploy/proxies/haproxy.cfg), [Envoy](deploy/proxies/envoy.yaml), and [Kubernetes Ingress](deploy/proxies/k8s-ingress.yaml). Kernel policies live in [`deploy/tetragon/`](deploy/tetragon/).

## What You Get

| Capability | Summary |
| --- | --- |
| **AI / VLM / MCP Traps** | Transparent inline and standalone MCP/HTTP bait, cognitive maze tarpit, OpenAI-compatible LLM escalation behind circuit breakers. |
| **Human SSH / Web Deception** | Stateful `russh` SSH honeypot with bounded VirtualFS overlay, slow tarpit, and cryptographic route/bearer/AWS canaries. |
| **Wire-Speed eBPF XDP & Tetragon** | Shared `#![no_std]` XDP ABI with allowlist-first precedence (`PASS_TO_TARPIT` never drops tarpitted AI), `nftables`/`pf`, and Tetragon JSON/gRPC ingestion. |
| **Post-Quantum TLS / SSH / ML-DSA-65** | `aws-lc-rs` TLS (`X25519MLKEM768`), `russh` (`kex-sntrup`), and `fips204` `ML-DSA-65` + HMAC signed webhooks. |
| **Formal Verification (TLA+ / Kani / DST)** | `HaldirSafety.tla` & `HaldirRouter.tla` TLC specs, 8 Kani proof harnesses, SQLite WAL outbox chaos DST, and Honeyval eval. |
| **Hyper-Secure Non-Root Isolation** | `unsafe_code = "forbid"` userspace, `SafeDeceptionPayload` compile-time passive guard, distroless `65532:65532` container, loopback admin port. |

## Verify Everything Locally

```bash
./scripts/verify-all.sh                                       # invariants, clippy, tests, TLA+, Kani, DST, eval
cargo run --release -p haldir-cli -- sim --seeds 200 --ticks 1000
cargo run --release -p haldir-cli -- eval
```

## Links

- Engineering constitution: [`AGENTS.md`](AGENTS.md) (pointer: [`CLAUDE.md`](CLAUDE.md))
- Project-local agent skills: [`.agents/skills/`](.agents/skills/)
- Example config: [`haldir.example.toml`](haldir.example.toml)
- Deploy & Tetragon templates: [`deploy/`](deploy/)
- Design specification: [`docs/superpowers/specs/2026-12-19-haldir-design.md`](docs/superpowers/specs/2026-12-19-haldir-design.md)
