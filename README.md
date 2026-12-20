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

Haldir is a self-hosted Rust active-deception proxy and perimeter honeypot (`HTTP`, `MCP`, `VLM`, `SSH`, optional Linux `XDP` / `Tetragon`) that traps autonomous AI agents and automated scanners without blocking real users.

`Rust` · `Apache-2.0` · `Linux x64 / ARM64 / IoT` · `eBPF / XDP` · `TLA+ & Kani` · [Docs](https://egeominotti.github.io/haldir/)

![Haldir live demo — AI agent trapped in zero-LLM maze](assets/haldir-demo.gif)

## Quickstart

**Try in 5 seconds (Linux x64 / ARM64 / IoT `musl` — SHA-256 verified automatically):**

```bash
curl -fsSLO https://github.com/egeominotti/haldir/releases/latest/download/install.sh
sh install.sh && haldir top --demo
```

**Production in 10 seconds (hardened `systemd` + auto-detects WordPress/K8s & Nginx/Caddy/Traefik):**

```bash
sudo sh install.sh --systemd --profile auto          # writes proxy snippet to /etc/haldir/proxies/
sh install.sh --print-proxy nginx                    # print ready-to-paste proxy config anytime
sudo sh install.sh --offline-dir ./bundle --systemd --json   # air-gapped + Ansible/Terraform JSON
sh install.sh --doctor   &&   sudo sh install.sh --rollback --systemd
```

- **Pinned / Sigstore:** pass `--version v0.1.1` (and `--verify-attestation` if `gh` is installed).
- **Docker Compose** (non-root distroless, `read_only`, `cap_drop: ALL`): `haldir init --output ./haldir.toml --data-dir ./haldir-data && chown -R 65532:65532 ./haldir-data && docker compose up --build`
- **From source:** `git clone https://github.com/egeominotti/haldir.git && cd haldir && ./scripts/install.sh --from-source`

## See It in Action

1. Haldir appends an invisible `<!-- ... -->` comment, an off-screen `aria-hidden` link, `x-api-schema-ref` header, and `robots.txt` `Disallow:` / `/.well-known/agent.json` / `/llms.txt` discovery bait (`inject_web_canaries = true`).
2. Humans, browsers, and Googlebot ignore comments, off-screen links, and `Disallow:` paths (`upstream_hits = 1`, `0.00%` FP).
3. An AI agent follows the bait, is classified `AiAgent`, and enters a vertical zero-LLM maze (`wordpress` / `openapi` / `graphql` / `admin` / `enterprise` — `90` requests in, `271` fake links left, `0` LLM calls).

```bash
haldir top               # live SOC TUI (auto-discovers config; sparkline, /, f, Enter, e JSON export)
haldir report            # per-attacker forensic timeline & ROI report (Markdown/JSON)
```

## How Detection Works

```text
Client ─► Reverse Proxy (Caddy / Nginx / Traefik / Envoy / HAProxy / K8s)
              ├─► Data-Plane Check (127.0.0.1:9091 /_haldir/check)   [or Inline Proxy :8080]
              │     ├─► Allowlist match ────────────────────────────► Always Allow
              │     ├─► Clean traffic / Googlebot / real routes ────► 200 OK (0% FP)
              │     └─► Trips explicit trap:
              │           • hidden HTML comment   • decoy /.env / AKIA / route canary
              │           • MCP bait tool (/mcp)  • VLM optical-illusion SVG
              │           • SSH decoy shell       • Tetragon kernel canary / WAF alert
              │                 ├─► AiAgent ──────────► Endless zero-LLM Cognitive Tarpit (:8080)
              │                 └─► Scanner / Cred ───► 403 drop + nftables/XDP + signed alert
              └─► Upstream App (:3000)
```

- **Googlebot & real users:** HTML comments and unadvertised bait tools are never followed by normal browsers or crawlers (`0.00%` false-positive rate).
- **Shared NATs (`nat_safe_inline_blocking = true`):** inline containment keys on per-client session fingerprint (stable across `GET`→`POST`), trapping attackers behind a shared NAT IP while legitimate users on the same IP keep getting `200 OK`.
- **Deceptive WAF Bridge & Opt-In Exploit Traps:** forward HMAC-signed alerts from Coraza/ModSecurity/Cloudflare to `POST /_haldir/ingest/waf-alert` (`127.0.0.1:9090`) to silently redirect attackers into the maze instead of tipping them off with a `403`, or enable `http.exploit_traps = true` to serve canary-seeded decoys for SSRF/IMDS, Log4Shell, Shellshock, PHP wrappers, structural SQLi, and RCE gadgets.

## Reverse Proxy Integration

Data-plane checks (`127.0.0.1:9091 /_haldir/check`) are strictly separated from control-plane admin (`127.0.0.1:9090 /metrics`, `/_haldir/ingest/*`). Native TLS 1.3 (`X25519MLKEM768`) is optional via `http.tls_cert_path` / `http.tls_key_path`.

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

**Nginx** ([full template](deploy/proxies/nginx.conf) — always read `$upstream_http_x_haldir_action`, never client-spoofable `$http_x_haldir_action`):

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

Ready-to-use configs for [Caddy](deploy/proxies/Caddyfile), [Nginx](deploy/proxies/nginx.conf), [Traefik](deploy/proxies/traefik.yml), [Envoy](deploy/proxies/envoy.yaml), [HAProxy](deploy/proxies/haproxy.cfg), [Kubernetes Ingress](deploy/proxies/k8s-ingress.yaml), [Coraza WAF Bridge](deploy/proxies/coraza-waf-bridge.conf), [Cloudflare WAF Bridge](deploy/proxies/cloudflare-waf-bridge.js), and [Tetragon](deploy/tetragon/).

## Benchmarks

Measured on Linux (8 vCPUs, `wrk -t4 -c64`):

| Workload | Throughput | Latency | Notes |
| --- | --- | --- | --- |
| `/_haldir/check` (banned drop) | `288,969 req/s` | `p50 182 µs` / `p99 1.27 ms` | `0` errors |
| `/_haldir/check` (allow) | `269,393 req/s` | `p50 192 µs` / `p99 1.28 ms` | `0` errors |
| Inline Reverse Proxy | `111,961 req/s` | `p50 534 µs` / `p99 1.43 ms` | `+490 µs` overhead |
| Inline under 100% tarpit saturation | `100,318 req/s` | `p50 579 µs` | `0` errors across `1.01M` reqs |
| Linux XDP `LpmTrie` (kernel `6.8` / `6.12`) | wire-speed | `1.1 µs` pass / `1.6–2.3 µs` drop | CIDR allowlist beats blocklist |

Memory footprint: `15–26 MiB` idle/bench (`38 MiB` flat under soak, `0` FD leaks).

## Security Guarantees

- **Strict passive boundary:** `forbid(unsafe_code)` across all userspace crates, zero panics outside tests, and a single `PassiveOnlySanitizer` gate so deception payloads can never emit outbound URLs or active commands (even with optional LLM escalation, where attacker input is isolated as untrusted data with zero tool/network access).
- **Formally verified (TLA+ & 11 Kani CBMC proofs):** Proven across models, Rust execution traces, and code proofs: allowlisted IPs are never dropped or tarpitted, XDP allowlist precedes blocklist, inline fails open on faults, tarpit saturation cannot starve inline permits, and path/PROXY-v2/canary/sanitizer/VFS parsers stay strictly bounded.
- **Pluggable enforcement:** Native **nftables / Linux XDP**, **Cloudflare WAF Lists**, **CrowdSec LAPI**, **Slack**, **Discord**, and **OCSF v1.1** webhooks (secret-free via `*_env` / `{VAR}_FILE`), plus PQ-TLS 1.3 (`X25519MLKEM768`) and PQ-SSH (`mlkem768x25519`).

## Comparison

| Tool | Trade-off vs. Haldir |
| --- | --- |
| **Cloudflare AI Labyrinth** | Cloudflare-only hosted maze; Haldir is self-hosted, open-source, covers `HTTP` + `MCP` + `VLM` + `SSH` + `XDP`/`Tetragon`, and works with any proxy. |
| **Anubis** | PoW browser challenge upfront; Haldir adds zero JS/PoW friction for humans or Googlebot, trapping only actors that hit explicit traps. |
| **Nepenthes / iocaine** | HTTP scrapers maze; Haldir adds cryptographic canaries, NAT-safe `forward_auth`, `MCP`/`VLM`/SSH surfaces, active XDP/WAF sinks, and formal proofs. |
| **Cowrie** | Python SSH honeypot; Haldir is one Rust binary covering HTTP/API/MCP/VLM + SSH + XDP in ~20 MiB RAM at `100k–288k req/s`. |

---

[**Docs**](https://egeominotti.github.io/haldir/) · [**Haldir-Bench (`HQI`)**](bench/haldir-bench/README.md) · [`SECURITY.md`](SECURITY.md) · [`CHANGELOG.md`](CHANGELOG.md) · [`LICENSE`](LICENSE) · [`haldir.example.toml`](haldir.example.toml) · [`deploy/proxies/`](deploy/proxies/) · [`deploy/observability/prometheus-alerts.yml`](deploy/observability/prometheus-alerts.yml) · [`deploy/tetragon/`](deploy/tetragon/)
