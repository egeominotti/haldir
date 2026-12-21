// /llms.txt in the llmstxt.org format: what Haldir is, then one link per docs
// page pointing at its Markdown copy.
import type { APIRoute } from 'astro';
import { orderedDocs } from '../lib/docs';
import { absolute, markdownPath, REPO_URL, RELEASES_URL, TAGLINE } from '../lib/site';

export const GET: APIRoute = async ({ site }) => {
  const base = import.meta.env.BASE_URL;
  const url = (path = '') => absolute(site, base, path);
  const docs = await orderedDocs();

  const body = `# Haldir

> ${TAGLINE}

Haldir (\`v0.3.0\`) is an open-source (Apache-2.0) active-deception proxy and honeypot, shipped as one static Rust binary (\`8.95 MiB\` Static PIE Linux x64/ARM64 \`musl\` or Full RELRO/PIE \`glibc\`, \`~10–12 MiB\` live production RSS, optional \`203.7 KiB\` \`haldir-sentinel\` Edge AI behavioral micro-sidecar + offline \`haldir-sentinel-train\`, \`15.6 KiB\` \`haldir-ebpf.o\` XDP ELF + CycloneDX 1.5 SBOM \`haldir-sbom.cdx.json\` bundled in GitHub Releases, pre-Tokio Linux Landlock \`ABI::V5\` self-sandboxing, \`haldir init --auto\` + \`install.sh --systemd --auto\` zero-touch universal stack setup, and \`haldir sandbox -- <CMD>\` backend W^X confinement). It answers a narrow question: is this request an autonomous AI agent or scanner, or a person?

How it works:

- **Modern Protocols, Durable Restart State & Zero-Downtime Reload:** Inline proxy supports HTTP/1.0, HTTP/1.1, HTTP/2 (\`h2\` ALPN + \`h2c\`), opt-in HTTP/3 (\`h3\` over QUIC/UDP with \`aws-lc-rs\` PQ-TLS 1.3, zero \`ring\`), and WebSocket (\`101\`) pass-through. \`SIGHUP\` / \`haldir reload\` rotates TLS certificates (TCP + QUIC) and reloads allowlists, shadow mode, canaries, and policy across HTTP, SSH, Tetragon, and Decoy services without restarting. SQLite WAL V3 preserves both bans (with expired-outbox re-arming) and Prometheus/TUI counters across restarts and OS reboots. Self-update cleanly with \`haldir update\` (SHA-256 + \`.prev\` rollback), and inspect non-root service config permissions, Landlock, and live daemon health with \`haldir doctor\` / \`haldir status\`.
- **Zero-Fingerprint Stealth:** Haldir plants stealth bait that people never see, well-behaved crawlers never follow, and honeypot scanners cannot fingerprint: standard RFC 8288 \`Link: <<stealth_path>>; rel="describedby"\` and \`X-Request-Id\` headers, per-node neutral prefixes (\`/assets/v2/manifest\`, \`/api/v1/schema\`, \`/static/chunks/ref\`, \`/cdn/meta\`, \`/res/v2/spec\`, \`/media/meta\` or custom \`http.bait_path_prefix\`), 60-second + per-path polymorphic BLAKE3+HMAC tokens, node-varied neutral HTML comments (\`<!-- v:... ref:... -->\`), non-URL JSON-LD (\`urn:schema:org:\` \`PropertyValue\`, \`0.00%\` Googlebot FP), opt-in inline JSON \`_trace\` injection (\`http.inject_json_canaries = false\` default), \`/robots.txt\`, \`/llms.txt\`, \`/sitemap.xml\`, \`/.well-known/agent.json\`, synthetic SourceMap v3 decoys, OpenAPI/GraphQL introspection decoys, and fake internal APIs (\`/admin/api/users\`, \`/internal/config\`). Use \`haldir emit-bait\` for 13 backend stacks.
- **Zero-LLM Mazes (+ Auto-Camouflage Boot Retry & Optional LLM Escalation):** A client that follows the bait has identified itself. Haldir sends it into an endless zero-LLM maze across 5 vertical templates (\`wordpress\`, \`openapi\`, \`graphql\`, \`admin\`, \`enterprise\`) plus opt-in Auto-Camouflage (\`auto_camouflage = true\`, with bounded cold-boot retry backoff), computed deterministically with \`blake3\` and \`ChaCha8Rng\`, with optional \`DeceptionLlm\` escalation across HTTP and SSH tracked durably in \`haldir report\`.
- **Opt-In Zero-Rule WAF, Zero-Dictionary Webshell Traps & Inline Response DLP (\`[waf]\`, \`enabled = false\` default):** Pure Sans-IO grammatical lexers for SQLi, XSS, Shell, XML/XXE, SSTI, and NoSQLi (zero regex rulesets, zero CRS maintenance), protocol anomaly checks, bounded streaming POST/PUT/PATCH & \`multipart/form-data\` text/filename body inspection (\`8 KiB\` default, \`64 KiB\` max, skipping binary uploads), canonicalized \`exclude_paths\` traversal defense, zero-FP static-asset exemption in bounded \`AdaptiveRateGuard\` (\`8192\` IPs), zero-dictionary distinct-script & inline \`404\` scanner traps (\`ScriptProbeGuard\` + \`NotFoundProbeFlood\`, \`script_probe_threshold = 6\`, WP core/admin zero-FP exemptions, IPv6 \`/64\` prefix keying, paired with zero-allocation structural W^X/path-stutter/backup/SQL/hex webshell grammar), and opt-in inline **Response Exfiltration / DLP** (\`response_dlp_enabled\`, intercepting 0-day LFI/RCE/PEM/credential dumps before delivery, fuzzed by \`fuzz_response_dlp\`).
- **Opt-In Edge AI Behavioral Micro-Sidecar (\`haldir-sentinel\`, \`[sentinel]\`):** Isolated \`203.7 KiB\` pure-safe Linux musl Static PIE binary (\`< 500 KiB\` CI gate, zero \`tokio\`/\`serde\`/Python/ONNX, Landlock \`ABI::V5\`, \`PrivateNetwork=yes\`, \`SO_PEERCRED\`, keyed \`BLAKE3\` MACs) running a custom \`2.10M\`-parameter INT8 \`ML-DSA-65\`-signed dilated causal TCN + autoencoder (\`1.42 ms/window\` CPU, \`4.57 MiB\` PSS) over a non-blocking Unix domain socket (\`+0.00 ms\` hot-path overhead, fail-open). Catches stealth Playwright/Firefox AI agents, rotating-UA scrapers, and ultra-slow full-header credential stuffers with dual-level CGNAT protection and formal TLA+/Kani proof (\`InvSentinelNeverBlocksDirectly\`, 20th Kani proof, \`fuzz_hmdl_parser\`/\`fuzz_sentinel_wire\`). Train custom models offline on your own Caddy logs via \`haldir-sentinel-train\`.
- **Anti-0-Day RCE, Parallel Deception, Peer Federation & Enforcement:** Strict 2-credential OpenSSH-faithful PQ-SSH honeypot (\`mlkem768x25519\`, \`allow_any_publickey = false\` default) with seeded Ubuntu 24.04 VFS and passive lateral-movement auditing, host file canary planter (\`haldir canary plant\`), Cilium Tetragon kernel eBPF deception & universal anti-RCE/fileless/OpenJDK-\`jspawnhelper\`/privesc \`SIGKILL\` policy generator (\`haldir tetragon emit-rce-policy --auto-detect\`), pure-Rust Landlock W^X backend sandbox (\`haldir sandbox -- <CMD>\`), opt-in network decoy services (\`[decoy_services]\`: Redis/MySQL/PostgreSQL v3/Elasticsearch), stateful multi-step MCP, VLM SVG traps, 10-class SIMD exploit & WP/env recon traps, and multi-layer / cross-IP Kill-Chain Correlation (\`haldir report\` & \`haldir top\`). Enforced via lock-free \`ArcSwap\` \`BanTable\` (IP + NAT \`Session -> IP\` + IPv6 \`/64\` \`DropCidr\`/\`TarpitCidr\` escalation), self-contained loop-free **Enterprise Autonomous Self-Healing PQ Mesh** (\`http.peer_listen_addr\` with pre-TLS \`http.peer_allowed_cidrs\` gate, native NIST FIPS 203 \`X25519MLKEM768\` PQ-TLS 1.3 + mandatory mTLS + instant TLS-handshake cert-serial revocation \`http.peer_tls_revoked_serials\` / \`http.peer_revoked_node_ids\` via \`haldir peer revoke\` + \`SIGHUP\` + \`haldir peer init-tls\` / \`issue-cert\` / \`pack\` / \`apply\` / \`status\` + strict \`v2\` HMAC + mandatory NIST FIPS 204 \`ML-DSA-65\` lattice signatures + boot-time & periodic anti-entropy ban snapshot catch-up \`enforce.peer_anti_entropy_secs\` + autonomous \`DOWN -> UP\` unexpired dead-letter self-healing + federated \`haldir unban --cluster\` + cross-server \`haldir report --fleet\` kill-chain correlation + receiver \`allowlist_cidrs\` precedence — zero Tailscale/VPN required), \`nftables\`/\`pf\`, multi-NIC Linux 6.12 XDP with \`PerCpuArray\` packet telemetry, Cilium Tetragon UDS, Cloudflare IP Lists, CrowdSec, or OCSF/Slack/Discord/ML-DSA-65 webhooks. Formally verified with TLA+ (\`everystate\`), 20 Kani CBMC proofs, 15 \`cargo-fuzz\` targets, and reproducible 6-VM Proxmox KVM cluster & 8-backend polyglot soak suites.
- People and search crawlers such as Googlebot reach the real application unchanged (\`0.00%\` FP). \`allowlist_cidrs\` always wins over any ban.

Where it runs: behind Nginx, Caddy, Apache2, Traefik, Envoy, HAProxy or Kubernetes Ingress as a forward-auth check (\`/_haldir/check\` on \`127.0.0.1:9091\`), as an inline reverse proxy, or standalone. The control-plane admin listener (\`127.0.0.1:9090\`) serves \`/healthz\`, \`/readyz\`, \`/metrics\`, \`/_haldir/admin/*\`, and signed alert ingestion; logs emit flat top-level NDJSON with built-in \`0600\` \`audit.jsonl\` rotation. A check that fails internally answers allow.

Try it (Linux): \`curl -fsSLO ${RELEASES_URL}/download/install.sh && sh install.sh && PATH="$HOME/.haldir/bin:$PATH" haldir top --demo\`

## Docs

${docs.map((entry) => `- [${entry.data.title}](${url(markdownPath(entry.id))}): ${entry.data.description}`).join('\n')}

## Optional

- [Full documentation in one file](${url('llms-full.txt')}): every docs page above, concatenated as Markdown
- [Home page](${url()}): interactive honeypot and a live view of the \`haldir top\` dashboard
- [Source code](${REPO_URL}): Rust workspace, TLA+ models, Kani proofs, benchmark suite
- [Releases](${RELEASES_URL}): static binaries, \`install.sh\` and \`SHA256SUMS\`
- [README](${REPO_URL}/blob/main/README.md): project overview
`;

  return new Response(body, { headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
};
