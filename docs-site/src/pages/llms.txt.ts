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

Haldir (\`v0.2.6\`) is an open-source (Apache-2.0) active-deception proxy and honeypot, shipped as one static Rust binary (\`17–18 MiB\` Static PIE Linux x64/ARM64 \`musl\` or Full RELRO/PIE \`glibc\`, \`~13.3 MiB\` live production RSS, \`haldir-ebpf.o\` XDP ELF + CycloneDX 1.5 SBOM \`haldir-sbom.cdx.json\` bundled in GitHub Releases, pre-Tokio Linux Landlock \`ABI::V5\` self-sandboxing). It answers a narrow question: is this request an autonomous AI agent or scanner, or a person?

How it works:

- **Modern Protocols & Zero-Downtime Reload:** Inline proxy supports HTTP/1.0, HTTP/1.1, HTTP/2 (\`h2\` ALPN + \`h2c\`), opt-in HTTP/3 (\`h3\` over QUIC/UDP with \`aws-lc-rs\` PQ-TLS 1.3, zero \`ring\`), and WebSocket (\`101\`) pass-through. \`SIGHUP\` / \`haldir reload\` rotates TLS certificates (TCP + QUIC) and reloads allowlists, shadow mode, canaries, and policy across HTTP, SSH, Tetragon, and Decoy services without restarting. Self-update cleanly with \`haldir update\` (SHA-256 + \`.prev\` rollback), inspect health with \`haldir doctor\` / \`haldir status\`.
- **Zero-Fingerprint Stealth:** Haldir plants stealth bait that people never see, well-behaved crawlers never follow, and honeypot scanners cannot fingerprint: standard RFC 8288 \`Link: <<stealth_path>>; rel="describedby"\` and \`X-Request-Id\` headers, per-node neutral prefixes (\`/assets/v2/manifest\`, \`/api/v1/schema\`, \`/static/chunks/ref\`, \`/cdn/meta\`, \`/res/v2/spec\`, \`/media/meta\` or custom \`http.bait_path_prefix\`), 60-second + per-path polymorphic BLAKE3+HMAC tokens, node-varied neutral HTML comments (\`<!-- v:... ref:... -->\`), non-URL JSON-LD (\`urn:schema:org:\` \`PropertyValue\`, \`0.00%\` Googlebot FP), opt-in inline JSON \`_trace\` injection (\`http.inject_json_canaries = false\` default), \`/robots.txt\`, \`/llms.txt\`, \`/sitemap.xml\`, \`/.well-known/agent.json\`, synthetic SourceMap v3 decoys, OpenAPI/GraphQL introspection decoys, and fake internal APIs (\`/admin/api/users\`, \`/internal/config\`). Use \`haldir emit-bait\` for 13 backend stacks.
- **Zero-LLM Mazes (+ Optional LLM Escalation):** A client that follows the bait has identified itself. Haldir sends it into an endless zero-LLM maze across 5 vertical templates (\`wordpress\`, \`openapi\`, \`graphql\`, \`admin\`, \`enterprise\`) plus opt-in Auto-Camouflage (\`auto_camouflage = true\`), computed deterministically with \`blake3\` and \`ChaCha8Rng\`, with optional \`DeceptionLlm\` escalation across HTTP and SSH tracked durably in \`haldir report\`.
- **Opt-In Zero-Rule WAF (\`[waf]\`, \`enabled = false\` default):** Pure Sans-IO grammatical lexers for SQLi, XSS, Shell, XML/XXE, SSTI, and NoSQLi (zero regex rulesets, zero CRS maintenance), protocol anomaly checks, bounded streaming POST/PUT/PATCH & \`multipart/form-data\` text/filename body inspection (\`8 KiB\` default, \`64 KiB\` max, skipping binary uploads), canonicalized \`exclude_paths\` traversal defense, and bounded \`AdaptiveRateGuard\` (\`8192\` IPs), defaulting to \`mode = "tarpit"\`.
- **Parallel Deception Layer & Enforcement:** Strict 2-credential OpenSSH-faithful PQ-SSH honeypot (\`mlkem768x25519\`, \`allow_any_publickey = false\` default) with seeded Ubuntu 24.04 VFS and passive lateral-movement auditing (\`ssh\`/\`psql\`/\`redis-cli\`/\`mysql\`), host file canary planter (\`haldir canary plant\`), Cilium Tetragon eBPF pack (\`deploy/tetragon/haldir-kernel-deception.yaml\`), opt-in network decoy services (\`[decoy_services]\`: Redis/MySQL/PostgreSQL v3/Elasticsearch, 4 fuzz targets), stateful multi-step MCP (\`5\` tools, \`3\` resources, \`2\` prompts), VLM SVG traps, 10-class SIMD exploit traps (\`417.8 ns/op\`, \`0\` heap allocs), and multi-layer / cross-IP Kill-Chain Correlation (\`haldir report\` & \`haldir top\`). Enforced via lock-free \`ArcSwap\` \`BanTable\` (IP + CIDR/IPv6 prefix bans), \`nftables\`/\`pf\`, multi-NIC Linux XDP with \`PerCpuArray\` packet telemetry, Cilium Tetragon UDS, Cloudflare IP Lists, CrowdSec, or OCSF/Slack/Discord/ML-DSA-65 webhooks.
- People and search crawlers such as Googlebot reach the real application unchanged (\`0.00%\` FP). \`allowlist_cidrs\` always wins over any ban.

Where it runs: behind Nginx, Caddy, Traefik, Envoy, HAProxy or Kubernetes Ingress as a forward-auth check (\`/_haldir/check\` on \`127.0.0.1:9091\`), as an inline reverse proxy, or standalone. The control-plane admin listener (\`127.0.0.1:9090\`) serves \`/healthz\`, \`/readyz\`, \`/metrics\`, \`/_haldir/admin/*\`, and signed alert ingestion; logs emit flat top-level NDJSON with built-in \`0600\` \`audit.jsonl\` rotation. A check that fails internally answers allow.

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
