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

Haldir (\`v0.2.4\`) is an open-source (Apache-2.0) active-deception proxy and honeypot, shipped as one static Rust binary (\`17–18 MiB\` stripped Linux x64/ARM64 \`musl\`/\`glibc\`, \`~13.3 MiB\` live production RSS, \`haldir-ebpf.o\` XDP ELF bundled in GitHub Releases). It answers a narrow question: is this request an autonomous AI agent or scanner, or a person?

How it works:

- Haldir plants stealth bait that people never see and well-behaved crawlers never follow: a hidden HTML comment (\`<!-- build-ref:... -->\`), non-URL JSON-LD (\`urn:schema:org:\` \`PropertyValue\`, \`0.00%\` Googlebot FP), a \`Disallow:\` line in \`/robots.txt\`, entries in \`/llms.txt\`, \`/sitemap.xml\` and \`/.well-known/agent.json\`, an off-screen link, \`x-api-schema-ref\`, synthetic SourceMap v3 decoys (\`/_next/static/chunks/app.js.map\`, \`/static/js/main.chunk.js.map\`, \`/assets/app.js.map\`), and OpenAPI/GraphQL introspection decoys (\`/openapi.json\`, \`/swagger.json\`, \`/graphql\`). Use \`haldir emit-bait\` for 13 backend stacks.
- A client that follows the bait has identified itself. Haldir sends it into an endless zero-LLM maze across 5 vertical templates (\`wordpress\`, \`openapi\`, \`graphql\`, \`admin\`, \`enterprise\`) plus opt-in Auto-Camouflage (\`auto_camouflage = true\`), computed deterministically with \`blake3\` and \`ChaCha8Rng\`.
- Scanners hitting planted decoy routes, the stateful multi-step MCP honeypot (\`5\` tools, \`3\` resources, \`2\` prompts), VLM SVG traps, PQ-SSH (\`mlkem768x25519\`), or 10-class SIMD exploit traps (\`417.8 ns/op\`, \`0\` heap allocs) are tarpitted or dropped via \`BanTable\`, \`nftables\`, 1-click Linux XDP, Cilium Tetragon UDS (\`unix:///var/run/tetragon/tetragon.sock\`), Cloudflare IP Lists, CrowdSec, or OCSF/Slack/Discord/ML-DSA-65 webhooks.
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
