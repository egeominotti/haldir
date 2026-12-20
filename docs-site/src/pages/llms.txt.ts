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

Haldir is an open-source (Apache-2.0) active-deception proxy and honeypot, shipped as one static Rust binary for Linux x64 and ARM64. It answers a narrow question: is this request an autonomous AI agent or scanner, or a person?

How it works:

- Haldir plants bait that people never see and well-behaved crawlers never follow: a hidden HTML comment, a \`Disallow:\` line in \`/robots.txt\`, entries in \`/llms.txt\`, \`/sitemap.xml\` and \`/.well-known/agent.json\`, an off-screen link, and a response header. Each points to a trap path under \`/_internal/audit/\`.
- A client that follows the bait has identified itself. Haldir sends it into a maze of fake pages that link to more fake pages without end. Pages are computed from the path with \`blake3\` and \`ChaCha8Rng\`, so the defender makes zero LLM calls.
- Scanners that request planted decoy routes, call MCP bait tools, replay canary credentials or trip a canary in the decoy SSH shell are blocked, and the ban can be pushed to nftables, Linux XDP, Cloudflare IP Lists or CrowdSec.
- People and search crawlers such as Googlebot reach the real application unchanged. An \`allowlist_cidrs\` entry always wins over any ban.

Where it runs: behind Nginx, Caddy, Traefik, Envoy, HAProxy or Kubernetes Ingress as a forward-auth check (\`/_haldir/check\` on \`127.0.0.1:9091\`), as an inline reverse proxy, or standalone. The admin listener (\`127.0.0.1:9090\`) serves \`/metrics\` and signed alert ingestion. A check that fails internally answers allow.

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
