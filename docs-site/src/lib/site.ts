// Facts about the site shared by the <head> tags, llms.txt and the Markdown
// copies of the docs. Keep claims here in step with the docs pages.
export const SITE_NAME = 'Haldir';
export const REPO_URL = 'https://github.com/egeominotti/haldir';
export const RELEASES_URL = `${REPO_URL}/releases/latest`;
export const LICENSE_URL = 'https://www.apache.org/licenses/LICENSE-2.0';

export const TAGLINE =
  'Haldir is a self-hosted proxy that catches AI hacking agents and traps them in an endless maze of fake pages. No LLM on the defender side, and nothing changes for real users.';

export const OG_IMAGE = { path: 'og.png', width: 1200, height: 630, alt: 'Haldir: an AI agent is checked by the proxy and sent into a maze of fake pages, while the real app stays untouched.' };

/** Docs pages in reading order (the sidebar order). */
export const DOC_ORDER = [
  'docs',
  'docs/detection',
  'docs/rollout',
  'docs/faq',
  'docs/zero-rule-waf',
  'docs/sentinel',
  'docs/parallel-deception',
  'docs/proxies',
  'docs/edge-and-beacon',
  'docs/waf-sinks',
  'docs/configuration',
  'docs/cli',
  'docs/troubleshooting',
  'docs/benchmarks',
];

/** Absolute URL of a path under the site's base. */
export function absolute(site: URL | undefined, base: string, path = ''): string {
  const root = base.endsWith('/') ? base : `${base}/`;
  return new URL(`${root}${path.replace(/^\//, '')}`, site ?? 'http://localhost').href;
}

/** Collection id ("docs/detection") to the page path under the base ("docs/detection/"). */
export const pagePath = (id: string) => (id === 'index' ? '' : `${id.replace(/\/index$/, '')}/`);

/** Path of the Markdown copy of a page, as llmstxt.org names it. */
export const markdownPath = (id: string) => `${pagePath(id)}index.html.md`;
