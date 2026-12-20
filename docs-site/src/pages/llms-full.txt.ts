// /llms-full.txt: every docs page as Markdown in one file.
import type { APIRoute } from 'astro';
import { orderedDocs, pageMarkdown } from '../lib/docs';
import { absolute, pagePath, REPO_URL, TAGLINE } from '../lib/site';

export const GET: APIRoute = async ({ site }) => {
  const base = import.meta.env.BASE_URL;
  const docs = await orderedDocs();
  const pages = docs.map((entry) => pageMarkdown(entry, absolute(site, base, pagePath(entry.id))));
  const body = `# Haldir documentation\n\n> ${TAGLINE}\n\nSite: ${absolute(site, base)}\nSource code: ${REPO_URL}\n\n---\n\n${pages.join('\n---\n\n')}`;
  return new Response(body, { headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
};
