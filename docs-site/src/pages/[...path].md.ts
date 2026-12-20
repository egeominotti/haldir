// A Markdown copy of each docs page at <page>/index.html.md, the address
// llmstxt.org gives for the Markdown version of a URL that ends in a slash.
import type { APIRoute, GetStaticPaths } from 'astro';
import { orderedDocs, pageMarkdown } from '../lib/docs';
import { absolute, markdownPath, pagePath } from '../lib/site';

export const getStaticPaths: GetStaticPaths = async () => {
  const docs = await orderedDocs();
  return docs.map((entry) => ({ params: { path: markdownPath(entry.id).replace(/\.md$/, '') }, props: { entry } }));
};

export const GET: APIRoute = ({ props, site }) => {
  const entry = props.entry as Awaited<ReturnType<typeof orderedDocs>>[number];
  const body = pageMarkdown(entry, absolute(site, import.meta.env.BASE_URL, pagePath(entry.id)));
  return new Response(body, { headers: { 'Content-Type': 'text/markdown; charset=utf-8' } });
};
