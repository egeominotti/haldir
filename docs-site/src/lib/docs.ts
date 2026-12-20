// The docs pages in reading order, with their Markdown copies.
import { getCollection } from 'astro:content';
import { DOC_ORDER } from './site';
import { mdxToMarkdown } from './mdx-to-markdown';

export async function orderedDocs() {
  const entries = await getCollection('docs');
  const rank = (id: string) => {
    const i = DOC_ORDER.indexOf(id);
    return i === -1 ? DOC_ORDER.length : i;
  };
  return entries
    .map((entry) => ({ ...entry, id: entry.id.replace(/\/index$/, '') }))
    .filter((entry) => entry.id.startsWith('docs'))
    .sort((a, b) => rank(a.id) - rank(b.id) || a.id.localeCompare(b.id));
}

/** One page as standalone Markdown: title, summary, source link, body. */
export function pageMarkdown(entry: { data: { title: string; description?: string }; body?: string }, url: string): string {
  const summary = entry.data.description ? `> ${entry.data.description}\n\n` : '';
  return `# ${entry.data.title}\n\n${summary}Source: ${url}\n\n${mdxToMarkdown(entry.body ?? '')}\n`;
}
