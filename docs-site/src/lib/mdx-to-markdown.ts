// Turns a docs page's MDX source into plain Markdown for llms-full.txt and the
// per-page .md copies: components become text, diagrams become their
// descriptions. Fenced code blocks are passed through untouched.
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const DIAGRAM_DIR = join(process.cwd(), 'src', 'components', 'diagrams');

function unescapeAttr(text: string): string {
  return text.replace(/&quot;/g, '"').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>');
}

/** Component name to the text alternative written on its <IsoScene label="…">. */
function loadDiagramLabels(): Map<string, string> {
  const labels = new Map<string, string>();
  for (const file of readdirSync(DIAGRAM_DIR)) {
    if (!file.endsWith('.astro')) continue;
    const source = readFileSync(join(DIAGRAM_DIR, file), 'utf8');
    const label = source.match(/\blabel="([^"]+)"/);
    const caption = source.match(/<figcaption>([\s\S]*?)<\/figcaption>/);
    const parts = [label?.[1], caption?.[1].replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim()].filter(Boolean) as string[];
    if (parts.length) labels.set(file.replace(/\.astro$/, ''), unescapeAttr(parts.join(' ')).replace(/^Isometric [a-z ]+?\. /, ''));
  }
  return labels;
}

const DIAGRAMS = loadDiagramLabels();

function convertProse(text: string): string {
  return (
    text
      .replace(/^import\s.+$/gm, '')
      // <Aside type="tip" title="Heads up"> … </Aside>  ->  blockquote
      .replace(/<Aside\b([^>]*)>([\s\S]*?)<\/Aside>/g, (_, attrs: string, inner: string) => {
        const title = attrs.match(/title="([^"]*)"/)?.[1] ?? { tip: 'Tip', caution: 'Caution', danger: 'Warning' }[attrs.match(/type="(\w+)"/)?.[1] ?? ''] ?? 'Note';
        const lines = inner.trim().split('\n').map((line) => line.replace(/^ {2}/, ''));
        return [`**${title}**`, '', ...lines].map((line) => (line ? `> ${line}` : '>')).join('\n');
      })
      .replace(/<TabItem\b[^>]*label="([^"]*)"[^>]*>/g, '**$1**\n')
      .replace(/<\/?(?:Tabs|TabItem)\b[^>]*>/g, '')
      .replace(/<span id="[^"]*"[^>]*\/>/g, '')
      // Diagram components: keep what the picture says.
      .replace(/^[ \t]*<([A-Z][A-Za-z]+)\b[^>]*\/>[ \t]*$/gm, (_, name: string) => (DIAGRAMS.has(name) ? `> Diagram: ${DIAGRAMS.get(name)}` : ''))
      .replace(/<kbd>(.*?)<\/kbd>/g, '`$1`')
  );
}

export function mdxToMarkdown(source: string): string {
  // Odd chunks are fenced code blocks (with their fences), even chunks are prose.
  const chunks = source.split(/(^```[\s\S]*?^```[ \t]*$)/m);
  return chunks
    .map((chunk, i) => (i % 2 === 1 ? chunk.replace(/^```(\w+)[^\n]*title="([^"]*)"[^\n]*$/m, '**$2**\n\n```$1') : convertProse(chunk)))
    .join('')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}
