// Long literals in table cells (paths, harness names, config keys) cannot wrap, so
// one of them pushes the last column off the page. This adds a <wbr> after the
// separators inside them: they break at a separator and still copy as one string.
const MIN_LENGTH = 18;
const BREAK_AFTER = /(?<=[/_=|,]|::)(?=[^/_=|,:\s])/u;

const text = (value) => ({ type: 'text', value });
const wbr = () => ({ type: 'element', tagName: 'wbr', properties: {}, children: [] });

/** True when `node` sits in a table cell, false in a code block or anywhere else. */
function inTableCell(node, ctx) {
  for (let parent = ctx.parent(node); parent?.type === 'element'; parent = ctx.parent(parent)) {
    if (parent.tagName === 'td') return true;
    if (parent.tagName === 'pre') return false;
  }
  return false;
}

/** HTML-tree plugin for Sätteri, the Markdown processor Astro uses by default. */
export const tableCodeBreaks = {
  name: 'haldir-table-code-breaks',
  element: {
    filter: ['code'],
    visit(node, ctx) {
      const [only] = node.children;
      if (node.children.length !== 1 || only.type !== 'text' || only.value.length < MIN_LENGTH) return;
      const parts = only.value.split(BREAK_AFTER);
      if (parts.length < 2 || !inTableCell(node, ctx)) return;
      ctx.replaceNode(
        only,
        parts.flatMap((part, i) => (i === 0 ? [text(part)] : [wbr(), text(part)]))
      );
    },
  },
};

/** Astro integration: registers the plugin on the configured Markdown processor. */
export default function tableCodeBreaksIntegration() {
  return {
    name: 'haldir-table-code-breaks',
    hooks: {
      'astro:config:setup': ({ config, logger }) => {
        const plugins = config.markdown.processor?.options?.hastPlugins;
        if (Array.isArray(plugins)) plugins.push(tableCodeBreaks);
        else logger.warn('The Markdown processor takes no HTML-tree plugins: long table literals will not wrap.');
      },
    },
  };
}
