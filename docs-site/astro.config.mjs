import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

export default defineConfig({
  site: 'https://egeominotti.github.io',
  base: '/haldir',
  trailingSlash: 'always',
  integrations: [
    starlight({
      title: 'HALDIR',
      description: 'Self-hosted Rust active-deception proxy that traps AI agents in an endless zero-LLM maze with 0.00% false positives.',
      favicon: '/favicon.svg',
      logo: {
        src: './public/favicon.svg',
        alt: 'Haldir',
      },
      social: [
        {
          icon: 'github',
          label: 'GitHub',
          href: 'https://github.com/egeominotti/haldir',
        },
      ],
      editLink: {
        baseUrl: 'https://github.com/egeominotti/haldir/edit/main/docs-site/',
      },
      expressiveCode: {
        themes: ['github-dark-default', 'github-light-default'],
        styleOverrides: {
          borderRadius: '8px',
          codeFontFamily: "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
          codeFontSize: '0.84rem',
          codeLineHeight: '1.6',
        },
      },
      customCss: [
        '@fontsource/inter/400.css',
        '@fontsource/inter/500.css',
        '@fontsource/inter/600.css',
        '@fontsource/inter/700.css',
        '@fontsource/inter/800.css',
        '@fontsource/jetbrains-mono/400.css',
        '@fontsource/jetbrains-mono/500.css',
        '@fontsource/jetbrains-mono/600.css',
        '@fontsource/jetbrains-mono/700.css',
        './src/styles/custom.css',
        './src/styles/home.css',
      ],
      head: [
        {
          tag: 'meta',
          attrs: {
            name: 'theme-color',
            content: '#08090c',
          },
        },
        {
          tag: 'link',
          attrs: {
            rel: 'describedby',
            type: 'text/markdown',
            title: 'Haldir llms.txt',
            href: '/haldir/llms.txt',
          },
        },
      ],
      sidebar: [
        {
          label: 'Start',
          items: [
            { label: 'Quickstart & Install', slug: 'docs' },
            { label: 'Detection & Mazes', slug: 'docs/detection' },
          ],
        },
        {
          label: 'Integration',
          items: [
            { label: 'Reverse Proxies', slug: 'docs/proxies' },
            { label: 'WAF Bridge & Sinks', slug: 'docs/waf-sinks' },
          ],
        },
        {
          label: 'Operations',
          items: [
            { label: 'CLI, TUI & SIGHUP', slug: 'docs/cli' },
            { label: 'Benchmarks & Proofs', slug: 'docs/benchmarks' },
          ],
        },
      ],
    }),
  ],
});
