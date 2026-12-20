import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import tableCodeBreaks from './src/plugins/table-code-breaks.mjs';

export default defineConfig({
  site: 'https://egeominotti.github.io',
  base: '/haldir',
  trailingSlash: 'always',
  integrations: [
    tableCodeBreaks(),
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
      components: {
        PageTitle: './src/components/PageTitle.astro',
        Search: './src/components/Search.astro',
        ThemeProvider: './src/components/ThemeProvider.astro',
        ThemeSelect: './src/components/ThemeSelect.astro',
        SocialIcons: './src/components/SocialIcons.astro',
      },
      expressiveCode: {
        // One dark theme: code frames stay dark in both site themes.
        themes: ['vitesse-black'],
        styleOverrides: {
          borderRadius: '0',
          borderWidth: '1px',
          borderColor: 'rgb(238 243 238 / 0.2)',
          codeBackground: '#070908',
          codeFontFamily: "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
          codeFontSize: '0.8125rem',
          codeLineHeight: '1.65',
          uiFontFamily: "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
          uiFontSize: '0.75rem',
          frames: {
            frameBoxShadowCssValue: 'none',
            editorBackground: '#070908',
            editorTabBarBackground: '#0c100d',
            editorTabBarBorderBottomColor: 'rgb(238 243 238 / 0.2)',
            editorActiveTabBackground: '#070908',
            editorActiveTabForeground: '#5ee07a',
            editorActiveTabIndicatorTopColor: 'transparent',
            editorActiveTabIndicatorBottomColor: 'transparent',
            terminalBackground: '#070908',
            terminalTitlebarBackground: '#0c100d',
            terminalTitlebarForeground: '#8f9b91',
            terminalTitlebarBorderBottomColor: 'rgb(238 243 238 / 0.2)',
            terminalTitlebarDotsOpacity: '0',
            tooltipSuccessBackground: '#5ee07a',
            tooltipSuccessForeground: '#060807',
          },
        },
      },
      customCss: [
        '@fontsource/departure-mono/400.css',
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
            content: '#060807',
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
