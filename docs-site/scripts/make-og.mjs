// Renders public/og.png, the 1200x630 card shown when a Haldir link is shared.
// Run from docs-site/ after `npm install`:  node scripts/make-og.mjs
// Needs a local Chrome or Chromium (set CHROME to its path if it is not found).
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { project, pointsAttr, pathAttr, slabFaces, depth, visibleStop } from '../src/scripts/iso.js';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const out = join(root, 'public', 'og.png');
const font = (pkg, file) => pathToFileURL(join(root, 'node_modules', '@fontsource', pkg, 'files', file)).href;

const C = { bg: '#060807', panel: '#0b0e0c', ink: '#eef3ee', body: '#c5cdc6', dim: '#717d73', ok: '#5ee07a', warn: '#e6b450' };
const TONE = {
  ink: { stroke: C.ink, fill: '#121613' },
  ok: { stroke: C.ok, fill: 'rgb(94 224 122 / 0.14)' },
  warn: { stroke: C.warn, fill: 'rgb(230 180 80 / 0.14)' },
  muted: { stroke: C.dim, fill: 'transparent' },
};
const U = 38;

/* ---- Scene: an agent is checked by Haldir and sent into the maze --------- */
const BASE = { at: [3, -1.3], size: [2.6, 2.6], h: 0.35 };
const APP = { at: [8.3, -4.2], size: [2, 2], h: 0.7 };
const MAZE_X = 7.3;
const blocks = [
  { at: [0, -0.7], size: [1.4, 1.4], h: 0.7, tone: 'warn' },
  { ...BASE, tone: 'ink' },
  { at: [3.6, -0.7], size: [1.4, 1.4], h: 0.8, z: 0.35, tone: 'ok' },
  { ...APP, tone: 'ink' },
  ...[0, 1, 2, 3, 4].map((i) => ({ at: [MAZE_X + i * 1.25, 0.2], size: [0.9, 0.9], h: 0.9, tone: 'warn', opacity: 1 - i * 0.19 })),
];
const routes = [
  { points: [[1.4, 0], [visibleStop(BASE.at[0], BASE.h), 0]], tone: 'ink' },
  { points: [[5.6, -0.9], [6.5, -0.9], [6.5, -3.2], [visibleStop(APP.at[0], APP.h), -3.2]], tone: 'muted' },
  { points: [[5.6, 0.65], [visibleStop(MAZE_X, 0.9), 0.65]], tone: 'warn' },
];
const captions = [
  { at: [0, -0.7, 0.7], dx: -6, dy: -18, lines: [['AI AGENT', C.warn]] },
  { at: [3.6, -0.7, 1.15], dx: -8, dy: -20, lines: [['PROXY + HALDIR', C.ink]] },
  { at: [APP.at[0], APP.at[1], 0.7], dx: -8, dy: -20, lines: [['YOUR APP', C.ink], ['untouched', C.dim]] },
  { at: [MAZE_X, 1.1, 0], dx: -150, dy: 30, lines: [['FAKE MAZE', C.warn], ['hop 90 of endless', C.dim]] },
];

const P = (x, y, z = 0) => project(x, y, z, U);
const poly = (pts, attrs) => `<polygon points="${pointsAttr(pts)}" ${attrs}/>`;
const edge = (tone) => `stroke="${TONE[tone].stroke}" stroke-width="2" stroke-linejoin="round"`;

const scene = [
  ...routes.map(
    (r) => `<path d="${pathAttr(r.points, 0, U)}" stroke="${TONE[r.tone].stroke}" stroke-width="2.2" stroke-linejoin="round" fill="none" marker-end="url(#arr-${r.tone})"/>`
  ),
  ...[...blocks]
    .sort((a, b) => depth(a) - depth(b))
    .map((b) => {
      const f = slabFaces(b, U);
      return `<g opacity="${b.opacity ?? 1}">${poly(f.hull, `fill="${C.bg}"`)}${poly(f.left, `fill="${C.panel}" ${edge(b.tone)}`)}${poly(f.right, `fill="${C.bg}" ${edge(b.tone)}`)}${poly(f.top, `fill="${TONE[b.tone].fill}" ${edge(b.tone)}`)}</g>`;
    }),
  ...captions.map((c) => {
    const [x, y] = P(...c.at);
    const cx = (x + c.dx).toFixed(1);
    return `<text x="${cx}" y="${(y + c.dy).toFixed(1)}" class="cap">${c.lines
      .map(([text, fill], i) => `<tspan x="${cx}" dy="${i ? '1.35em' : 0}" fill="${fill}" class="${i ? 'sub' : ''}">${text}</tspan>`)
      .join('')}</text>`;
  }),
].join('');

const markers = Object.entries(TONE)
  .map(([tone, t]) => `<marker id="arr-${tone}" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0 1L10 5L0 9Z" fill="${t.stroke}"/></marker>`)
  .join('');

/* ---- Pixel mark, same rects as public/favicon.svg ------------------------ */
const mark = `<svg width="52" height="52" viewBox="0 0 64 64" shape-rendering="crispEdges"><rect width="64" height="64" fill="${C.bg}"/><path d="M2 2h60v60H2z" fill="none" stroke="#4b5a4e" stroke-width="4"/>${[
  [12, 16], [16, 20], [20, 24], [24, 28], [24, 32], [20, 36], [16, 40], [12, 44],
]
  .map(([x, y]) => `<rect x="${x}" y="${y}" width="4" height="4" fill="${C.ok}"/>`)
  .join('')}<rect x="32" y="16" width="4" height="32" fill="${C.ink}"/><rect x="48" y="16" width="4" height="32" fill="${C.ink}"/><rect x="36" y="28" width="12" height="8" fill="${C.ink}"/></svg>`;

const html = `<!doctype html><html><head><meta charset="utf-8"><style>
@font-face { font-family: 'Departure Mono'; src: url('${font('departure-mono', 'departure-mono-latin-400-normal.woff2')}') format('woff2'); }
@font-face { font-family: 'JetBrains Mono'; font-weight: 400; src: url('${font('jetbrains-mono', 'jetbrains-mono-latin-400-normal.woff2')}') format('woff2'); }
@font-face { font-family: 'JetBrains Mono'; font-weight: 700; src: url('${font('jetbrains-mono', 'jetbrains-mono-latin-700-normal.woff2')}') format('woff2'); }
* { box-sizing: border-box; margin: 0; }
html, body { width: 1200px; height: 630px; background: ${C.bg}; overflow: hidden; }
body { position: relative; font-family: 'JetBrains Mono', monospace; color: ${C.body};
  background-image: linear-gradient(rgb(238 243 238 / 0.035) 1px, transparent 1px), linear-gradient(90deg, rgb(238 243 238 / 0.035) 1px, transparent 1px);
  background-size: 42px 42px; }
.frame { position: absolute; inset: 22px; border: 1px solid rgb(238 243 238 / 0.2); }
.copy { position: absolute; left: 70px; top: 64px; width: 640px; }
.brand { display: flex; align-items: center; gap: 16px; font-family: 'Departure Mono'; font-size: 34px; color: ${C.ok}; letter-spacing: 0.04em; }
h1 { margin-top: 70px; font-family: 'Departure Mono'; font-weight: 400; font-size: 50px; line-height: 1.26; color: ${C.ink}; white-space: nowrap; }
h1 b { font-weight: 400; color: ${C.ok}; }
p { margin-top: 36px; font-size: 23px; line-height: 1.55; width: 500px; }
.tags { position: absolute; left: 70px; bottom: 62px; display: flex; gap: 22px; font-size: 20px; color: ${C.dim}; }
.scene { position: absolute; left: 652px; top: 236px; overflow: visible; }
.cap { font-family: 'JetBrains Mono'; font-weight: 700; font-size: 18px; }
.cap .sub { font-weight: 400; font-size: 15px; }
</style></head><body>
<div class="frame"></div>
<svg class="scene" width="10" height="10"><defs>${markers}</defs>${scene}</svg>
<div class="copy">
  <div class="brand">${mark}<span>HALDIR</span></div>
  <h1><b>&gt;</b> Trap AI agents.<br><b>&gt;</b> Drop wire-speed.</h1>
  <p>Hide an instruction in a comment. Whoever obeys walks into a maze of fake pages.</p>
</div>
<div class="tags"><span>[self-hosted]</span><span>[one Rust binary]</span><span>[zero LLM calls]</span><span>[Apache-2.0]</span></div>
</body></html>`;

const chrome = [process.env.CHROME, '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/usr/bin/chromium', '/usr/bin/google-chrome'].find(
  (p) => p && existsSync(p)
);
if (!chrome) throw new Error('Chrome not found: set CHROME to the browser binary.');

const dir = mkdtempSync(join(tmpdir(), 'haldir-og-'));
try {
  const page = join(dir, 'og.html');
  writeFileSync(page, html);
  execFileSync(
    chrome,
    ['--headless=new', '--disable-gpu', '--hide-scrollbars', '--force-device-scale-factor=1', '--window-size=1200,630', '--virtual-time-budget=3000', `--screenshot=${out}`, pathToFileURL(page).href],
    { stdio: 'ignore' }
  );
} finally {
  rmSync(dir, { recursive: true, force: true });
}
console.log(`wrote ${out}`);
