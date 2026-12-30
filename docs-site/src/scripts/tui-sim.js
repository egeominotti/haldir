// Live dashboard: what `haldir top --demo` shows, next to an isometric view of it.
// The words, the three visitors and the keys are those of the real screens
// (crates/haldir-cli/src/top); the 90-page demo drives both sides.
// DOM is built with createElement / textContent only (no HTML strings).

import { project } from './iso.js';
import { svgEl, createIsoKit } from './iso-dom.js';

const U = 24; // stage scale, pixels per world unit
const kit = createIsoKit({ unit: U, prefix: 'dash', capClass: 'dash-cap' });
const P = (x, y, z = 0) => project(x, y, z, U);

const TOTAL_STEPS = 90;
const TARGET_FINAL_LINKS = 272; // real runs of `haldir top --demo` end between about 260 and 290
const HOP_INTERVAL_MS = 55;

const VIEWS = [
  { id: 'home', label: 'Home' },
  { id: 'bans', key: 'b', label: 'Bans' },
  { id: 'totals', key: 't', label: 'Totals' },
];

const LEFT = 'in fake pages, 29 min left';
const HELD = 'held in fake pages from 14:22 to 14:52 UTC (29 min left)';
const LOOKS_BAD = 'good: it looks like an attack. If this may be a customer, check the request';

// The three visitors of the demo, newest first.
const VISITORS = [
  {
    who: '198.51.100.77',
    what: 'hidden link',
    why: 'opened a hidden link that no page shows to people',
    proof: 'strong: people do not see this trap',
    request: 'GET /assets/v2/manifest/[redacted]',
    rule: 'semantic_canary_tripped',
  },
  {
    who: '2001:db8:77::5',
    what: 'Log4Shell',
    why: 'tried Log4Shell on /',
    proof: LOOKS_BAD,
    request: 'GET /',
    rule: 'exploit_trap:log4shell_jndi',
  },
  {
    who: '203.0.113.9',
    what: '/.env',
    why: 'asked for /.env, where secrets are kept, and got a decoy',
    proof: LOOKS_BAD,
    request: 'GET /.env',
    rule: 'exploit_trap:secret_file_probe',
  },
];
const AGENT = VISITORS[0];

/* ---- Deterministic 90-page crawl (same shape as haldir-core tarpit/maze.rs) -- */
function createPrng(seed) {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = Math.imul(s ^ (s >>> 15), 1 | s);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Links left to follow after each page: every page takes one and adds three to five. */
function buildQueue() {
  const rng = createPrng(0x48414c44);
  const added = [];
  for (let i = 0; i < TOTAL_STEPS; i++) added.push(3 + Math.floor(rng() * 3));

  // Calibrate so the queue starts at 1 and ends at exactly 272 links on page 90.
  let net = added.reduce((acc, v) => acc + (v - 1), 0);
  const target = TARGET_FINAL_LINKS - 1;
  for (let i = 0; net !== target && i < TOTAL_STEPS * 4; i++) {
    const slot = (i * 7 + 3) % TOTAL_STEPS;
    if (net < target && added[slot] < 5) {
      added[slot] += 1;
      net += 1;
    } else if (net > target && added[slot] > 3) {
      added[slot] -= 1;
      net -= 1;
    }
  }
  let queue = 1;
  return added.map((more) => (queue += more - 1));
}

const QUEUE = buildQueue();

/* ---- DOM helpers ----------------------------------------------------------- */
function el(tag, className, attrs, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (attrs) for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  if (text !== undefined) node.textContent = text;
  return node;
}

const line = (text, tone) => el('div', `dash-line${tone ? ` is-${tone}` : ''}`, null, text);

function heading(text, right) {
  const node = el('div', 'dash-h');
  node.append(el('span', null, null, text));
  if (right) node.append(el('span', null, null, right));
  return node;
}

/** Name and value, one per line. */
function facts(items) {
  const dl = el('dl', 'dash-facts');
  for (const [name, value] of items) dl.append(el('dt', null, null, name), el('dd', null, null, value));
  return dl;
}

/* ---- Scene geometry ---------------------------------------------------------- */
// Every scene is fitted and centred inside the same viewBox, so the stage never
// resizes between tabs. Small scenes are enlarged a little, never more than 1.3x.
const VIEW = { w: 480, h: 344 };
function fit(b) {
  const w = b.x1 - b.x0;
  const h = b.y1 - b.y0;
  const s = Math.min(1.3, VIEW.w / w, VIEW.h / h);
  return `translate(${((VIEW.w - w * s) / 2 - b.x0 * s).toFixed(1)} ${((VIEW.h - h * s) / 2 - b.y0 * s).toFixed(1)}) scale(${s.toFixed(3)})`;
}

const MAZE = { cols: 10, rows: 9, bounds: { x0: -195, x1: 294, y0: -98, y1: 238 } };
const TOWER = { at: [11.3, 0.2], size: [1.1, 1.1], max: 4.2 };

/** Serpentine walk: hop k (0-based) -> grid cell. */
function mazeCell(k) {
  const r = Math.floor(k / MAZE.cols);
  const i = k % MAZE.cols;
  return [r % 2 === 0 ? i : MAZE.cols - 1 - i, r];
}
const mazeBlock = (k, h) => {
  const [c, r] = mazeCell(k);
  return { at: [c + 0.1, r + 0.1], size: [0.8, 0.8], h };
};

const COLUMN_SCALE = TOTAL_STEPS + 2; // the tallest column of the totals
const columnH = (count) => 0.3 + 3.3 * (count / COLUMN_SCALE);

/* ---- Mount ------------------------------------------------------------------- */
function mount(host) {
  if (!host || host.dataset.dashMounted === '1') return;
  host.dataset.dashMounted = '1';

  const reduced = Boolean(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  const state = {
    view: 'home',
    story: null, // the visitor whose story is open, over the home or the bans
    row: 0,
    step: reduced ? TOTAL_STEPS : 1,
    done: reduced,
    paused: false,
    timer: null,
  };

  /* -- Shell -------------------------------------------------------------- */
  const card = el('div', 'dash-card', { role: 'region', 'aria-label': 'Live dashboard: haldir top in demo mode' });

  const head = el('div', 'dash-head');
  const statusEl = el('span', 'dash-status');
  const controls = el('div', 'dash-controls');
  const pauseBtn = el('button', 'dash-btn', { type: 'button' });
  const replayBtn = el('button', 'dash-btn', { type: 'button' }, 'play again');
  controls.append(pauseBtn, replayBtn);
  head.append(el('span', 'dash-title', null, 'haldir top --demo'), statusEl, controls);

  const tabsEl = el('div', 'dash-tabs', { role: 'tablist', 'aria-label': 'Dashboard view' });
  const tabButtons = VIEWS.map((v) => {
    const btn = el('button', 'dash-tab', { type: 'button', role: 'tab' }, v.key ? `${v.key} ${v.label}` : v.label);
    tabsEl.appendChild(btn);
    return btn;
  });

  const body = el('div', 'dash-body');
  const stage = el('div', 'dash-stage');
  const svg = svgEl('svg', { class: 'dash-svg', viewBox: `0 0 ${VIEW.w} ${VIEW.h}`, fill: 'none', role: 'img' });
  stage.appendChild(svg);
  const readout = el('div', 'dash-readout');
  body.append(stage, readout);

  const keys = el('p', 'dash-keys', null, 'Keys, with the dashboard focused: arrows move, Enter opens a story, Esc goes back, b bans, t totals, Space pauses, r plays a finished demo again.');

  card.append(head, tabsEl, body, keys);
  host.appendChild(card);

  /* -- Header ------------------------------------------------------------- */
  function renderHead() {
    const [text, tone] = state.done ? ['demo over', 'ok'] : state.paused ? ['paused', 'warn'] : ['demo running', 'warn'];
    statusEl.textContent = text;
    statusEl.className = `dash-status is-${tone}`;
    pauseBtn.textContent = state.paused ? 'go on' : 'pause';
    pauseBtn.disabled = state.done;
    tabButtons.forEach((btn, i) => {
      const on = VIEWS[i].id === state.view;
      btn.classList.toggle('is-active', on);
      btn.setAttribute('aria-selected', String(on));
      btn.setAttribute('tabindex', on ? '0' : '-1');
    });
  }

  /* -- Scenes ------------------------------------------------------------- */
  let mazeTiles = [];
  let mazeDynamic = null;

  function scene(bounds, label) {
    svg.replaceChildren(kit.defs());
    svg.setAttribute('aria-label', label);
    const g = svgEl('g', { transform: fit(bounds) });
    svg.appendChild(g);
    return g;
  }

  function paintTile(k) {
    const g = mazeTiles[k];
    const here = k === state.step - 1;
    if (here) g.replaceChildren(kit.slab(mazeBlock(k, 0.8), 'warn', { solid: true }));
    else if (k < state.step) g.replaceChildren(kit.slab(mazeBlock(k, 0.18), 'warn'));
    else g.replaceChildren(kit.tile(mazeBlock(k, 0), 'muted'));
    g.style.opacity = k < state.step && !here ? '0.8' : '1';
  }

  /** The parts of the maze scene that change with every page: link tower and captions. */
  function paintMazeDynamic() {
    const queue = QUEUE[state.step - 1];
    const h = 0.25 + TOWER.max * (queue / TARGET_FINAL_LINKS);
    const [tx, ty] = P(TOWER.at[0] + TOWER.size[0], TOWER.at[1] + TOWER.size[1]);
    const [mx, my] = P(0, MAZE.rows);
    mazeDynamic.replaceChildren(
      kit.slab({ ...TOWER, h }, 'warn'),
      kit.caption(tx, ty + 22, [{ text: `${queue} links`, tone: 'warn' }, { text: 'left to follow', tone: 'muted', sub: true }], 'middle'),
      kit.caption(mx, my + 78, [{ text: 'FAKE PAGES', tone: 'warn' }, { text: `page ${state.step} of ${TOTAL_STEPS}`, tone: 'muted', sub: true }])
    );
  }

  function sceneMaze() {
    const g = scene(MAZE.bounds, 'Isometric floor of fake pages. Each page that the trapped AI agent reads raises one more tile, while a tower of links left to follow keeps growing.');
    const agent = { at: [-3.2, -0.4], size: [1.4, 1.4], h: 0.7 };
    g.appendChild(kit.route([[-1.8, 0.5], [-0.05, 0.5]], 'warn'));
    g.appendChild(kit.slab(agent, 'warn'));
    const [ax, ay] = P(agent.at[0], agent.at[1] + agent.size[1], agent.h);
    g.appendChild(kit.caption(ax, ay - 40, [{ text: 'AI AGENT', tone: 'warn' }, { text: AGENT.who, tone: 'muted', sub: true }]));

    // Far tiles first so raised ones overlap the floor behind them correctly.
    const order = QUEUE.map((_, k) => k).sort((a, b) => {
      const [ca, ra] = mazeCell(a);
      const [cb, rb] = mazeCell(b);
      return ca + ra - (cb + rb);
    });
    mazeTiles = [];
    for (const k of order) {
      mazeTiles[k] = svgEl('g');
      g.appendChild(mazeTiles[k]);
    }
    for (let k = 0; k < TOTAL_STEPS; k++) paintTile(k);
    mazeDynamic = svgEl('g');
    g.appendChild(mazeDynamic);
    paintMazeDynamic();
  }

  function sceneBans() {
    const picked = state.story ?? VISITORS[state.row];
    const g = scene({ x0: -52, x1: 215, y0: -84, y1: 124 }, 'Isometric table with the three bans in force. The selected one is wired to the fake pages, where its visitor is held.');
    const slotX = (i) => 0.4 + i * 1.4;
    const from = slotX(VISITORS.indexOf(picked)) + 0.5;
    g.appendChild(kit.route([[from, 0], [from, -1.5], [2.3, -1.5], [2.3, -2.76]], 'warn'));
    g.appendChild(kit.slab({ at: [1.4, -4.4], size: [1.8, 1.5], h: 0.7 }, 'warn'));
    const [sx, sy] = P(1.4, -4.4, 0.7);
    g.appendChild(kit.caption(sx - 12, sy - 9, [{ text: 'FAKE PAGES', tone: 'warn' }]));
    g.appendChild(kit.slab({ at: [0, 0], size: [4.6, 2], h: 0.3 }, 'ink'));
    VISITORS.forEach((visitor, i) => {
      const on = visitor === picked;
      const block = kit.slab({ at: [slotX(i), 0.4], size: [1, 1.2], h: on ? 1.2 : 0.75, z: 0.3 }, 'warn', { solid: on });
      block.classList.add('dash-pick');
      block.addEventListener('click', () => open(i));
      g.appendChild(block);
    });
    g.appendChild(kit.caption(-41, 100, [{ text: picked.who, tone: 'warn' }, { text: picked.what, tone: 'muted', sub: true }]));
  }

  function sceneTotals() {
    const g = scene({ x0: -110, x1: 214, y0: -150, y1: 160 }, 'Isometric view of the totals. Requests reach Haldir in front of the site and pile up in three columns: let through, sent to fake pages and refused.');
    const columns = [
      { name: 'let through', count: 1, x: 0, tone: 'ok', route: [[3.25, 2.2], [3.25, 1.1], [0.75, 1.1], [0.75, -0.36]] },
      { name: 'fake pages', count: state.step + 2, x: 3, tone: 'warn', route: [[3.75, 2.2], [3.75, -0.36]] },
      { name: 'refused', count: 0, x: 6, tone: 'crit', route: [[4.25, 2.2], [4.25, 1.1], [6.75, 1.1], [6.75, -0.36]] },
    ];
    g.appendChild(kit.route([[3.75, 6], [3.75, 4.54]], 'ink'));
    for (const c of columns) g.appendChild(kit.route(c.route, c.tone));
    for (const c of columns) {
      const h = columnH(c.count);
      g.appendChild(kit.slab({ at: [c.x, -2], size: [1.5, 1.5], h }, c.tone));
      const [cx, cy] = P(c.x, -2, h);
      // The first caption ends over its column, clear of the tall one next to it.
      const [x, anchor] = c.x === 0 ? [cx + 18, 'end'] : [cx, 'middle'];
      g.appendChild(kit.caption(x, cy - 22, [{ text: c.name, tone: c.tone }, { text: String(c.count), sub: true }], anchor));
    }
    g.appendChild(kit.slab({ at: [2.65, 2.2], size: [2.2, 2.2], h: 0.5 }, 'ink'));
    g.appendChild(kit.slab({ at: [3.2, 2.75], size: [1.1, 1.1], h: 0.6, z: 0.5 }, 'ok'));
    g.appendChild(kit.slab({ at: [2.95, 6], size: [1.6, 1.6], h: 0.6 }, 'ink'));
    g.appendChild(kit.caption(62, 120, [{ text: 'PROXY + HALDIR' }]));
    g.appendChild(kit.caption(-22, 152, [{ text: 'REQUESTS' }]));
  }

  function renderScene() {
    if (state.view === 'home') sceneMaze();
    else if (state.view === 'bans') sceneBans();
    else sceneTotals();
  }

  /* -- Readouts ----------------------------------------------------------- */
  // Words that change with every page. Only these are rewritten, so a focused row keeps the focus.
  let live = [];
  function changing(node, text) {
    live.push(() => {
      node.textContent = text();
    });
    node.textContent = text();
    return node;
  }

  function visitorRows(middle) {
    const list = el('div', 'dash-rows');
    VISITORS.forEach((visitor, i) => {
      const row = el('button', `dash-row${i === state.row ? ' is-selected' : ''}`, { type: 'button' });
      row.append(el('span', null, null, visitor.who), el('span', null, null, middle(visitor)), el('span', null, null, LEFT));
      row.addEventListener('click', () => open(i));
      list.appendChild(row);
    });
    return list;
  }

  function readoutHome() {
    const progress = () => `Demo: fake page ${state.step} of ${TOTAL_STEPS} · ${QUEUE[state.step - 1]} links left · 1 request reached the site`;
    return [changing(line('', 'dim'), progress), heading('WHO TOUCHED A TRAP · last 24 h', '3 in all'), visitorRows((v) => v.what)];
  }

  function readoutStory(visitor) {
    const back = el('button', 'dash-btn dash-back', { type: 'button' }, 'Esc back');
    back.addEventListener('click', goBack);
    return [
      line(`${visitor.who} · ${HELD}`),
      facts([
        ['WHY', visitor.why],
        ['PROOF', visitor.proof],
        ['REQUEST', visitor.request],
        ['SEEN AS', 'an AI agent'],
        ['RULE', visitor.rule],
      ]),
      heading('STORY', '1 event'),
      facts([
        ['14:22:08', visitor.why],
        ['14:22:08', 'sent to fake pages for 30 min'],
      ]),
      back,
    ];
  }

  function readoutTotals() {
    const table = (items) => {
      const dl = facts(items.map(([, name]) => ['', name]));
      dl.classList.add('is-numbers');
      dl.querySelectorAll('dt').forEach((dt, i) => changing(dt, () => String(items[i][0]())));
      return dl;
    };
    return [
      heading('REQUESTS since Haldir started'),
      table([
        [() => state.step + 3, 'in all'],
        [() => 1, 'let through'],
        [() => state.step + 2, 'sent to fake pages'],
        [() => 0, 'refused'],
      ]),
      heading('TRAPS, each contact counted once'),
      table([
        [() => 3, 'in all'],
        [() => 1, 'hidden links'],
        [() => 2, 'known exploits'],
      ]),
      line('The real page goes on: attacks recognised in requests, all notes, and where the data comes from.', 'dim'),
    ];
  }

  function renderReadout() {
    live = [];
    const parts = state.story
      ? readoutStory(state.story)
      : state.view === 'home'
        ? readoutHome()
        : state.view === 'bans'
          ? [heading('ALL BANS', '3 in force'), visitorRows(() => 'address')]
          : readoutTotals();
    readout.replaceChildren(line('ALL WELL · blocking is on · nothing needs you', 'ok'), ...parts);
  }

  /* -- Moves -------------------------------------------------------------- */
  /** Redraws, and keeps the keyboard in the readout when it was there. */
  function render() {
    const inside = readout.contains(document.activeElement);
    renderHead();
    renderScene();
    renderReadout();
    if (inside) readout.querySelector('.dash-back, .dash-row.is-selected')?.focus();
  }

  function open(i) {
    state.row = i;
    state.story = VISITORS[i];
    render();
  }

  function goBack() {
    if (state.story) state.story = null;
    else state.view = 'home';
    render();
  }

  function switchView(id) {
    state.view = id;
    state.story = null;
    render();
  }

  function move(by) {
    state.row = Math.max(0, Math.min(VISITORS.length - 1, state.row + by));
    render();
    readout.querySelector('.dash-row.is-selected')?.focus();
  }

  /* -- Loop --------------------------------------------------------------- */
  function stop() {
    if (state.timer) window.clearInterval(state.timer);
    state.timer = null;
  }

  function tick() {
    if (state.paused || state.done) return;
    state.step += 1;
    if (state.step >= TOTAL_STEPS) {
      state.done = true;
      stop();
      renderHead();
    }
    if (state.view === 'home') {
      // Only the tiles whose state changed are redrawn.
      paintTile(state.step - 2);
      paintTile(state.step - 1);
      paintMazeDynamic();
    } else if (state.view === 'totals') renderScene();
    live.forEach((write) => write());
  }

  function start() {
    stop();
    if (!state.done) state.timer = window.setInterval(tick, HOP_INTERVAL_MS);
  }

  function replay() {
    Object.assign(state, { step: 1, done: false, paused: false });
    render();
    start();
  }

  function togglePause() {
    if (state.done) return;
    state.paused = !state.paused;
    renderHead();
  }

  pauseBtn.addEventListener('click', togglePause);
  replayBtn.addEventListener('click', replay);

  tabButtons.forEach((btn, i) => {
    btn.addEventListener('click', () => switchView(VIEWS[i].id));
    btn.addEventListener('keydown', (ev) => {
      const last = tabButtons.length - 1;
      const next = { ArrowRight: i === last ? 0 : i + 1, ArrowLeft: i === 0 ? last : i - 1, Home: 0, End: last }[ev.key];
      if (next === undefined) return;
      ev.preventDefault();
      tabButtons[next].focus();
      switchView(VIEWS[next].id);
    });
  });

  // Same keys as haldir top. On a focused button, Space and Enter keep pressing that button.
  card.addEventListener('keydown', (ev) => {
    if (ev.metaKey || ev.ctrlKey || ev.altKey || ev.defaultPrevented) return;
    const key = ev.key.length === 1 ? ev.key.toLowerCase() : ev.key;
    const onTab = ev.target instanceof Element && ev.target.closest('[role="tab"]');
    const onButton = ev.target instanceof Element && ev.target.closest('button');
    const view = VIEWS.find((v) => v.key === key);
    const listed = state.view !== 'totals' && !state.story;
    if (view) {
      switchView(view.id);
      // Keep focus on the selected view when the key was pressed on another view's tab.
      if (onTab) tabButtons[VIEWS.indexOf(view)].focus();
    } else if (key === 'Escape' && (state.story || state.view !== 'home')) goBack();
    else if ((key === 'ArrowDown' || key === 'j') && listed) move(1);
    else if ((key === 'ArrowUp' || key === 'k') && listed) move(-1);
    else if (key === ' ' && (!onButton || onTab)) togglePause();
    else if (key === 'r' && state.done) replay();
    else return;
    ev.preventDefault();
  });

  render();

  // Start the demo when the dashboard scrolls into view, so it is not missed.
  if (reduced) return;
  if (!('IntersectionObserver' in window)) {
    start();
    return;
  }
  const observer = new IntersectionObserver(
    (entries) => {
      if (entries.some((entry) => entry.isIntersecting)) {
        observer.disconnect();
        start();
      }
    },
    { threshold: 0.3 }
  );
  observer.observe(card);
}

function init() {
  document.querySelectorAll('[data-tui-sim]').forEach(mount);
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
else init();
