// Client-side drawing kit for isometric scenes that change at runtime
// (honeypot simulator, live dashboard). Build-time diagrams use IsoScene.astro.
// Everything is created with createElementNS: no HTML strings.

import { pointsAttr, pathAttr, slabFaces, TONES } from './iso.js';

const SVG_NS = 'http://www.w3.org/2000/svg';

export function svgEl(tag, attrs, text) {
  const node = document.createElementNS(SVG_NS, tag);
  if (attrs) for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  if (text !== undefined) node.textContent = text;
  return node;
}

/**
 * @param {{ unit: number, prefix: string, capClass: string }} options
 *   unit: pixels per world unit; prefix: namespace for arrowhead ids;
 *   capClass: class for caption text (`${capClass}-sub` for secondary lines).
 */
export function createIsoKit({ unit, prefix, capClass }) {
  /** Extruded box. `solid` fills the top face with the tone itself (selected state). */
  function slab(block, tone, { solid = false } = {}) {
    const { stroke, fill } = TONES[tone];
    const faces = slabFaces(block, unit);
    const edge = { stroke, 'stroke-width': '1.4', 'stroke-linejoin': 'round' };
    const g = svgEl('g', { class: 'iso-block' });
    g.appendChild(svgEl('polygon', { points: pointsAttr(faces.hull), fill: 'var(--iso-base)' }));
    g.appendChild(svgEl('polygon', { points: pointsAttr(faces.left), fill: 'var(--iso-side)', ...edge }));
    g.appendChild(svgEl('polygon', { points: pointsAttr(faces.right), fill: 'var(--iso-base)', ...edge }));
    g.appendChild(
      svgEl('polygon', { points: pointsAttr(faces.top), ...edge, ...(solid ? { fill: stroke, 'fill-opacity': '0.55' } : { fill }) })
    );
    return g;
  }

  /** Outline of a floor tile (no height). */
  function tile(block, tone) {
    const top = slabFaces({ ...block, h: 0 }, unit).top;
    return svgEl('polygon', { points: pointsAttr(top), fill: 'none', stroke: TONES[tone].stroke, 'stroke-width': '1' });
  }

  /** Route on the floor with an arrowhead. Inactive routes are muted and do not pulse. */
  function route(points, tone, active = true) {
    const shown = active ? tone : 'muted';
    const { stroke } = TONES[shown];
    const d = pathAttr(points, 0, unit);
    const g = svgEl('g', { class: active ? 'iso-route is-active' : 'iso-route' });
    g.appendChild(
      svgEl('path', { d, stroke, 'stroke-width': '1.5', 'stroke-linejoin': 'round', fill: 'none', 'marker-end': `url(#${prefix}-arr-${shown})` })
    );
    if (active) g.appendChild(svgEl('path', { class: 'iso-pulse', d, stroke, 'stroke-width': '2.2', fill: 'none' }));
    return g;
  }

  /** Flat caption at a screen position. lines: [{ text, tone?, sub? }] */
  function caption(x, y, lines, anchor = 'start') {
    const t = svgEl('text', { class: capClass, x: x.toFixed(1), y: y.toFixed(1), 'text-anchor': anchor });
    lines.forEach((line, i) => {
      const attrs = { x: x.toFixed(1), dy: i === 0 ? '0' : '1.35em', fill: TONES[line.tone || 'ink'].stroke };
      if (line.sub) attrs.class = `${capClass}-sub`;
      t.appendChild(svgEl('tspan', attrs, line.text));
    });
    return t;
  }

  function defs() {
    const d = svgEl('defs');
    for (const tone of Object.keys(TONES)) {
      const m = svgEl('marker', { id: `${prefix}-arr-${tone}`, viewBox: '0 0 10 10', refX: '8', refY: '5', markerWidth: '6', markerHeight: '6', orient: 'auto' });
      m.appendChild(svgEl('path', { d: 'M0 1L10 5L0 9Z', fill: TONES[tone].stroke }));
      d.appendChild(m);
    }
    return d;
  }

  return { slab, tile, route, caption, defs };
}
