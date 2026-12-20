// Isometric projection helpers shared by the build-time <IsoScene> component
// and the client-side honeypot simulator. World axes: +x runs down-right,
// +y runs down-left, +z is up. One world unit is UNIT screen pixels.

export const UNIT = 34;
const COS = Math.cos(Math.PI / 6);
const SIN = 0.5;

/** Project a world point to screen coordinates. */
export function project(x, y, z = 0, unit = UNIT) {
  return [(x - y) * COS * unit, (x + y) * SIN * unit - z * unit];
}

/** Format projected points for an SVG `points` attribute. */
export function pointsAttr(points) {
  return points.map(([px, py]) => `${px.toFixed(1)},${py.toFixed(1)}`).join(' ');
}

/** Format world points as an SVG path on the floor (or at height z). */
export function pathAttr(points, z = 0, unit = UNIT) {
  return points
    .map(([x, y], i) => {
      const [px, py] = project(x, y, z, unit);
      return `${i === 0 ? 'M' : 'L'}${px.toFixed(1)} ${py.toFixed(1)}`;
    })
    .join(' ');
}

/**
 * Faces of an extruded box. Returns the silhouette plus the three faces a
 * viewer can see, each as a list of projected points.
 */
export function slabFaces({ at, size, h, z = 0 }, unit = UNIT) {
  const [x, y] = at;
  const [w, d] = size;
  const z1 = z + h;
  const p = (px, py, pz) => project(px, py, pz, unit);
  return {
    hull: [p(x, y, z1), p(x + w, y, z1), p(x + w, y, z), p(x + w, y + d, z), p(x, y + d, z), p(x, y + d, z1)],
    top: [p(x, y, z1), p(x + w, y, z1), p(x + w, y + d, z1), p(x, y + d, z1)],
    left: [p(x, y + d, z1), p(x + w, y + d, z1), p(x + w, y + d, z), p(x, y + d, z)],
    right: [p(x + w, y, z1), p(x + w, y + d, z1), p(x + w, y + d, z), p(x + w, y, z)],
  };
}

/** Screen-space bounding box of a slab. */
export function slabBounds(block, unit = UNIT) {
  const { hull } = slabFaces(block, unit);
  const xs = hull.map((pt) => pt[0]);
  const ys = hull.map((pt) => pt[1]);
  return { minX: Math.min(...xs), maxX: Math.max(...xs), minY: Math.min(...ys), maxY: Math.max(...ys) };
}

/**
 * A route that arrives behind a block is hidden under the block's top face
 * from `edge - h` onward. Returns the last coordinate that is still visible,
 * with a small gap so the arrowhead does not touch the block.
 */
export function visibleStop(edge, h, gap = 0.14) {
  return edge - h - gap;
}

/**
 * Painter's order: floor blocks first, far to near, then anything stacked on
 * top of them. Good for scenes where stacked blocks sit on a base slab.
 */
export function depth(block) {
  const [x, y] = block.at;
  const [w, d] = block.size;
  return (block.z ?? 0) * 1000 + x + w / 2 + y + d / 2;
}

export const TONES = {
  ink: { stroke: 'var(--iso-ink)', fill: 'var(--iso-ink-fill)' },
  ok: { stroke: 'var(--iso-ok)', fill: 'var(--iso-ok-fill)' },
  warn: { stroke: 'var(--iso-warn)', fill: 'var(--iso-warn-fill)' },
  crit: { stroke: 'var(--iso-crit)', fill: 'var(--iso-crit-fill)' },
  muted: { stroke: 'var(--iso-muted)', fill: 'transparent' },
};
