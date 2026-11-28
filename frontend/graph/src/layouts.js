// ── Layouts ───────────────────────────────────────────────────────────
//
// React Flow, unlike Cytoscape, has no layout engine — it renders whatever
// positions you hand it. So the four layouts the page offers (Concentric /
// Tree / Force / Grid) are computed here.
//
// Every layout is a **pure function of the node list**, deliberately. Session 2
// Phase E traced the map's jitter to `Math.random()` spawn positions: nodes
// started somewhere arbitrary, the layout animated them across the canvas, and
// a re-layout reshuffled a map the user had already read. Positions being a
// pure function of node identity is what fixed that, and it is the property
// the audits check — so no layout here may consult the clock, a random source,
// or previous positions.

// Node box, matching the icon canvas. S4 P4 took this 32 → 40 to make room for
// the rebuilt glyphs' internal detail; it is imported from icons.js rather than
// restated so the two cannot drift — they were separate literals before, and
// the PNG export's drawImage size was a third copy.
import { ICON_CANVAS, labelOf } from './icons.js';

const SIZE = ICON_CANVAS;
const HALF = SIZE / 2;

// ── Label metrics (S4 P5) ─────────────────────────────────────────────
//
// The label is a 9px nowrap line under the glyph (graph.css
// `.argus-node__label`), and it is **not** inside the box React Flow measures.
// So spacing that clears the 40px glyph can still leave labels overlapping —
// which is what made a ten-device map read as mush even with no glyph touching
// another. Every layout below therefore spaces on the *footprint*, not the box.
//
// Estimated from the character count rather than measured: a layout is a pure
// function of the node list (see the header) and must not reach into the DOM.
// Calibrated against the live page — the widest real sample was 5.34px/char
// (uppercase-heavy custom names; a dotted quad is nearer 4.5), so 5.4 rounds
// that up and the budget always errs wide. Capped, because one 40-character
// custom name must not blow the whole ring open for everybody else.
const LABEL_CHAR_W = 5.4;
const LABEL_MAX_W = 120;

// Measured on the page: the label box ends 56.5 below the top of the node box.
// Rounded up — this is the height of a node's whole visual footprint, glyph
// plus label, and `Graph.jsx` uses it as the collision box for placement.
export const FOOTPRINT_H = 58;

// Width a node needs to itself: the glyph box, or its label if that is wider.
export function footprintW(n) {
  const text = String(labelOf(n) || '');
  return Math.max(SIZE, Math.min(LABEL_MAX_W, text.length * LABEL_CHAR_W));
}

function spacingFor(count) {
  // Nodes must sit closer together as the count rises, or the map becomes a
  // sparse field you have to pan across to read. Tiers inherited from
  // Cytoscape, then scaled ×1.25 in S4 P5 because S4 P4 took the node box
  // 32 → 40 and left them alone: at the old middle tier a 40px glyph had 2px
  // of clearance, and at the top tier the glyphs overlapped outright.
  return count > 300 ? 32 : count > 120 ? 52 : 78;
}

// How many devices stay on a single ring before `concentric` starts tiering.
//
// Set by measurement, not by taste. A ring of n sits at radius n·pitch/2π, so
// the map's diameter grows linearly with the device count while the pane does
// not — and past some count the auto-fit zooms out far enough that the labels
// stop being readable, which is the only thing a single ring is bought for.
//
// Measured in the real pane (907 × 840 at a 1400px window), one ring, auto-fit:
//
//   | hosts | fit zoom | label box on screen |
//   |    24 |   1.10×  | 14.9px (≈10px type) |
//   |    32 |   0.84×  | 11.3px (≈7.5px type)|
//   |    40 |   0.68×  |  9.1px (≈6px type)  |
//
// 24 is the last count that still fits at *over* 1× with the label at its
// designed size. Beyond it the map is better read as a shape, which is what
// tiering gives — at the cost of spoke crossings; see the note in concentric().
const SINGLE_RING_MAX = 24;

// Centre-to-centre distance a ring or a row has to keep.
//
// Below the dense tier the labels are what you read, so the widest one sets
// the floor. Above it the map is read as a *shape* — the same threshold at
// which the pulse and the edge opacity give up (DENSE_EDGE_MIN in Graph.jsx) —
// and a 9px label is illegible at that zoom anyway, so only the glyph counts.
// Letting labels drive pitch at 500 nodes would triple the map's diameter to
// protect text nobody can read.
function pitchFor(nodes, gap) {
  if (nodes.length > 120) return Math.max(gap, SIZE + 8);
  let widest = 0;
  for (const n of nodes) widest = Math.max(widest, footprintW(n));
  return Math.max(gap, widest + 10);
}

// Concentric: gateway at the centre, everything else on rings around it.
// This is the default because it matches what the data actually says — every
// edge is "default route via gateway", so a hub is the honest shape.
function concentric(nodes) {
  const gw = nodes.filter(n => n.is_gateway);
  const rest = nodes.filter(n => !n.is_gateway);
  const pos = new Map();
  const gap = spacingFor(nodes.length);
  const pitch = pitchFor(nodes, gap);

  gw.forEach((n, i) => {
    // More than one gateway is unusual but possible (multi-homed); space them
    // rather than stacking them at an identical point.
    pos.set(n.ip, { x: i * pitch * 2, y: 0 });
  });

  // S4 P5 — the first ring clears the hub's own footprint *before* the tier
  // spacing is applied. Derived purely from `gap`, the innermost radius could
  // come out shorter than the marks it separates, and a spoke shorter than the
  // things on its ends does not read as radiating from anything.
  const hubW = gw.length ? Math.max(...gw.map(footprintW)) : SIZE;
  const first = hubW / 2 + pitch;

  // ── One ring for as long as the map is legible ─────────────────────
  //
  // Every edge here is "default route via gateway", so every spoke is a radial
  // line from a device to the centre. On a single ring that line can never
  // cross another device — they are all on the same circle, outside it. The
  // moment a second ring appears, every outer spoke has to cross the inner
  // ring's band to reach the hub, and lands on an inner glyph whenever the two
  // rings' angles nearly coincide. Measured on the shipped layout: 0 crossings
  // at 4–10 hosts, then 1 at 11 (the first two-ring count) rising to 12 at 28.
  //
  // Staggering the rings does not fix it. Both rings are evenly spaced, so the
  // outer angles land dense against the inner ones (11 outer nodes against an
  // 8-node inner ring leave a residue within ~2° of an inner spoke — under 4px
  // at that radius) no matter which offset you choose. And it cannot be masked:
  // the glyph has no background to hide a line behind, by the Session 1 Phase E
  // constraint, and adding one is exactly what that phase removed.
  //
  // So the ring simply grows instead, while the result is still something you
  // read device-by-device. Past that the map is read as a *shape* and tiering
  // wins: a single ring of 200 devices is a 5000px circle nobody can use, and
  // the crossings stop mattering at a zoom where the glyphs are 5px anyway.
  if (rest.length && rest.length <= SINGLE_RING_MAX) {
    const radius = Math.max(first, (rest.length * pitch) / (2 * Math.PI));
    rest.forEach((n, k) => {
      const angle = (2 * Math.PI * k) / rest.length - Math.PI / 2;
      pos.set(n.ip, { x: Math.cos(angle) * radius, y: Math.sin(angle) * radius });
    });
    return pos;
  }

  // Ring capacity grows with circumference, so outer rings hold more nodes and
  // the angular spacing stays roughly even instead of crowding as it grows.
  let idx = 0, ring = 1;
  while (idx < rest.length) {
    let radius = first + (ring - 1) * pitch * 1.6;
    const capacity = Math.max(1, Math.floor((2 * Math.PI * radius) / pitch));
    let take = Math.min(capacity, rest.length - idx);

    // Rather than pushing two or three stragglers out onto a ring of their
    // own — which reads as satellites orbiting the map, not as a tier —
    // widen this ring enough to hold them. Deterministic: the decision is a
    // function of the counts alone.
    const leftover = rest.length - idx - take;
    if (leftover > 0 && leftover <= Math.max(1, Math.floor(capacity / 3))) {
      take += leftover;
      radius = Math.max(radius, (take * pitch) / (2 * Math.PI));
    }

    for (let k = 0; k < take; k++) {
      const angle = (2 * Math.PI * k) / take - Math.PI / 2;
      pos.set(rest[idx + k].ip, {
        x: Math.cos(angle) * radius,
        y: Math.sin(angle) * radius,
      });
    }
    idx += take;
    ring++;
  }
  return pos;
}

// Tree (breadthfirst): gateway as root, hosts as one rank below it. The data
// only ever justifies two levels — a host scan cannot see switch hierarchy —
// so this is a two-rank layout by design, not an unfinished one.
function tree(nodes) {
  const roots = nodes.filter(n => n.is_gateway);
  const leaves = nodes.filter(n => !n.is_gateway);
  const pos = new Map();
  const gap = spacingFor(nodes.length);
  const rowGap = gap * 2.2;
  // Column spacing takes the label into account for the same reason concentric
  // does; `gap * 1.6` already clears it for a dotted quad, so this only bites
  // on long custom names.
  const colGap = Math.max(gap * 1.6, pitchFor(nodes, gap));

  const rootRow = roots.length ? roots : leaves.slice(0, 1);
  const childRow = roots.length ? leaves : leaves.slice(1);

  rootRow.forEach((n, i) => {
    pos.set(n.ip, { x: (i - (rootRow.length - 1) / 2) * gap * 3, y: 0 });
  });

  // Wrap into multiple rows past a width that stops being readable — a single
  // 500-wide rank is a horizontal scroll, not a tree.
  const perRow = Math.max(1, Math.ceil(Math.sqrt(childRow.length) * 1.8));
  childRow.forEach((n, i) => {
    const row = Math.floor(i / perRow);
    const col = i % perRow;
    const inRow = Math.min(perRow, childRow.length - row * perRow);
    pos.set(n.ip, {
      x: (col - (inRow - 1) / 2) * colGap,
      y: rowGap * (row + 1),
    });
  });
  return pos;
}

// Force: a deterministic force-directed relaxation. Cytoscape's `cose` is
// iterative and seeded randomly; this runs a fixed number of iterations from a
// deterministic ring start, so it stays a pure function like the others and
// the same scan lays out identically on every run.
function force(nodes, edges) {
  const gap = spacingFor(nodes.length);
  const ideal = Math.max(gap * 1.8, pitchFor(nodes, gap));
  // Iteration budget shrinks as the graph grows — the same reasoning as the
  // Cytoscape version, where a 500-node run blocked the main thread for
  // seconds. Bounded work matters more here because it is synchronous.
  const iters = nodes.length > 300 ? 60 : nodes.length > 120 ? 120 : 220;

  const pts = new Map();
  const radius = Math.max(ideal * 1.2, nodes.length * gap / (2 * Math.PI));
  nodes.forEach((n, i) => {
    const a = (2 * Math.PI * i) / Math.max(nodes.length, 1);
    pts.set(n.ip, { x: Math.cos(a) * radius, y: Math.sin(a) * radius });
  });

  const adj = (edges || []).filter(e => pts.has(e.source) && pts.has(e.target));

  for (let it = 0; it < iters; it++) {
    const cool = 1 - it / iters;
    // Repulsion. O(n²), which is why the iteration budget above is capped —
    // at 500 nodes this is 250k pair checks per iteration.
    const ids = [...pts.keys()];
    for (let i = 0; i < ids.length; i++) {
      for (let j = i + 1; j < ids.length; j++) {
        const a = pts.get(ids[i]), b = pts.get(ids[j]);
        let dx = a.x - b.x, dy = a.y - b.y;
        let d2 = dx * dx + dy * dy;
        if (d2 < 0.01) { dx = (i - j) * 0.1; dy = 0.1; d2 = 0.01; }
        const d = Math.sqrt(d2);
        const f = (ideal * ideal) / d2 * cool * 0.5;
        a.x += (dx / d) * f; a.y += (dy / d) * f;
        b.x -= (dx / d) * f; b.y -= (dy / d) * f;
      }
    }
    // Attraction along edges.
    for (const e of adj) {
      const a = pts.get(e.source), b = pts.get(e.target);
      const dx = b.x - a.x, dy = b.y - a.y;
      const d = Math.max(Math.sqrt(dx * dx + dy * dy), 0.01);
      const f = (d - ideal) * 0.08 * cool;
      a.x += (dx / d) * f; a.y += (dy / d) * f;
      b.x -= (dx / d) * f; b.y -= (dy / d) * f;
    }
  }
  return pts;
}

// Grid: the layout the remote-target path uses, because remote hosts are
// standalone cards with no edges — concentric-around-nothing reads badly.
function grid(nodes) {
  const gap = spacingFor(nodes.length);
  const cols = Math.max(1, Math.ceil(Math.sqrt(nodes.length)));
  const colGap = Math.max(gap * 1.8, pitchFor(nodes, gap));
  const pos = new Map();
  nodes.forEach((n, i) => {
    pos.set(n.ip, {
      x: (i % cols) * colGap,
      y: Math.floor(i / cols) * gap * 1.8,
    });
  });
  return pos;
}

const LAYOUTS = { concentric, breadthfirst: tree, cose: force, grid };

// Stable order by IP, numerically per octet.
//
// **S3 P7 — this is what makes the layouts pure functions of *identity*, not
// of arrival order.** Every layout above assigns positions by index into the
// list it is handed, so with the payload order left alone a Monitor snapshot
// re-shuffled the whole map: a device going quiet or a new one appearing
// changed the list, and every other node slid to a different index and a
// different position. That is precisely the Session 2 Phase E jitter these
// layouts were written to eliminate — the map cannot be read if it re-packs
// under the user on every update.
//
// Sorting here rather than in each layout keeps the guarantee in one place: a
// device's position depends on which devices are present, never on the order
// they were heard in. `applyLiveUpdate` relies on this — it recomputes from
// the same pure layout precisely so existing nodes land where they already
// are and only the new ones move.
//
// Numeric per octet, not lexical: "10.0.0.9" must sort before "10.0.0.10", or
// the ring order jumps around as a scan crosses a power of ten. Non-IP ids
// (never produced today, but the layouts take whatever they are handed) fall
// back to a string compare so the order is still total and still stable.
// Exported since S4 P5: `Graph.jsx` places newly-heard devices into free space
// and must walk them in this same order, or two identical maps that learned
// about the same devices in a different order would resolve their collisions
// differently and land in different places.
export function byIdentity(nodes) {
  const key = (ip) => {
    const parts = String(ip).split('.');
    if (parts.length !== 4) return null;
    const nums = parts.map(Number);
    return nums.some(Number.isNaN) ? null : nums;
  };
  return [...nodes].sort((a, b) => {
    const ka = key(a.ip), kb = key(b.ip);
    if (ka && kb) {
      for (let i = 0; i < 4; i++) if (ka[i] !== kb[i]) return ka[i] - kb[i];
      return 0;
    }
    if (ka) return -1;
    if (kb) return 1;
    return String(a.ip).localeCompare(String(b.ip));
  });
}

// Returns a Map of ip → {x, y}. React Flow positions are the node's top-left
// corner, so the half-size offset centres each glyph on its computed point —
// without it every layout is visibly off by 16px toward the bottom-right.
export function computeLayout(name, nodes, edges) {
  const fn = LAYOUTS[name] || concentric;
  const pos = fn(byIdentity(nodes || []), edges || []);
  const out = new Map();
  for (const [id, p] of pos) out.set(id, { x: p.x - HALF, y: p.y - HALF });
  return out;
}

export const NODE_SIZE = SIZE;
