// ── Icon system ───────────────────────────────────────────────────────
//
// **Rebuilt in Session 4 Phase 4.** The previous set was a near-verbatim port
// of the Cytoscape glyphs (Session 2 Phase F): 9 Tabler outlines on a 32-unit
// canvas, drawn with round caps and joins. The user asked for something
// sharper, more detailed and more professional, and approved a replacement
// preview before this was written.
//
// What changed, and what deliberately did not:
//
//   * Canvas 32 → 40, glyph still 24 units but inset by 8 instead of 4. The
//     extra margin is what buys room for internal detail without the badges
//     colliding with the glyph. `NODE_SIZE` in layouts.js must match.
//   * Round caps/joins → square caps, miter joins, stroke-width 2.0. This is
//     most of the "technical rather than friendly" difference.
//   * Internal detail that survives small rendering: port slots and antennas
//     on the router, a screen bezel on the laptop and desktop, rack vents and
//     LEDs on the server, IC pins on iot, a hex shell on unknown.
//   * `camera` and `ap` added, bringing the set to 11.
//   * Online/offline is now a property of the glyph, not just page CSS — see
//     `nodeIconSvg`'s `offline` option and the note on colour below.
//
// **Two constraints carried over unchanged, both load-bearing:**
//   1. **Stroke-only, no fills.** Risk is applied *as* the stroke colour, so a
//      filled glyph would have nowhere to put it. The only fills in the whole
//      file are the two corner badges, which sit outside the 24-unit glyph.
//   2. **No background shape.** No disc, ring, box or plate behind the glyph.
//      The glyph IS the node. Session 1 Phase E removed four shape-painters on
//      the user's instruction; `tests/audit_node_glyphs.py` guards it.
//
// `nodeIconSvg` returns markup for JSX; `nodeIconUri` wraps the same generator
// as a data-URI for the legend and the PNG export. Keeping both on one
// generator is what stopped the legend drifting from the map in S2 Phase F.

export const LEGACY_TYPE = {
  windows_pc:   'desktop',
  linux_server: 'server',
  linux_host:   'server',
  web_server:   'server',
  database:     'server',
  host:         'unknown',
};

export function normType(t) {
  t = t || 'unknown';
  return LEGACY_TYPE[t] || t;
}

// Shared search predicate — the graph filter and the device table (S4 P2)
// both dim/narrow by the same query, and must agree on what "matches" means.
// One copy, called from both, so the two views cannot drift apart.
export function deviceMatches(d, query) {
  const s = (query || '').trim().toLowerCase();
  if (!s) return true;
  const hay = [
    d.ip, d.label, d.device_name, d.hostname, d.vendor, d.mdns_name,
    normType(d.device_type), ...(d.tags || []),
  ].filter(Boolean).join(' ').toLowerCase();
  return hay.includes(s);
}

// The text drawn under a glyph: a friendly mDNS name beats a bare IP, but
// never overrides a real backend label. Matching the Cytoscape path.
//
// S4 P5 moved this here from Graph.jsx. It has two callers now — the renderer,
// which draws it, and layouts.js, which has to budget horizontal room for it
// (a label is wider than the 40px glyph and sits outside the node box, so
// spacing computed from the glyph alone lets labels collide). Two copies of
// "which field wins" would let the reserved width drift from the drawn text.
export function labelOf(d) {
  return (d.label && d.label !== d.ip) ? d.label : (d.mdns_name || d.label || d.ip);
}

export const NODE_COLORS = {
  router:   '#2563EB',
  laptop:   '#6366F1',
  desktop:  '#4F46E5',
  mobile:   '#0891B2',
  tv:       '#7C3AED',
  printer:  '#D97706',
  server:   '#059669',
  iot:      '#0284C7',
  camera:   '#DB2777',
  ap:       '#0D9488',
  unknown:  '#64748B',
};

export const RISK_COLORS = {
  none:   '#22c55e',
  low:    '#f59e0b',
  medium: '#f97316',
  high:   '#ef4444',
};

// ── Canvas geometry ───────────────────────────────────────────────────
// One place, because four things have to agree: this file's viewBox, the
// badge coordinates below, `NODE_SIZE` in layouts.js, and the PNG export's
// drawImage size. They were separate numbers before and drifted.
export const ICON_CANVAS = 40;
const GLYPH_INSET = 8;          // (40 - 24) / 2

// Stroke weights. The 0.6 gap between them is the second of the four
// online/offline cues and the one that still works if colour fails — see the
// note on `offline` in nodeIconSvg.
const STROKE_ON = 2.0;
const STROKE_OFF = 1.4;
const DASH_OFF = '3 2.5';

// 24×24 glyphs, stroke-only, no filled shape. Drawn for square caps and miter
// joins: prefer straight runs and right angles over curves, and let corners
// stay sharp rather than rounding them.
export const ICON_GLYPHS = {
  // Chassis with port slots, a status LED, and two swept antennas.
  router:  `<rect x='2' y='13' width='20' height='8'/>` +
           `<path d='M5 17h2M9 17h2'/><path d='M18 17h1'/>` +
           `<path d='M7 13V7L4 4'/><path d='M17 13V7l3-3'/>`,
  // Screen, inner bezel, and a wedge base — the bezel is what reads as detail
  // at small sizes and separates this from `desktop`.
  laptop:  `<rect x='4' y='4' width='16' height='11'/>` +
           `<rect x='7' y='7' width='10' height='5'/>` +
           `<path d='M1 19h22'/><path d='M4 15l-3 4M20 15l3 4'/>`,
  // Monitor on a central column — the column is the desktop/tv distinction.
  desktop: `<rect x='2' y='3' width='20' height='13'/>` +
           `<rect x='5' y='6' width='14' height='7'/>` +
           `<path d='M12 16v4'/><path d='M8 20h8'/>`,
  // Wider panel, thinner bezel, splayed feet rather than a column.
  tv:      `<rect x='1' y='4' width='22' height='13'/>` +
           `<rect x='4' y='7' width='16' height='7'/>` +
           `<path d='M7 21l2-4M17 21l-2-4'/>`,
  // Body, screen, speaker slot, home key.
  mobile:  `<rect x='6' y='2' width='12' height='20'/>` +
           `<rect x='8' y='6' width='8' height='11'/>` +
           `<path d='M10 4h4'/><path d='M11 19h2'/>`,
  // Paper in, body with LED, tray out.
  printer: `<path d='M6 9V3h12v6'/>` +
           `<rect x='2' y='9' width='20' height='7'/><path d='M5 12h2'/>` +
           `<rect x='6' y='16' width='12' height='6'/><path d='M9 19h6'/>`,
  // Two rack units, each with an LED and vent slots.
  server:  `<rect x='3' y='3' width='18' height='7'/>` +
           `<rect x='3' y='14' width='18' height='7'/>` +
           `<path d='M6 6h2M6 17h2'/><path d='M14 6h4M14 17h4'/>`,
  // An IC with pins, not a sunburst. Reads as "a small computer on the
  // network", which is what the classifier means by iot.
  iot:     `<rect x='7' y='7' width='10' height='10'/>` +
           `<rect x='10' y='10' width='4' height='4'/>` +
           `<path d='M10 7V4M14 7V4M10 20v-3M14 20v-3'/>` +
           `<path d='M7 10H4M7 14H4M20 10h-3M20 14h-3'/>`,
  // Bullet body, lens cone, mount pole and base.
  camera:  `<path d='M2 6h13v9H2z'/><path d='M15 9l6-3v9l-6-3z'/>` +
           `<path d='M5 9h2'/><path d='M6 15v5'/><path d='M3 20h6'/>`,
  // Ceiling puck with LED, stem, and two signal arcs. The arcs are the
  // router/ap distinction — router antennas are straight, these are not.
  ap:      `<rect x='4' y='13' width='16' height='6'/><path d='M7 16h2'/>` +
           `<path d='M12 13V9'/>` +
           `<path d='M8 7a6 6 0 0 1 8 0'/><path d='M5.5 4.5a10 10 0 0 1 13 0'/>`,
  // Hex shell rather than a circle: a hexagon is the sharper shape and reads
  // as "slot with nothing identified in it".
  unknown: `<path d='M12 2l8.5 5v10L12 22l-8.5-5V7z'/>` +
           `<path d='M9.5 9.5a2.5 2.5 0 0 1 5 0c0 1.7-2.5 2-2.5 3.8'/>` +
           `<path d='M12 17h.01'/>`,
};

export const ICON_TYPES = Object.keys(ICON_GLYPHS);

const CONF_DOT_COLOR = {
  high: '#16A34A', medium: '#F59E0B', low: '#94A3B8', unknown: '#94A3B8',
};

// Confidence: a small dot, top-left. Filled = high, half = medium,
// hollow = low. Omitted for 'unknown' so a fresh/unclassified host stays
// visually quiet rather than badge-cluttered. Mirrors the detail-panel badge.
//
// Both badges STRADDLE the glyph's corner rather than sitting in the canvas
// corner. On the old 32-unit canvas the glyph was inset by 4 and a badge at
// (4,4) touched it by accident. Widening the inset to 8 for the S4 P4 rebuild
// broke that: at (5,5) the dot detached and read as a free-floating mark
// beside the node instead of a mark ON it. Caught on the rendered map, not in
// the maths. Keep these overlapping the 8..32 glyph box.
function confidenceBadge(confidence) {
  const c = CONF_DOT_COLOR[confidence] || CONF_DOT_COLOR.unknown;
  if (confidence === 'high') return `<circle cx='7.5' cy='7.5' r='3.5' fill='${c}'/>`;
  if (confidence === 'medium') return `<path d='M7.5 4a3.5 3.5 0 0 1 0 7z' fill='${c}'/>` +
    `<circle cx='7.5' cy='7.5' r='3.5' fill='none' stroke='${c}' stroke-width='1'/>`;
  if (confidence === 'low') return `<circle cx='7.5' cy='7.5' r='3.5' fill='none' stroke='${c}' stroke-width='1'/>`;
  return '';
}

// is-self: a filled star, top-right. "This machine" is a one-of-one fact, not
// a graded signal, so it gets its own glyph rather than a colour. Straddles
// the glyph's top-right corner, for the reason above.
const SELF_BADGE =
  `<path d='M32.5 3.65l1 2.1 2.3.3-1.7 1.6.4 2.3-2-1.1-2 1.1.4-2.3-1.7-1.6 2.3-.3z' fill='#2563EB'/>`;

// Selected: corner brackets — never a ring around the glyph, which is the
// exact shape Session 1 Phase E stripped and Phase F was told not to reinstate.
// S4 P4 squared them off to match the new glyph style and gave them a class so
// graph.css can draw them in rather than snapping them on.
const SELECTED_BADGE =
  `<path class='argus-sel' d='M0 9V0h9M31 0h9v9M40 31v9h-9M9 40H0v-9' ` +
  `fill='none' stroke='#2563EB' stroke-width='1.8' stroke-linecap='square'/>`;

// Builds one node's SVG.
//
// `strokeColor` is passed in rather than resolved here, and callers use it
// differently on purpose:
//
//   * DeviceNode passes the literal string `currentColor`, so the live map's
//     colour is driven by CSS. That is what makes the offline treatment
//     theme-correct for free: `--graph-offline` is a token that resolves pale
//     on a light page and dark on a dark one, and a CSS-driven stroke picks up
//     a theme toggle with no JS and no re-render.
//   * The PNG export and the legend pass a resolved hex, because a data-URI
//     SVG has no CSS context — `currentColor` there silently renders black.
//
// See UI_GUIDELINES §2.1 "Encoding presence: coloured vs faded" for why
// offline is defined as *faded toward the background* rather than as "dark".
//
// `opts.offline` applies the two cues that live in the SVG (thinner stroke,
// dashed) — the other two (colour, glow) are CSS. Deliberately redundant: a
// dash pattern and a stroke weight read the same on any background, so if the
// colour half ever regresses the states are still distinguishable.
export function nodeIconSvg(type, strokeColor, elev = 0, opts = {}) {
  return (
    `<svg xmlns='http://www.w3.org/2000/svg' width='${ICON_CANVAS}' height='${ICON_CANVAS}' ` +
    `viewBox='0 0 ${ICON_CANVAS} ${ICON_CANVAS}' fill='none'>` +
    nodeIconInner(type, strokeColor, elev, opts) +
    `</svg>`
  );
}

/**
 * The CONTENTS of a node glyph — everything `nodeIconSvg` puts inside its
 * `<svg>`, without the wrapper. Drawn on the 40-unit ICON_CANVAS grid, so a
 * caller places it with a `<g transform='translate(x,y)'>` and nothing else.
 *
 * Split out for the SVG map export (S7 P5 #9c), which composes many glyphs
 * into ONE document. That export used to take the finished `nodeIconSvg`
 * string and prepend placement attributes to it with a regex:
 *
 *     glyph.replace(/^<svg /, "<svg x='..' y='..' width='..' viewBox='..' ")
 *
 * which produced `<svg x y width height viewBox xmlns width height viewBox>` —
 * every attribute the generator already wrote, present twice. Duplicate
 * attributes are a FATAL error in XML, not a warning, so the browser refused
 * the whole file: "Attribute width redefined". The export had been emitting
 * unopenable SVGs since it shipped.
 *
 * Returning the inner markup removes the class of bug rather than patching
 * it: there is no second `<svg>` element, so there is nothing to collide.
 *
 * `idSuffix` disambiguates the drop-shadow filter id. Inside a single-glyph
 * document a collision is impossible, but many glyphs in one exported map
 * share a namespace — and two nodes hashing to the same id would both resolve
 * to whichever filter was defined first.
 */
export function nodeIconInner(type, strokeColor, elev = 0, opts = {}) {
  const inner = ICON_GLYPHS[type] || ICON_GLYPHS.unknown;
  const offline = !!opts.offline;
  // An offline device is flat: no elevation, because elevation is a claim
  // about hierarchy in a live map and we are no longer confirming this host.
  const e = offline ? 0 : elev;
  const blur    = (0.7 + e * 0.9).toFixed(2);
  const opacity = (0.22 + e * 0.30).toFixed(2);
  // Unlike Cytoscape (which rasterises one SVG per node), several of these can
  // share a document, so the filter id must be unique per distinct filter or
  // the first one wins for all of them.
  const suffix = opts.idSuffix == null ? '' : `_${opts.idSuffix}`;
  const fid = `s${Math.abs(hashStr(`${type}|${strokeColor}|${e}`))}${suffix}`;
  const shadow = e > 0
    ? `<filter id='${fid}' x='-40%' y='-40%' width='180%' height='180%'>` +
      `<feDropShadow dx='0' dy='${(0.7 + e).toFixed(2)}' stdDeviation='${blur}' ` +
      `flood-color='#0f172a' flood-opacity='${opacity}'/></filter>`
    : '';
  const badges =
    (opts.confidence ? confidenceBadge(opts.confidence) : '') +
    (opts.isSelf ? SELF_BADGE : '') +
    (opts.selected ? SELECTED_BADGE : '');
  return (
    (shadow ? `<defs>${shadow}</defs>` : '') +
    `<g transform='translate(${GLYPH_INSET},${GLYPH_INSET})' stroke='${strokeColor}' ` +
    `stroke-width='${offline ? STROKE_OFF : STROKE_ON}' ` +
    (offline ? `stroke-dasharray='${DASH_OFF}' ` : '') +
    `stroke-linecap='square' stroke-linejoin='miter' fill='none'` +
    (e > 0 ? ` filter='url(#${fid})'` : '') + `>${inner}</g>` +
    badges
  );
}

// Same generator, URI-wrapped — for the legend and the PNG export, which still
// want an image rather than inline markup. Note the caller must pass a real
// colour here, not `currentColor`; see nodeIconSvg.
export function nodeIconUri(type, strokeColor, elev = 0, opts = {}) {
  return 'data:image/svg+xml;charset=utf-8,' +
    encodeURIComponent(nodeIconSvg(type, strokeColor, elev, opts));
}

function hashStr(s) {
  let h = 0;
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) | 0;
  return h;
}

// Gateway sits "highest", a host with open ports mid, a bare host lowest.
// Drives shadow depth so hierarchy reads without a 3D projection.
export function elevationOf(d) {
  return d.is_gateway ? 1 : (d.open_ports || []).length ? 0.5 : 0.25;
}

// The offline stroke colour, read from the theme rather than hardcoded.
//
// Only the canvas paths need this. The DOM path uses `currentColor` and lets
// CSS resolve `--graph-offline` directly, but the PNG export rasterises
// standalone SVG documents that have no access to the page's custom
// properties — so the value has to be looked up and passed in explicitly, or
// a saved PNG renders every offline node black.
export function offlineStroke() {
  if (typeof getComputedStyle !== 'function') return '#C2CBD6';
  const v = getComputedStyle(document.documentElement)
    .getPropertyValue('--graph-offline').trim();
  return v || '#C2CBD6';
}
