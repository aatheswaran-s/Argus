// ── The React Flow graph ──────────────────────────────────────────────
//
// Renders the same payload Cytoscape does, at parity. The page half of
// `network_discovery.html` (SSE, progress, detail panel, sidebar) is untouched
// and talks to this through exactly three calls — `renderPayload`,
// `applyLiveUpdate`, and node-click → `showDetail(d)`. See main.jsx for how
// those names are re-exposed on `window`.

import { useCallback, useEffect, useImperativeHandle, useMemo, useRef, useState, forwardRef } from 'react';
import {
  ReactFlow, Background, BackgroundVariant, Controls, useReactFlow, ReactFlowProvider,
} from '@xyflow/react';
import { DeviceNode } from './DeviceNode.jsx';
import {
  computeLayout, NODE_SIZE, byIdentity, footprintW, FOOTPRINT_H,
} from './layouts.js';
import {
  normType, RISK_COLORS, nodeIconUri, nodeIconInner, ICON_CANVAS, elevationOf,
  deviceMatches, offlineStroke, labelOf,
} from './icons.js';

const nodeTypes = { device: DeviceNode };

// Past this many devices, edges fade — 499 spokes converging on one gateway
// renders as an unreadable starburst that hides every glyph (found in Session
// 2 Phase E against the 500-node synthetic map).
const DENSE_EDGE_MIN = 120;

// Past this many nodes the live-node glow pulse is switched off (graph.css
// `.argus-flow--dense`). Measured at 40 / 150 / 500 nodes: the pulse costs no
// frames at all (61fps either way — it composites on the GPU), so this is a
// legibility gate, not a performance one. See the note in graph.css before
// repeating the frame-rate claim. Same tier as DENSE_EDGE_MIN so a map reads
// as "dense" for both purposes or for neither.
const DENSE_PULSE_MIN = DENSE_EDGE_MIN;

// Auto-fit settings, shared by every fitView call so a scan and the fit button
// cannot land on different framings.
//
// `maxZoom` is the point: fitView otherwise scales the map until it fills the
// canvas, and a four-device result has nothing to fill it with — it hit the
// ReactFlow-level ceiling of 4× and rendered glyphs and labels larger than the
// page's own headings. That ceiling stays where it is; it is the manual zoom
// limit, and a user who zooms in is asking for it. This caps only what the
// *automatic* fit is allowed to do, so a small map renders at close to natural
// size and looks like the same map as a large one, just emptier.
const FIT = { padding: 0.2, duration: 400, maxZoom: 1.2 };

// ── Placing a newly-heard device (S4 P5) ──────────────────────────────
//
// A live update keeps every existing node exactly where it already is, then
// has to find room for whatever just appeared. The layout's own slot for a
// newcomer is computed over the *grown* list, so it belongs to a different
// ring geometry than the held positions came from — with five nodes the ring
// radius and per-ring capacity are not the ones nine nodes get. The two
// coordinate systems disagree, and the newcomer is dropped into space the old
// nodes are still standing in. That is the reported bug: new devices landing
// on top of existing ones with their labels overprinting into mush.
//
// This lives here rather than in `layouts.js` on purpose. It reads *previous*
// positions, and a layout function that did that would stop being a pure
// function of the node list — the property the whole module is built on
// (layouts.js header) and that `audit_react_graph.py` §E pins by re-running
// each layout and requiring byte-identical output.
//
// The collision box is the node's whole visual footprint — glyph plus the
// label hanging below it — because a placement that only clears the 40px
// glyph still leaves the labels overlapping, which is the half of the
// complaint that is actually about legibility.
const PLACE_PAD = 10;

function boxOf(pos, d) {
  const w = footprintW(d) + PLACE_PAD;
  return {
    x0: pos.x + NODE_SIZE / 2 - w / 2,
    x1: pos.x + NODE_SIZE / 2 + w / 2,
    y0: pos.y - PLACE_PAD / 2,
    y1: pos.y + FOOTPRINT_H + PLACE_PAD / 2,
  };
}

const hits = (a, b) => a.x0 < b.x1 && b.x0 < a.x1 && a.y0 < b.y1 && b.y0 < a.y1;

const centreOf = (p) => ({ x: p.x + NODE_SIZE / 2, y: p.y + NODE_SIZE / 2 });

// Distance from a point to a line segment.
function toSegment(p, a, b) {
  const vx = b.x - a.x, vy = b.y - a.y;
  const L2 = vx * vx + vy * vy;
  let t = L2 ? ((p.x - a.x) * vx + (p.y - a.y) * vy) / L2 : 0;
  t = Math.max(0, Math.min(1, t));
  return Math.hypot(p.x - (a.x + t * vx), p.y - (a.y + t * vy));
}

// Nearest free spot to where the layout wanted this node, searched outward on
// widening rings. Deterministic by construction — fixed step, fixed slot count
// per ring, fixed start angle — so the same map plus the same newcomer always
// resolves to the same point, and re-running an update is still a no-op.
//
// Nothing already placed is ever moved, which is what makes a hand-dragged
// node an obstacle to route around rather than something to shove: dragged
// positions arrive here inside `taken`, exactly like every other held one.
//
// A candidate has to clear two different things. The obvious one is the other
// nodes' footprints. The second is the **spokes**: every device draws a
// straight line to the gateway, so a spot can be perfectly empty and still be
// somewhere a line already passes through — or somewhere whose own new line
// would be drawn across an existing glyph. Neither can be masked, because the
// glyph has no background to hide a line behind (Session 1 Phase E), so the
// only fix is not to choose that spot. `hub` is null on remote scans, which
// draw no edges at all; the spoke test is skipped there.
//
// **The gateway is exempt from the spoke test, and must be.** Every spoke ends
// at the gateway's centre, so its distance to any spoke is zero by definition —
// left in, it rejects every candidate ever tested, the search runs its full 48
// rings and falls back to the colliding slot it started from. The symptom is a
// fix that silently does nothing, which is why the audit checks the rendered
// result rather than trusting this function.
function freeSpot(want, d, taken, hub) {
  const clear = NODE_SIZE / 2;
  const fits = (p) => {
    const b = boxOf(p, d);
    if (taken.some(t => hits(b, t.box))) return false;
    if (!hub) return true;
    const c = centreOf(p);
    // This node's spoke must not cross anyone; nobody's spoke may cross it.
    return !taken.some(t => !t.isHub &&
      (toSegment(t.centre, c, hub) < clear || toSegment(c, t.centre, hub) < clear));
  };
  if (fits(want)) return want;
  const step = NODE_SIZE * 0.75;
  for (let ring = 1; ring <= 48; ring++) {
    const r = ring * step;
    const slots = 8 * ring;
    for (let k = 0; k < slots; k++) {
      const a = (2 * Math.PI * k) / slots - Math.PI / 2;
      const p = { x: want.x + Math.cos(a) * r, y: want.y + Math.sin(a) * r };
      if (fits(p)) return p;
    }
  }
  // ~1440px out and still nothing: take the slot rather than search forever.
  // A map that dense is unreadable for other reasons long before this.
  return want;
}

function toNode(d, pos, flags = {}) {
  return {
    id: d.ip,
    type: 'device',
    position: pos || { x: 0, y: 0 },
    // Carried across rebuilds: a live update recreates every node object, so
    // without this a snapshot landing while a node is selected would silently
    // drop its selection — and with it the S2 F corner brackets.
    selected: !!flags.selected,
    data: {
      device: d,
      label: labelOf(d),
      quiet: !!d.quiet,
      dim: !!flags.dim,
      justAdded: !!flags.justAdded,
      justResolved: !!flags.justResolved,
    },
  };
}

function toEdge(e, byIp, total) {
  const src = byIp.get(e.source);
  const tgt = byIp.get(e.target);
  if (!src || !tgt) return null;
  // Edges run device → gateway; colour and weight come from the device end, so
  // per-device risk still drives the edge appearance.
  const dev = src.is_gateway ? tgt : src;
  const ports = (dev.open_ports || []).length;
  // S3 P6 (job 3) — the edge used to stay full-strength while the node
  // dimmed, so a gone device still read as connected. Dashed rather than
  // just fainter, mirroring node.data.quiet's own distinct treatment, so
  // "no longer confirmed" doesn't read the same as "just a dense map".
  const stale = !!(src.quiet || tgt.quiet);
  return {
    id: `${e.source}-${e.target}`,
    source: e.source,
    target: e.target,
    // S4 P5 — a straight line, not React Flow's default bezier.
    //
    // **This is what the "wavy, not a hub with spokes" report was actually
    // about**, and it is not the ring geometry: measured, `concentric` already
    // puts the gateway dead centre with its spokes evenly around it. The
    // default edge is a cubic curve between a *bottom* handle and a *top* one,
    // so an edge to a device sitting below the gateway leaves that device's
    // underside, bows outward and climbs back over it. Three of those together
    // draw a peak-and-valley — a wave — over a layout that is a perfectly good
    // hub underneath.
    //
    // The handles are centred on the node in DeviceNode.jsx so this line runs
    // centre-to-centre, which is also exactly what `exportPng` has always
    // drawn. The screen and the saved PNG agreed on colour, width and dash but
    // not on the shape of the line itself until now.
    type: 'straight',
    style: {
      // S4 P4 — the edge follows the node's rule: coloured when live, faded
      // toward the page background when not. It used to keep the risk hue
      // while merely going fainter, which left a dead device wired to the
      // gateway in confident red.
      //
      // A `var()` rather than a resolved hex, for the same reason the node
      // strokes in `currentColor`: the token is pale on light and dark on dark,
      // and an inline var() is re-resolved by the browser on a theme toggle, so
      // the edges follow the theme with no JS and no re-render. The PNG export
      // cannot do this — it paints to a canvas — and calls offlineStroke().
      stroke: stale
        ? 'var(--graph-offline, #C2CBD6)'
        : (RISK_COLORS[dev.risk_level] || '#94a3b8'),
      strokeWidth: stale ? 1 : Math.min(1.2 + ports * 0.3, 4.5),
      opacity: stale ? 0.45 : (total >= DENSE_EDGE_MIN ? 0.25 : 0.75),
      // Dotted, not dashed: the node's own dash is '3 2.5', and giving the
      // edge a tighter pattern keeps the two readable as separate marks where
      // an edge passes under a glyph.
      strokeDasharray: stale ? '2 3' : undefined,
    },
  };
}

function GraphInner(_props, ref) {
  const [nodes, setNodes] = useState([]);
  const [edges, setEdges] = useState([]);
  const [layout, setLayoutName] = useState('concentric');
  const rf = useReactFlow();

  // Source of truth for the current payload. Kept in a ref rather than state
  // because `applyLiveUpdate` must read the *current* value from an imperative
  // call made outside React's render cycle, where a stale closure would drop
  // whatever arrived since the last render.
  const raw = useRef({ nodes: [], edges: [], scope: 'local' });
  const timers = useRef(new Set());

  // Ids the user has dragged by hand, this session only.
  //
  // No localStorage, by the user's explicit decision in S4: a reload
  // recalculating positions is wanted, and the snip/PNG-save feature already
  // covers keeping an arrangement worth keeping.
  //
  // `applyLiveUpdate` pins every existing node's position anyway, so this set
  // is not what makes a drag survive a snapshot. It exists for the cases where
  // positions ARE legitimately recomputed — an explicit relayout, or a layout
  // switch — so those can decide whether to honour a hand placement or discard
  // it. Phase 5's collision resolution also needs it: a node the user placed
  // deliberately must be an obstacle to route around, never something to shove.
  const pinned = useRef(new Set());

  // Where every node actually IS, mirrored out of state so an imperative call
  // can read it. `exportPng` is the only consumer and it needs this: positions
  // stopped being reproducible from `computeLayout` alone once nodes could be
  // dragged (S4 P4) and newcomers could be nudged clear of occupied space
  // (S4 P5), so a re-computed layout would save a picture of a map the user
  // has never seen. See exportPng.
  const livePos = useRef(new Map());

  useEffect(() => {
    livePos.current = new Map(nodes.map(n => [n.id, n.position]));
  }, [nodes]);

  useEffect(() => () => { timers.current.forEach(clearTimeout); }, []);

  const later = useCallback((fn, ms) => {
    const t = setTimeout(() => { timers.current.delete(t); fn(); }, ms);
    timers.current.add(t);
  }, []);

  // An explicit relayout is the user asking for the map to be re-packed, so it
  // discards hand placements — keeping them would leave the "new layout"
  // half-applied with no way to undo it. Live updates are the opposite case and
  // keep them; see applyLiveUpdate.
  const relayout = useCallback((name, list, edgeList) => {
    pinned.current.clear();
    const pos = computeLayout(name, list, edgeList);
    setNodes(prev => {
      const flags = new Map(prev.map(n => [n.id, { ...n.data, selected: n.selected }]));
      return list.map(d => {
        const f = flags.get(d.ip) || {};
        return toNode(d, pos.get(d.ip), {
          dim: f.dim, justAdded: f.justAdded, justResolved: f.justResolved,
          selected: f.selected,
        });
      });
    });
  }, []);

  // Fit after a layout lands. rAF rather than a timeout: the fit has to happen
  // after React Flow has measured the new nodes, and a fixed delay either
  // races it or lags visibly behind it.
  const fitSoon = useCallback(() => {
    requestAnimationFrame(() => requestAnimationFrame(() => {
      try { rf.fitView(FIT); } catch { /* not mounted */ }
    }));
  }, [rf]);

  // ── Export geometry, shared by exportPng and exportSvg (S7 P5 #9c) ──
  //
  // S4 P5 — the *rendered* positions, falling back to the layout only for a
  // node that has not been through a render yet. This used to recompute the
  // layout unconditionally, which was correct exactly as long as position was
  // a pure function of identity. It stopped being one when dragging was
  // enabled in P4 and again when P5 started nudging newcomers off occupied
  // space — so a hand-arranged map exported in its *computed* arrangement
  // instead. That defeats the point: snip-and-save is the user's chosen
  // substitute for position persistence, so the export is the one place the
  // arrangement has to survive.
  //
  // Extracted from exportPng when SVG export was added: two exports computing
  // their own geometry is two chances to disagree about where a device sits.
  const nodePositions = useCallback(() => {
    const list = raw.current.nodes;
    const computed = computeLayout(layout, list, raw.current.edges);
    const pos = new Map();
    for (const d of list) {
      const p = livePos.current.get(d.ip) || computed.get(d.ip);
      if (p) pos.set(d.ip, p);
    }
    return pos;
  }, [layout]);

  // Bounds padded for the glyph box and the label that hangs below it — a
  // tight bbox clips both. Returns null when there is nothing placed.
  const nodeBounds = useCallback((pos) => {
    const pts = [...pos.values()];
    if (!pts.length) return null;
    const PAD = NODE_SIZE;
    const minX = Math.min(...pts.map(p => p.x)) - PAD;
    const minY = Math.min(...pts.map(p => p.y)) - PAD;
    const maxX = Math.max(...pts.map(p => p.x)) + NODE_SIZE + PAD;
    const maxY = Math.max(...pts.map(p => p.y)) + NODE_SIZE + PAD;
    return { minX, minY, maxX, maxY, width: maxX - minX, height: maxY - minY };
  }, []);

  // ── The three seam calls ────────────────────────────────────────────
  const api = useMemo(() => ({
    renderPayload(nextNodes, nextEdges, scope) {
      const list = nextNodes || [];
      const elist = nextEdges || [];
      raw.current = { nodes: list, edges: elist, scope: scope || 'local' };
      // Remote targets are standalone (no gateway, no edges), so a grid reads
      // better than concentric-around-nothing. Local keeps the map layout.
      const name = scope === 'remote' ? 'grid' : layout;
      if (name !== layout) setLayoutName(name);
      const pos = computeLayout(name, list, elist);
      const byIp = new Map(list.map(d => [d.ip, d]));
      setNodes(list.map(d => toNode(d, pos.get(d.ip))));
      setEdges(elist.map(e => toEdge(e, byIp, list.length)).filter(Boolean));
      fitSoon();
    },

    applyLiveUpdate(nextNodes, nextEdges) {
      const incoming = new Map((nextNodes || []).map(n => [n.ip, n]));
      const known = new Map(raw.current.nodes.map(n => [n.ip, n]));
      const added = [];

      // 1. New devices. This is the demo moment: a phone wakes up, announces
      //    itself, and visibly joins the map.
      for (const [ip, n] of incoming) {
        if (!known.has(ip)) { known.set(ip, n); added.push(ip); }
      }

      // 2. Existing devices whose identity resolved — `?` becoming a real
      //    name. Flashed, because a label silently changing is invisible.
      const resolved = [];
      for (const [ip, n] of incoming) {
        const old = known.get(ip);
        if (!old || added.includes(ip)) continue;
        const nowNamed = (n.device_name || n.mdns_name || '') &&
                         !(old.device_name || old.mdns_name || '');
        if (nowNamed) resolved.push(ip);
        known.set(ip, { ...old, ...n });
      }

      // 3. Devices no longer heard dim rather than disappear. A passive sensor
      //    can never prove absence — only silence — so removing the node would
      //    state something Argus does not know.
      for (const [ip, n] of known) {
        if (!incoming.has(ip)) known.set(ip, { ...n, quiet: true });
      }

      const list = [...known.values()];
      // Merge edges: a node added after the first snapshot must get its
      // gateway edge too, or it renders floating and disconnected.
      const edgeMap = new Map(raw.current.edges.map(e => [`${e.source}-${e.target}`, e]));
      for (const e of (nextEdges || [])) edgeMap.set(`${e.source}-${e.target}`, e);
      const elist = [...edgeMap.values()];
      raw.current = { ...raw.current, nodes: list, edges: elist };

      // A device already on the map KEEPS the position it already has. Only
      // the new ones are placed, into the slots the layout gives them.
      //
      // S3 P7 fixed this; the comment here previously claimed the property
      // while the code did the opposite. The layouts assign by index into the
      // list they are handed (sorted by identity since P7, but still by
      // index), so recomputing over a list that has grown by one moves
      // *everything*: in concentric, a second host on a ring changes the first
      // host's angle by construction, no matter how the list is ordered. A
      // Monitor snapshot therefore re-packed the whole map every time —
      // exactly the jitter Session 2 Phase E removed, and the reason
      // `applyLiveUpdate` exists instead of just calling renderPayload again.
      //
      // The Cytoscape path never had this bug because it added nodes to a live
      // graph without re-running the layout at all. Pinning existing positions
      // here is the same guarantee, stated explicitly.
      //
      // S4 P5 — pinning alone was still not enough. The layout below is
      // computed for the grown list, so the slot it offers a newcomer is in a
      // geometry the held positions do not share, and the newcomer lands on
      // an occupied spot. Each new device is now placed into genuinely free
      // space near that slot; see freeSpot() above for why the resolution
      // lives here and not in the layout.
      const pos = computeLayout(layout, list, elist);
      const byIp = new Map(list.map(d => [d.ip, d]));
      setNodes(prev => {
        const flags = new Map(prev.map(n => [n.id, { ...n.data, selected: n.selected }]));
        const held = new Map(prev.map(n => [n.id, n.position]));

        // Everything already on the map is an immovable obstacle, hand-dragged
        // nodes included — a position the user chose deliberately is the last
        // thing that should be shoved aside to make room. Centres are carried
        // alongside the boxes because the spoke test needs them.
        const taken = [];
        for (const d of list) {
          const p = held.get(d.ip);
          if (p) taken.push({ box: boxOf(p, d), centre: centreOf(p), isHub: !!d.is_gateway });
        }
        // The hub every spoke runs to. Taken from wherever the gateway
        // actually sits — including a spot the user dragged it to.
        const gwNode = list.find(d => d.is_gateway);
        const gwPos = gwNode && (held.get(gwNode.ip) || pos.get(gwNode.ip));
        const hub = gwPos ? centreOf(gwPos) : null;

        // Identity order, not arrival order: two runs that heard the same
        // devices in a different sequence must resolve to the same map.
        const placed = new Map();
        for (const d of byIdentity(list)) {
          if (held.has(d.ip)) continue;
          const spot = freeSpot(pos.get(d.ip) || { x: 0, y: 0 }, d, taken, hub);
          placed.set(d.ip, spot);
          taken.push({ box: boxOf(spot, d), centre: centreOf(spot) });
        }

        return list.map(d => {
          const f = flags.get(d.ip) || {};
          return toNode(d, held.get(d.ip) || placed.get(d.ip), {
            dim: f.dim,
            justAdded: added.includes(d.ip),
            justResolved: resolved.includes(d.ip),
            selected: f.selected,
          });
        });
      });
      setEdges(elist.map(e => toEdge(e, byIp, list.length)).filter(Boolean));

      if (added.length) {
        later(() => setNodes(p => p.map(n =>
          n.data.justAdded ? { ...n, data: { ...n.data, justAdded: false } } : n)), 2000);
      }
      if (resolved.length) {
        later(() => setNodes(p => p.map(n =>
          n.data.justResolved ? { ...n, data: { ...n.data, justResolved: false } } : n)), 2500);
      }

      // S3 P6 (job 5) — the page half's toast needs to know *which* devices
      // are new, not just that something changed; the diff above already
      // knows this, so hand it back rather than making the caller re-derive
      // it from a stats count that also includes devices merely heard again.
      return added.map(ip => known.get(ip)).filter(Boolean);
    },

    setLayout(name) {
      setLayoutName(name);
      relayout(name, raw.current.nodes, raw.current.edges);
      fitSoon();
    },

    runLayout() {
      relayout(layout, raw.current.nodes, raw.current.edges);
      fitSoon();
    },

    // Search filter: dims non-matching nodes rather than hiding them, so the
    // map keeps its shape and the user can see what was excluded.
    filterNodes(q) {
      setNodes(prev => prev.map(n => {
        const dim = !deviceMatches(n.data.device, q);
        return dim === !!n.data.dim ? n : { ...n, data: { ...n.data, dim } };
      }));
    },

    clear() {
      raw.current = { nodes: [], edges: [], scope: 'local' };
      setNodes([]);
      setEdges([]);
    },

    fit() { try { rf.fitView({ ...FIT, duration: 300 }); } catch { /* not mounted */ } },

    // Deselect everything. The page half calls this from closeDetail(), so
    // dismissing the panel also drops the node's corner brackets — otherwise
    // the map would keep claiming a selection the user has closed.
    clearSelection() {
      setNodes(prev => prev.some(n => n.selected)
        ? prev.map(n => n.selected ? { ...n, selected: false } : n)
        : prev);
    },

    nodeCount() { return raw.current.nodes.length; },
    getNodes() { return raw.current.nodes; },
    getLayout() { return layout; },

    // ── S3 P7 — live node read/write ──────────────────────────────────
    // The detail panel's tag editor used to read and write the Cytoscape
    // node directly. `raw.current` is now the only live copy of the payload,
    // so it has to be reachable: without these, saving a tag would update
    // the server and the chips, then be lost the moment the panel re-opened
    // from a node that never heard about the change.
    getNode(ip) { return raw.current.nodes.find(n => n.ip === ip) || null; },

    // Patches one node in place. Deliberately does not re-run the layout:
    // the fields this exists for (tags) do not affect position, and
    // relayouting on a tag edit would animate a map the user is reading.
    updateNode(ip, patch) {
      let hit = false;
      const list = raw.current.nodes.map(n => {
        if (n.ip !== ip) return n;
        hit = true;
        return { ...n, ...patch };
      });
      if (!hit) return null;
      raw.current = { ...raw.current, nodes: list };
      const updated = list.find(n => n.ip === ip);
      setNodes(prev => prev.map(n =>
        n.id === ip ? { ...n, data: { ...n.data, device: updated } } : n));
      return updated;
    },

    // ── S3 P7 — PNG export ────────────────────────────────────────────
    // Cytoscape rasterised the canvas it painted (`cy.png()`); React Flow
    // renders DOM, so there is nothing to read back. This draws the map onto
    // an offscreen canvas from the same node/edge data and layout the
    // renderer used, rather than serialising the live DOM through an SVG
    // foreignObject — that route taints the canvas on any external resource
    // and silently drops CSS the browser hasn't inlined, which would make a
    // saved PNG quietly disagree with the screen.
    exportPng({ background = '#ffffff', label = '#1e293b', scale = 2 } = {}) {
      const list = raw.current.nodes;
      if (!list.length) return null;

      const pos = nodePositions();
      const box = nodeBounds(pos);
      if (!box) return null;
      const { minX, minY, maxX, maxY } = box;

      const cv = document.createElement('canvas');
      cv.width = Math.max(1, Math.round((maxX - minX) * scale));
      cv.height = Math.max(1, Math.round((maxY - minY) * scale));
      const ctx = cv.getContext('2d');
      ctx.scale(scale, scale);
      ctx.translate(-minX, -minY);
      ctx.fillStyle = background;
      ctx.fillRect(minX, minY, maxX - minX, maxY - minY);

      // Edges first, under the glyphs — same colour/width rules as toEdge().
      //
      // S4 P4: `offlineStroke()` resolves --graph-offline from the live theme.
      // The DOM path gets this for free (the edge's inline style is a var(),
      // the node strokes in currentColor); a canvas cannot see custom
      // properties, so the value is looked up once here and passed explicitly.
      // Without it every offline mark in a saved PNG renders black.
      const offColor = offlineStroke();
      const byIp = new Map(list.map(d => [d.ip, d]));
      ctx.lineCap = 'butt';
      for (const e of raw.current.edges) {
        const a = pos.get(e.source);
        const b = pos.get(e.target);
        const src = byIp.get(e.source);
        const tgt = byIp.get(e.target);
        if (!a || !b || !src || !tgt) continue;
        const dev = src.is_gateway ? tgt : src;
        const stale = !!(src.quiet || tgt.quiet);
        ctx.save();
        ctx.strokeStyle = stale ? offColor : (RISK_COLORS[dev.risk_level] || '#94a3b8');
        ctx.lineWidth = stale
          ? 1
          : Math.min(1.2 + (dev.open_ports || []).length * 0.3, 4.5);
        ctx.globalAlpha = stale ? 0.45 : (list.length >= DENSE_EDGE_MIN ? 0.25 : 0.75);
        if (stale) ctx.setLineDash([2, 3]);
        ctx.beginPath();
        ctx.moveTo(a.x + NODE_SIZE / 2, a.y + NODE_SIZE / 2);
        ctx.lineTo(b.x + NODE_SIZE / 2, b.y + NODE_SIZE / 2);
        ctx.stroke();
        ctx.restore();
      }

      // Labels are drawn synchronously; the glyphs are <img>s decoded from
      // data-URIs, so the caller gets a promise that resolves once every one
      // has painted. Returning the blob before that would save a map of
      // edges and text with no devices on it.
      ctx.font = '10px Inter, system-ui, sans-serif';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'top';
      ctx.fillStyle = label;
      for (const d of list) {
        const p = pos.get(d.ip);
        if (!p) continue;
        ctx.save();
        // Matches graph.css's .argus-node--stale, raised 0.35 → 0.55 in S4 P4.
        if (d.quiet) ctx.globalAlpha = 0.55;
        ctx.fillText(labelOf(d), p.x + NODE_SIZE / 2, p.y + NODE_SIZE + 2);
        ctx.restore();
      }

      const draws = list.map(d => {
        const p = pos.get(d.ip);
        if (!p) return Promise.resolve();
        // The same generator the screen uses, with the same offline flag — so
        // a saved PNG carries the thinner, dashed, faded treatment rather than
        // a full-strength glyph at reduced alpha. The glow is the one cue that
        // cannot cross to canvas (it is a CSS filter); the other three do.
        const uri = nodeIconUri(
          normType(d.device_type),
          d.quiet ? offColor : (RISK_COLORS[d.risk_level] || RISK_COLORS.none),
          elevationOf(d),
          { confidence: d.confidence, isSelf: !!d.is_self, offline: !!d.quiet },
        );
        return new Promise(resolve => {
          const img = new Image();
          // Resolve on error too: one glyph failing to decode must not hang
          // the export forever — a map missing one icon beats no download.
          img.onerror = () => resolve();
          img.onload = () => {
            ctx.save();
            if (d.quiet) ctx.globalAlpha = 0.55;
            ctx.drawImage(img, p.x, p.y, NODE_SIZE, NODE_SIZE);
            ctx.restore();
            resolve();
          };
          img.src = uri;
        });
      });

      return Promise.all(draws).then(() => new Promise(resolve => {
        cv.toBlob(b => resolve(b), 'image/png');
      }));
    },

    // ── S7 P5 #9c — SVG export ────────────────────────────────────────
    // The vector counterpart to exportPng, added because a raster map is the
    // wrong artefact for the place these end up: a report that gets printed,
    // or zoomed into to read a hostname. A 2× PNG of a /24 sweep is already
    // soft at print resolution, and the glyphs are *drawn from SVG* in the
    // first place — rasterising them was throwing away detail we had.
    //
    // This composes the SAME geometry as exportPng (`nodePositions` /
    // `nodeBounds` below), so the two exports cannot disagree about where a
    // device sits. The difference is only what each one emits: canvas draw
    // calls there, SVG elements here.
    //
    // Each glyph is nested as an <svg> element rather than an <image> pointing
    // at a data URI. Nesting keeps the file self-contained and genuinely
    // vector; an <image> would embed the same markup base64-encoded, which
    // renders identically but cannot be edited or re-coloured downstream —
    // and editing the map in Illustrator/Inkscape is most of why someone asks
    // for SVG.
    exportSvg({ background = '#ffffff', label = '#1e293b' } = {}) {
      const list = raw.current.nodes;
      if (!list.length) return null;

      const pos = nodePositions();
      const box = nodeBounds(pos);
      if (!box) return null;
      const { minX, minY, width, height } = box;

      const offColor = offlineStroke();
      const byIp = new Map(list.map(d => [d.ip, d]));
      // Quotes are escaped too, not just the three text-node characters: these
      // values also land inside double-quoted ATTRIBUTES (fill, and the label
      // colour), where a stray `"` ends the attribute and corrupts the
      // document — the same class of fatal parse error as the duplicate
      // `width` this export shipped with.
      const esc = (s) => String(s == null ? '' : s)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;').replace(/'/g, '&apos;');

      const parts = [
        // The XML prolog matters: this file is written to disk and opened
        // directly, where it is parsed as XML rather than sniffed as HTML.
        `<?xml version="1.0" encoding="UTF-8"?>`,
        `<svg xmlns="http://www.w3.org/2000/svg" ` +
        `width="${Math.round(width)}" height="${Math.round(height)}" ` +
        `viewBox="${minX} ${minY} ${width} ${height}">`,
        `<rect x="${minX}" y="${minY}" width="${width}" height="${height}" ` +
        `fill="${esc(background)}"/>`,
      ];

      // Edges first, under the glyphs — the same colour, width, dash and
      // opacity rules the canvas path uses.
      for (const e of raw.current.edges) {
        const a = pos.get(e.source);
        const b = pos.get(e.target);
        const src = byIp.get(e.source);
        const tgt = byIp.get(e.target);
        if (!a || !b || !src || !tgt) continue;
        const dev = src.is_gateway ? tgt : src;
        const stale = !!(src.quiet || tgt.quiet);
        const stroke = stale ? offColor : (RISK_COLORS[dev.risk_level] || '#94a3b8');
        const w = stale ? 1 : Math.min(1.2 + (dev.open_ports || []).length * 0.3, 4.5);
        const op = stale ? 0.45 : (list.length >= DENSE_EDGE_MIN ? 0.25 : 0.75);
        parts.push(
          `<line x1="${a.x + NODE_SIZE / 2}" y1="${a.y + NODE_SIZE / 2}" ` +
          `x2="${b.x + NODE_SIZE / 2}" y2="${b.y + NODE_SIZE / 2}" ` +
          `stroke="${stroke}" stroke-width="${w}" opacity="${op}"` +
          (stale ? ' stroke-dasharray="2 3"' : '') + '/>'
        );
      }

      // The glyph is drawn on the 40-unit ICON_CANVAS grid and has to land in a
      // NODE_SIZE box at (p.x, p.y). A <g> with translate + scale does that
      // with plain geometry — no nested <svg>, and therefore no attribute that
      // can collide with one the generator already wrote. `idSuffix` keeps each
      // node's drop-shadow filter id unique now that they share one document.
      const scale = NODE_SIZE / ICON_CANVAS;
      list.forEach((d, i) => {
        const p = pos.get(d.ip);
        if (!p) return;
        const inner = nodeIconInner(
          normType(d.device_type),
          d.quiet ? offColor : (RISK_COLORS[d.risk_level] || RISK_COLORS.none),
          elevationOf(d),
          {
            confidence: d.confidence,
            isSelf: !!d.is_self,
            offline: !!d.quiet,
            idSuffix: i,
          },
        );
        const dim = d.quiet ? ' opacity="0.55"' : '';
        parts.push(
          `<g${dim} transform="translate(${p.x} ${p.y}) scale(${scale})">` +
          `${inner}</g>`
        );
        parts.push(
          `<text x="${p.x + NODE_SIZE / 2}" y="${p.y + NODE_SIZE + 2}" ` +
          `text-anchor="middle" dominant-baseline="hanging" ` +
          `font-family="Inter, system-ui, sans-serif" font-size="10" ` +
          `fill="${esc(label)}"${dim}>${esc(labelOf(d))}</text>`
        );
      });

      parts.push('</svg>');
      return new Blob([parts.join('')], { type: 'image/svg+xml;charset=utf-8' });
    },
  }), [layout, relayout, fitSoon, later, nodePositions, nodeBounds]);

  useImperativeHandle(ref, () => api, [api]);

  const onNodeClick = useCallback((_evt, node) => {
    // The one call into the page half. `showDetail` is defined in the inline
    // template script and owns the detail panel — this renderer never does.
    if (typeof window.showDetail === 'function') window.showDetail(node.data.device);
  }, []);

  // S3 P7 — selection. `nodes` is a fully controlled prop here, so React Flow's
  // own select/deselect never reached the DOM: it dispatches a change and waits
  // to be handed the result back. Without this the `selected` prop DeviceNode
  // reads was permanently false, and the Session 2 Phase F "selected" corner
  // brackets — which the whole no-ring design depends on to show selection —
  // simply never rendered. Found by audit_node_glyphs.py after it was
  // re-pointed at the DOM; the canvas version could not have seen it.
  //
  // Only selection is applied. Position and dimension changes are deliberately
  // dropped: positions are a pure function of identity (see nodesDraggable),
  // and letting React Flow write them back would defeat that.
  // S4 P4 — position changes are now accepted too, because nodes are
  // draggable. `dimensions` changes are still dropped: React Flow measures
  // nodes and would write the measurement back into state on every render.
  //
  // Only a change carrying `dragging` is treated as a hand placement. React
  // Flow emits position changes for its own reasons as well, and marking those
  // as pinned would quietly freeze nodes the user never touched.
  const onNodesChange = useCallback((changes) => {
    const sel = changes.filter(c => c.type === 'select');
    const moves = changes.filter(c => c.type === 'position' && c.position);
    if (!sel.length && !moves.length) return;
    for (const m of moves) if (m.dragging) pinned.current.add(m.id);
    setNodes(prev => {
      const selById = new Map(sel.map(c => [c.id, c.selected]));
      const posById = new Map(moves.map(c => [c.id, c.position]));
      return prev.map(n => {
        const wantSel = selById.has(n.id) ? selById.get(n.id) : n.selected;
        const wantPos = posById.get(n.id) || n.position;
        if (wantSel === n.selected && wantPos === n.position) return n;
        return { ...n, selected: wantSel, position: wantPos };
      });
    });
  }, []);

  return (
    <ReactFlow
      nodes={nodes}
      edges={edges}
      nodeTypes={nodeTypes}
      onNodeClick={onNodeClick}
      onNodesChange={onNodesChange}
      // S4 P4 — dragging is ON. It was off because "positions are a pure
      // function of identity, and a hand-dragged node would be silently undone
      // by the next live update". The first half is still true and still
      // matters (see layouts.js); the second half was the real objection, and
      // it no longer holds: applyLiveUpdate pins existing positions, so a
      // dragged node stays where it was put. The user's "the graph has no
      // life, nothing responds" was largely this.
      //
      // Session-only by explicit decision — nothing is persisted.
      nodesDraggable
      nodesConnectable={false}
      elementsSelectable
      minZoom={0.05}
      maxZoom={4}
      proOptions={{ hideAttribution: false }}
      // `--dense` switches off the per-node glow pulse past DENSE_PULSE_MIN.
      className={`argus-flow${nodes.length >= DENSE_PULSE_MIN ? ' argus-flow--dense' : ''}`}
    >
      <Background variant={BackgroundVariant.Dots} gap={24} size={1} />
      {/* Zoom / fit / lock. `fitGraph()` already existed in the page half with
          no button on it; this is the in-canvas equivalent, and the one control
          users expect to find on a pannable map. Interactivity toggle hidden —
          it would let a user disable the dragging this phase just enabled, with
          no visible indication of why the map stopped responding. */}
      <Controls showInteractive={false} />
    </ReactFlow>
  );
}

const GraphWithRef = forwardRef(GraphInner);

export const Graph = forwardRef(function Graph(props, ref) {
  return (
    <ReactFlowProvider>
      <GraphWithRef {...props} ref={ref} />
    </ReactFlowProvider>
  );
});
