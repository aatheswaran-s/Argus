# `frontend/graph/` — the React Flow network-discovery graph

This is the **only build step in Argus**, and it is dev-time only. Everything
else in `frontend/` is a plain file served as-is.

React Flow is the **only** renderer — there is no flag and no fallback engine.
Cytoscape was removed in full (Session 3 Phase 7): the vendored asset, its
`fetch_vendor.py` entry, `initCy()` and its stylesheet, the `?graph=` switch,
and the semantic-zoom clustering subsystem that existed only to keep Cytoscape
usable on large graphs (a table view, built the phase before, does that job
better).

## Why a build step exists at all

Every other frontend dependency is a self-hosted file fetched by
`scripts/fetch_vendor.py` and dropped in with a `<script>` tag. React Flow
cannot be consumed that way — it is an npm package that needs bundling.

**Offline-first is not weakened by this.** The build runs on a developer's
machine and produces one plain local file,
`frontend/static/vendor/graph/graph.js`, script-tagged like any other vendor
asset. At runtime the page fetches nothing: no CDN, no module resolution, no
network. `fetch_vendor.py` keeps its role as the only thing that reaches the
network for assets — it does not build this bundle, so a fresh clone needs
both steps.

## Building

```bash
cd frontend/graph
npm install
npm run build      # → ../static/vendor/graph/graph.js
npm run dev        # same, rebuilding on change
```

`node_modules/` is gitignored, and so is the output —
`frontend/static/vendor/` is gitignored because vendor assets are large. So a
fresh clone needs this build the same way it needs
`python scripts/fetch_vendor.py`.

If `graph.js` is missing, the rest of the page still works: `network_
discovery.html` loads it with a plain `<script>` tag, a 404 is non-fatal, and
the page says the graph bundle is missing rather than silently falling
through to a second engine — there is no second engine any more.

## The seam

The page half of `network_discovery.html` — SSE, progress, detail panel,
sidebar — does not know which renderer is behind it; it talks to the graph
through `window.ArgusGraph`, set once the bundle mounts (`src/main.jsx`):

| Call | Direction | Meaning |
|---|---|---|
| `renderPayload(nodes, edges, scope)` | page → graph | draw a complete scan result |
| `applyLiveUpdate(nodes, edges)` | page → graph | diff a Monitor Mode snapshot onto the current map |
| `showDetail(device)` | graph → page | a node was clicked; open the shared detail panel |
| `setLayout` / `runLayout` / `filterNodes` / `clear` / `fit` | page → graph | canvas controls |
| `clearSelection` | page → graph | drop the selected node (used to be `cy.$(':selected').unselect()`) |
| `getNode` / `updateNode` | page → graph | detail panel's tag editor reads/writes the live node — with Cytoscape gone, the renderer's own payload is the only live copy |
| `exportPng` | page → graph | PNG export, drawn onto an offscreen canvas from the node data (Cytoscape rasterised its own canvas; React Flow renders DOM, so there is nothing to rasterise directly) |
| `nodeIconUri`, `normType`, `RISK_COLORS`, `NODE_COLORS`, `deviceMatches`, `offlineStroke` | re-exported | the page's legend builder generates its swatches from the same functions the map draws with, so the legend cannot silently drift from the render again (this happened once, in Session 2 Phase F) |

A missing bundle means `window.ArgusGraph` never appears; the page listens for
the `argus:graph-ready` event rather than assuming it is there immediately.

## Files

| File | What it holds |
|---|---|
| `src/icons.js` | The icon system — glyph tables, risk-coloured stroke, the three corner badges (confidence / is-self / selected) |
| `src/layouts.js` | The four layouts (concentric / tree / force / grid). React Flow has no layout engine, so these are computed here as a pure function of the node list |
| `src/DeviceNode.jsx` | The custom node. No disc, ring or box — the glyph *is* the node |
| `src/Graph.jsx` | The React Flow graph and the seam implementation |
| `src/main.jsx` | Mount into `#cy`, expose `window.ArgusGraph` |
| `src/graph.css` | Node/edge styling, inlined into `graph.js` at build time |

## Two constraints that are load-bearing

Both come from earlier phases and are pixel-asserted by the audits — a change
that breaks either one undoes work that was done deliberately:

1. **Icons are 24×24 and stroke-based, never filled.** Risk level is applied by
   stroking the path, and the 32-unit canvas insets the 24-unit glyph by 4 to
   leave room for the corner badges.
2. **No shape is ever painted behind or around a glyph.** Session 1 Phase E
   removed four separate shape-painters on the user's instruction; Session 2
   Phase F rebuilt the three signals they carried (confidence / is-self /
   selected) as corner marks composited into the glyph itself.

## Verification

```bash
python tests/audit_react_graph.py     # real Chromium
python tests/audit_node_glyphs.py     # pixel checks: no disc/ring/box behind a glyph
```

Both are standalone, not collected by `pytest`; the other `tests/audit_*.py`
scripts run the same way. Current pass counts live in the audits' own output,
not here — a number copied into this file is exactly the kind of claim that
goes stale silently.
