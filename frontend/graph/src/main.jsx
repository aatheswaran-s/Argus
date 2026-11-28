// ── Entry point ───────────────────────────────────────────────────────
//
// Mounts the discovery screen — graph, device table and detail panel — into
// `#topo-main-mount`, and publishes the seam the page shell drives it through.
//
// **S7 P3 — the panels are React now.** Phase 4 built the graph behind a
// `?graph=react` flag; S3 P7 made it the only renderer and deleted Cytoscape;
// this phase moved the detail panel, findings tab and device table in beside
// it (item B) and reduced `network_discovery.html` to a shell (#19b).
//
// The load order inverted as a result, which is worth stating plainly because
// it is the one thing a reader of the old template would trip on. Before, the
// inline script defined `showDetail` and the bundle called into it; the bundle
// could load last because the page half was already there. Now the components
// own those functions, so the bundle must load *first* and the shell waits for
// `argus:graph-ready` before calling anything. `_pendingPayload` in the shell
// is what covers a reattached scan whose first snapshot lands in that window.
import { createElement } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App.jsx';
import {
  nodeIconUri, normType, RISK_COLORS, NODE_COLORS, deviceMatches, offlineStroke,
} from './icons.js';
import '@xyflow/react/dist/style.css';
import './graph.css';

function mount() {
  const host = document.getElementById('topo-main-mount');
  if (!host) return;

  // The empty state and the progress overlay are page-shell furniture that
  // lives inside the mount region in the template — the shell shows and hides
  // them by id, and React must not own or delete them. Move them aside before
  // the root takes the container over, then put them back underneath it.
  const keep = ['topo-empty', 'topo-overlay']
    .map(id => document.getElementById(id))
    .filter(el => el && el.parentNode === host);
  keep.forEach(el => host.removeChild(el));

  const wrap = document.createElement('div');
  wrap.className = 'topo-main-root';
  host.appendChild(wrap);
  keep.forEach(el => host.appendChild(el));

  // Server-rendered facts the components need. Jinja cannot reach into the
  // bundle, so the shell hands them over as data attributes — see the note in
  // DetailPanel about why the fingerprint port count is not hardcoded.
  const portCount = Number(host.dataset.fingerprintPorts || 0) || 0;

  createRoot(wrap).render(createElement(App, { fingerprintPortCount: portCount }));

  // The renderer half of the seam. `App` publishes the panel/table half
  // (`showDetail`, `renderPayload`, `setDeviceView`, …) from inside the tree,
  // where the state those functions touch actually lives; this object stays the
  // graph-shaped API the legend builder and PNG export already consume.
  //
  // Everything here is re-exported from `icons.js` rather than re-derived, for
  // the reason Session 2 Phase F established: the legend and the map must draw
  // from one table, or they silently disagree for a whole phase.
  const argus = {
    engine: 'react',
    nodeIconUri, normType, RISK_COLORS, NODE_COLORS, deviceMatches, offlineStroke,
  };
  // The imperative graph API (fit, setLayout, exportPng, …) is attached by App
  // once its ref resolves; merge rather than replace so both halves land on the
  // same object the shell already reads.
  window.ArgusGraph = Object.assign(window.ArgusGraph || {}, argus);

  document.documentElement.setAttribute('data-graph-engine', 'react');
  window.dispatchEvent(new CustomEvent('argus:graph-ready', { detail: window.ArgusGraph }));
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', mount);
} else {
  mount();
}
