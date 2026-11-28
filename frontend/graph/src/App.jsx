// ── The discovery screen ──────────────────────────────────────────────
//
// S7 P3 (item B). Before this, the graph was React and everything around it —
// detail panel, device table, view switcher — was hand-written DOM in the
// template's inline script, talking to the renderer through `window.ArgusGraph`
// and to itself through globals. This component is the join: one owner for the
// state that crosses those boundaries.
//
// What crosses, and who owns it now:
//
//   nodes/edges  — App. The graph and the table each used to keep a private
//                  copy fed at the seam; a tag saved in the panel had to be
//                  written into both by hand, and the S3 P5 comment records
//                  that the table "keeps its own copy… so it has to be told
//                  too". One array, passed to both, removes that class of bug.
//   selected     — App. Was `detailNodeId` plus a live read back into the
//                  renderer (`getNode`). Now the device object itself is state,
//                  so the panel renders from a value rather than a lookup.
//   view         — App. Graph vs table, including the S3 P5 auto-switch.
//   filter       — App, so one search box can dim the map and filter the table
//                  without either learning about the other.
//
// The page shell keeps everything that is genuinely page-level and not part of
// this tree: the sidebar, the SSE feed, the progress overlay, the legend. Those
// call in through the same published globals the audits use (see `publish`).
import {
  createRef, useCallback, useEffect, useRef, useState,
} from 'react';
import { flushSync } from 'react-dom';
import { Graph } from './Graph.jsx';
import { DetailPanel } from './DetailPanel.jsx';
import { DeviceTable } from './DeviceTable.jsx';
import { ErrorBoundary } from './ErrorBoundary.jsx';

const VIEW_KEY = 'argus_device_view';
// job 13: thresholds are a hint, then an auto-switch — never a hard gate.
const VIEW_HINT_MIN = 50;
const VIEW_AUTO_MIN = 100;

export function App({ fingerprintPortCount }) {
  const graph = useRef(createRef()).current;

  const [nodes, setNodes] = useState([]);
  const [selected, setSelected] = useState(null);
  const [tab, setTab] = useState('overview');
  const [findingsCount, setFindingsCount] = useState(0);
  const [filter, setFilter] = useState('');
  const [view, setView] = useState(() => {
    // Sticky per session (job 13), same idiom as the graph-engine flag.
    try { return sessionStorage.getItem(VIEW_KEY) === 'table' ? 'table' : 'graph'; }
    catch (_) { return 'graph'; }        // private mode
  });
  // Once the user chooses, thresholds stop deciding for them.
  const userPickedView = useRef(false);

  // ── Device data ─────────────────────────────────────────────────────
  // The graph is still fed imperatively through its ref: it owns layout,
  // pinned positions and selection internally (see Graph.jsx), and handing it a
  // fresh `nodes` prop on every live update would fight that. The table takes
  // the same data declaratively. One array, two consumers, no second copy.
  // The device state is flushed before the graph is told, so a caller that
  // renders and then immediately reads (the audits do; see showDetail's note)
  // sees a table and a map that agree. The graph call stays *outside* the
  // flush — it is imperative work on a ref, not state, and React warns if a
  // lifecycle-adjacent call is made from inside flushSync.
  const setPayload = useCallback((incoming, edges, scope) => {
    flushSync(() => setNodes(incoming || []));
    const g = graph.current;
    if (g) g.renderPayload(incoming || [], edges || [], scope);
  }, [graph]);

  // Returns the devices newly added by this update — the shell's new-device
  // toast reads it, which is why the graph's return value is passed through.
  const applyLiveUpdate = useCallback((incoming, edges) => {
    flushSync(() => setNodes(prev => {
      const known = new Map(prev.map(n => [n.ip, n]));
      (incoming || []).forEach(n => known.set(n.ip, n));
      return [...known.values()];
    }));
    const g = graph.current;
    if (!g) return [];
    return g.applyLiveUpdate(incoming || [], edges || []) || [];
  }, [graph]);

  // ── Writes that have to reach every copy ────────────────────────────
  // A tag or a findings count is written in the panel but has to land in the
  // table row and the graph node too, or the Tags column and the node badge
  // keep showing the pre-edit value until the next scan.
  // The open device, readable from callbacks without making them change
  // identity every render. FindingsTab calls `onFindingsCountChange` from an
  // effect, so a callback that was a new function each render would re-run that
  // effect each render — and the patch it makes causes a render. That is the
  // loop React reports as error #185, and it took the whole tree down on the
  // first node click before this ref existed.
  const selectedRef = useRef(null);
  selectedRef.current = selected;

  // Returns the patched device, or undefined when the ip is not on the map —
  // the renderer's `updateNode` has always answered that way, and callers use
  // the undefined to tell "patched" from "no such device" without a second read.
  const patchDevice = useCallback((ip, patch) => {
    flushSync(() => {
      setNodes(prev => prev.map(n => (n.ip === ip ? { ...n, ...patch } : n)));
      setSelected(prev => (prev && prev.ip === ip ? { ...prev, ...patch } : prev));
    });
    const g = graph.current;
    return g ? g.updateNode(ip, patch) : undefined;
  }, [graph]);

  const onTagsChange = useCallback(async (tags) => {
    const d = selectedRef.current;   // stable identity, same reason as below
    if (!d) return;
    // Optimistic: the chip UI reflects the change immediately, and the server's
    // answer replaces it below. On failure the local set is what the user sees,
    // which is the same behaviour the imperative version had.
    patchDevice(d.ip, { tags });
    try {
      const res = await fetch('/api/network-discovery/device/tags', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mac: d.mac || '', ip: d.ip || '', tags }),
      });
      if (!res.ok) return;   // device not yet known — nothing to persist to
      const saved = (await res.json()).tags || tags;
      patchDevice(d.ip, { tags: saved });
    } catch (e) {
      // Offline/unreachable server — nothing else to do without a retry queue.
    }
  }, [selected, patchDevice]);

  const onFindingsCountChange = useCallback((n) => {
    setFindingsCount(n);
    const d = selectedRef.current;
    if (d) patchDevice(d.ip, { findings_count: n });
  }, [patchDevice]);

  // ── Detail panel ────────────────────────────────────────────────────
  // `flushSync` rather than a plain setState, and this is load-bearing rather
  // than a micro-optimisation.
  //
  // `showDetail(d)` is a published, synchronous-looking function: the graph
  // calls it on node click, the table calls it on row click, and — the case
  // that forces the issue — `audit_detail_panel.py` calls it and then reads the
  // panel's DOM in the *same* turn (see its `_probe` helper, which returns row
  // visibility immediately). React batches state updates, so without a flush
  // the caller reads the previous host's panel and every row assertion reports
  // the state before the click.
  //
  // The honest fix is to make the function keep the contract it always had
  // rather than to add waits to the audit: an API that has to be awaited is a
  // different API, and the callers here (a DOM event handler and a test probe)
  // are exactly the case `flushSync` exists for. It is called once per node
  // click, so the cost is a render the click was going to cause anyway.
  const showDetail = useCallback((d) => {
    if (!d) return;
    flushSync(() => {
      setSelected(d);
      setFindingsCount(d.findings_count || 0);
      // S6 6.1: every open starts on Overview. Opening node A's Findings tab
      // and then clicking node B must not land the reader on B's Findings.
      setTab('overview');
    });
  }, []);

  const closeDetail = useCallback(() => {
    flushSync(() => setSelected(null));
    // Closing the panel drops the selection with it, so the map does not keep
    // showing corner brackets on a node whose detail the user has dismissed.
    const g = graph.current;
    if (g) g.clearSelection();
  }, [graph]);

  // ── View switching (job 13) ─────────────────────────────────────────
  const setDeviceView = useCallback((next, { auto = false } = {}) => {
    if (!auto) userPickedView.current = true;
    setView(next);
    try { sessionStorage.setItem(VIEW_KEY, next); } catch (_) { /* private mode */ }
  }, []);

  // Thresholds are a hint, then an auto-switch, and never fight a view the user
  // already picked for this session.
  useEffect(() => {
    if (nodes.length >= VIEW_AUTO_MIN && !userPickedView.current) {
      setDeviceView('table', { auto: true });
    }
  }, [nodes.length, setDeviceView]);

  // job 13: between "still readable as a map" and "auto-switched", the sidebar
  // suggests the table rather than taking it. The element itself lives in the
  // page shell's sidebar markup — it belongs to that column, not to the canvas
  // this tree renders — so the count that decides it is pushed out to the DOM
  // rather than rendered here.
  useEffect(() => {
    const el = document.getElementById('view-hint');
    if (!el) return;
    const show = nodes.length >= VIEW_HINT_MIN && nodes.length < VIEW_AUTO_MIN;
    el.style.display = show ? '' : 'none';
  }, [nodes.length]);

  // The "No discovery data" panel, same arrangement as the hint: the element is
  // the shell's (it sits inside the mount region and the shell rewrites it to
  // report a missing bundle), but whether it should be showing is a function of
  // the device count, which lives here. Driving it from one place is what stops
  // the old failure mode where the map was empty and the sidebar was counting
  // devices — the two disagreeing is exactly what this phase set out to remove.
  useEffect(() => {
    const el = document.getElementById('topo-empty');
    if (el) el.style.display = nodes.length ? 'none' : 'flex';
  }, [nodes.length]);

  // Filtering. The graph dims non-matches (it owns that styling); the table
  // gets the raw query and filters rows through the same `deviceMatches`.
  const filterNodes = useCallback((q) => {
    flushSync(() => setFilter(q || ''));
    const g = graph.current;
    if (g) g.filterNodes(q || '');
  }, [graph]);

  const clear = useCallback(() => {
    flushSync(() => {
      setNodes([]);
      setSelected(null);
    });
    const g = graph.current;
    if (g) g.clear();
  }, [graph]);

  // ── The published seam ──────────────────────────────────────────────
  //
  // The page shell (sidebar, SSE feed, progress overlay, legend) and the
  // browser audits both drive this tree through these globals. They are the
  // same names the inline script defined before the migration, with the same
  // signatures, which is what lets `audit_detail_panel`, `audit_device_table`,
  // `audit_findings_panel` and `audit_react_graph` run unchanged across it.
  //
  // Re-registered every render rather than once on mount: these close over
  // `selected` and `nodes`, and a stale binding would write a tag to the
  // previously-open device.
  useEffect(() => {
    window.showDetail = showDetail;
    window.closeDetail = closeDetail;
    // Flushed for the same reason showDetail is: `audit_findings_panel` and
    // `audit_device_table` both switch and then read the DOM in one turn.
    window.setDetailTab = (which) => flushSync(() => setTab(which));
    window.setDeviceView = (v, opts) => flushSync(() => setDeviceView(v, opts || {}));
    // Both already flush their own state internally, and both make an
    // imperative graph call afterwards that must stay outside that flush.
    window.filterNodes = filterNodes;
    window.renderPayload = setPayload;
    window.applyLiveUpdate = applyLiveUpdate;
    // The tree's half of the wipe: devices and selection. The *public*
    // `clearDiscoveryMapNow` stays the page shell's, because a caller of it
    // (the audits included) means the whole screen — stats block, search box
    // and banners as well — not just the device state.
    window.clearDeviceState = clear;
    // Read-only views the shell needs: the export builds its report from the
    // devices on screen, and the stats block counts them.
    window.getDeviceNodes = () => nodes;
    // `tableNodes` was the page's own array before the migration and is this
    // component's state now. Kept readable under the old name because
    // `audit_device_table` counts it directly — Tabulator virtualises its rows,
    // so the DOM row count is not the data count and the array is the only
    // honest source for "are all 120 devices actually in the table".
    window.tableNodes = nodes;
    // `tableSetNodes` replaced the device list without touching the graph, back
    // when the table kept its own copy. There is one copy now, so it is
    // `renderPayload` with no edges — kept under the old name because
    // `audit_recon_export` uses it to restate the devices with a hostile
    // `device_name` and check the export escapes it.
    window.tableSetNodes = (list) => setPayload(list || [], [], 'local');

    // The graph half of `window.ArgusGraph`. main.jsx puts the drawing tables
    // (nodeIconUri, RISK_COLORS, …) on this object at mount; these are the
    // imperative controls, which only exist once the Graph ref resolves. The
    // shell's toolbar (fit, layout, PNG export) and `audit_react_graph` both
    // call them by these names, so they keep them.
    const call = (name) => (...args) => {
      const g = graph.current;
      if (!g) return undefined;
      return g[name](...args);
    };
    window.ArgusGraph = Object.assign(window.ArgusGraph || {}, {
      renderPayload: setPayload,
      applyLiveUpdate,
      filterNodes,
      clear,
      setLayout:      call('setLayout'),
      runLayout:      call('runLayout'),
      fit:            call('fit'),
      nodeCount:      call('nodeCount'),
      getNodes:       call('getNodes'),
      getLayout:      call('getLayout'),
      clearSelection: call('clearSelection'),
      getNode:        call('getNode'),
      updateNode:     patchDevice,
      exportPng:      call('exportPng'),
      exportSvg:      call('exportSvg'),
    });
  });

  return (
    <>
      {/* `#cy` + `.topo-cy` are carried over from the template verbatim: the
          stylesheet sizes the canvas through that class, and both
          `audit_react_graph` and `audit_node_glyphs` reach for the element by
          id (they check that no Cytoscape canvas survives inside it, and that
          `.argus-graph-root`'s parent paints the page background). Keeping the
          wrapper here rather than in the shell is what lets the view switch
          stay one piece of React state. */}
      <div id="cy" className="topo-cy"
           style={view === 'table' ? { display: 'none' } : undefined}>
        <div className="argus-graph-root">
          {/* S7 P8 — the graph's own boundary. Separate from the panel's below,
              and that separation is the whole point of the phase: one boundary
              around the tree would still lose the map when the panel throws,
              which is the failure being contained. Each half now fails alone.

              The graph's fallback points at the Table view, because the table
              is a sibling of this subtree rather than a child — a graph crash
              genuinely leaves it standing, with the same devices in it. That
              is the same honest out the shell already offers when the bundle
              is missing entirely (see network_discovery.html's
              `graphUnavailable`), and it is the difference between "the map
              broke" and "you have lost your scan". */}
          <ErrorBoundary
            label="graph"
            id="topo-graph-error"
            retryId="topo-graph-retry"
            title="The map failed to draw"
            detail="Your devices were still discovered."
            reassure="Switch to Table view to see them.">
            <Graph ref={graph} />
          </ErrorBoundary>
        </div>
      </div>

      {/* Deliberately outside both boundaries. The table is the fallback the
          graph's message sends the user to, so wrapping it in the graph's
          boundary would let one crash take away both the map and the escape
          hatch the map just recommended. */}
      <DeviceTable
        nodes={nodes}
        visible={view === 'table'}
        filter={filter}
        onRowClick={showDetail}
      />

      {/* S7 P8 — the panel's boundary. Keyed on the open device so a crash on
          one host does not stick to the next: without the key, `failed` stays
          true and clicking a different node shows the fallback for a panel
          that was never given the chance to render. Selecting another device
          is itself the retry in that case, and the Retry button covers
          re-rendering the same one. */}
      <ErrorBoundary
        key={selected ? selected.ip : 'none'}
        label="detail panel"
        id="d-panel-error"
        retryId="d-panel-retry"
        title="This panel failed to load"
        detail={selected && selected.ip
          ? `Device details for ${selected.ip} could not be shown.`
          : 'Device details could not be shown.'}
        wrapperClassName="topo-detail open">
        <DetailPanel
          device={selected}
          open={!!selected}
          tab={tab}
          onTab={setTab}
          onClose={closeDetail}
          onTagsChange={onTagsChange}
          onFindingsCountChange={onFindingsCountChange}
          findingsCount={findingsCount}
          fingerprintPortCount={fingerprintPortCount}
        />
      </ErrorBoundary>
    </>
  );
}
