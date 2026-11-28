// ── Device table ──────────────────────────────────────────────────────
//
// S3 P5 built this as a third view over the same device data. S7 P3 wraps it in
// a component without replacing Tabulator: the vendored library keeps its
// sorting, filtering and responsive-collapse behaviour, and `audit_device_table`
// keeps testing the same widget it always did. (Phase 2 had just finished
// fixing sort bugs in the sibling scans.html table — re-implementing sorting
// here would have put that work back at risk for no user-visible gain.)
//
// The wrapper owns exactly three things: constructing the instance once,
// pushing new data into it, and the redraw dance below. Everything else is
// still Tabulator's.
import { useEffect, useRef } from 'react';
import { normType, DEVICE_ICONS, CONF_BADGE, RISK_BADGE } from './vocab.js';
import { esc } from './DetailPanel.jsx';

// Tabulator is a global from the vendored `<script>` in the page shell, not an
// npm import — the dashboard is offline-first and the library is self-hosted.
const Tabulator = () => window.Tabulator;

function columns() {
  return [
    // widthGrow is set on every column (not just Name/IP) so `fitColumns`
    // distributes 100% of the slack deliberately, weighted by how much the
    // content actually varies, rather than falling back to its own default
    // and leaving a gap before the last column (S4 P2 job 2). Alignment
    // follows one rule throughout: text left (default, unset), badges
    // centre, numerics right.
    { title: 'Name / IP', field: 'label', minWidth: 160, widthGrow: 3,
      formatter: cell => {
        const d = cell.getRow().getData();
        const name = d.custom_name || d.device_name || d.mdns_name || d.hostname || '';
        return name
          ? `<span class="fw-medium">${esc(name)}</span> <span class="text-muted mono" style="font-size:11px;">${esc(d.ip)}</span>`
          : `<span class="mono">${esc(d.ip)}</span>`;
      } },
    { title: 'Type', field: 'device_type', minWidth: 110, widthGrow: 2,
      formatter: cell => {
        const t = normType(cell.getValue());
        return `<i class="bi ${DEVICE_ICONS[t] || 'bi-question-circle'} me-1"></i>${esc(t.replace(/_/g, ' '))}`;
      } },
    { title: 'Vendor', field: 'vendor', minWidth: 110, widthGrow: 2,
      formatter: cell => esc(cell.getValue() || '') || '<span class="text-muted">—</span>' },
    { title: 'MAC', field: 'mac', minWidth: 140, widthGrow: 2,
      formatter: cell => {
        const v = cell.getValue();
        return v ? `<span class="mono" style="font-size:11px;">${esc(v)}</span>` : '<span class="text-muted">—</span>';
      } },
    { title: 'Risk', field: 'risk_level', minWidth: 90, widthGrow: 1, hozAlign: 'center',
      formatter: cell => {
        const r = cell.getValue() || 'none';
        return `<span class="badge ${RISK_BADGE[r] || 'badge-neutral'} text-capitalize">${esc(r)}</span>`;
      } },
    { title: 'Open Ports', field: 'open_ports', minWidth: 125, widthGrow: 1, hozAlign: 'center',
      sorter: (a, b) => (a || []).length - (b || []).length,
      formatter: cell => {
        const n = (cell.getValue() || []).length;
        return n > 0 ? `<span class="badge badge-success">${n}</span>` : `<span class="text-muted">0</span>`;
      } },
    { title: 'Confidence', field: 'confidence', minWidth: 125, widthGrow: 1, hozAlign: 'center',
      formatter: cell => {
        const c = cell.getValue() || 'unknown';
        const cf = CONF_BADGE[c] || CONF_BADGE.unknown;
        return `<span class="badge ${cf.cls} text-capitalize">${esc(c)}</span>`;
      } },
    { title: 'Latency', field: 'latency_ms', minWidth: 90, widthGrow: 1, hozAlign: 'right',
      sorter: 'number',
      // 0 is the codebase's "not measured" sentinel (S3 P3), same rule the
      // detail panel's d-latency-row already applies — not a real 0ms.
      formatter: cell => { const v = cell.getValue(); return v ? `${v} ms` : '<span class="text-muted">—</span>'; } },
    { title: 'Tags', field: 'tags', minWidth: 140, widthGrow: 2,
      formatter: cell => (cell.getValue() || []).map(t =>
        `<span class="port-chip" style="font-size:10.5px;">${esc(t)}</span>`).join(' ') },
  ];
}

export function DeviceTable({ nodes, visible, filter, onRowClick }) {
  const host = useRef(null);
  const inst = useRef(null);
  // Tabulator builds its internal DOM asynchronously, so "the constructor
  // returned" and "the table can be redrawn" are different moments. Calling
  // redraw() in between throws inside the library (`elVisible` reads
  // `offsetWidth` on a node it has not attached yet) — which is a page error,
  // and every audit here fails the run on one of those. This flag is what the
  // other effects gate on; it flips in the `tableBuilt` callback.
  const built = useRef(false);
  // Row click opens the same panel a graph node-click does — one detail panel,
  // two ways in. Held in a ref so the handler registered on the instance always
  // reaches the current prop without re-creating the table.
  const click = useRef(onRowClick);
  click.current = onRowClick;
  // The current devices, readable from inside Tabulator's own callbacks — which
  // fire outside React's render and so cannot close over the `nodes` prop
  // without going stale.
  const latest = useRef(nodes);
  latest.current = nodes;

  // Build once, and only once the container is actually visible: Tabulator
  // measures column widths against the element, and a table built inside a
  // `display:none` wrapper computes them all against zero width.
  useEffect(() => {
    if (!visible || inst.current || !host.current) return;
    const T = Tabulator();
    if (!T) return;   // vendored bundle missing — the page shell says so
    inst.current = new T(host.current, {
      data: nodes,
      layout: 'fitColumns',
      responsiveLayout: 'collapse',
      height: '100%',
      rowHeight: 40,
      placeholder: 'No discovery data',
      initialSort: [{ column: 'risk_level', dir: 'desc' }],
      columns: columns(),
    });
    inst.current.on('rowClick', (e, row) => click.current(row.getData()));
    // Tabulator builds its internal DOM asynchronously — a redraw() called
    // synchronously right after `new Tabulator(...)` races that build and
    // throws (elVisible reads a node the constructor hasn't attached yet).
    // First render happens through tableBuilt instead.
    inst.current.on('tableBuilt', () => {
      built.current = true;
      // Whatever arrived while the table was still building is applied here.
      // A live update can land in that window (Monitor Mode pushes a snapshot
      // every few seconds), and the effect below will have skipped it.
      inst.current.setData(latest.current);
      inst.current.redraw(true);
    });
  }, [visible, nodes]);

  // Data changes, once the table can accept them. Before `tableBuilt` the
  // instance is not ready and the callback above replays `latest` instead.
  useEffect(() => {
    if (inst.current && built.current) inst.current.setData(nodes);
  }, [nodes]);

  // A filter typed while the table didn't exist yet (or while graph view was
  // active) only ever reached the graph; re-apply it here so switching into
  // table view can't show an unfiltered set beside a dimmed map.
  useEffect(() => {
    const t = inst.current;
    if (!t || !built.current) return;
    const g = window.ArgusGraph;
    if (filter && g) t.setFilter(data => g.deviceMatches(data, filter));
    else t.clearFilter();
  }, [filter, nodes]);

  // The container was `display:none` while the graph view was active, so
  // Tabulator's column widths were computed against a 0-width element and need
  // a nudge now that it is actually visible again.
  useEffect(() => {
    if (visible && inst.current && built.current) inst.current.redraw(true);
  }, [visible]);

  return (
    <div id="topo-table-wrap" className="topo-table-wrap"
         style={visible ? undefined : { display: 'none' }}>
      <div id="topo-table" ref={host} />
    </div>
  );
}
