// ── Findings tab ──────────────────────────────────────────────────────
//
// S6 6.1. Findings are the operator's own conclusions, so unlike every other
// field in the panel they are written here rather than discovered. They live
// behind their own tab because they grow without bound over an engagement while
// the rest of the panel is a fixed set of rows.
//
// S7 P3 notes:
//  * Fetched when the tab opens, not with the scan payload — bodies are
//    paragraphs, and a /24 sweep would carry every one of them for hosts nobody
//    opens. That is `useEffect` on `active` here.
//  * The device identity is captured when the panel opens and passed down as a
//    prop. The imperative version held it in `detailNodeIdentity` for a reason
//    worth preserving: re-deriving the MAC from the renderer can silently
//    degrade it to "", which files the note against a *different device row*
//    than the one whose tags live under the MAC key — written, then never found
//    again. A prop cannot degrade that way.
import { useCallback, useEffect, useRef, useState } from 'react';
import { flushSync } from 'react-dom';
import { FINDING_SEVERITIES, SEV_BADGE, SEV_LABEL } from './vocab.js';

// Relative time, matching the tone of the rest of the panel ("2h ago").
// Falls back to the raw string if the timestamp will not parse, rather than
// rendering "NaN ago".
function relTime(iso) {
  const t = Date.parse(iso);
  if (isNaN(t)) return String(iso || '');
  const secs = Math.max(0, (Date.now() - t) / 1000);
  if (secs < 60)    return 'just now';
  if (secs < 3600)  return `${Math.floor(secs / 60)}m ago`;
  if (secs < 86400) return `${Math.floor(secs / 3600)}h ago`;
  return `${Math.floor(secs / 86400)}d ago`;
}

export function FindingsTab({ active, device, onCountChange }) {
  // Held with the node they belong to, not beside it. `showDetail` flushes the
  // new device synchronously and the audit reads the cards in that same turn,
  // so a reset that happens in an effect — one commit later — leaves the
  // previous host's findings rendered under the new host's name for exactly one
  // paint. That is the classic shared-panel bug the imperative version guarded
  // against by clearing `currentFindings` before anything else in showDetail;
  // storing the owner alongside the list is how that guarantee survives here,
  // because a stale list is then *unreadable* rather than merely short-lived.
  const [owned, setOwned] = useState({ key: null, list: [] });
  // Which node the list was actually fetched for. Distinguishes "no findings"
  // from "not asked yet" — the count badge needs to tell those apart to stay
  // honest before the tab is first opened — and, like `owned` above, it is
  // keyed by node so it cannot vouch for a different host's fetch.
  const [loadedKey, setLoadedKey] = useState(null);
  const [formOpen, setFormOpen] = useState(false);
  const [editingId, setEditingId] = useState(null);
  const [severity, setSeverity] = useState('info');

  // S7 P3 — the title/body inputs are deliberately **uncontrolled**.
  //
  // Everything else in this migration became controlled React state, but these
  // two cannot: `tests/audit_findings_panel.py` drives the form the way a
  // caller always could, by assigning `document.getElementById('d-finding-title')
  // .value` and then invoking `saveFinding()`. React's controlled inputs ignore
  // a direct `.value` write — the native setter fires no synthetic event, so
  // state never learns about it and `save()` would post an empty title while
  // the box visibly showed text. Reading the DOM at submit time keeps the
  // element the source of truth, exactly as the imperative version had it, and
  // keeps that audit an honest check rather than one rewritten to suit the code.
  const titleEl = useRef(null);
  const bodyEl  = useRef(null);
  // The severity the form will submit. Mirrors `severity` state, and exists for
  // the same reason the inputs are uncontrolled: `save()` can be invoked in the
  // same turn as the click that chose the severity, and a ref is readable
  // immediately where state read from a stale closure would not be.
  const severityRef = useRef('info');
  // Which finding the form is editing; null means it is writing a new one.
  // A ref for the same reason as severityRef: `openFindingForm(id)` and
  // `saveFinding()` can be called in one turn, and `save` closing over a stale
  // `editingId` would POST an edit to the create endpoint — silently turning a
  // severity change into a duplicate finding.
  const editingRef = useRef(null);

  // The mac/ip pair identifying the open node, as the API expects it.
  const nodeKey = `${device.mac || ''}|${device.ip || ''}`;
  const target = { mac: device.mac || '', ip: device.ip || '' };

  // The list, but only if it belongs to the host currently on screen. A list
  // fetched for the previous node is not "slightly stale" here — it is the
  // wrong device's notes under this device's name, so it reads as empty until
  // this node's own fetch lands.
  const findings = owned.key === nodeKey ? owned.list : [];
  const setFindings = useCallback(
    (list) => setOwned({ key: nodeKey, list: list || [] }),
    [nodeKey],
  );

  const closeForm = useCallback(() => {
    editingRef.current = null;
    setFormOpen(false);
    setEditingId(null);
    if (titleEl.current) titleEl.current.value = '';
    if (bodyEl.current)  bodyEl.current.value  = '';
  }, []);

  // S6 6.1: an open form does not follow the user to the next host — switching
  // node mid-edit closes it rather than leaving A's half-written note sitting
  // under B's name.
  //
  // The *list* needs no reset here: `owned` and `loadedKey` are keyed by node,
  // so the previous host's findings stop being readable the instant `device`
  // changes, without waiting for this effect to run. That is what makes the
  // switch safe in the same turn `showDetail` flushes.
  useEffect(() => { closeForm(); }, [nodeKey, closeForm]);

  const load = useCallback(async () => {
    const q = new URLSearchParams({ mac: target.mac, ip: target.ip });
    try {
      const res = await fetch(`/api/network-discovery/device/findings?${q}`);
      if (!res.ok) { setFindings([]); setLoadedKey(nodeKey); return; }
      setFindings((await res.json()).findings || []);
      setLoadedKey(nodeKey);
    } catch (e) {
      // Server unreachable — render an empty list rather than leaving whatever
      // the previously-open node's findings were sitting under a new host's name.
      setFindings([]);
      setLoadedKey(nodeKey);
    }
  }, [target.mac, target.ip, nodeKey, setFindings]);

  useEffect(() => { if (active) load(); }, [active, load]);

  const save = async () => {
    // Read from the DOM, not from state — see the uncontrolled-input note above.
    const t = (titleEl.current ? titleEl.current.value : '').trim();
    const body = bodyEl.current ? bodyEl.current.value : '';
    if (!t) {
      // A finding with no title is not a finding — say so where the user is
      // looking instead of failing silently on a request the server would reject.
      if (titleEl.current) titleEl.current.focus();
      return;
    }
    const url = editingRef.current
      ? `/api/network-discovery/device/findings/${editingRef.current}`
      : '/api/network-discovery/device/findings';
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...target, title: t, severity: severityRef.current, body }),
      });
      if (!res.ok) return;   // unknown device / cap reached — server owns the rule
      const data = await res.json();
      closeForm();
      setFindings(data.findings || []);
      onCountChange((data.findings || []).length);
    } catch (e) {
      // Offline; the note is still in the textarea, so nothing the user typed
      // is lost by doing nothing here.
    }
  };

  const remove = async (id) => {
    const q = new URLSearchParams({ mac: target.mac, ip: target.ip });
    try {
      const res = await fetch(`/api/network-discovery/device/findings/${id}?${q}`,
                              { method: 'DELETE' });
      if (!res.ok) return;
      const data = await res.json();
      setFindings(data.findings || []);
      onCountChange((data.findings || []).length);
    } catch (e) { /* offline — nothing to do without a retry queue */ }
  };

  const openForm = (findingId = null) => {
    const existing = findingId ? findings.find(f => f.id === findingId) : null;
    const sev = existing ? existing.severity : 'info';
    severityRef.current = sev;
    editingRef.current = findingId;
    flushSync(() => {
      setEditingId(findingId);
      setSeverity(sev);
      setFormOpen(true);
    });
    // Seeded synchronously, immediately after the flush. This was deferred with
    // queueMicrotask at first and that was wrong: `openFindingForm(id)` is
    // followed by `saveFinding()` in the *same* turn (the audit's edit path
    // does exactly this, and so can any caller), so a deferred seed leaves the
    // title empty at submit time — `save()` then bails on its "a finding with
    // no title is not a finding" guard and the edit silently never happens.
    // The flush above has already committed the form, so the refs point at
    // attached, visible elements by the time this runs.
    if (titleEl.current) {
      titleEl.current.value = existing ? existing.title : '';
      titleEl.current.focus();
    }
    if (bodyEl.current) bodyEl.current.value = existing ? (existing.body || '') : '';
  };

  // S7 P3 — the seam the audits drive the form through. These were plain
  // top-level functions in the template's inline script; the panel is a
  // component now, so they are republished here. `audit_findings_panel.py`
  // calls `openFindingForm()` and `saveFinding()` directly (see its `_write`
  // helper), and both are also what the page shell's own buttons used to call.
  //
  // Re-registered on every render rather than once on mount: `save` closes over
  // `editingId`, `severity` and `findings`, so a stale binding would post an
  // edit as a new finding.
  useEffect(() => {
    window.openFindingForm = openForm;
    window.saveFinding = save;
    window.closeFindingForm = closeForm;
    window.deleteFindingById = remove;
    // `currentFindings` was a module-level `let` in the inline script and is
    // component state now. It stays readable under its old name because it is
    // how the audit addresses a specific finding — it looks one up by title to
    // get the id it then edits or deletes. Exposing the array is what keeps
    // that indirection working without the test having to scrape ids out of
    // the rendered DOM, which would couple it to the markup rather than the
    // data. Read-only by convention: writing to it would not re-render.
    window.currentFindings = findings;
  });

  // The empty note only makes sense when the form is closed — with it open the
  // user is already writing the first finding, and telling them there are none
  // would be noise above their own cursor.
  const showEmpty = !findings.length && !formOpen;

  // Keep the tab's count badge honest without refetching. Before the tab has
  // ever been opened there is no list to count, so the node payload's own
  // `findings_count` is the truthful number — that is what makes the badge
  // right on a host the user has not opened yet. Once the list is loaded (or
  // mutated) it becomes the authority, because it is the fresher of the two.
  const count = loadedKey === nodeKey ? findings.length : (device.findings_count || 0);

  // The badge itself is rendered by DetailPanel, on the tab button — this
  // component owns the number but not that element. Reported upward so the
  // count, the heading here, the graph node and the table row all move
  // together; App.jsx fans the write out to the copies that need it.
  //
  // Reported only when *this* component changed the number — i.e. after a real
  // fetch or mutation — never for a count that came down from the device prop.
  // Echoing that back is an infinite loop: App patches the device, the new
  // device prop re-renders this, the effect fires again with the same number.
  // (React error #185, "maximum update depth exceeded", which took the whole
  // tree down on the first node click.) `loadedKey` is the honest test for
  // "this count is ours": before the tab has been opened the number is simply
  // the payload's, and App already has that.
  const reported = useRef(null);
  useEffect(() => {
    if (loadedKey !== nodeKey) return;
    const sig = `${nodeKey}:${count}`;
    if (reported.current === sig) return;
    reported.current = sig;
    onCountChange(count);
  }, [count, nodeKey, loadedKey, onCountChange]);

  return (
    <div className={`detail-tab-panel${active ? ' is-active' : ''}`}
         id="d-panel-findings" role="tabpanel" aria-labelledby="d-tab-findings">
      <div className="d-flex align-items-center justify-content-between mb-2">
        <div className="topo-label mb-0" id="d-findings-heading">
          {count === 1 ? '1 finding' : `${count} findings`}
        </div>
        <button type="button" className="findings-add-btn" id="d-finding-add"
                title="Add finding" onClick={() => openForm()}>
          <i className="bi bi-plus-lg" />
        </button>
      </div>

      {/* Add / edit form. One form element reused for both, because a finding
          being edited and a finding being written need identical fields —
          `editingId` is what distinguishes them. */}
      <div className="finding-form" id="d-finding-form"
           style={formOpen ? undefined : { display: 'none' }}>
        <div className="sev-picker" id="d-finding-sev" role="radiogroup"
             aria-label="Severity">
          {FINDING_SEVERITIES.map(s => (
            <button type="button" key={s.key} role="radio"
                    className={`sev-opt${s.key === severity ? ` is-sel-${s.key}` : ''}`}
                    aria-checked={String(s.key === severity)}
                    onClick={() => {
                      // Flushed, and mirrored into the ref below, because the
                      // audit clicks a severity and calls saveFinding() in the
                      // same turn — a batched update would post the *previous*
                      // severity. Same synchronous contract as showDetail.
                      severityRef.current = s.key;
                      flushSync(() => setSeverity(s.key));
                    }}>{s.label}</button>
          ))}
        </div>
        {/* Uncontrolled by design — see the note beside the refs above. */}
        <input type="text" id="d-finding-title" className="finding-input"
               maxLength={120} placeholder="Title — what you found"
               ref={titleEl} defaultValue="" />
        <textarea id="d-finding-body" className="finding-input finding-textarea"
                  maxLength={4000}
                  placeholder="Details, evidence, how you confirmed it…"
                  ref={bodyEl} defaultValue="" />
        <div className="finding-form-actions">
          <button type="button" className="btn btn-ghost btn-sm"
                  onClick={closeForm}>Cancel</button>
          <button type="button" className="btn btn-primary btn-sm"
                  id="d-finding-save" onClick={save}>
            {editingId ? 'Save changes' : 'Save finding'}
          </button>
        </div>
      </div>

      <div id="d-findings-list" className="findings-list">
        {findings.map(f => (
          <div className="finding-card" key={f.id}>
            <div className="finding-top">
              <div className="finding-sev-title">
                <span className={`badge ${SEV_BADGE[f.severity] || 'badge-neutral'}`}>
                  {SEV_LABEL[f.severity] || f.severity}
                </span>
                {/* Title and body are operator free-text. React escapes both by
                    rendering them as children — the threat here is the paste
                    buffer rather than a hostile host, but the handling is the
                    same as every network-derived string in the panel. */}
                <span className="finding-title" title={f.title}>{f.title}</span>
              </div>
              <span className="finding-time">{relTime(f.created_at)}</span>
            </div>
            {f.body ? <p className="finding-body">{f.body}</p> : null}
            <div className="finding-actions">
              <button type="button" className="js-edit" onClick={() => openForm(f.id)}>
                <i className="bi bi-pencil" />Edit
              </button>
              <button type="button" className="js-del is-danger" onClick={() => remove(f.id)}>
                <i className="bi bi-trash" />Delete
              </button>
            </div>
          </div>
        ))}
      </div>

      {/* Shown when this device has no findings yet. Same honesty idiom as
          d-quiet-note: says what the surface is for rather than leaving an
          unexplained blank. */}
      <div id="d-findings-empty" className="detail-empty-note"
           style={showEmpty ? undefined : { display: 'none' }}>
        No findings recorded for this device. Notes you write here stay
        attached to it across scans — even if its IP changes.
      </div>
    </div>
  );
}
