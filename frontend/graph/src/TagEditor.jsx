// ── Tag chips ─────────────────────────────────────────────────────────
//
// S2 F: user-assigned free text, persisted server-side (device memory) and
// keyed MAC-first like everything else, so a tag survives DHCP reassignment.
//
// S7 P3: the imperative version read the live device out of the renderer
// (`_detailNode()` → `ArgusGraph.getNode(...)`) on every add/remove, because
// the page half had no copy of its own. Here the open device arrives as a prop,
// so the current tag set is simply `device.tags` — one source, no seam call.
// The write still goes through `onTagsChange`, because three separate copies of
// the payload (renderer, table, panel) all have to learn about a saved tag; see
// App.jsx for where that fan-out happens.
import { useState } from 'react';

export function TagEditor({ device, onTagsChange }) {
  const [draft, setDraft] = useState('');
  const tags = device.tags || [];

  const addTag = (text) => {
    const t = text.trim();
    if (!t) return;
    if (tags.includes(t)) return;   // no duplicates, same as the original
    onTagsChange([...tags, t]);
  };

  const removeTag = (text) => onTagsChange(tags.filter(t => t !== text));

  return (
    <div className="mb-3">
      <div className="topo-label mb-2">Tags</div>
      <div id="d-tags" className="d-flex flex-wrap gap-1 align-items-center">
        {tags.map(t => (
          <span className="tag-chip" key={t}>
            {t}{' '}
            <span className="tag-chip-remove" title="Remove tag"
                  onClick={() => removeTag(t)}>&times;</span>
          </span>
        ))}
        {/* The input stays last — chips were inserted *before* it in the DOM
            version, and the dashed "add" affordance reads wrong anywhere else. */}
        <input id="d-tag-input" type="text" placeholder="Add tag…" maxLength={40}
               value={draft}
               onChange={e => setDraft(e.target.value)}
               onKeyDown={e => {
                 if (e.key === 'Enter') {
                   e.preventDefault();
                   addTag(draft);
                   setDraft('');
                 }
               }}
               style={{
                 fontSize: '11px', border: '1px dashed var(--border)',
                 borderRadius: '10px', padding: '2px 8px', width: '88px',
                 background: 'transparent', color: 'inherit',
               }} />
      </div>
    </div>
  );
}
