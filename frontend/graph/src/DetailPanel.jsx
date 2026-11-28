// ── Detail panel ──────────────────────────────────────────────────────
//
// S7 P3. This was ~200 lines of `getElementById(...).textContent = …` in the
// inline script of `network_discovery.html`. The behaviour is preserved
// exactly, including two things that look un-React and are deliberate:
//
//  1. **Every id is kept verbatim.** `d-vendor-row`, `d-ports`, `d-quiet-note`
//     and ~60 others are what `tests/audit_detail_panel.py` asserts on. Keeping
//     them is what lets that audit run unchanged across this migration and so
//     actually prove the rewrite changed nothing the user can see. Idiomatic
//     React would drop them — and would also move the goalposts in the same
//     commit as the rewrite, which is how a regression slips through.
//
//  2. **Empty rows render hidden, not absent.** `style={{display: 'none'}}`
//     rather than `{cond && <Row/>}`. Same reason: the audit checks a row is
//     *hidden*, and the `filled` counter below (which decides whether the
//     quiet-host note fires) counts rows that survived, so "not rendered" and
//     "rendered hidden" are not interchangeable here.
//
// Both choices were made with the user explicitly, and both should be revisited
// only alongside the audits that depend on them.
import {
  normType, DEVICE_ICONS, CONF_BADGE, RISK_BADGE, OS_SOURCE_INFO,
  METHOD_LABELS, PRIVATE_MAC_WHY, QUIET_HOST_WHY, INFERRED_GW_WHY,
} from './vocab.js';
import { TagEditor } from './TagEditor.jsx';
import { FindingsTab } from './FindingsTab.jsx';

// The panel renders network-supplied strings. Everything that goes through
// `dangerouslySetInnerHTML` below is built from a *fixed* table (METHOD_LABELS,
// the badge classes) or run through this first — never raw device data.
// audit_detail_panel.py section 9 and audit_findings_panel.py section 8 both
// fire hostile strings at this on purpose.
export function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

// A key/value row that hides itself when it has nothing to say (S3 P3 job 8).
// `present` is passed explicitly rather than inferred from `children` because
// the randomized-MAC case keeps its row visible while the value is empty — the
// empty brand IS the finding there.
function Row({ id, label, present = true, children, valueId, valueStyle, html }) {
  return (
    <div className="detail-kv" id={id} style={present ? undefined : { display: 'none' }}>
      <span>{label}</span>
      {html
        ? <span id={valueId} style={valueStyle} dangerouslySetInnerHTML={{ __html: html }} />
        : <span id={valueId} style={valueStyle}>{children}</span>}
    </div>
  );
}

export function DetailPanel({
  device, open, tab, onTab, onClose, onTagsChange, onFindingsCountChange,
  findingsCount, fingerprintPortCount,
}) {
  const d = device || {};

  // ── Row visibility, computed exactly as the imperative version did ──
  // `filled` counts optional rows that survived, so a host that answered
  // nothing can be told apart from one that is merely missing a field or two.
  let filled = 0;
  const opt = (present) => { if (present) filled++; return present; };

  const isPrivate = !!d.mac_randomized;
  // The empty brand IS the finding for a randomized MAC, so this row stays
  // visible and counts as filled — hiding it would delete what the note explains.
  const vendorPresent = opt(isPrivate ? true : !!d.vendor);
  const customPresent = opt(!!d.custom_name);
  const modelPresent  = opt(!!d.model_hint);
  const osPresent     = opt(!!d.os_hint);
  const latPresent    = opt(!!d.latency_ms);
  const hostPresent   = opt(!!d.hostname);
  const macPresent    = opt(!!d.mac);

  const mdnsName  = d.mdns_name || '';
  const mdnsSvcs  = d.mdns_services || [];
  const httpTech  = d.http_tech || [];
  const tlsIssuer = d.tls_issuer || '';
  const snmpName  = d.snmp_name  || '';
  const snmpDescr = d.snmp_descr || '';
  const hasRecon = !!(mdnsName || mdnsSvcs.length || tlsIssuer ||
                      d.tls_self_signed || httpTech.length ||
                      snmpName || snmpDescr);

  // S3 P3 (job 8): fires only when the host is genuinely bare, not merely
  // missing a field or two. The randomized-MAC note explains its own case, so
  // a second note is never stacked on top of it.
  const bare = !hasRecon && filled <= 1 && !(d.open_ports || []).length;
  const showQuiet = bare && !isPrivate;

  const cf = CONF_BADGE[d.confidence] || CONF_BADGE.unknown;
  const dotStyle = cf.fill === 'hollow'
    ? `background:transparent;border:1.5px solid ${cf.dot};`
    : cf.fill === 'half'
      ? `background:linear-gradient(90deg,${cf.dot} 50%,transparent 50%);border:1.5px solid ${cf.dot};`
      : `background:${cf.dot};`;
  const confHtml =
    `<span class="badge ${cf.cls}" style="display:inline-flex;align-items:center;gap:5px;">` +
    `<span style="width:7px;height:7px;border-radius:50%;display:inline-block;${dotStyle}"></span>` +
    `${esc(d.confidence || 'unknown')}</span>`;

  // S2 D: this machine's type is read from the OS, not inferred — name the
  // source so the "high" confidence beside it is checkable.
  let typeSrcHtml = '';
  if (d.type_source) {
    const label = d.type_source === 'chassis'
      ? 'System chassis' : d.type_source === 'hw.model'
      ? 'Hardware model' : d.type_source;
    typeSrcHtml =
      `<span title="Read from this machine directly, not inferred from the network">` +
      `<i class="bi bi-cpu me-1"></i>${esc(label)}` +
      (d.type_evidence ? ` <span class="text-muted">(${esc(d.type_evidence)})</span>` : '') +
      `</span>`;
  }

  // S3 P3 (job 7): an OS a service announced and an OS guessed from a TTL are
  // not the same claim, and the panel does not render them alike.
  const osInfo = OS_SOURCE_INFO[d.os_source];
  let osHtml = esc(d.os_hint || '');
  if (d.os_hint && osInfo) {
    osHtml = osInfo.fact
      ? `<span title="${esc(osInfo.tip)}">${osHtml}` +
        ` <i class="bi bi-cpu ms-1 text-muted" style="font-size:10px;"></i></span>`
      : `<span title="${esc(osInfo.tip)}">${osHtml}` +
        ` <span class="text-muted" style="font-size:10px;font-style:italic;">` +
        `· ${esc(osInfo.label)}</span></span>`;
  }

  const t = encodeURIComponent(d.ip || '');
  const isFindings = tab === 'findings';

  return (
    <div className={`topo-detail${open ? ' open' : ''}`} id="topo-detail">
      <div className="detail-hdr">
        <div className="d-flex align-items-center gap-2">
          <i id="d-icon"
             className={`bi ${DEVICE_ICONS[normType(d.device_type)] || 'bi-pc-display'} fs-5 text-primary`} />
          <div>
            <div id="d-label" className="fw-semibold" style={{ fontSize: '13px' }}>
              {d.device_name || d.label || ''}
            </div>
            <div id="d-ip" className="text-muted"
                 style={{ fontSize: '11px', fontFamily: 'monospace' }}>{d.ip || ''}</div>
          </div>
        </div>
        <button type="button" className="btn-close" style={{ fontSize: '10px' }}
                onClick={onClose} />
      </div>

      {/* S6 6.1: Overview / Findings tabs. Findings accumulate without bound
          over an engagement, and this panel already carries tags, ~12 fact
          rows, a recon block and the port list — stacking a growing list under
          all of that would make "scroll past everything to reach your own
          notes" the normal case. Two tabs means only one list scrolls at a
          time. Same segmented-control idiom as the Quick/Monitor and
          Graph/Table switches, own class names so it can change independently. */}
      <div className="detail-tab-switch" role="tablist">
        <button type="button" className={`detail-tab-btn${isFindings ? '' : ' is-active'}`}
                role="tab" aria-selected={String(!isFindings)}
                aria-controls="d-panel-overview" id="d-tab-overview"
                onClick={() => onTab('overview')}>Overview</button>
        <button type="button" className={`detail-tab-btn${isFindings ? ' is-active' : ''}`}
                role="tab" aria-selected={String(isFindings)}
                aria-controls="d-panel-findings" id="d-tab-findings"
                onClick={() => onTab('findings')}>Findings<span
                className="detail-tab-count" id="d-findings-count">
                {findingsCount > 0 ? ` · ${findingsCount}` : ''}</span></button>
      </div>

      <div className="detail-body">
       <div className={`detail-tab-panel${isFindings ? '' : ' is-active'}`}
            id="d-panel-overview" role="tabpanel" aria-labelledby="d-tab-overview">

        <TagEditor device={d} onTagsChange={onTagsChange} />

        <Row id="d-custom-row" label="Custom Name" present={customPresent}
             valueId="d-custom" valueStyle={{ fontWeight: 600 }}>
          {d.custom_name || ''}
        </Row>

        <Row id="d-vendor-row" label="Brand (from MAC)" present={vendorPresent}
             valueId="d-vendor"
             html={isPrivate
               ? '<span class="text-muted" style="font-style:italic;">none — concealed</span>'
               : undefined}>
          {isPrivate ? undefined : (d.vendor || '')}
        </Row>

        {/* S2 C: shown only when the MAC is locally administered. The blank
            brand above is then the CORRECT answer — nothing is registered
            behind a self-generated address — so we say why instead of
            leaving a gap that reads as a scan failure. */}
        <div id="d-private-note"
             style={{
               display: isPrivate ? '' : 'none',
               fontSize: '11px', lineHeight: 1.45, margin: '-2px 0 8px',
               padding: '7px 9px', borderRadius: '6px',
               background: 'rgba(13,148,136,.09)', borderLeft: '2px solid #0d9488',
             }}>
          <div style={{ fontWeight: 600, color: '#0d9488', marginBottom: '3px' }}>
            <i className="bi bi-incognito me-1" />
            <span id="d-private-label">
              {isPrivate ? (d.identity_note || 'Private device · randomized MAC') : ''}
            </span>
          </div>
          <div className="text-muted" id="d-private-detail">
            {isPrivate ? PRIVATE_MAC_WHY : ''}
          </div>
        </div>

        <Row id="d-model-row" label="Model" present={modelPresent} valueId="d-model">
          {d.model_hint || ''}
        </Row>
        <Row label="Device Type" valueId="d-type">
          {normType(d.device_type).replace(/_/g, ' ')}
        </Row>
        <Row id="d-typesrc-row" label="Type Source" present={!!d.type_source}
             valueId="d-typesrc" html={typeSrcHtml} />
        <Row label="Confidence" valueId="d-confidence" html={confHtml} />
        <Row id="d-os-row" label="OS" present={osPresent} valueId="d-os"
             html={d.os_hint ? osHtml : ''} />
        {/* S2 C: TTL evidence, only when an initial TTL was actually
            recovered — hidden for ARP-discovered hosts (no ICMP reply). */}
        <Row id="d-ttl-row" label="TTL / hops" present={!!d.ttl_initial} valueId="d-ttl">
          {d.ttl_initial
            ? `${d.ttl_initial} initial · ${d.ttl_hops} hop${d.ttl_hops === 1 ? '' : 's'}`
            : ''}
        </Row>
        <Row label="Risk Level" valueId="d-risk"
             html={`<span class="badge ${RISK_BADGE[d.risk_level] || 'badge-neutral'} text-capitalize">${esc(d.risk_level || 'none')}</span>`} />
        {/* Latency 0 is the codebase's "not measured" sentinel (an
            ARP-discovered host never gets an RTT), not a real 0 ms. */}
        <Row id="d-latency-row" label="Latency" present={latPresent} valueId="d-latency">
          {d.latency_ms ? `${d.latency_ms} ms` : ''}
        </Row>
        <Row id="d-hostname-row" label="Hostname" present={hostPresent}
             valueId="d-hostname" valueStyle={{ fontFamily: 'monospace', fontSize: '11px' }}>
          {d.hostname || ''}
        </Row>
        <Row id="d-mac-row" label="MAC Address" present={macPresent}
             valueId="d-mac" valueStyle={{ fontFamily: 'monospace', fontSize: '11px' }}>
          {d.mac || ''}
        </Row>
        <Row label="Found via" valueId="d-method"
             html={METHOD_LABELS[d.discovery_method] || esc(d.discovery_method || '') || '—'} />

        {/* S3 P3 (job 8): shown when hiding the empty rows above left the panel
            nearly bare. Says why in one line instead of leaving a gap the
            reader has to interpret — same job as `d-private-note`, but for
            "this host answered nothing" rather than "this MAC is concealed". */}
        <div id="d-quiet-note"
             style={{
               display: showQuiet ? '' : 'none',
               fontSize: '11px', lineHeight: 1.45, margin: '8px 0 0',
               padding: '7px 9px', borderRadius: '6px',
               background: 'var(--bg-subtle)', borderLeft: '2px solid var(--border)',
             }}>
          <div className="text-muted" id="d-quiet-detail">
            {showQuiet ? (d.gateway_inferred ? INFERRED_GW_WHY : QUIET_HOST_WHY) : ''}
          </div>
        </div>

        {/* R5b: deeper recon facts. Each row hides when its fact is absent;
            the whole section hides when the host yielded none. */}
        <div className="mt-3" id="d-recon-section"
             style={hasRecon ? undefined : { display: 'none' }}>
          <div className="topo-label mb-2">Recon</div>
          <Row id="d-mdns-row" label="mDNS Name" present={!!mdnsName}
               valueId="d-mdns-name" valueStyle={{ fontWeight: 600 }}>{mdnsName}</Row>
          <div id="d-mdns-services" className="port-chips mb-2"
               style={mdnsSvcs.length ? undefined : { display: 'none' }}>
            {mdnsSvcs.map((s, i) => <span className="port-chip" key={i}>{s}</span>)}
          </div>
          <Row id="d-tls-row" label="TLS Issuer"
               present={!!(tlsIssuer || d.tls_self_signed)} valueId="d-tls-issuer"
               html={tlsIssuer
                 ? `${esc(tlsIssuer)}${d.tls_self_signed ? ' <span class="badge badge-neutral">self-signed</span>' : ''}`
                 : (d.tls_self_signed ? '<span class="badge badge-neutral">self-signed</span>' : '')} />
          <div id="d-http-tech" className="port-chips"
               style={httpTech.length ? undefined : { display: 'none' }}>
            {httpTech.map((tag, i) => <span className="port-chip" key={i}>{tag}</span>)}
          </div>
          {/* S6 6.6: SNMP rows are absent from every scan the operator did not
              opt into. An empty SNMP row would read as "asked, and the device
              had no agent" — the wrong conclusion on almost every scan. */}
          <Row id="d-snmp-name-row" label="SNMP Name" present={!!snmpName}
               valueId="d-snmp-name" valueStyle={{ fontWeight: 600 }}>{snmpName}</Row>
          <div id="d-snmp-descr-row"
               style={snmpDescr ? { marginTop: '6px' } : { display: 'none', marginTop: '6px' }}>
            <div className="text-muted" style={{ fontSize: '10.5px', marginBottom: '2px' }}>
              SNMP sysDescr
            </div>
            <div id="d-snmp-descr"
                 style={{ fontSize: '11.5px', lineHeight: 1.45, wordBreak: 'break-word' }}>
              {snmpDescr}
            </div>
          </div>
        </div>

        <div className="mt-3">
          <div className="topo-label mb-1">Open Ports</div>
          {/* S6 6.1: discovery runs a fixed ~32-port fingerprint probe to work
              out what a device *is*; it is not, and must not read as, the
              dedicated port scan the Scan page runs (1-1024 / 1-65535 + vuln
              checks) reachable from the buttons directly below. Two different
              depths against the same host, and without this line the short
              list here reads as the full answer.
              S7 P3: the port count was a Jinja value (`fingerprint_port_count`)
              when this markup lived in the template. React cannot read Jinja,
              so the page shell now hands it to the mount as a data attribute —
              see main.jsx. Hardcoding it here would let it drift from the
              backend's actual probe list, which is the one thing this line
              exists to state accurately. */}
          <div className="detail-section-note">
            From a quick {fingerprintPortCount}-port check during discovery — not a full scan.
          </div>
          <div id="d-ports" className="port-chips">
            {(d.open_ports && d.open_ports.length)
              ? d.open_ports.map((p, i) => <span className="port-chip" key={i}>{p}</span>)
              : <span className="text-muted" style={{ fontSize: '12px' }}>No open ports found</span>}
          </div>
        </div>
       </div>{/* /#d-panel-overview */}

       <FindingsTab
         active={isFindings}
         device={d}
         onCountChange={onFindingsCountChange}
       />
      </div>{/* /.detail-body */}

      <div className="detail-ftr">
        <div className="topo-label mb-2">Scan this host</div>
        <div className="d-flex gap-1">
          {/* Three depths of the same action, not a hierarchy — so they share
              one weight (S7 P4 #14). "Full" used to be btn-primary against two
              outlines, which read as "Full is THE action" and put a filled
              button inside a panel that already sits beside the page's primary. */}
          <a id="d-scan-quick" href={`/scan?target=${t}&ports=1-1024`} target="_blank"
             rel="noreferrer" className="btn btn-ghost btn-sm flex-fill"
             title="Common ports 1-1024">
            <i className="bi bi-lightning-fill me-1" />Quick
          </a>
          <a id="d-scan-full" href={`/scan?target=${t}&ports=1-65535`} target="_blank"
             rel="noreferrer" className="btn btn-ghost btn-sm flex-fill"
             title="All ports 1-65535">
            <i className="bi bi-search me-1" />Full
          </a>
          <a id="d-scan-vuln" href={`/scan?target=${t}&ports=1-1024&vuln=1`} target="_blank"
             rel="noreferrer" className="btn btn-danger-ghost btn-sm flex-fill"
             title="Common ports + vulnerability scan">
            <i className="bi bi-shield-exclamation me-1" />Vuln
          </a>
        </div>
      </div>
    </div>
  );
}
