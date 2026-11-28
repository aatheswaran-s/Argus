// ── Shared display vocabulary ─────────────────────────────────────────
//
// S7 P3. These tables used to live in the inline script of
// `network_discovery.html`, beside a *second* copy of `normType`/`RISK_COLORS`
// that `icons.js` also carries. The template's own comments record what that
// cost: the legend's fallback glyph set drifted to a pre-S4 design and rendered
// a different icon than the map on any checkout where the bundle was unbuilt.
//
// With the panels moving into React (S7 P3), there is no longer a page half
// that needs its own copy — so the copies collapse here. `normType`,
// `RISK_COLORS` and `LEGACY_TYPE` are re-exported from `icons.js` rather than
// redefined, because the renderer is the one actually drawing with them and a
// table nothing draws from is exactly how the last drift started.
export { normType, LEGACY_TYPE, RISK_COLORS } from './icons.js';

// Bootstrap Icons class per canonical device type. Used by the detail-panel
// header and the table's Type column — both DOM, both styled by the stylesheet,
// so these stay class names rather than the SVG generator `icons.js` exports
// for the map. Phase 4 (#13) swaps the whole set to Lucide; keeping the
// mapping in one place is what makes that a single-file change.
export const DEVICE_ICONS = {
  router:   'bi-router',
  laptop:   'bi-laptop',
  desktop:  'bi-pc-display',
  mobile:   'bi-phone',
  tv:       'bi-tv',
  printer:  'bi-printer',
  server:   'bi-hdd-rack',
  iot:      'bi-cpu',
  unknown:  'bi-question-circle',
};

// Confidence (R2 classifier): high / medium / low / unknown.
export const CONF_BADGE = {
  high:    { cls: 'badge-success', dot: '#16A34A', label: 'High confidence',   fill: 'full'   },
  medium:  { cls: 'badge-warning', dot: '#F59E0B', label: 'Medium confidence', fill: 'half'   },
  low:     { cls: 'badge-neutral', dot: '#94A3B8', label: 'Low confidence',    fill: 'hollow' },
  unknown: { cls: 'badge-neutral', dot: '#94A3B8', label: 'Unknown',           fill: 'hollow' },
};

export const RISK_BADGE = {
  none:   'badge-neutral',
  low:    'badge-warning',
  medium: 'badge-high',
  high:   'badge-danger',
};

// Fixed scale, weakest first — mirrors backend FINDING_SEVERITIES. Each maps to
// the badge class the risk column already uses, so one severity means one
// colour everywhere in the app.
export const FINDING_SEVERITIES = [
  { key: 'info',     label: 'Info',     badge: 'badge-info'    },
  { key: 'low',      label: 'Low',      badge: 'badge-neutral' },
  { key: 'medium',   label: 'Medium',   badge: 'badge-warning' },
  { key: 'high',     label: 'High',     badge: 'badge-high'    },
  { key: 'critical', label: 'Critical', badge: 'badge-danger'  },
];
export const SEV_BADGE = Object.fromEntries(FINDING_SEVERITIES.map(s => [s.key, s.badge]));
export const SEV_LABEL = Object.fromEntries(FINDING_SEVERITIES.map(s => [s.key, s.label]));

// ── Provenance copy ───────────────────────────────────────────────────
//
// The honesty-first strings. Each explains *why* a panel is short or a field is
// empty, rather than letting the absence read as "Argus could not tell".

export const METHOD_LABELS = {
  arp_scapy: '<span class="badge" style="background:#16a34a;color:#fff;font-size:10px;">ARP scan</span>',
  arp_table: '<span class="badge" style="background:#0284c7;color:#fff;font-size:10px;">ARP table</span>',
  ping:      '<span class="badge" style="background:#6b7280;color:#fff;font-size:10px;">Ping</span>',
  tcp:       '<span class="badge" style="background:#7c3aed;color:#fff;font-size:10px;">TCP probe</span>',
  // Found by listening only — no probe ever reached this host. Every other
  // method here is something Argus asked; this one it merely overheard.
  passive:   '<span class="badge" style="background:#0d9488;color:#fff;font-size:10px;">Overheard</span>',
};

// S2 C: why a device has no brand. Stated once, in ordinary words, because the
// alternative (a blank field) makes the user distrust every other field too.
export const PRIVATE_MAC_WHY =
  'This device generated its own MAC address instead of using its ' +
  'manufacturer\'s, so no vendor lookup is possible — the address is not ' +
  'registered to anyone. Default on Android 10+, iOS 14+, Windows 10+ and ' +
  'recent Linux. It is a privacy feature, not a scan failure.';

// S3 P3 (job 7): how the OS was established, per backend `OS_SOURCE_*` tier.
// Only `self` is a fact — this machine can be asked directly. Every other host
// on the network is inferred from evidence, and the panel says which evidence,
// so the reader can weigh it instead of taking a guess as an answer.
export const OS_SOURCE_INFO = {
  self:      { fact: true,  label: 'read from this machine',
               tip: 'Queried from the operating system directly, not inferred from the network.' },
  banner:    { fact: false, label: 'from service banner',
               tip: 'A service running on this host named its own OS in its banner. Strong, but self-reported.' },
  vendor:    { fact: false, label: 'inferred from MAC vendor',
               tip: 'Inferred from the hardware manufacturer and platform-specific ports. Not confirmed by the host.' },
  ports:     { fact: false, label: 'inferred from open ports',
               tip: 'Inferred from the combination of open ports. Not confirmed by the host.' },
  ttl:       { fact: false, label: 'inferred from TTL',
               tip: 'Inferred from the packet TTL, which only narrows the OS to a family. Not confirmed by the host.' },
  'ttl+type':{ fact: false, label: 'inferred from TTL + device type',
               tip: 'The TTL narrows the OS to a family; the detected device type narrows it further. Still an inference, not a confirmed answer.' },
  type:      { fact: false, label: 'implied by device type',
               tip: 'No OS signal was returned. This is the OS family a device of this type normally runs — the weakest tier.' },
};

// S3 P3 (job 8): shown when a host answered almost nothing, in place of the
// rows that were hidden. Which line applies depends on *why* it is empty.
export const QUIET_HOST_WHY =
  'This device is on the network but did not answer any of our probes, so ' +
  'there is nothing further to report. Empty fields are hidden rather than ' +
  'shown as blanks — nothing was found, and nothing is being guessed.';
export const INFERRED_GW_WHY =
  'This gateway was read from the routing table, not discovered by scanning — ' +
  'it did not reply to probes. It is drawn so the devices routing through it ' +
  'are not left floating, but no details about it were obtained.';
