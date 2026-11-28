"""Recon export — the device map plus operator findings, as report-ready text.

S6 Phase 6.2. Phase 6.1 gave the operator somewhere to write down what they
concluded about a host; this is how those conclusions leave Argus. The concrete
pain being solved is note-taking in Notepad/Word and then re-typing it all into
a report, so the output targets what report tools actually ingest: Markdown for
Obsidian / CherryTree / Dradis / Sysreptor, CSV for a spreadsheet or a tracker
import, JSON for anything that wants to parse it.

**Everything here is a pure builder** — `devices + stats -> str`. No database, no
request, no clock beyond the timestamp handed in. That is what makes the output
testable character-for-character, and it keeps the "which findings belong to
which device" join (the one part that needs the DB) in the API layer where the
identity-key rule already lives.

**Escaping is the load-bearing part, and it is not about hostile networks.**
Findings are free text the operator pasted from somewhere, and the recon fields
are strings a remote host chose. Each format fails differently:

* **Markdown** — a `|` inside a table cell ends the cell, a newline ends the
  row, and every renderer worth using also renders inline HTML, so a pasted
  `<script>` in a note body is live in the report. Cells are escaped and
  flattened; bodies are quoted and their `<` neutralised.
* **CSV** — the quoting is `csv`'s problem and it is good at it. The real hazard
  is the spreadsheet: a cell beginning `=`, `+`, `-` or `@` is a *formula* in
  Excel / Sheets / LibreOffice, which is remote code execution against whoever
  opens the report. Those cells get a leading apostrophe.
* **JSON** — `json.dumps` handles the encoding; what matters here is the shape,
  so devices are projected onto a fixed field list rather than echoed back
  verbatim. A client that posted an extra key does not get to define the export
  schema.

Deliberately **recon only**. The scan-side CSV/JSON on `/scans` is a different
document over different data and is not rebuilt here.
"""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime
from typing import Any, Optional, Sequence

from backend.core.network import FINGERPRINT_PORTS
from backend.core.services import get_service_name

# The formats offered. Order is the order the UI lists them in.
EXPORT_FORMATS = ("md", "csv", "json")

# Bumped only when the JSON *shape* changes in a way a parser would notice, so
# a consumer can branch on it instead of sniffing for keys.
EXPORT_SCHEMA_VERSION = 1

MEDIA_TYPES = {
    "md":   "text/markdown; charset=utf-8",
    "csv":  "text/csv; charset=utf-8",
    "json": "application/json",
}

_EXTENSIONS = {"md": "md", "csv": "csv", "json": "json"}

# One caveat repeated in every format, because the number it carries is the
# single most misreadable thing in the export: these ports come from discovery's
# fixed fingerprint probe, not from the full 1-1024 / 1-65535 scan on the Scan
# page. Read from the list itself for the same reason 6.1's panel caption is —
# 6.3 plans to widen that set and a hardcoded number would quietly go stale.
PORT_CAVEAT = (
    f"Open ports come from the quick {len(FINGERPRINT_PORTS)}-port fingerprint "
    f"check run during discovery — not a full port scan."
)

FINDINGS_CAVEAT = (
    "Findings are operator notes written in Argus, not scanner output."
)


# ---------------------------------------------------------------------------
# Value helpers
# ---------------------------------------------------------------------------

def _s(value: Any) -> str:
    """Any node value as a plain string; `None` and missing become empty."""
    return "" if value is None else str(value)


def _flat(value: Any) -> str:
    """One line. Newlines and tabs are structure in two of the three formats."""
    return " ".join(_s(value).split())


def _fmt_ts(value: Any) -> str:
    """A unix timestamp as `YYYY-MM-DD HH:MM:SS` local time; `""` for 0/absent.

    `0.0` is the codebase's "never observed" sentinel (a host found by ARP was
    never *heard* from), not midnight in 1970 — rendering it as a date would be
    inventing an observation.
    """
    try:
        ts = float(value or 0)
    except (TypeError, ValueError):
        return ""
    if ts <= 0:
        return ""
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def _fmt_iso(value: Any) -> str:
    """A findings timestamp (`datetime.isoformat()`) as `YYYY-MM-DD HH:MM`.

    Stored ISO because that is what sorts and round-trips; printed without the
    `T` and the seconds because a report is read by a person. An unparseable
    value is passed through rather than dropped — a stamp we cannot format is
    still evidence of when the note was written.
    """
    s = _flat(value)
    if not s:
        return ""
    try:
        return datetime.fromisoformat(s).strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return s


def _ports(device: dict) -> list[int]:
    out = []
    for p in device.get("open_ports") or []:
        try:
            out.append(int(p))
        except (TypeError, ValueError):
            continue
    return sorted(out)


def _port_labels(device: dict) -> list[str]:
    """`80/http` where the service is known, bare `8291` where it is not."""
    labels = []
    for p in _ports(device):
        svc = get_service_name(p)
        labels.append(f"{p}/{svc}" if svc and svc != "unknown" else str(p))
    return labels


def _display_name(device: dict) -> str:
    """The name a human would call this host, by the same precedence the UI uses."""
    for key in ("custom_name", "device_name", "mdns_name", "hostname"):
        v = _flat(device.get(key))
        if v:
            return v.split(".")[0] if key == "hostname" else v
    return _flat(device.get("ip"))


def _findings(device: dict) -> list[dict]:
    f = device.get("findings")
    return list(f) if isinstance(f, list) else []


def _sort_key(device: dict) -> tuple:
    """IP order, numeric per octet — `.9` before `.10`.

    Mirrors `_ip_sort_key` in the discovery API rather than importing it: this
    module deliberately has no API dependency, and the fallback branch differs
    (an export sorts whatever it was handed, including a hostname).
    """
    parts = _s(device.get("ip")).split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return (0, tuple(int(p) for p in parts), "")
    return (1, (), _s(device.get("ip")))


def _ordered(devices: Sequence[dict]) -> list[dict]:
    return sorted([d for d in devices if isinstance(d, dict)], key=_sort_key)


def _severity_rank(finding: dict) -> int:
    order = ("info", "low", "medium", "high", "critical")
    sev = _s(finding.get("severity")).lower()
    return order.index(sev) if sev in order else 0


def _by_severity(findings: Sequence[dict]) -> list[dict]:
    """Worst first — a report reader wants the critical one at the top."""
    return sorted(findings, key=lambda f: (-_severity_rank(f), _s(f.get("created_at"))))


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------

def _md_cell(value: Any) -> str:
    """Escape a value for use inside a Markdown table cell.

    Three separate hazards, in the order they have to be handled: a backslash
    would eat whatever escape we add next, a `|` ends the cell, and a newline
    ends the row. The angle brackets become entities because Markdown renderers
    pass inline HTML straight through — this text includes mDNS names and TLS
    issuer strings a remote host chose, and operator notes pasted from anywhere.
    """
    s = _flat(value)
    return _no_html(s.replace("\\", "\\\\").replace("|", "\\|"))


def _no_html(s: str) -> str:
    """Angle brackets as entities — a pasted `<script>` must stay text.

    `<` alone is what opens a tag, but `>` is escaped with it so the pair reads
    as one deliberate rule rather than a half-applied one; both render back to
    the original characters, so nothing the operator wrote is lost on screen.
    """
    return s.replace("<", "&lt;").replace(">", "&gt;")


def _md_inline(value: Any) -> str:
    """Escape a value used inline outside a table (headings, list items).

    Flattening is the load-bearing half here: a title is stored with only its
    ends stripped, so an embedded newline would otherwise let free text start a
    new Markdown block — a second `#####` heading, a list, a table row — in the
    middle of the document it was pasted into.
    """
    return _no_html(_flat(value))


def _md_quote(value: Any) -> list[str]:
    """A multi-line body as blockquote lines.

    Quoting rather than emitting the body raw is what stops a note containing
    `---` or `# Heading` from restructuring the document it was pasted into: a
    setext rule or an ATX heading inside a blockquote stays inside it. Blank
    lines keep a bare `>` so consecutive paragraphs stay in one quote instead of
    splitting into two.
    """
    text = _s(value).replace("\r\n", "\n").replace("\r", "\n")
    if not text.strip():
        return []
    return [f"> {_no_html(line)}".rstrip() for line in text.split("\n")]


def _device_facts(device: dict) -> list[tuple[str, str]]:
    """The fact rows worth printing for one device, empties dropped.

    Same rule the detail panel follows since S3 P3: a silent host renders a
    short honest section, not fifteen dashes. A dash per unanswered probe reads
    as a broken export rather than as a device that told us nothing.
    """
    facts: list[tuple[str, str]] = []

    def add(label: str, value: Any) -> None:
        v = _md_cell(value)
        if v:
            facts.append((label, v))

    dtype = _flat(device.get("device_type"))
    conf = _flat(device.get("confidence"))
    if dtype:
        add("Type", f"{dtype}{f' ({conf} confidence)' if conf and conf != 'unknown' else ''}")
    add("Vendor (from MAC)", device.get("vendor"))
    add("Model", device.get("model_hint"))
    add("Custom name", device.get("custom_name"))
    add("Hostname", device.get("hostname"))
    add("mDNS name", device.get("mdns_name"))
    # S6 6.6: present only on a scan the operator opted into. It sits with the
    # other names rather than in the recon tail because on managed gear the
    # administrator-set `sysName` *is* the device's name.
    add("SNMP name", device.get("snmp_name"))
    add("MAC", device.get("mac"))
    # S2 C: on a randomized MAC the blank vendor above is the correct answer,
    # so the note that says why travels with it into the report.
    if device.get("mac_randomized"):
        add("MAC note", device.get("identity_note") or "Locally administered (randomized) address")
    add("Risk", device.get("risk_level"))

    ports = _port_labels(device)
    if ports:
        add("Open ports", ", ".join(ports))

    os_hint = _flat(device.get("os_hint"))
    if os_hint:
        src = _flat(device.get("os_source"))
        # Everything except `self` is an inference and the export says so, for
        # the same reason the panel does — an OS read from a banner and an OS
        # guessed from a TTL are not the same kind of claim.
        if src == "self":
            add("OS", f"{os_hint} (read from the OS directly)")
        elif src:
            add("OS", f"{os_hint} (inferred from {src})")
        else:
            add("OS", os_hint)

    latency = device.get("latency_ms")
    if latency:                     # 0 is "not measured", not a 0ms reading
        add("Latency", f"{latency} ms")
    add("Found by", device.get("discovery_method"))
    http_tech = [t for t in (device.get("http_tech") or []) if _flat(t)]
    if http_tech:
        add("HTTP", ", ".join(_md_cell(t) for t in http_tech))
    tls = _flat(device.get("tls_issuer"))
    if tls:
        add("TLS issuer", tls + (" (self-signed)" if device.get("tls_self_signed") else ""))
    services = [s for s in (device.get("mdns_services") or []) if _flat(s)]
    if services:
        add("mDNS services", ", ".join(_md_cell(s) for s in services))
    # S6 6.6: the device's own description, verbatim. Worth a row of its own
    # rather than being folded into "Model" — it usually carries the firmware
    # revision alongside the model, and that is often the whole point of having
    # asked, so a report must not paraphrase it away.
    snmp_descr = _flat(device.get("snmp_descr"))
    if snmp_descr:
        add("SNMP sysDescr", _md_cell(snmp_descr))
    protos = [p for p in (device.get("passive_protocols") or []) if _flat(p)]
    if protos:
        add("Heard over", ", ".join(_md_cell(p) for p in protos))
    tags = [t for t in (device.get("tags") or []) if _flat(t)]
    if tags:
        add("Tags", ", ".join(_md_cell(t) for t in tags))
    add("First seen", _fmt_ts(device.get("first_seen")))
    add("Last seen", _fmt_ts(device.get("last_seen")))
    if device.get("sightings"):
        add("Announcements heard", device.get("sightings"))
    return facts


def build_markdown(devices: Sequence[dict], stats: Optional[dict] = None,
                   generated_at: Optional[datetime] = None) -> str:
    """The full recon document: summary, inventory table, per-device detail.

    Ordered inventory-then-detail rather than detail-only because the two get
    used differently — the table is what gets pasted into a status update, the
    sections are what get expanded into report findings.
    """
    stats = stats or {}
    when = generated_at or datetime.now()
    rows = _ordered(devices)
    all_findings = [f for d in rows for f in _findings(d)]
    target = _md_cell(stats.get("subnet")) or "network"

    out: list[str] = []
    out.append(f"# Argus recon — {target}")
    out.append("")
    out.append(
        f"Generated {when.strftime('%Y-%m-%d %H:%M')} · "
        f"{len(rows)} device{'' if len(rows) == 1 else 's'} · "
        f"{len(all_findings)} finding{'' if len(all_findings) == 1 else 's'}"
    )
    out.append("")

    # The synthetic banner comes first and says the loudest thing on the page.
    # A demo payload that leaves Argus as a document has lost the permanent
    # on-screen banner that marked it as invented, so the file has to carry it.
    if stats.get("synthetic"):
        out.append("> **⚠ SYNTHETIC DATA — NOT A REAL NETWORK.** These devices were")
        out.append("> invented for graph testing. Nothing here was discovered.")
        out.append("")

    out.append(f"> {PORT_CAVEAT}")
    out.append(f"> {FINDINGS_CAVEAT}")
    out.append("")

    # ── Summary ──
    out.append("## Summary")
    out.append("")
    out.append("| Metric | Value |")
    out.append("| --- | --- |")
    out.append(f"| Target | {target} |")
    out.append(f"| Devices | {len(rows)} |")
    out.append(f"| At risk (medium or high) | {stats.get('risky', _count_risky(rows))} |")
    out.append(f"| Open ports found | {stats.get('ports', sum(len(_ports(d)) for d in rows))} |")
    out.append(f"| Findings | {len(all_findings)} |")
    for sev in ("critical", "high", "medium", "low", "info"):
        n = sum(1 for f in all_findings if _s(f.get("severity")).lower() == sev)
        if n:
            out.append(f"| — {sev} | {n} |")
    out.append("")

    # ── Inventory ──
    out.append("## Devices")
    out.append("")
    if not rows:
        out.append("_No devices._")
        out.append("")
    else:
        out.append("| IP | Name | Type | Vendor | MAC | Risk | Open ports | Findings |")
        out.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
        for d in rows:
            ports = _port_labels(d)
            n_find = len(_findings(d))
            # A host that answered no name resolves to its own IP (see
            # `_display_name`). Repeating it in the next column says nothing —
            # the dash says "unnamed", which is the actual finding.
            name = _display_name(d)
            if name == _flat(d.get("ip")):
                name = "—"
            out.append(
                f"| {_md_cell(d.get('ip'))} "
                f"| {_md_cell(name)} "
                f"| {_md_cell(d.get('device_type'))} "
                f"| {_md_cell(d.get('vendor'))} "
                f"| {_md_cell(d.get('mac'))} "
                f"| {_md_cell(d.get('risk_level') or 'none')} "
                f"| {_md_cell(', '.join(ports)) or '—'} "
                f"| {n_find or '—'} |"
            )
        out.append("")

    # ── Detail ──
    if rows:
        out.append("## Device detail")
        out.append("")
        for d in rows:
            name = _md_inline(_display_name(d))
            ip = _md_inline(d.get("ip"))
            heading = f"### {ip}" + (f" — {name}" if name and name != ip else "")
            marks = []
            if d.get("is_gateway"):
                marks.append("gateway")
            if d.get("is_self"):
                marks.append("this device")
            if marks:
                heading += f" ({', '.join(marks)})"
            out.append(heading)
            out.append("")
            for label, value in _device_facts(d):
                out.append(f"- **{label}:** {value}")
            out.append("")

            findings = _by_severity(_findings(d))
            if not findings:
                continue
            out.append(f"#### Findings ({len(findings)})")
            out.append("")
            for f in findings:
                sev = _s(f.get("severity")).upper() or "INFO"
                out.append(f"##### [{sev}] {_md_inline(f.get('title'))}")
                stamp = _fmt_iso(f.get("created_at"))
                if stamp:
                    edited = _fmt_iso(f.get("updated_at"))
                    suffix = f", edited {edited}" if edited and edited != stamp else ""
                    out.append(f"_Recorded {stamp}{suffix}_")
                    out.append("")
                body = _md_quote(f.get("body"))
                if body:
                    out.extend(body)
                    out.append("")
            # A device whose last finding had no body would otherwise run
            # straight into the next `###`.
            if out and out[-1] != "":
                out.append("")

    return "\n".join(out).rstrip() + "\n"


def _count_risky(devices: Sequence[dict]) -> int:
    return sum(1 for d in devices if _s(d.get("risk_level")) in ("medium", "high"))


# ---------------------------------------------------------------------------
# CSV
# ---------------------------------------------------------------------------

CSV_COLUMNS = (
    "ip", "name", "hostname", "device_type", "confidence", "vendor", "model",
    "mac", "mac_randomized", "risk_level", "open_ports", "latency_ms",
    "os_hint", "os_source", "discovery_method", "http_tech", "tls_issuer",
    "mdns_name", "mdns_services",
    # S6 6.6: empty on every scan that did not opt in. The columns exist
    # unconditionally so the header is stable across runs — a spreadsheet whose
    # columns shift depending on a scan option cannot be appended to or diffed.
    "snmp_name", "snmp_descr",
    "tags", "first_seen", "last_seen",
    "sightings", "findings_count", "findings",
)

# Excel, Sheets and LibreOffice all treat a cell starting with one of these as a
# formula. `=cmd|'/c calc'!A1` in a device name or a pasted note is then code
# execution against whoever opens the report — the export's one genuinely
# dangerous failure mode, and not one `csv`'s quoting addresses.
_CSV_TRIGGERS = ("=", "+", "-", "@", "\t", "\r")


def _looks_numeric(s: str) -> bool:
    try:
        float(s)
        return True
    except ValueError:
        return False


def _csv_safe(value: Any) -> str:
    """Neutralise spreadsheet formula injection, leaving real numbers alone."""
    s = _s(value)
    if s[:1] in _CSV_TRIGGERS and not _looks_numeric(s):
        return "'" + s
    return s


def build_csv(devices: Sequence[dict]) -> str:
    """One row per device — the inventory, flat enough for a spreadsheet.

    Findings appear as `[severity] title` and their **bodies do not**. A CSV
    with a 4000-character paragraph in the last column is not a spreadsheet
    anyone can read, and the body is exactly what Markdown and JSON exist to
    carry. The count is included so a reader can tell truncation from absence.
    """
    buf = io.StringIO(newline="")
    # `\r\n` is what RFC 4180 specifies and what Excel expects; `newline=""` on
    # the buffer stops Python translating it a second time.
    writer = csv.writer(buf, lineterminator="\r\n")
    writer.writerow(CSV_COLUMNS)

    for d in _ordered(devices):
        findings = _by_severity(_findings(d))
        writer.writerow([_csv_safe(v) for v in (
            _flat(d.get("ip")),
            _display_name(d),
            _flat(d.get("hostname")),
            _flat(d.get("device_type")),
            _flat(d.get("confidence")),
            _flat(d.get("vendor")),
            _flat(d.get("model_hint")),
            _flat(d.get("mac")),
            "yes" if d.get("mac_randomized") else "",
            _flat(d.get("risk_level") or "none"),
            "; ".join(_port_labels(d)),
            d.get("latency_ms") or "",
            _flat(d.get("os_hint")),
            _flat(d.get("os_source")),
            _flat(d.get("discovery_method")),
            "; ".join(_flat(t) for t in (d.get("http_tech") or [])),
            _flat(d.get("tls_issuer")),
            _flat(d.get("mdns_name")),
            "; ".join(_flat(s) for s in (d.get("mdns_services") or [])),
            _flat(d.get("snmp_name")),
            _flat(d.get("snmp_descr")),
            "; ".join(_flat(t) for t in (d.get("tags") or [])),
            _fmt_ts(d.get("first_seen")),
            _fmt_ts(d.get("last_seen")),
            d.get("sightings") or 0,
            len(findings),
            "; ".join(
                f"[{_s(f.get('severity')) or 'info'}] {_flat(f.get('title'))}"
                for f in findings
            ),
        )])
    return buf.getvalue()


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------

# Projected explicitly rather than echoing the posted node back, so the export
# schema is this module's decision and not whatever the client happened to send.
JSON_DEVICE_FIELDS = (
    "ip", "hostname", "mac", "vendor", "model_hint", "custom_name",
    "device_name", "device_type", "confidence", "risk_level", "open_ports",
    "latency_ms", "os_hint", "os_source", "discovery_method", "is_gateway",
    "is_self", "http_tech", "tls_issuer", "tls_self_signed", "mdns_name",
    "mdns_services",
    # S6 6.6: present only on a device the SNMP tier actually reached. The
    # projection below omits absent keys entirely, which is the right convention
    # here — a `null` snmp_name would invite a consumer to read "asked, and it
    # had no agent" where in fact nothing was ever asked.
    "snmp_name", "snmp_descr",
    "passive_names", "passive_protocols", "mac_randomized",
    "mac_kind", "identity_note", "ttl_initial", "ttl_hops", "first_seen",
    "last_seen", "sightings", "tags",
)

_JSON_FINDING_FIELDS = ("id", "title", "severity", "body", "created_at", "updated_at")


def build_json(devices: Sequence[dict], stats: Optional[dict] = None,
               generated_at: Optional[datetime] = None) -> str:
    """The machine-readable export — every field, nothing summarised.

    `first_seen` / `last_seen` stay as raw unix timestamps here, unlike the
    human formats, because a parser wants the number and can format it itself.
    """
    stats = stats or {}
    when = generated_at or datetime.now()
    rows = _ordered(devices)

    payload = {
        "tool": "Argus",
        "kind": "network-discovery-recon",
        "schema_version": EXPORT_SCHEMA_VERSION,
        "generated_at": when.isoformat(timespec="seconds"),
        "target": _s(stats.get("subnet")),
        "synthetic": bool(stats.get("synthetic")),
        "notes": [PORT_CAVEAT, FINDINGS_CAVEAT],
        "summary": {
            "devices": len(rows),
            "at_risk": stats.get("risky", _count_risky(rows)),
            "open_ports": stats.get("ports", sum(len(_ports(d)) for d in rows)),
            "findings": sum(len(_findings(d)) for d in rows),
        },
        "devices": [
            {
                **{k: d.get(k) for k in JSON_DEVICE_FIELDS if k in d},
                "findings": [
                    {k: f.get(k) for k in _JSON_FINDING_FIELDS if k in f}
                    for f in _by_severity(_findings(d))
                ],
            }
            for d in rows
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def export_filename(fmt: str, generated_at: Optional[datetime] = None) -> str:
    when = generated_at or datetime.now()
    return f"argus-recon-{when.strftime('%Y-%m-%d')}.{_EXTENSIONS.get(fmt, 'txt')}"


def build_export(devices: Sequence[dict], stats: Optional[dict], fmt: str,
                 generated_at: Optional[datetime] = None) -> tuple[str, str, str]:
    """`(content, media_type, filename)` for one format.

    Raises `ValueError` on an unknown format rather than defaulting to one — a
    caller asking for `pdf` wants to be told no, not handed Markdown named
    `.pdf`.
    """
    if fmt not in EXPORT_FORMATS:
        raise ValueError(f"unknown export format: {fmt!r}")
    when = generated_at or datetime.now()
    if fmt == "md":
        content = build_markdown(devices, stats, when)
    elif fmt == "csv":
        content = build_csv(devices)
    else:
        content = build_json(devices, stats, when)
    return content, MEDIA_TYPES[fmt], export_filename(fmt, when)
