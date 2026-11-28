"""Export ONE saved port scan as CSV / JSON / Markdown (S7 P5 #6).

The counterpart to `recon_export.py`, which does the same job for a discovery
map. Both are reached through the single export component in the UI, so a
format offered in one place behaves the same everywhere.

**Why this exists at all.** Scan History and Scan Detail used to "export" by
calling Tabulator's `table.download()`, which serialises *whatever the table
widget currently holds* — the visible, paginated, client-side filtered rows,
with the columns the page happened to define. Three consequences, all of which
this module removes:

  * The Scan History export produced a list of scan *summaries* (target, port
    range, counts) and never the scan results. An operator clicking Export on a
    history page wants the findings, not the index — which is why the S7 spec
    called that button useless and this phase deletes it.
  * Scan Detail exported only its ports table, so vulnerabilities — the part
    worth sharing — were silently absent from the file.
  * Neither path could offer JSON or Markdown for a scan, because the widget
    only knew about the columns on screen.

Reading the scan from the database instead means the export is the scan, not a
rendering of it, and the same rows come out regardless of pagination, sort or
filter state.

Formula injection: CSV cells reuse `recon_export._csv_safe` rather than
reimplementing the guard. A service banner is attacker-influenced text — it
comes off the wire from the scanned host — so a banner beginning `=` must not
become a live formula when the file is opened in Excel.
"""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime
from typing import Any, Optional, Sequence

from backend.core.recon_export import (
    EXPORT_SCHEMA_VERSION,
    _csv_safe,
    _flat,
    _fmt_iso,
    _md_cell,
    _md_inline,
    _s,
)
from backend.core.risk import scan_risk

# The formats offered for a scan. Order is the order the UI lists them in.
#
# `pdf` is deliberately NOT here: the printable report at /reports/{id} is the
# PDF path, produced by the browser's own print-to-PDF rather than by rendering
# a document server-side. The UI links to it from the same menu, so the operator
# sees one list of formats — but it is a route, not a builder, and pretending
# otherwise here would mean this module returning a format it cannot build.
EXPORT_FORMATS = ("csv", "json", "md")

MEDIA_TYPES = {
    "csv":  "text/csv; charset=utf-8",
    "json": "application/json",
    "md":   "text/markdown; charset=utf-8",
}

_EXTENSIONS = {"csv": "csv", "json": "json", "md": "md"}

# Repeated in every format. A "potential" finding is a version inference drawn
# from a banner, not a proven vulnerability (docs 03 §C), and an exported file
# outlives the UI that explained the distinction — so the caveat travels with
# the data rather than staying on the page that produced it.
FINDINGS_CAVEAT = (
    "Confirmed findings matched a known-vulnerable version string. Potential "
    "findings matched a service type but the version could not be confirmed "
    "from the banner — verify before acting."
)

CSV_COLUMNS = (
    "port", "protocol", "state", "service", "banner",
    "vuln_count", "confirmed_count", "vulnerabilities",
)


# ---------------------------------------------------------------------------
# Shaping
# ---------------------------------------------------------------------------

def _open_ports(scan: dict) -> list[dict]:
    """Open ports only, in ascending port order.

    Closed and filtered ports are excluded on purpose: a full-range scan holds
    tens of thousands of "closed" rows that would bury the handful of results
    worth reading. The scan metadata carries the ranges scanned, so nothing
    about coverage is lost.
    """
    ports = [p for p in (scan.get("ports") or []) if (p.get("state") or "") == "open"]
    return sorted(ports, key=lambda p: (p.get("port") or 0))


def _vulns(port: dict) -> list[dict]:
    return [v for v in (port.get("vulnerabilities") or []) if isinstance(v, dict)]


def _confirmed(vulns: Sequence[dict]) -> int:
    return sum(1 for v in vulns if v.get("confirmed"))


def _vuln_label(vuln: dict) -> str:
    """`CVE-2024-1 (confirmed): name` — the one-line form used by CSV."""
    cve = _s(vuln.get("cve")).strip()
    name = _s(vuln.get("name")).strip()
    status = "confirmed" if vuln.get("confirmed") else "potential"
    head = f"{cve} ({status})" if cve else f"({status})"
    return f"{head}: {name}" if name else head


def _totals(scan: dict) -> tuple[int, int, int]:
    """`(open_ports, vulnerabilities, confirmed)` counted from the rows.

    Counted here rather than read from the scan's stored `open_count` so the
    summary can never disagree with the rows printed beneath it.
    """
    ports = _open_ports(scan)
    vulns = [v for p in ports for v in _vulns(p)]
    return len(ports), len(vulns), _confirmed(vulns)


def _scan_time(scan: dict) -> Any:
    """When the scan RAN. `created_at` is when its row was written."""
    return scan.get("start_time") or scan.get("created_at")


# ---------------------------------------------------------------------------
# Builders
# ---------------------------------------------------------------------------

def build_csv(scan: dict) -> str:
    """One row per open port — flat enough for a spreadsheet.

    Vulnerabilities collapse to a single `; `-joined cell of one-line labels.
    Their descriptions do not appear: a 4000-character paragraph in the last
    column is not something a spreadsheet reader can use, and that is what the
    JSON and Markdown formats are for. The counts are included so a reader can
    tell truncation from absence.
    """
    buf = io.StringIO(newline="")
    # RFC 4180 line endings, which is also what Excel expects. `newline=""` on
    # the buffer stops Python translating them a second time.
    writer = csv.writer(buf, lineterminator="\r\n")
    writer.writerow(CSV_COLUMNS)

    for port in _open_ports(scan):
        vulns = _vulns(port)
        writer.writerow([_csv_safe(v) for v in (
            port.get("port") or "",
            _flat(port.get("protocol")),
            _flat(port.get("state")),
            _flat(port.get("service")),
            _flat(port.get("banner")),
            len(vulns),
            _confirmed(vulns),
            "; ".join(_vuln_label(v) for v in vulns),
        )])

    return buf.getvalue()


def build_json(scan: dict, generated_at: Optional[datetime] = None) -> str:
    """The complete scan, nested — every field, nothing flattened away."""
    when = generated_at or datetime.now()
    open_count, vuln_count, confirmed_count = _totals(scan)
    risk = scan_risk(scan)
    label = risk["label"]

    doc = {
        "schema_version": EXPORT_SCHEMA_VERSION,
        "generated_at": _fmt_iso(when),
        "kind": "scan",
        "caveats": [FINDINGS_CAVEAT],
        "scan": {
            "id": scan.get("id"),
            "target": _s(scan.get("target")),
            "port_range": {
                "start": scan.get("start_port"),
                "end": scan.get("end_port"),
            },
            "ports_scanned": scan.get("total_ports"),
            "started_at": _fmt_iso(_scan_time(scan)),
            "ended_at": _fmt_iso(scan.get("end_time")),
            "duration_seconds": scan.get("duration"),
        },
        "summary": {
            "open_ports": open_count,
            "vulnerabilities": vuln_count,
            "confirmed": confirmed_count,
            "potential": vuln_count - confirmed_count,
            "risk": label,
            "risk_score": risk["score"],
            "risk_breakdown": risk["breakdown"],
        },
        "ports": [
            {
                "port": p.get("port"),
                "protocol": _s(p.get("protocol")),
                "state": _s(p.get("state")),
                "service": _s(p.get("service")),
                "banner": _s(p.get("banner")),
                "vulnerabilities": [
                    {
                        "name": _s(v.get("name")),
                        "cve": _s(v.get("cve")),
                        "description": _s(v.get("description")),
                        "confirmed": bool(v.get("confirmed")),
                        "cvss": v.get("cvss"),
                        "severity": _s(v.get("severity")),
                        "kev": bool(v.get("kev")),
                    }
                    for v in _vulns(p)
                ],
            }
            for p in _open_ports(scan)
        ],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)


def build_markdown(scan: dict, generated_at: Optional[datetime] = None) -> str:
    """A report a pentester can paste into notes (Obsidian, Dradis, Sysreptor)."""
    when = generated_at or datetime.now()
    open_count, vuln_count, confirmed_count = _totals(scan)
    risk = scan_risk(scan)
    label = risk["label"]
    target = _md_inline(scan.get("target"))

    out: list[str] = [
        f"# Argus scan — {target}",
        "",
        f"*Generated {when.strftime('%Y-%m-%d %H:%M')}*",
        "",
        "## Scan",
        "",
        f"- **Target:** {target}",
        f"- **Port range:** {scan.get('start_port')}–{scan.get('end_port')}",
        f"- **Started:** {_fmt_iso(_scan_time(scan))}",
        f"- **Duration:** {scan.get('duration')}s",
        "",
        "## Summary",
        "",
        f"- **Open ports:** {open_count}",
        f"- **Findings:** {vuln_count} "
        f"({confirmed_count} confirmed, {vuln_count - confirmed_count} potential)",
        f"- **Risk:** {label} ({risk['score']}/100)",
        "",
        f"> {FINDINGS_CAVEAT}",
        "",
    ]

    ports = _open_ports(scan)
    if not ports:
        out += ["## Open ports", "", "_No open ports found._", ""]
        return "\n".join(out)

    out += [
        "## Open ports",
        "",
        "| Port | Protocol | Service | Banner | Findings |",
        "| ---: | -------- | ------- | ------ | -------: |",
    ]
    for p in ports:
        vulns = _vulns(p)
        out.append(
            f"| {p.get('port')} | {_md_cell(p.get('protocol'))} | "
            f"{_md_cell(p.get('service'))} | {_md_cell(p.get('banner'))} | "
            f"{len(vulns)} |"
        )
    out.append("")

    # Findings get their own section, with the descriptions the table omits.
    flagged = [(p, _vulns(p)) for p in ports if _vulns(p)]
    if flagged:
        out += ["## Findings", ""]
        for port, vulns in flagged:
            out.append(
                f"### Port {port.get('port')} — {_md_inline(port.get('service'))}"
            )
            out.append("")
            for v in vulns:
                status = "confirmed" if v.get("confirmed") else "potential"
                cve = _md_inline(v.get("cve")) or "—"
                out.append(f"- **{cve}** ({status}) — {_md_inline(v.get('name'))}")
                desc = _md_inline(v.get("description"))
                if desc:
                    out.append(f"  - {desc}")
            out.append("")

    return "\n".join(out)


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

def export_filename(scan: dict, fmt: str, generated_at: Optional[datetime] = None) -> str:
    """`argus-scan-3-192.168.1.14-2026-08-08.csv`.

    The target is sanitised to `[A-Za-z0-9._-]` before it reaches the filename:
    it is operator-supplied text that ends up in a `Content-Disposition`
    header, where a quote or newline would let it break out of the header
    value. The scan id keeps the name unique when the target sanitises to
    nothing (an IPv6 literal, say, or a hostname of only separators).
    """
    when = generated_at or datetime.now()
    raw = _s(scan.get("target"))
    safe = "".join(c if (c.isalnum() or c in "._-") else "-" for c in raw).strip("-")
    stem = f"argus-scan-{scan.get('id')}"
    if safe:
        stem = f"{stem}-{safe[:60]}"
    return f"{stem}-{when.strftime('%Y-%m-%d')}.{_EXTENSIONS.get(fmt, 'txt')}"


def build_export(scan: dict, fmt: str,
                 generated_at: Optional[datetime] = None) -> tuple[str, str, str]:
    """`(content, media_type, filename)` for one format.

    Raises `ValueError` on an unknown format rather than defaulting to one — a
    caller asking for `pdf` wants to be told no, not handed Markdown named
    `.pdf`. (The UI offers PDF as a link to the printable report, not through
    this function; see EXPORT_FORMATS.)
    """
    if fmt not in EXPORT_FORMATS:
        raise ValueError(f"unknown export format: {fmt!r}")
    when = generated_at or datetime.now()
    if fmt == "csv":
        content = build_csv(scan)
    elif fmt == "json":
        content = build_json(scan, when)
    else:
        content = build_markdown(scan, when)
    return content, MEDIA_TYPES[fmt], export_filename(scan, fmt, when)
