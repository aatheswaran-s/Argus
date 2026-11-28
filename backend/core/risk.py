"""Shared risk classification (docs 03 §C).

`host_risk` is the host risk score (0-100, CVSS/KEV-weighted, with breakdown)
used by the hosts pages, scan reports and exports. `risk_bucket` below is the
older count-only tier, kept for callers that only have a count.

Single source of truth for turning a vulnerability count into a risk tier.
Previously this logic was duplicated — and had drifted — across the dashboard
chart (dashboard.py), the report badge (reports.py), and the reports index
template. All of them now route through :func:`risk_bucket`.
"""
from __future__ import annotations

from typing import Iterable, List, Tuple

# Ordered tiers: (label, css_class, inclusive_upper_bound).
# The final tier's bound is None — it is the catch-all for anything higher.
_TIERS: List[Tuple[str, str, "int | None"]] = [
    ("None", "success", 0),
    ("Low", "warning", 2),
    ("Medium", "high", 5),
    ("High", "danger", 10),
    ("Critical", "danger", None),
]

# Label order, e.g. for pre-seeding chart buckets in a stable order.
RISK_LABELS: List[str] = [label for label, _cls, _bound in _TIERS]


def risk_bucket(vuln_count: int) -> Tuple[str, str]:
    """Classify a vulnerability count into a (label, css_class) risk tier."""
    for label, css, upper in _TIERS:
        if upper is None or vuln_count <= upper:
            return label, css
    return _TIERS[-1][0], _TIERS[-1][1]


# Service exposure risk (S7 P5 #2) -----------------------------------------
#
# The dashboard's Exposure list colours each service by how bad it is to find
# it open, NOT by how often it appears — telnet on 28 hosts is worse news than
# http on 312, and a list sorted by count alone hides that.
#
# The tiers mirror `_risk_from_ports` in discovery/enrich/portscan.py, which
# already classifies a *host* by the ports it exposes. Same judgement, keyed by
# service name instead of port number, because that is what the ports table
# stores after service detection. Kept here rather than imported from portscan
# so the dashboard does not pull the discovery pipeline into a page render.
_SERVICE_RISK: dict[str, str] = {
    # Cleartext credentials on the wire.
    "telnet": "danger", "ftp": "danger", "rlogin": "danger", "rsh": "danger",
    # Remote administration — a foothold if exposed.
    "rdp": "danger", "ms-wbt-server": "danger", "vnc": "danger",
    # Database engines: should almost never face a network Argus can scan.
    "mysql": "danger", "postgresql": "danger", "ms-sql-s": "danger",
    "mssql": "danger", "mongodb": "danger", "redis": "danger",
    # File sharing / directory services.
    "smb": "high", "microsoft-ds": "high", "netbios-ssn": "high",
    "ldap": "high", "snmp": "high", "nfs": "high",
    # Normal but worth seeing.
    "ssh": "info", "http": "info", "https": "info", "dns": "info",
}


def service_risk(service: str) -> str:
    """Return the CSS risk class for an open service name.

    Unknown services return `"neutral"` rather than a guessed tier: an
    unrecognised service is not evidence of safety, and colouring it green
    would claim exactly that. See docs/UI_GUIDELINES honesty rules.
    """
    return _SERVICE_RISK.get((service or "").strip().lower(), "neutral")


# Host risk score -----------------------------------------------------------
#
# One deterministic 0-100 number per host, plus the line-by-line breakdown that
# produced it, so the ranking is explainable rather than a black box. Inputs are
# exactly what a scan stores: the open port numbers and the findings on them
# (each with optional `cvss`, `severity` and `kev`). Same inputs, same score.
#
# Points:
#   * a finding with a CVSS base score       -> cvss x 2   (0-20)
#   * a finding with only a severity rating  -> _SEVERITY_POINTS
#   * an unrated finding (stub / port flag)  -> UNRATED_POINTS
#   * a finding listed in CISA KEV           -> + KEV_POINTS, and the host can
#                                               never rate below "High"
#   * each open port, by exposure tier       -> _PORT_POINTS (the "other" tier
#                                               is capped at OTHER_PORTS_CAP)
# The total is capped at 100.

KEV_POINTS = 15
UNRATED_POINTS = 4
OTHER_PORTS_CAP = 5
_SEVERITY_POINTS = {"critical": 18, "high": 14, "medium": 8, "low": 3}

# Exposure tiers by port number (the discovery map's `_risk_from_ports` and the
# service tiers above make the same judgement).
_DANGER_PORTS = frozenset({21, 23, 512, 513, 514, 1433, 3306, 3389, 5432, 5900,
                           6379, 27017})
_HIGH_PORTS = frozenset({139, 161, 389, 445, 2049})
_PORT_POINTS = {"danger": 10, "high": 5, "other": 1}

# (label, css_class, inclusive lower bound) — the css classes are the same ones
# `risk_bucket` uses, so every page keeps its colours.
_SCORE_TIERS: List[Tuple[str, str, int]] = [
    ("Critical", "danger", 70),
    ("High", "danger", 45),
    ("Medium", "high", 20),
    ("Low", "warning", 1),
    ("None", "success", 0),
]


def _finding_points(finding: dict) -> Tuple[float, str]:
    """Base points for one finding, and the reason in words."""
    cvss = finding.get("cvss")
    if cvss is not None:
        try:
            score = max(0.0, min(10.0, float(cvss)))
            return score * 2, f"CVSS {score:.1f}"
        except (TypeError, ValueError):
            pass
    severity = (finding.get("severity") or "").strip().lower()
    if severity in _SEVERITY_POINTS:
        return float(_SEVERITY_POINTS[severity]), f"severity {severity}"
    return float(UNRATED_POINTS), "unrated"


def host_risk(open_ports: Iterable[int], findings: Iterable[dict]) -> dict:
    """Score one host. Returns ``{score, label, css, kev_count, breakdown}``.

    ``breakdown`` is a list of ``{"points", "reason"}`` rows, largest first,
    whose points sum to the uncapped total (``score`` is that total capped at
    100). A host with nothing open and nothing found scores 0 / "None".
    """
    breakdown: List[dict] = []
    kev_count = 0

    for finding in findings:
        points, why = _finding_points(finding)
        title = finding.get("cve") or finding.get("name") or "finding"
        port = finding.get("port")
        where = f" on port {port}" if port not in (None, "") else ""
        breakdown.append({"points": round(points, 1), "reason": f"{title}{where} ({why})"})
        if finding.get("kev"):
            kev_count += 1
            breakdown.append({"points": KEV_POINTS,
                              "reason": f"{title} is in CISA KEV (actively exploited)"})

    ports = sorted({int(p) for p in open_ports})
    others = 0
    for port in ports:
        if port in _DANGER_PORTS:
            breakdown.append({"points": _PORT_POINTS["danger"],
                              "reason": f"port {port} open (high-exposure service)"})
        elif port in _HIGH_PORTS:
            breakdown.append({"points": _PORT_POINTS["high"],
                              "reason": f"port {port} open (sensitive service)"})
        else:
            others += 1
    if others:
        pts = min(others * _PORT_POINTS["other"], OTHER_PORTS_CAP)
        breakdown.append({"points": pts, "reason": f"{others} other open port(s)"})

    breakdown.sort(key=lambda row: (-row["points"], row["reason"]))
    total = sum(row["points"] for row in breakdown)
    score = int(round(min(total, 100)))

    label, css = next((lbl, c) for lbl, c, low in _SCORE_TIERS if score >= low)
    if kev_count and score < 45:
        label, css = "High", "danger"
    return {"score": score, "label": label, "css": css,
            "kev_count": kev_count, "breakdown": breakdown}


def scan_risk(scan: dict) -> dict:
    """`host_risk` for one stored scan dict (``ports[*].vulnerabilities``)."""
    ports = [p for p in scan.get("ports", []) if (p.get("state") or "open") == "open"]
    findings = [{**v, "port": p.get("port")}
                for p in ports for v in (p.get("vulnerabilities") or [])]
    return host_risk((p["port"] for p in ports), findings)
