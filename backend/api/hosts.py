"""Hosts **page** — one row per machine, read across scans (S8 P4).

Route map:

    GET /hosts              the hosts index, scoped to the current project
    GET /hosts/{host}       one host's detail pane (fragment or full page)

Why this page exists
--------------------
Every other surface in Argus is organised by *scan*: a scan is a moment, and a
host scanned eight times appears eight times. That is the right shape for
history and the wrong shape for the question an operator actually asks — "what
is on this machine, and has it changed?" The data to answer it has existed since
Argus' first release and has never had a page.

What a "host" is here
---------------------
A scan target, not a discovery device. The two are different tables with
different lifetimes, and only scan targets carry a project — see the comment
block above `get_hosts` for why sourcing rows from `devices` would put hosts
belonging to no engagement onto a page that claims to be filtered by one.
Discovery's vendor/MAC is shown when it happens to know the address, as
enrichment on a row that a scan put there.

Scoping
-------
`scope_project_id`, not the raw cookie, for the reason Phase 3 recorded: a
cookie left over from a deleted project would otherwise scope the page to an id
no row carries, and the operator would see an empty table where their hosts are
— indistinguishable, on screen, from data loss.
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

from backend.api.projects import scope_project_id
from backend.core.risk import host_risk, service_risk
from backend.database.db import get_host_detail, get_hosts, get_project

router = APIRouter()

# How many scans the detail pane's timeline shows. The pane answers "has this
# changed lately", and a host scanned nightly for a year would otherwise push
# its own current state off the screen.
TIMELINE_ROWS = 12

# Sparkline geometry, in the SVG's own user units. The element is sized in CSS;
# these only fix the coordinate space the polyline is drawn in.
SPARK_W = 64
SPARK_H = 18
# Keeps the stroke from being clipped in half at the extremes, since a
# polyline is centred on its coordinates.
SPARK_PAD = 2


def sparkline_points(trend: list[int]) -> str:
    """`trend` as SVG polyline coordinates, or "" when there is nothing to draw.

    Inline SVG computed here rather than in the template, and deliberately not
    a charting library: Chart.js was removed in S7 P5 for reasons that have not
    changed, and every chart in Argus since is inline SVG that renders with JS
    off. Doing the arithmetic in Python also means it is testable, which a
    Jinja expression would not be.

    Returns "" for a single-scan host. One point is not a trend, and drawing a
    flat line through it would claim a history that does not exist — the same
    honesty rule that stops the first timeline entry reporting every port as
    newly open.

    A flat series is drawn along the BOTTOM, whatever its value. The scale is
    the series' own range, so a host that sat at two findings for three scans
    has a range of zero and *every* height is equally true of it — and of those,
    the baseline is the only one that does not read as "at its worst". Height
    on this chart means "changed", not "how many"; the count is in the column
    beside it, where it can be read exactly rather than estimated.
    """
    if len(trend) < 2:
        return ""

    top = max(trend)
    bottom = min(trend)
    spread = top - bottom
    span = SPARK_H - (SPARK_PAD * 2)
    step = (SPARK_W - (SPARK_PAD * 2)) / (len(trend) - 1)

    points = []
    for index, value in enumerate(trend):
        x = SPARK_PAD + (index * step)
        # A flat series (spread 0) has no scale to place anything on, which
        # covers both "always zero" and "always two" — both sit on the
        # baseline, which is the honest picture of "nothing changed".
        ratio = ((value - bottom) / spread) if spread else 0
        y = SPARK_H - SPARK_PAD - (ratio * span)
        points.append(f"{x:.1f},{y:.1f}")
    return " ".join(points)


def _decorate(host: dict) -> dict:
    """Add the presentation fields the template must not compute itself.

    The risk score (`risk.host_risk`) lives in `risk.py` and is applied here, once, so the
    hosts page cannot drift from the dashboard's colours the way the pre-`risk`
    duplicates did.
    """
    # The list rows carry `open_ports` + `risk_findings` (ratings only); the
    # detail page carries full `ports` + `findings`, so its breakdown can name
    # each CVE. Either way the score comes from the one function.
    if "ports" in host:
        open_ports = [p["port"] for p in host["ports"]]
    else:
        open_ports = host.get("open_ports") or []
    findings = host.get("findings")
    if findings is None:
        findings = host.get("risk_findings") or []
    risk = host_risk(open_ports, findings)
    host["risk_label"] = risk["label"]
    host["risk_class"] = risk["css"]
    host["risk_score"] = risk["score"]
    host["risk_kev"] = risk["kev_count"]
    host["risk_breakdown"] = risk["breakdown"]

    # A host is "clean" only when the latest scan found nothing. Filters read
    # this rather than re-deriving the same condition in three places.
    host["is_clean"] = not host.get("finding_count")
    host["spark"] = sparkline_points(host.get("trend") or [])
    return host


@router.get("/hosts", response_class=HTMLResponse)
async def hosts_index(request: Request, q: str = "", filter: str = ""):
    """The hosts index — every machine in the current project, one row each.

    Server-rendered and complete, like `/projects` and unlike `/scans`. The
    reason is the same: this page says "here is every host you have", and an
    operator has tens of hosts where they have hundreds of scans, so there is
    nothing to paginate and nothing gained by making the list depend on a
    second request succeeding. Sorting and filtering run over the rows already
    in the page, so with JS off it still lists every host.
    """
    project = scope_project_id(request)
    hosts = [_decorate(h) for h in get_hosts(project=project)]

    counts = {
        "all": len(hosts),
        "findings": sum(1 for h in hosts if not h["is_clean"]),
        "clean": sum(1 for h in hosts if h["is_clean"]),
    }

    return request.app.state.templates.TemplateResponse(
        request,
        "hosts.html",
        {
            "active": "hosts",
            "hosts": hosts,
            "counts": counts,
            "query": q,
            "active_filter": filter if filter in ("findings", "clean") else "all",
            # Named so the empty state can say *which* project is empty rather
            # than "no hosts yet", which on a filtered page is a claim about
            # the database that is not true.
            "scoped_project": get_project(project) if project else None,
        },
    )


@router.get("/hosts/{host}", response_class=HTMLResponse)
async def host_detail(host: str, request: Request):
    """One host: current ports, findings, and the timeline of what changed.

    404s for a host with no scans in the current project — which covers a host
    that does not exist, one belonging to another operator, and one that is
    simply outside the current scope. `get_host_detail` treats all three the
    same on purpose (see its docstring); distinguishing them here would undo
    that.
    """
    project = scope_project_id(request)
    detail = get_host_detail(host, project=project)
    if detail is None:
        return request.app.state.templates.TemplateResponse(
            request, "errors/404.html", status_code=404
        )

    detail = _decorate(detail)
    # Service risk per open port, applied here for the same reason the risk
    # bucket is: one classifier, used by every page that colours a service.
    for port in detail["ports"]:
        port["risk_class"] = service_risk(port.get("service") or "")

    detail["timeline"] = detail["history"][:TIMELINE_ROWS]
    detail["timeline_truncated"] = len(detail["history"]) - len(detail["timeline"])

    return request.app.state.templates.TemplateResponse(
        request,
        "host_detail.html",
        {
            "active": "hosts",
            "h": detail,
            "scoped_project": get_project(project) if project else None,
        },
    )
