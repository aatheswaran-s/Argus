"""GET / — dashboard overview."""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

from backend.api.findings import _decorate
from backend.api.projects import scope_project_id
from backend.core.risk import service_risk
from backend.database.db import (
    get_activity_deltas,
    get_activity_series,
    get_all_findings,
    get_dashboard_stats,
    get_service_distribution,
)

router = APIRouter()

# How many findings the "Recent findings" table shows. Small on purpose: the
# panel answers "what is worst right now", and a list long enough to scroll
# stops answering that — /findings is one click away and shows everything.
FINDING_ROWS = 5

# Days plotted by the activity chart, and the comparison window for the strip's
# deltas. Thirty days is the chart's axis; seven is "this week vs last week",
# which is the period an operator actually reasons about mid-engagement.
ACTIVITY_DAYS = 30
DELTA_WINDOW = 7


@router.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    # S8 P3: every figure below is counted under the current project. None means
    # "All projects" and runs the pre-phase queries unchanged, which is what an
    # install with no projects sees.
    #
    # Read once and passed to every query rather than resolved inside each: they
    # are rendered as one consistent picture, and a page whose lead figure
    # counted one project while its exposure bars counted another would be worse
    # than either number alone.
    project = scope_project_id(request)

    stats = get_dashboard_stats(project=project)

    # S8 P7: the page leads with findings, not scans.
    #
    # The old dashboard's main panel ranked *scans* by finding count, which
    # answers "which run was worst" — a question about Argus' history rather
    # than about the network. An operator mid-engagement is triaging problems,
    # so the panel now lists the problems themselves, worst first, already
    # grouped one row per identity by `get_all_findings`.
    all_findings = [_decorate(f) for f in get_all_findings(project=project)]
    open_findings = [f for f in all_findings if f["is_open"]]
    findings = open_findings[:FINDING_ROWS]

    # The alert bar names the single worst thing present. A headline that says
    # "23 findings" is a number; one that says which host exposes telnet is an
    # instruction — and `get_all_findings` already returns worst-first, so the
    # lead is its first open row. None when the project is clean, and the
    # template drops the bar entirely rather than rendering a green "all good"
    # banner, which would be a claim about coverage Argus cannot make.
    lead = open_findings[0] if open_findings else None

    # Exposure list — the ranked services, each carrying its own risk class so
    # the template never has to classify anything itself.
    exposure = get_service_distribution(limit=6, project=project)
    top_count = max((row["count"] for row in exposure), default=0)
    for row in exposure:
        row["risk_class"] = service_risk(row["service"])
        # Bar width as a percentage of the most common service. Guarded against
        # a zero top_count, which happens only when the list is empty (and the
        # loop then does not run) but would be a divide-by-zero if it ever did.
        row["pct"] = round(row["count"] / top_count * 100) if top_count else 0

    activity = get_activity_series(days=ACTIVITY_DAYS, project=project)
    deltas = get_activity_deltas(window=DELTA_WINDOW, project=project)

    # The chart is drawn as inline SVG (S7 P5 deleted Chart.js and the page must
    # keep rendering with JS off), so the geometry is computed here rather than
    # by a script the page does not load. Percentages, not pixels: the template
    # scales them into its own viewBox, and a CSS change cannot silently
    # invalidate numbers baked in Python.
    peak_scans = max((d["scans"] for d in activity), default=0)
    peak_finds = max((d["findings"] for d in activity), default=0)
    for day in activity:
        # Each series is scaled against its OWN peak. They count different
        # things — runs versus problems — so a shared axis would render "1 scan,
        # 40 findings" as a flat line beside a full-height bar and invite
        # reading one as a fraction of the other.
        day["scan_pct"] = round(day["scans"] / peak_scans * 100) if peak_scans else 0
        day["find_pct"] = round(day["findings"] / peak_finds * 100) if peak_finds else 0

    return request.app.state.templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            "active": "dashboard",
            "stats": stats,
            "findings": findings,
            "lead": lead,
            "open_count": len(open_findings),
            "exposure": exposure,
            "activity": activity,
            "deltas": deltas,
            "activity_days": ACTIVITY_DAYS,
            "peak_scans": peak_scans,
            "peak_finds": peak_finds,
        },
    )
