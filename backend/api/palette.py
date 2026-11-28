"""`Ctrl+K` command palette data (S8 P6).

One endpoint, fetched once per page load the first time the palette opens
(never eagerly — see app.js), returning everything it searches over: the six
static pages, every project, and every host in the current project. This
mirrors the rest of the app rather than inventing a new pattern — `/hosts` and
`/projects` are themselves server-rendered and complete "here is everything,
filter client-side" pages, and the palette is the same shape as a JSON
response instead of a table.

Hosts are scoped to the CURRENT project, not every host the operator owns:
the palette is a way to jump around inside what you are looking at, and a
result list mixing hosts from other engagements would let you jump to a host
whose page then filters it back out under the project you were just in.
"""
from __future__ import annotations

from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from backend.api.projects import scope_project_id
from backend.database.db import get_hosts, get_projects_with_counts

router = APIRouter(prefix="/api/palette")

# Fixed — these are the six nav destinations from base.html, not data. Kept
# here rather than derived from the sidebar markup because there is nothing to
# derive it FROM: the sidebar is HTML, and parsing it back out at request time
# to reconstruct a list this short would be more fragile than just listing it.
_PAGES = [
    {"label": "Dashboard", "url": "/", "hint": "Overview"},
    {"label": "New Scan", "url": "/scan", "hint": "Engagement"},
    {"label": "Scans", "url": "/scans", "hint": "Engagement"},
    {"label": "Hosts", "url": "/hosts", "hint": "Engagement"},
    {"label": "Findings", "url": "/findings", "hint": "Engagement"},
    {"label": "Projects", "url": "/projects", "hint": "Tools"},
    {"label": "Network Discovery", "url": "/network-discovery", "hint": "Tools"},
    {"label": "Help", "url": "/help", "hint": ""},
]


@router.get("")
async def palette_data(request: Request):
    """Everything the palette searches: pages, projects, and the current
    project's hosts. Owner-scoped throughout via the functions this calls —
    nothing here reads another operator's data."""
    project = scope_project_id(request)

    projects = [
        {"label": p["name"], "url": "", "id": p["id"], "colour": p.get("colour") or ""}
        for p in get_projects_with_counts()
    ]

    # Matches hosts.html's own link (`| urlencode`) — a target like an IPv6
    # address contains characters `/hosts/{raw}` would otherwise mis-split.
    hosts = [
        {"label": h["host"], "url": "/hosts/" + quote(h["host"], safe="")}
        for h in get_hosts(project=project)
    ]

    return JSONResponse({"pages": _PAGES, "projects": projects, "hosts": hosts})
