"""Scan **pages** — every server-rendered HTML view under /scan and /scans.

The scan surface used to be spread across three routers whose names gave no hint
which owned which URL:

    scan.py      GET  /scan                     (the scan form page)
    scans.py     GET  /scans, /scans/{id}, …    (history index + detail)
    scan_api.py  POST /api/scan, SSE stream     (the scan engine)

`scan.py` was a 16-line orphan holding a single page route while its sibling page
routes lived here, so #19a folded it in: this module now owns **all** scan pages,
and the split is the clean one — *pages here, the JSON/SSE engine in scan_api.py*.
No URL changed; the move is pinned by tests/test_scan_routes.py.

Route map (this module):

    GET  /scan                     scan form page          (was scan.py)
    GET  /scans                    history + reports index
    GET  /scans/{id}               single-scan detail page
    GET  /scans/{id}/export/{fmt}  one scan as CSV/JSON/Markdown  (S7 P5 #6)
    POST /scans/{id}/delete        delete, redirect back
    GET  /api/scans/data           JSON rows for the index table (Tabulator)
    GET  /history, /history/{id}   back-compat redirects -> /scans*
    POST /history/{id}/delete      back-compat delete redirect
    GET  /api/history/data         back-compat JSON alias

`/history` and `/reports` were two front-ends over one query
(`get_all_scans_with_vuln_count`) — a sortable table and a paginated list of the
same rows. They are now the single `/scans` page; the old paths redirect so
existing links and bookmarks keep working. The per-scan *report document* still
lives at `/reports/{id}` (see reports.py) because that is a genuinely different
view, not a duplicate listing.
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from backend.api.projects import scope_project_id
from backend.core import privileges, scan_export
from backend.database.db import (
    delete_scan,
    get_all_scans_with_vuln_count,
    get_project,
    get_projects,
    get_scan,
)

router = APIRouter()


@router.get("/scan", response_class=HTMLResponse)
async def scan_form(request: Request):
    """The scan form page (moved from scan.py in #19a). The scan it starts is
    driven by POST /api/scan + the SSE stream, both in scan_api.py.

    The raw-socket scan modes (SYN, decoy, MAC spoof) are enabled or explained
    here, server-side, rather than by the page asking an endpoint after it
    loads (S7 P2 #11, user's decision 2026-08-05). Three reasons, in order of
    weight: the card state is correct in the first painted frame instead of
    flashing "unavailable" and correcting itself; it costs no extra request;
    and there is no endpoint publishing this host's privilege level to anyone
    who asks. `raw_socket_refusal()` is deliberately uncached (see
    privileges.py), so a reload after relaunching elevated tells the truth.

    This is presentation only. `POST /api/scan` re-checks the same gate on
    submit — a disabled card is a courtesy, not a control.

    The project field (S8 P3) is likewise rendered server-side and pre-selected
    to the current project, for the same reason the switcher is: the operator
    must be able to see which engagement they are about to scan into before
    they submit, not after a script corrects the field.

    `scope_project_id` rather than the raw cookie: one naming a deleted or
    another operator's project leaves "Unassigned" selected here, which is what
    the switcher already shows for it.
    """
    refusal = privileges.raw_socket_refusal()
    return request.app.state.templates.TemplateResponse(
        request,
        "scan.html",
        {
            "active": "scan",
            "projects": get_projects(),
            # Already validated by `scope_project_id`, so a stale cookie simply
            # leaves "Unassigned" selected.
            "selected_project_id": scope_project_id(request),
            "raw_ok": not refusal,
            # Empty when available. The message already names *which* half is
            # missing ("run as administrator" vs "install Npcap"), which is the
            # whole reason the cards can stop showing one vague badge for two
            # unrelated causes.
            "raw_refusal": refusal,
            "is_admin": privileges.is_admin(),
            "has_raw_layer": privileges.has_raw_socket_layer(),
        },
    )


@router.get("/scans", response_class=HTMLResponse)
async def scans(request: Request, new: int = 0, deleted: int = 0, q: str = ""):
    """Scans page — Tabulator.js loads rows from /api/scans/data.

    `q` pre-fills the search box so "filter by target" links (e.g. from the
    dashboard's recent-scans list) land with that filter already applied. The
    old page accepted this parameter but never read it, so those links silently
    did nothing.

    The rows themselves come from `/api/scans/data`, which applies the same
    project scope this page reports — see `scans_data`.
    """
    project = scope_project_id(request)
    return request.app.state.templates.TemplateResponse(
        request,
        "scans.html",
        {
            "active": "scans",
            "new_id": new,
            "deleted": bool(deleted),
            "query": q,
            # Named so the empty state can say *which* project is empty rather
            # than "no scans yet", which on a filtered table is a lie about the
            # database. None renders as "All projects" (S8 P3).
            "scoped_project": get_project(project) if project else None,
        },
    )


def _display_row(scan: dict) -> dict:
    """Add `scanned_at`: the best available local wall-clock time for a scan.

    `created_at` is only reliable for rows written after it started being stored
    explicitly; older rows hold a UTC value truncated to whole seconds, which
    renders hours out of step with the rest of the UI. `start_time` has always
    been local isoformat, so it is preferred whenever present.
    """
    return {**scan, "scanned_at": scan.get("start_time") or scan.get("created_at")}


@router.get("/api/scans/data")
async def scans_data(request: Request):
    """JSON endpoint consumed by Tabulator for client-side sort/filter/export.

    Scoped to the current project (S8 P3). The filter is applied **here**, in
    the query, rather than by handing the browser every scan and hiding some of
    them: Tabulator's export writes the rows it was given, so a client-side
    filter would put another project's scans into an exported CSV that claims to
    be this one's.
    """
    project = scope_project_id(request)
    return JSONResponse(
        [_display_row(s) for s in get_all_scans_with_vuln_count(project=project)]
    )


@router.get("/scans/{scan_id}", response_class=HTMLResponse)
async def scan_detail(scan_id: int, request: Request):
    scan = get_scan(scan_id)
    if scan is None:
        return request.app.state.templates.TemplateResponse(
            request, "errors/404.html", status_code=404
        )
    return request.app.state.templates.TemplateResponse(
        request,
        "scan_detail.html",
        {"active": "scans", "scan": scan},
    )


@router.get("/scans/{scan_id}/export/{fmt}")
async def export_scan(scan_id: int, fmt: str, request: Request):
    """Download one saved scan (S7 P5 #6).

    Reads the scan from the database rather than serialising a table widget's
    current rows, which is what the two old export buttons did — see
    `core/scan_export.py` for what that cost. The file is therefore the scan,
    independent of pagination, sort and filter state, and identical whether it
    was requested from the history row or the detail page.

    `get_scan` is owner-scoped (S7 1.75), so another account's scan id returns
    404 here exactly as it does on the detail page — a missing row and a row
    belonging to someone else are deliberately indistinguishable, since telling
    them apart would confirm that scan #N exists for somebody.
    """
    fmt = (fmt or "").strip().lower()
    if fmt not in scan_export.EXPORT_FORMATS:
        return JSONResponse(
            {"error": f"format must be one of: {', '.join(scan_export.EXPORT_FORMATS)}"},
            status_code=400,
        )

    scan = get_scan(scan_id)
    if scan is None:
        return JSONResponse({"error": "scan not found"}, status_code=404)

    content, media_type, filename = scan_export.build_export(scan, fmt)
    return Response(
        content=content,
        media_type=media_type,
        headers={
            # `filename` is sanitised in export_filename — the target is
            # operator-supplied text and lands in this header value.
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )


@router.post("/scans/{scan_id}/delete")
async def delete(scan_id: int, request: Request):
    delete_scan(scan_id)
    return RedirectResponse(url="/scans?deleted=1", status_code=303)


# ── Back-compat redirects ─────────────────────────────────────────────
# Permanent moves would be cached by the browser forever, which is painful if
# these ever need to change again, so all of these are 307/303 temporary.

@router.get("/history")
async def history_redirect(request: Request):
    return RedirectResponse(url="/scans" + (f"?{request.url.query}" if request.url.query else ""))


@router.get("/history/{scan_id}")
async def history_detail_redirect(scan_id: int):
    return RedirectResponse(url=f"/scans/{scan_id}")


@router.post("/history/{scan_id}/delete")
async def history_delete_redirect(scan_id: int):
    delete_scan(scan_id)
    return RedirectResponse(url="/scans?deleted=1", status_code=303)


@router.get("/api/history/data")
async def history_data_redirect(request: Request):
    """Kept so any cached page still fetching the old URL keeps working.

    Project-scoped identically to `/api/scans/data` — an alias that returned a
    different set of rows would not be an alias.
    """
    project = scope_project_id(request)
    return JSONResponse(
        [_display_row(s) for s in get_all_scans_with_vuln_count(project=project)]
    )
