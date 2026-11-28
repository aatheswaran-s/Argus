"""Project **pages** — the `/projects` index and the switcher's cookie (S8 P2).

Phase 1 built the data layer and gave it no surface; this module is that
surface. Route map:

    GET  /projects                 the projects index
    POST /projects/create          create, redirect back
    POST /projects/{id}/edit       edit in place, redirect back
    POST /projects/{id}/delete     delete (scans survive), redirect back
    POST /projects/select          set the current project, redirect to `next`

Everything writes through a POST and answers with a 303 redirect rather than
rendering, so a reload cannot repeat the write — the same post/redirect/get the
scan-delete route already uses.

The current project
-------------------
It lives in the `argus_project` cookie and is read server-side by
`app._ui_state`, exactly like `argus_theme` and `argus_sidebar_collapsed`. That
is not a stylistic echo: a switcher corrected by JS after load would paint one
project's name and then swap it, and on this page the name *is* the scope every
number below it was counted under. Rendering it from the first byte means there
is no frame in which the header disagrees with the table.

`""` (or an absent cookie) means "All projects", which is what an unscoped
install sees and what a deleted project falls back to.
"""
from __future__ import annotations

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from backend.database.db import (
    PROJECT_STATUSES,
    create_project,
    delete_project,
    get_project,
    get_projects_with_counts,
    get_unassigned_summary,
    update_project,
)

router = APIRouter()

# One year, matching argus_theme. The current project is a working preference,
# not a credential — it names an engagement the operator is already able to
# read, so it does not need to expire with the session.
_COOKIE = "argus_project"
_COOKIE_MAX_AGE = 31536000

# Deliberately small: an operator recalls "the bank one", not the fifth-most
# recent thing they opened. Past four, browsing beats recall and the menu's job
# becomes handing over to the full page.
_RECENT_LIMIT = 4


def current_project_id(request: Request) -> int | None:
    """The project id in the `argus_project` cookie, or None for "All projects".

    Never raises on a malformed value. The cookie is client-side text and can
    be stale, hand-edited or left over from another install, and every one of
    those cases means the same thing here — show everything, which is the
    honest reading of "I cannot tell you which project this is".
    """
    raw = (request.cookies.get(_COOKIE) or "").strip()
    if not raw:
        return None
    try:
        value = int(raw)
    except ValueError:
        return None
    return value if value > 0 else None


def scope_project_id(request: Request) -> int | None:
    """The current project id to *filter reads by*, or None for "All projects".

    `current_project_id` reads the cookie; this checks the id still names a
    project this operator owns, and that difference is the whole point. A cookie
    surviving a deleted project would otherwise scope every page to an id no row
    carries, and the operator would see an empty dashboard, an empty scans
    table and an empty exposure list — data loss, as far as anyone looking at
    the screen can tell. Falling back to unfiltered matches what the switcher
    already displays for the same cookie (see `resolve_current_project`), so the
    header and the numbers under it agree.

    Costs one indexed lookup per page. That is the right trade against a page
    that lies.
    """
    pid = current_project_id(request)
    if pid is None:
        return None
    return pid if get_project(pid) is not None else None


def resolve_current_project(request: Request, projects: list[dict]) -> dict | None:
    """The cookie's project, or None when it names nothing this operator owns.

    *projects* is the operator's own owner-scoped list, so a cookie naming
    another account's project resolves to None here and the page falls back to
    "All projects" — a deleted project and someone else's project are treated
    identically, and neither can 500 the page or confirm that project #N exists
    for somebody.
    """
    pid = current_project_id(request)
    if pid is None:
        return None
    return next((p for p in projects if p["id"] == pid), None)


def picker_context(request: Request) -> dict:
    """The switcher's state, for any page that renders base.html.

    Returns the recents the menu lists and the resolved current project. Reads
    `get_projects_with_counts()` rather than `get_projects()` because the picker
    orders by real activity, and the count query is the only one that knows
    when a project was last touched.
    """
    projects = get_projects_with_counts()
    current = resolve_current_project(request, projects)

    # Most recently *active*, not most recently created: a project started in
    # January and scanned this morning belongs at the top of a recents menu, and
    # `created_at` ordering would bury it under an empty one made yesterday.
    # `last_activity` is NULL for a project with no scans, so those sort last
    # among themselves by id rather than crashing the comparison.
    recents = sorted(
        projects,
        key=lambda p: (p.get("last_activity") or "", p["id"]),
        reverse=True,
    )[:_RECENT_LIMIT]

    return {
        "picker_projects": recents,
        "current_project": current,
        "has_projects": bool(projects),
    }


@router.get("/projects", response_class=HTMLResponse)
async def projects_index(request: Request, created: int = 0, updated: int = 0,
                         deleted: int = 0, view: str = ""):
    """The projects index — every engagement this operator owns, with counts.

    Sorting and filtering are client-side over rows already in the page, so the
    controls work on the rendered table rather than round-tripping. The table
    itself is server-rendered and complete, so the page is readable and sortable
    by the browser's own find with JS off.

    `view` pins table or card mode. It rides the query string rather than a
    cookie because it is a per-visit preference, not a persistent one — the
    switcher is the thing worth remembering across sessions, not which shape
    the operator last looked at this one page in.
    """
    projects = get_projects_with_counts()
    current = resolve_current_project(request, projects)

    counts = {"all": len(projects)}
    for status in PROJECT_STATUSES:
        counts[status] = sum(1 for p in projects if p["status"] == status)

    return request.app.state.templates.TemplateResponse(
        request,
        "projects.html",
        {
            "active": "projects",
            "projects": projects,
            "status_counts": counts,
            "statuses": PROJECT_STATUSES,
            # Scans that predate projects, or were unassigned when their project
            # was deleted. Rendered as a row so 541 rows of history are visibly
            # still there — the alternative is a page that silently omits most
            # of the database and looks like data loss.
            "unassigned": get_unassigned_summary(),
            "current_project": current,
            "view_mode": "cards" if view == "cards" else "table",
            "created": bool(created),
            "updated": bool(updated),
            "deleted": bool(deleted),
        },
    )


@router.post("/projects/create")
async def create(request: Request, name: str = Form(""), client: str = Form(""),
                 status: str = Form("active"), colour: str = Form(""),
                 notes: str = Form("")):
    """Create a project and switch to it.

    Switching is the point: an operator who has just named an engagement is
    about to work in it, and making them create it and then pick it out of a
    menu is a step that exists only because the code did not take it for them.

    An empty name is refused by `create_project` (a project nobody can pick out
    of a switcher is not a project), and the redirect carries no `created=1`, so
    the page reports nothing rather than announcing a success that did not
    happen.
    """
    project = create_project(
        name=name, client=client, status=status, colour=colour, notes=notes
    )
    if project is None:
        return RedirectResponse(url="/projects", status_code=303)

    response = RedirectResponse(url="/projects?created=1", status_code=303)
    _write_cookie(response, project["id"])
    return response


@router.post("/projects/{project_id}/edit")
async def edit(project_id: int, request: Request, name: str = Form(""),
               client: str = Form(""), status: str = Form("active"),
               colour: str = Form(""), notes: str = Form("")):
    """Edit one project in place.

    `update_project` is owner-scoped, so another account's id changes nothing
    and returns None. The redirect is the same either way — a form that says
    "updated" for one id and "no such project" for another is an oracle for
    which project ids exist.
    """
    update_project(
        project_id, name=name, client=client, status=status,
        colour=colour, notes=notes,
    )
    return RedirectResponse(url="/projects?updated=1", status_code=303)


@router.post("/projects/{project_id}/delete")
async def delete(project_id: int, request: Request):
    """Delete a project. Its scans survive as Unassigned (see `delete_project`).

    If the deleted project was the current one, the cookie is cleared here as
    well. Leaving it set would work — `resolve_current_project` falls back to
    "All projects" for an id it cannot find — but it would leave a cookie
    naming a row that no longer exists, and a later project reusing that id
    would silently become current.
    """
    delete_project(project_id)

    response = RedirectResponse(url="/projects?deleted=1", status_code=303)
    if current_project_id(request) == project_id:
        _clear_cookie(response)
    return response


@router.post("/projects/select")
async def select(request: Request, project_id: str = Form(""),
                 next: str = Form("/projects")):
    """Set the current project from the switcher.

    An empty `project_id` selects "All projects" by clearing the cookie, which
    is how the menu's last entry works.

    `next` is where the operator was when they switched, so switching does not
    also navigate them somewhere. It is validated as a same-site path below
    rather than trusted: it arrives in a form field, and a form field that
    reaches `Location:` unchecked is an open redirect.
    """
    response = RedirectResponse(url=_safe_next(next), status_code=303)

    pid = (project_id or "").strip()
    if not pid:
        _clear_cookie(response)
        return response

    try:
        value = int(pid)
    except ValueError:
        _clear_cookie(response)
        return response

    if value > 0:
        _write_cookie(response, value)
    else:
        _clear_cookie(response)
    return response


def _safe_next(target: str, default: str = "/projects") -> str:
    """Coerce *target* to a same-site path, falling back to *default*.

    Only a path is allowed: it must start with a single `/` and must not start
    with `//` or `/\\`, both of which a browser reads as protocol-relative and
    would send the operator to another host entirely.

    *default* is a parameter rather than a constant because S8 P5 reuses this
    for `/findings`, where a rejected `next` should land the operator back on
    the page they posted from — not on the projects index.
    """
    value = (target or "").strip()
    if not value.startswith("/"):
        return default
    if value.startswith("//") or value.startswith("/\\"):
        return default
    return value


def _write_cookie(response, project_id: int) -> None:
    """Persist the current project. `samesite=lax` and no `secure` flag match
    the theme and sidebar cookies — Argus is served over plain HTTP on
    localhost, and `secure` would stop the cookie being stored at all."""
    response.set_cookie(
        _COOKIE, str(project_id),
        max_age=_COOKIE_MAX_AGE, path="/", samesite="lax",
    )


def _clear_cookie(response) -> None:
    response.delete_cookie(_COOKIE, path="/")
