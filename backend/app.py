"""FastAPI application factory for the Argus dashboard."""
from __future__ import annotations

import hashlib
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

_FRONTEND_DIR = Path(__file__).parent.parent / "frontend"

# Themes the argus_theme cookie may name. Anything else is treated as 'light',
# so a stale or hand-edited cookie can never inject an arbitrary attribute value
# into the server-rendered <html> tag.
#
# 'system' was removed in S7 P4 #7. Cookies naming it still exist in the wild,
# and they now fall through to 'light' here — but the browser corrects that
# before paint: base.html resolves a stale 'system' cookie against the OS
# preference and rewrites it, so an operator who was on System keeps the
# palette they were already seeing. The server cannot do that itself, since
# prefers-color-scheme is not something a request carries.
_VALID_THEMES = frozenset({"light", "dark"})


def _asset_version() -> str:
    """Short content hash of the app's CSS+JS, appended to their URLs as ?v=.

    Why: app.css / app.js were linked with no version string, so browsers served
    stale cached copies and code fixes appeared to "not work" until a manual hard
    refresh. Hashing the file contents means the URL changes the instant either
    file changes, forcing a fresh fetch automatically — no more cache confusion.
    """
    h = hashlib.sha1()
    for rel in ("static/css/app.css", "static/js/app.js"):
        try:
            h.update((_FRONTEND_DIR / rel).read_bytes())
        except OSError:
            pass
    return h.hexdigest()[:10]


def _fmt_dt(value: str | None) -> str:
    if not value:
        return "—"
    try:
        return datetime.fromisoformat(value).strftime("%b %d, %Y %H:%M")
    except Exception:
        return value


def _fmt_age(value: str | None) -> str:
    """How long ago, as the shortest true unit (S8 P7).

    "2d" rather than "Aug 08, 2026 10:00" for the one question an age column
    answers: how long has this been sitting. The absolute timestamp stays
    available as the cell's `title`, since "5d" cannot be cross-referenced
    against a scan log and the exact time occasionally matters.

    Rounds DOWN, and says "today" rather than "0d": a finding first seen four
    hours ago has not been open for a day, and reporting it as one would
    overstate every fresh finding by up to a full day.
    """
    if not value:
        return "—"
    try:
        seen = datetime.fromisoformat(value)
    except Exception:
        return value
    delta = datetime.now() - seen
    days = delta.days
    if days < 0:          # clock skew, or a scan timestamped in the future
        return "today"
    if days == 0:
        hours = delta.seconds // 3600
        return "today" if hours < 1 else f"{hours}h"
    if days < 30:
        return f"{days}d"
    if days < 365:
        return f"{days // 30}mo"
    return f"{days // 365}y"


def _fmt_dur(seconds: float | None) -> str:
    if seconds is None:
        return "—"
    if seconds < 60:
        return f"{seconds:.1f}s"
    m, s = divmod(int(seconds), 60)
    return f"{m}m {s}s"


@asynccontextmanager
async def _lifespan(app: FastAPI):
    """Run the passive sensor for exactly as long as the server runs (S2 A).

    The sensor's value is cumulative — devices announce themselves sporadically
    (on wake, on app open, on network change), so a listener that only runs
    during a scan hears almost nothing, while one that runs all day hears
    almost everything. Binding it to the server lifetime is what turns a
    30-second burst into a sensor.

    It lives here rather than at import time on purpose: importing
    ``backend.app`` (which the CLI regression test does) must not spawn
    background threads. Lifespan runs when the server actually serves.
    """
    from backend.core.passive import start_sensor, stop_sensor
    start_sensor()          # never raises; blocked listeners degrade to empty
    try:
        yield
    finally:
        # S2 G: Monitor Mode tasks never finish on their own, so shutdown has to
        # tell them to. Before the sensor stops, so a monitor's final tick still
        # has something to read. Their threads are daemons and would not block
        # exit — this is about ending cleanly with a real "stopped" state rather
        # than mid-emit.
        from backend.network_discovery_tasks import stop_all
        stop_all()
        stop_sensor()


def create_app() -> FastAPI:
    app = FastAPI(
        title="Argus", version="3.0.0",
        docs_url=None, redoc_url=None,
        lifespan=_lifespan,
    )

    app.mount(
        "/static",
        StaticFiles(directory=str(_FRONTEND_DIR / "static")),
        name="static",
    )

    def _ui_state(request: Request) -> dict:
        """Inject the persisted UI state into EVERY template from cookies.

        This is what makes the "flash on navigation" class of bug structurally
        impossible. The sidebar's collapsed state used to live only in
        localStorage, which the server cannot read — so the server always sent
        the expanded sidebar and JS had to correct it after the first paint,
        leaving a frame (or more, on heavy pages) where the wrong width was on
        screen. A cookie is sent with every request, so the server knows the
        state up front and bakes the final markup straight into base.html. No JS
        runs before the correct state is painted, so there is no frame it can be
        wrong in.

        The theme rides the same mechanism for the same reason — a theme applied
        by JS after load means every navigation starts with a white flash on a
        dark theme, which is worse than the sidebar version of the bug.

        Theme is 'light' or 'dark'; anything else (absent, stale, hand-edited,
        or the 'system' value this app used to write) falls back to 'light'.
        See _VALID_THEMES for how a stale 'system' cookie is migrated without
        the operator seeing their palette change.
        """
        theme = request.cookies.get("argus_theme", "light")
        if theme not in _VALID_THEMES:
            theme = "light"
        # S7 1.75: the signed-in operator, for the sidebar footer. Read from the
        # request-scoped session the auth gate bound, so it is whoever this
        # request authenticated as — never a leftover from a previous one.
        from backend.security import session as _sess

        # S7 P5 (#15): the topbar's privilege badge. It reads the SAME gate the
        # scan modes read (`privileges.raw_socket_refusal`), so the badge can
        # never claim a capability the scanner would then refuse — the two
        # cannot drift because there is only one answer.
        #
        # Deliberately uncached, like every other caller of that function: an
        # operator who relaunches Argus elevated must see the badge change on
        # the next page load, and a value computed once at import would say
        # "Limited" for the rest of the process's life.
        from backend.core import privileges as _priv
        refusal = _priv.raw_socket_refusal()

        # S8 P2: the project switcher, rendered from the argus_project cookie on
        # the same mechanism as the theme above and for the same reason. The
        # current project is the scope every number on the page was counted
        # under, so a switcher corrected by JS after load would paint one
        # project's name over another project's figures for a frame.
        #
        # Never raises: the switcher is chrome on every page, and a database
        # that cannot be read must not turn Help or the login-adjacent screens
        # into a 500. An unreadable list degrades to "All projects", which is
        # what an install with no projects shows anyway.
        from backend.api import projects as _projects
        try:
            picker = _projects.picker_context(request)
        except Exception:
            picker = {"picker_projects": [], "current_project": None,
                      "has_projects": False}

        return {
            "sidebar_collapsed": request.cookies.get("argus_sidebar_collapsed") == "1",
            "theme": theme,
            "current_user": _sess.current_user(),
            "is_privileged": not refusal,
            "privilege_refusal": refusal,
            **picker,
        }

    tmpl = Jinja2Templates(
        directory=str(_FRONTEND_DIR / "templates"),
        context_processors=[_ui_state],
    )
    tmpl.env.filters["dt"] = _fmt_dt
    tmpl.env.filters["age"] = _fmt_age
    tmpl.env.filters["dur"] = _fmt_dur
    # Cache-busting version for app.css/app.js (see _asset_version). Exposed to
    # every template as a global so base.html can append ?v=… to those links.
    tmpl.env.globals["asset_version"] = _asset_version()
    app.state.templates = tmpl

    # S7 1.75: the gate. Added before the routers so it wraps every one of
    # them — a route registered later cannot accidentally sit outside it.
    from backend.api.auth_gate import AuthGateMiddleware
    app.add_middleware(AuthGateMiddleware)

    from backend.api import (
        auth, dashboard, findings, hosts, scans, reports,
        scan_api, network_discovery, help_page, projects, tasks, palette,
    )

    app.include_router(auth.router)        # /login /logout /setup /signup /welcome

    app.include_router(scan_api.router)          # POST /api/scan + SSE stream (the engine)
    app.include_router(network_discovery.router)  # /api/network-discovery* + /network-discovery
    app.include_router(tasks.router)       # /api/tasks/* (background job status)
    app.include_router(dashboard.router)
    # All scan *pages*: the /scan form, the /scans index + detail, and the
    # /history back-compat redirects. #19a folded the old scan.py into here.
    app.include_router(scans.router)
    # S8 P4: /hosts reads the same scans by machine rather than by run. Ordered
    # after scans.router only for readability — the paths do not overlap.
    app.include_router(hosts.router)
    # S8 P5: /findings reads the same scans by problem rather than by machine.
    # Resolve state hangs off the finding's identity, not the scan row — see
    # the module docstring for why that distinction is the whole phase.
    app.include_router(findings.router)
    app.include_router(projects.router)    # /projects index + the switcher's cookie
    app.include_router(reports.router)     # /reports/{id} report document
    app.include_router(help_page.router)
    app.include_router(palette.router)     # /api/palette — Ctrl+K search data

    @app.exception_handler(404)
    async def _404(request: Request, exc):
        return tmpl.TemplateResponse(request, "errors/404.html", status_code=404)

    @app.exception_handler(500)
    async def _500(request: Request, exc):
        return tmpl.TemplateResponse(request, "errors/500.html", status_code=500)

    return app


app = create_app()
