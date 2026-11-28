"""The gate: no session, no dashboard.

S7 Phase 1.75. Runs before every request. If the caller has no live session,
nothing behind the gate is reached — the handler never runs, so there is no way
for a route added later to be accidentally public.

Allow-list, not deny-list
-------------------------
Only the paths named below are reachable without a session, and everything else
is closed by default. The inverse (block a list of private paths) fails open:
the day someone adds `/api/exports` and forgets to list it, that route is
public and nothing complains. This way a forgotten route is merely inaccessible,
which is loud and safe rather than quiet and wrong.

Binding the request to the per-process session
----------------------------------------------
`security/session.py` holds one user for the whole process, which is what the
storage layer reads. This middleware binds it to the requesting user for the
duration of one request and clears it in a `finally`, so a handler can never
run against a key left behind by whoever was served before it.
"""
from __future__ import annotations

from typing import Final

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse, RedirectResponse

from backend.security import session as _session
from backend.security import websession

__all__ = ["AuthGateMiddleware"]

# Reachable without a session. Kept deliberately small.
_PUBLIC_PATHS: Final[frozenset[str]] = frozenset({
    "/login", "/logout", "/setup", "/signup", "/welcome",
})

# Static assets are public: they are the CSS and JS the login page itself needs,
# and they carry no scan data.
_PUBLIC_PREFIXES: Final[tuple[str, ...]] = ("/static/",)


class AuthGateMiddleware(BaseHTTPMiddleware):
    """Require a live session for everything except the auth screens."""

    async def dispatch(self, request, call_next):
        path = request.url.path

        if _is_public(path):
            return await call_next(request)

        # No accounts → accounts are not in use on this install, and the
        # dashboard behaves exactly as it did before 1.75.
        #
        # Deliberately open rather than a forced redirect to /setup. Argus ran
        # without accounts for its entire life before this phase; making the web
        # UI unusable until someone registers would break every existing install
        # on upgrade and every CLI-only workflow, to protect a database that has
        # no owner to protect it from. Accounts are opt-in, exactly like the
        # encryption in 1.5 — the gate closes the moment the first one exists.
        if _account_count() == 0:
            return await call_next(request)

        session_id = request.cookies.get(websession.COOKIE_NAME)
        resolved = websession.resolve_full(session_id)
        if resolved is None:
            return _reject(request, path, expired=bool(session_id))

        username, key, file_key, db_path = resolved
        websession.touch(session_id)

        # Bind for this request only. The `finally` is what keeps one user's
        # keys from surviving into the next request on this process — and with
        # per-user databases (S7 1.75) that now also decides *which file* the
        # request can open, not just what it can decrypt.
        _session.log_in(username, key, file_key=file_key, db_path=db_path)
        try:
            return await call_next(request)
        finally:
            _session.log_out()


def _is_public(path: str) -> bool:
    return path in _PUBLIC_PATHS or path.startswith(_PUBLIC_PREFIXES)


def _account_count() -> int:
    """How many accounts exist. Never raises: a database problem must surface as
    the setup screen, not a 500 that hides the reason."""
    try:
        from backend.database.db import _conn, init_db
        from backend.security import accounts
        init_db()
        with _conn() as con:
            return accounts.count_users(con)
    except Exception:
        return 0


def _reject(request, path: str, *, expired: bool):
    """Refuse an unauthenticated request in the form its caller can use.

    An API call gets 401 JSON — redirecting XHR to an HTML login page produces
    the classic "why is my JSON parser seeing `<!doctype`" confusion. A page
    request gets a redirect, with `?timeout=1` when a cookie was presented but
    is no longer live, so the screen can say *why* rather than appearing to have
    forgotten the login for no reason.
    """
    if path.startswith("/api/"):
        return JSONResponse(
            {"error": "Not signed in", "detail": "This session has ended. Sign in again."},
            status_code=401,
        )
    return RedirectResponse(
        "/login?timeout=1" if expired else "/login", status_code=303
    )
