"""Login, sign-up and logout — the dashboard's gate.

S7 Phase 1.75. Four screens, matching the mockup approved by the user:

* **first run** (`/setup`) — no accounts exist yet; create the first one, which
  also claims any pre-accounts scan history.
* **login** (`/login`) — every launch after that.
* **sign-up** (`/signup`) — open registration, by the user's explicit decision.
* **claimed** (`/welcome`) — shown once, so the history handover is visible
  rather than silent.

Open registration, stated plainly
--------------------------------
Anyone who can reach this dashboard can create an account and run scans from
this machine, against this network. Their data is isolated from every other
account — the exposure is access to the tool, not to anyone's data. This was
offered as a choice against closed registration and a config flag, and open was
chosen; the note is here so the property is discoverable in the code that
implements it, not only in a changelog.
"""
from __future__ import annotations

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from backend.database.db import _conn, init_db
from backend.security import accounts, dbkey, dbsplit, userindex, websession
from backend.security.crypto import InvalidPassphrase
from backend.security.migrate import claim_existing_data_for_first_user
from backend.security.prompt import MIN_PASSPHRASE_LEN

router = APIRouter()

# One message for both "no such user" and "wrong password". Naming which was
# wrong would let anyone discover valid usernames by trying them.
_BAD_CREDENTIALS = "Incorrect username or password."


def _render(request: Request, template: str, **context) -> HTMLResponse:
    return request.app.state.templates.TemplateResponse(
        request, f"auth/{template}", context
    )


def _account_count() -> int:
    init_db()
    with _conn() as con:
        return accounts.count_users(con)


def _set_session_cookie(response, session_id: str) -> None:
    """Attach the session cookie.

    `httponly` keeps it away from JavaScript, so an XSS bug cannot read it.
    `samesite=lax` blocks cross-site form posts from riding an existing session.
    `secure` is deliberately NOT set: Argus is normally served over plain HTTP
    on localhost, and a Secure cookie would simply never be sent, locking the
    operator out of their own dashboard.

    `max_age` matches the idle timeout, but is not the enforcement — the server
    checks `last_seen` on every request. A cookie that outlived its session is
    already useless, because the key it points at is gone from memory.
    """
    response.set_cookie(
        websession.COOKIE_NAME,
        session_id,
        httponly=True,
        samesite="lax",
        max_age=websession.IDLE_TIMEOUT_SECONDS,
        path="/",
    )


# ---------------------------------------------------------------------------
# First run
# ---------------------------------------------------------------------------

@router.get("/setup", response_class=HTMLResponse)
async def setup_form(request: Request):
    """Create the first account. Redirects away once one exists, so it cannot
    be replayed to mint an extra 'first' account that claims history again."""
    if _account_count() > 0:
        return RedirectResponse("/login", status_code=303)
    return _render(request, "setup.html", min_len=MIN_PASSPHRASE_LEN)


@router.post("/setup", response_class=HTMLResponse)
async def setup_submit(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
    confirm: str = Form(""),
):
    if _account_count() > 0:
        return RedirectResponse("/login", status_code=303)

    error = _validate_new_account(password, confirm)
    if error:
        return _render(request, "setup.html", error=error, username=username,
                       min_len=MIN_PASSPHRASE_LEN)

    try:
        with _conn() as con:
            accounts.create_user(con, username, password)
            key = accounts.authenticate(con, username, password)
    except accounts.AccountError as exc:
        return _render(request, "setup.html", error=str(exc), username=username,
                       min_len=MIN_PASSPHRASE_LEN)

    # The first account claims whatever predates accounts, and that is also when
    # those rows get encrypted under a real per-user key. This runs against the
    # shared database, before the per-user file exists — the claim is what makes
    # those rows *this* operator's, and only then is there anything to move.
    claimed = claim_existing_data_for_first_user(username.strip().lower(), key)

    file_key, db_path = dbkey.ensure_user_database(username, password)
    if claimed and file_key is not None:
        # Claiming stamped ownership in the *shared* database; the session is
        # about to read the per-user file instead. Without this the operator
        # would log in to an empty history immediately after being told their
        # scans had been claimed.
        record = userindex.get_user(username.strip().lower())
        dbsplit.adopt_shared_rows(username.strip().lower(), record, file_key)

    response = RedirectResponse("/welcome" if claimed else "/", status_code=303)
    _set_session_cookie(
        response,
        websession.create(username.strip().lower(), key, file_key, db_path),
    )
    if claimed:
        # Carried in a short-lived cookie rather than server state: it is a
        # one-shot message, and this keeps /welcome stateless.
        response.set_cookie(
            "argus_claimed",
            ",".join(f"{t}:{n}" for t, n in sorted(claimed.items())),
            max_age=300, samesite="lax", path="/",
        )
    return response


@router.get("/welcome", response_class=HTMLResponse)
async def welcome(request: Request):
    """Shown once after the first account claims the existing history."""
    raw = request.cookies.get("argus_claimed", "")
    counts = []
    for part in raw.split(","):
        if ":" in part:
            table, _, n = part.partition(":")
            if n.isdigit():
                counts.append((table, int(n)))
    response = _render(request, "welcome.html", counts=counts)
    response.delete_cookie("argus_claimed", path="/")
    return response


# ---------------------------------------------------------------------------
# Login / logout
# ---------------------------------------------------------------------------

@router.get("/login", response_class=HTMLResponse)
async def login_form(request: Request):
    if _account_count() == 0:
        return RedirectResponse("/setup", status_code=303)
    return _render(request, "login.html",
                   timed_out=request.query_params.get("timeout") == "1")


@router.post("/login", response_class=HTMLResponse)
async def login_submit(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
):
    if _account_count() == 0:
        return RedirectResponse("/setup", status_code=303)

    try:
        with _conn() as con:
            key = accounts.authenticate(con, username, password)
        file_key, db_path = dbkey.ensure_user_database(username, password)
    except InvalidPassphrase:
        return _render(request, "login.html", error=_BAD_CREDENTIALS,
                       username=username)

    response = RedirectResponse("/", status_code=303)
    _set_session_cookie(
        response,
        websession.create(username.strip().lower(), key, file_key, db_path),
    )
    return response


@router.get("/logout")
@router.post("/logout")
async def logout(request: Request):
    """End the session and drop the key from memory."""
    websession.clear(request.cookies.get(websession.COOKIE_NAME))
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(websession.COOKIE_NAME, path="/")
    return response


# ---------------------------------------------------------------------------
# Sign-up (open registration — see the module docstring)
# ---------------------------------------------------------------------------

@router.get("/signup", response_class=HTMLResponse)
async def signup_form(request: Request):
    if _account_count() == 0:
        # Nothing to sign up *to* yet; the first account is the setup flow,
        # which additionally claims the existing history.
        return RedirectResponse("/setup", status_code=303)
    return _render(request, "signup.html", min_len=MIN_PASSPHRASE_LEN)


@router.post("/signup", response_class=HTMLResponse)
async def signup_submit(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
    confirm: str = Form(""),
):
    if _account_count() == 0:
        return RedirectResponse("/setup", status_code=303)

    error = _validate_new_account(password, confirm)
    if error:
        return _render(request, "signup.html", error=error, username=username,
                       min_len=MIN_PASSPHRASE_LEN)

    try:
        with _conn() as con:
            accounts.create_user(con, username, password)
            key = accounts.authenticate(con, username, password)
    except accounts.DuplicateUser:
        # Unlike the login screen, this page must say a name is taken — telling
        # you whether you can have a username is its entire purpose. The login
        # screen still refuses to reveal which accounts exist.
        return _render(request, "signup.html", username=username,
                       min_len=MIN_PASSPHRASE_LEN,
                       error="That username is taken. Choose another.")
    except accounts.AccountError as exc:
        return _render(request, "signup.html", error=str(exc), username=username,
                       min_len=MIN_PASSPHRASE_LEN)

    file_key, db_path = dbkey.ensure_user_database(username, password)

    response = RedirectResponse("/", status_code=303)
    _set_session_cookie(
        response,
        websession.create(username.strip().lower(), key, file_key, db_path),
    )
    return response


def _validate_new_account(password: str, confirm: str) -> str | None:
    """Shared checks for both account-creation screens.

    Confirmation is required because a mistyped password on a *new* account is
    unrecoverable in the worst way: it encrypts the data under something the
    operator does not know they typed.
    """
    if len(password) < MIN_PASSPHRASE_LEN:
        return f"Password must be at least {MIN_PASSPHRASE_LEN} characters."
    if password != confirm:
        return "Those passwords do not match."
    return None
