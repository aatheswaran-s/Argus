"""S7 Phase 1.75 verification: the gate, end to end through the web layer.

`test_accounts.py` proves isolation at the storage layer. This file proves the
layer above it — that a browser cannot reach any of that data without logging
in, and that logging in as one operator does not hand you another's scans.

The load-bearing test is `test_two_accounts_cannot_see_each_others_scans_over_http`:
two real accounts, two real logins, two real cookies, asking the actual HTTP API
for scan history. Everything else can pass while the gate leaks, because every
other test in the suite runs on an install with **no accounts**, where the gate
is open by design.

Why the gate is tested by enumeration
-------------------------------------
`test_every_route_is_closed_by_default` walks the app's real route table rather
than a hand-written list of paths. The allow-list in `auth_gate.py` is a
security boundary, and the failure it exists to prevent is someone adding a
route and nobody noticing it was never gated. A fixed list of paths in a test
would have exactly the same blind spot as a deny-list in the middleware: it
only covers what its author remembered.
"""
from __future__ import annotations

from datetime import datetime

import pytest
from fastapi.testclient import TestClient

ALICE_PW = "alice-password"
BOB_PW = "bob-password"
ALICE_TARGET = "203.0.113.77"
BOB_TARGET = "198.51.100.88"


@pytest.fixture()
def argus_env(tmp_path, monkeypatch):
    """Isolated data dir, mirroring `test_accounts.py`'s fixture."""
    from backend.config import settings as settings_mod
    from backend.security import session, vault, websession

    db_dir = tmp_path / "database"
    db_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(settings_mod.Settings, "_RUNTIME_DIR", tmp_path, raising=False)
    monkeypatch.setattr(settings_mod.Settings, "DB_DIR", db_dir, raising=False)
    monkeypatch.setattr(settings_mod.Settings, "DB_PATH", db_dir / "backend.db", raising=False)
    monkeypatch.setattr(settings_mod.Settings, "SESSIONS_DIR", tmp_path / "sessions", raising=False)
    monkeypatch.setattr(settings_mod.Settings, "EXPORTS_DIR", tmp_path / "exports", raising=False)
    monkeypatch.setattr(settings_mod.Settings, "RECORDS_DIR", tmp_path / "records", raising=False)
    monkeypatch.setattr(settings_mod.Settings, "LOGS_DIR", tmp_path / "logs", raising=False)
    monkeypatch.setattr(settings_mod.Settings, "migrate_legacy_data", staticmethod(lambda: {}))

    websession.clear_all()
    session.log_out()
    vault.lock()
    yield tmp_path
    websession.clear_all()
    session.log_out()
    vault.lock()


@pytest.fixture()
def client(argus_env):
    """A test client that does NOT auto-follow redirects.

    Following them would turn every "you were bounced to /login" into a 200 for
    the login page, which is indistinguishable from having been let through.
    """
    from backend.app import create_app

    with TestClient(create_app(), follow_redirects=False) as c:
        yield c


def _signup(client, username: str, password: str):
    """Create an account through the real screens and keep its cookie."""
    path = "/setup" if _account_count() == 0 else "/signup"
    response = client.post(
        path,
        data={"username": username, "password": password, "confirm": password},
    )
    assert response.status_code == 303, response.text
    assert client.cookies.get("argus_session"), "no session cookie was set"
    return response


def _account_count() -> int:
    from backend.database.db import _conn, init_db
    from backend.security import accounts

    init_db()
    with _conn() as con:
        return accounts.count_users(con)


def _save_scan_for(username: str, password: str, target: str) -> int:
    """Write one scan owned by *username*, bypassing HTTP."""
    from backend.core.models import PortResult, ScanMeta, ScanResult
    from backend.database import db
    from backend.database.db import _conn
    from backend.security import accounts, dbkey, session

    with _conn() as con:
        key = accounts.authenticate(con, username, password)
    # S7 1.75: bind the per-user encrypted database too, exactly as the login
    # route does. Without the file key this writes to the shared database while
    # the HTTP session reads the operator's own file, and the scan vanishes.
    file_key, db_path = dbkey.ensure_user_database(username, password)
    session.log_in(username, key, file_key=file_key, db_path=db_path)
    try:
        meta = ScanMeta(
            target=target, start_port=1, end_port=100,
            start_time=datetime(2026, 8, 5, 12, 0, 0),
            end_time=datetime(2026, 8, 5, 12, 0, 5),
            duration=5.0, total_ports=100, open_count=1,
        )
        result = ScanResult(meta=meta, ports=[PortResult(port=80, service="http")])
        return db.save_scan(result)
    finally:
        session.log_out()


# ---------------------------------------------------------------------------
# The gate
# ---------------------------------------------------------------------------

def test_dashboard_is_open_when_no_accounts_exist(client):
    """Pre-1.75 installs must keep working on upgrade — accounts are opt-in."""
    assert client.get("/").status_code == 200


def test_dashboard_is_closed_once_an_account_exists(client):
    _signup(client, "alice", ALICE_PW)
    client.cookies.clear()

    response = client.get("/")
    assert response.status_code == 303
    assert response.headers["location"] == "/login"


def test_api_gets_401_json_not_a_redirect(client):
    """An XHR redirected to an HTML login page is the '<!doctype in my JSON parser'
    failure. API callers must get a status they can branch on."""
    _signup(client, "alice", ALICE_PW)
    client.cookies.clear()

    response = client.get("/api/history/data")
    assert response.status_code == 401
    assert response.json()["error"] == "Not signed in"


def test_expired_cookie_says_why(client):
    """A login screen that appears for no reason reads as a bug to the operator."""
    from backend.security import websession

    _signup(client, "alice", ALICE_PW)
    websession.clear_all()          # session gone, cookie still presented

    response = client.get("/")
    assert response.status_code == 303
    assert response.headers["location"] == "/login?timeout=1"


def test_every_route_is_closed_by_default(client):
    """Walk the real route table: every GET route either needs a session or is
    on the allow-list. Catches a route added later and never gated."""
    from backend.api.auth_gate import _is_public
    from backend.app import create_app

    _signup(client, "alice", ALICE_PW)
    client.cookies.clear()

    unprotected = []
    for route in create_app().routes:
        path = getattr(route, "path", "")
        methods = getattr(route, "methods", set()) or set()
        # Skip parameterised paths (no safe value to substitute) and non-GETs.
        if "{" in path or "GET" not in methods or _is_public(path):
            continue
        response = client.get(path)
        if response.status_code not in (303, 401):
            unprotected.append((path, response.status_code))

    assert not unprotected, f"reachable without a session: {unprotected}"


def test_static_assets_stay_public(client):
    """The login page's own CSS must load, or the gate locks out the gate."""
    _signup(client, "alice", ALICE_PW)
    client.cookies.clear()

    response = client.get("/static/css/app.css")
    assert response.status_code == 200


def test_logout_ends_the_session(client):
    _signup(client, "alice", ALICE_PW)
    assert client.get("/").status_code == 200

    client.post("/logout")
    assert client.get("/").status_code == 303


def test_a_stale_session_id_is_not_accepted(client):
    """The id logout dropped must not work again if the cookie is replayed."""
    _signup(client, "alice", ALICE_PW)
    stolen = client.cookies.get("argus_session")
    client.post("/logout")

    client.cookies.set("argus_session", stolen)
    assert client.get("/").status_code == 303


# ---------------------------------------------------------------------------
# Isolation over HTTP — the load-bearing test
# ---------------------------------------------------------------------------

def test_two_accounts_cannot_see_each_others_scans_over_http(client):
    """The end-to-end claim of Phase 1.75: two operators, one dashboard, and
    neither can read the other's recon through the API they actually use."""
    _signup(client, "alice", ALICE_PW)
    client.cookies.clear()
    _signup(client, "bob", BOB_PW)
    client.cookies.clear()

    _save_scan_for("alice", ALICE_PW, ALICE_TARGET)
    _save_scan_for("bob", BOB_PW, BOB_TARGET)

    # Alice sees only her own.
    client.post("/login", data={"username": "alice", "password": ALICE_PW})
    body = client.get("/api/history/data").text
    assert ALICE_TARGET in body
    assert BOB_TARGET not in body, "alice can read bob's scan target"

    # And Bob only his.
    client.post("/logout")
    client.cookies.clear()
    client.post("/login", data={"username": "bob", "password": BOB_PW})
    body = client.get("/api/history/data").text
    assert BOB_TARGET in body
    assert ALICE_TARGET not in body, "bob can read alice's scan target"


def test_a_scan_id_from_another_account_is_not_reachable_over_http(client):
    """Guessing an id must not be a way around ownership at the HTTP layer."""
    _signup(client, "alice", ALICE_PW)
    client.cookies.clear()
    _signup(client, "bob", BOB_PW)
    client.cookies.clear()

    alice_scan = _save_scan_for("alice", ALICE_PW, ALICE_TARGET)

    client.post("/login", data={"username": "bob", "password": BOB_PW})
    response = client.get(f"/scans/{alice_scan}")
    assert response.status_code in (404, 303), response.status_code
    assert ALICE_TARGET not in response.text


def test_the_key_never_reaches_the_browser(client):
    """The cookie is an opaque id. If the key itself ever shipped to the client,
    a stolen cookie file would be enough to decrypt the data offline."""
    from backend.database.db import _conn
    from backend.security import accounts

    _signup(client, "alice", ALICE_PW)
    with _conn() as con:
        key = accounts.authenticate(con, "alice", ALICE_PW)

    cookie = client.cookies.get("argus_session")
    assert key.hex() not in cookie
    assert key not in cookie.encode()

    body = client.get("/").text
    assert key.hex() not in body
    assert key not in body.encode()


# ---------------------------------------------------------------------------
# Sign-up and login behaviour
# ---------------------------------------------------------------------------

def test_login_does_not_reveal_which_usernames_exist(client):
    """Same message either way, or the login screen becomes a user enumerator."""
    _signup(client, "alice", ALICE_PW)
    client.cookies.clear()

    wrong_password = client.post(
        "/login", data={"username": "alice", "password": "not-her-password"}
    ).text
    no_such_user = client.post(
        "/login", data={"username": "nobody", "password": "not-her-password"}
    ).text
    assert "Incorrect username or password." in wrong_password
    assert "Incorrect username or password." in no_such_user


def test_setup_cannot_be_replayed_to_claim_history_twice(client):
    """/setup mints the account that claims the pre-accounts history. A second
    run of it would hand that history to someone else as well."""
    _signup(client, "alice", ALICE_PW)
    client.cookies.clear()

    response = client.get("/setup")
    assert response.status_code == 303
    assert response.headers["location"] == "/login"


def test_signup_refuses_a_duplicate_username(client):
    _signup(client, "alice", ALICE_PW)
    client.cookies.clear()

    response = client.post(
        "/signup",
        data={"username": "alice", "password": "another-password",
              "confirm": "another-password"},
    )
    assert response.status_code == 200
    assert "taken" in response.text.lower()


def test_signup_requires_the_confirmation_to_match(client):
    """A mistyped password on a new account is unrecoverable — it encrypts the
    data under something the operator does not know they typed."""
    _signup(client, "alice", ALICE_PW)
    client.cookies.clear()

    response = client.post(
        "/signup",
        data={"username": "bob", "password": BOB_PW, "confirm": "different"},
    )
    assert response.status_code == 200
    assert "do not match" in response.text.lower()


def test_first_account_claims_existing_history_through_the_web(client):
    """Upgrade path: scans that predate accounts survive and land with the first
    account, and the handover is shown rather than being silent."""
    from backend.core.models import PortResult, ScanMeta, ScanResult
    from backend.database import db

    # Written with no account and no session — the pre-1.75 state.
    meta = ScanMeta(
        target=ALICE_TARGET, start_port=1, end_port=100,
        start_time=datetime(2026, 8, 5, 12, 0, 0),
        end_time=datetime(2026, 8, 5, 12, 0, 5),
        duration=5.0, total_ports=100, open_count=1,
    )
    db.save_scan(ScanResult(meta=meta, ports=[PortResult(port=80, service="http")]))

    response = _signup(client, "alice", ALICE_PW)
    assert response.headers["location"] == "/welcome"

    assert ALICE_TARGET in client.get("/api/history/data").text


def test_history_claimed_by_the_first_account_is_invisible_to_the_second(client):
    from backend.core.models import PortResult, ScanMeta, ScanResult
    from backend.database import db

    meta = ScanMeta(
        target=ALICE_TARGET, start_port=1, end_port=100,
        start_time=datetime(2026, 8, 5, 12, 0, 0),
        end_time=datetime(2026, 8, 5, 12, 0, 5),
        duration=5.0, total_ports=100, open_count=1,
    )
    db.save_scan(ScanResult(meta=meta, ports=[PortResult(port=80, service="http")]))

    _signup(client, "alice", ALICE_PW)      # claims it
    client.cookies.clear()
    _signup(client, "bob", BOB_PW)

    assert ALICE_TARGET not in client.get("/api/history/data").text
