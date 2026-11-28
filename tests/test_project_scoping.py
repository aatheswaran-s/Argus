"""Tests for scoping the existing pages to a project (S8 Phase 3).

Phase 1 built the column and Phase 2 the switcher; this is where the two start
doing something, so what is pinned here is the wiring between them:

* **a scan lands in the project it was started in.** The id is captured at
  submit and carried on the `ScanTask`, not resolved when the background thread
  finally writes the row — by then the operator may have switched projects, and
  a scan filed under whichever engagement happened to be selected at the moment
  the last port came back is a scan filed at random;
* **the submitted id is validated against the operator's own projects.** It
  arrives in a POST body, so an unowned id must not be honoured;
* **"Unassigned" and "All projects" are different queries.** `None` filters
  nothing; `UNASSIGNED` is `IS NULL`. Conflating them either hides the 541 rows
  that predate projects or shows them everywhere;
* **CLI scans still save**, with NULL, because they have no project context at
  all and refusing them would break the older of Argus' two front ends.

Like `test_projects_page.py`, these run against `tmp_db` with no accounts — the
auth gate opens when none exist, which is the path an install that never created
one takes.
"""
from __future__ import annotations

from datetime import datetime

import pytest
from fastapi.testclient import TestClient

from backend.api.scan_api import _PROJECT_UNSET, _resolve_project
from backend.app import create_app
from backend.core.models import PortResult, ScanMeta, ScanResult, Vulnerability
from backend.database.db import (
    UNASSIGNED,
    _conn,
    create_project,
    get_all_scans_with_vuln_count,
    get_dashboard_stats,
    get_scan,
    get_service_distribution,
    save_scan,
)


@pytest.fixture()
def client(tmp_db):
    """A TestClient over an isolated, account-less database."""
    return TestClient(create_app())


def _scan(target: str = "10.0.0.1", project_id: int | None = None,
          service: str = "http", vulns: int = 0) -> int:
    """One saved scan, returning its id.

    Carries a real port and optional vulnerabilities because the dashboard
    figures under test are counted *through* those joins — a scan with no ports
    would leave `total_vulnerabilities` and the exposure list at zero whether
    the project filter worked or not, and the test would pass on a broken one.
    """
    meta = ScanMeta(
        target=target, start_port=1, end_port=100,
        start_time=datetime(2026, 8, 9, 10, 0, 0),
        end_time=datetime(2026, 8, 9, 10, 1, 0),
        duration=60.0, total_ports=100, open_count=1,
    )
    port = PortResult(
        port=80, service=service, banner="",
        vulnerabilities=[
            Vulnerability(name=f"V{i}", cve="", description="", confirmed=True)
            for i in range(vulns)
        ],
    )
    return save_scan(ScanResult(meta=meta, ports=[port]), project_id=project_id)


# ── The write path ──────────────────────────────────────────────────────

def test_save_scan_records_the_project(tmp_db):
    project = create_project(name="Acme Q3")
    scan_id = _scan(project_id=project["id"])

    with _conn() as con:
        row = con.execute(
            "SELECT project_id FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()
    assert row["project_id"] == project["id"]


def test_save_scan_without_a_project_is_unassigned(tmp_db):
    """The CLI's path: no project context, and the scan must still save.

    NULL rather than a refusal or a placeholder project — the same value the
    541 pre-Session-8 rows carry, so old and new unscoped scans read alike.
    """
    scan_id = _scan()

    with _conn() as con:
        row = con.execute(
            "SELECT project_id FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()
    assert row["project_id"] is None
    assert get_scan(scan_id) is not None


# ── Reading: the three scope states ─────────────────────────────────────

def test_scans_list_scopes_to_one_project(tmp_db):
    a = create_project(name="Acme")
    b = create_project(name="Beta")
    _scan(target="10.0.0.1", project_id=a["id"])
    _scan(target="10.0.0.2", project_id=b["id"])
    _scan(target="10.0.0.3")

    in_a = get_all_scans_with_vuln_count(project=a["id"])
    assert [s["target"] for s in in_a] == ["10.0.0.1"]


def test_all_projects_returns_everything(tmp_db):
    """`None` is not a filter — it is the absence of one.

    This is the unscoped install and the deliberate "All projects" selection,
    which must behave exactly as the page did before this phase.
    """
    a = create_project(name="Acme")
    _scan(target="10.0.0.1", project_id=a["id"])
    _scan(target="10.0.0.2")

    assert len(get_all_scans_with_vuln_count(project=None)) == 2


def test_unassigned_is_a_distinct_selection(tmp_db):
    """`UNASSIGNED` must compile to IS NULL, not `= 'unassigned'`.

    SQLite compares NULL to everything as unknown, so `project_id = ?` matches
    zero rows — the failure would silently report an empty database for the one
    selection that shows the most history.
    """
    a = create_project(name="Acme")
    _scan(target="10.0.0.1", project_id=a["id"])
    _scan(target="10.0.0.2")

    rows = get_all_scans_with_vuln_count(project=UNASSIGNED)
    assert [s["target"] for s in rows] == ["10.0.0.2"]


def test_dashboard_stats_scope_to_the_project(tmp_db):
    """Counts reached through joins are scoped too, not just the scan count."""
    a = create_project(name="Acme")
    b = create_project(name="Beta")
    _scan(target="10.0.0.1", project_id=a["id"], vulns=3)
    _scan(target="10.0.0.2", project_id=b["id"], vulns=5)

    stats = get_dashboard_stats(project=a["id"])
    assert stats["total_scans"] == 1
    assert stats["total_vulnerabilities"] == 3
    assert stats["confirmed_vulnerabilities"] == 3
    assert stats["total_open_ports"] == 1

    everything = get_dashboard_stats(project=None)
    assert everything["total_scans"] == 2
    assert everything["total_vulnerabilities"] == 8


def test_service_distribution_scopes_to_the_project(tmp_db):
    """The exposure bars are counted through `ports`, which has no project of
    its own — the scope has to ride the join to `scans`."""
    a = create_project(name="Acme")
    b = create_project(name="Beta")
    _scan(target="10.0.0.1", project_id=a["id"], service="http")
    _scan(target="10.0.0.2", project_id=b["id"], service="ssh")

    assert [r["service"] for r in get_service_distribution(project=a["id"])] == ["http"]
    assert sorted(r["service"] for r in get_service_distribution()) == ["http", "ssh"]


# ── Resolving the submitted field ───────────────────────────────────────

class _FakeRequest:
    """Just enough Request for `_resolve_project`: a cookie jar."""

    def __init__(self, cookie: str | None = None):
        self.cookies = {"argus_project": cookie} if cookie is not None else {}


def test_absent_field_falls_back_to_the_cookie(tmp_db):
    """An API client written before this phase cannot have an opinion about
    projects, so its scans land in the one the operator is working in."""
    project = create_project(name="Acme")
    request = _FakeRequest(str(project["id"]))

    assert _resolve_project(_PROJECT_UNSET, request) == project["id"]


def test_empty_field_means_unassigned_and_ignores_the_cookie(tmp_db):
    """The form's explicit "Unassigned" option must not be overridden by the
    very cookie the operator just declined to use."""
    project = create_project(name="Acme")
    request = _FakeRequest(str(project["id"]))

    assert _resolve_project("", request) is None


def test_unknown_project_id_falls_back_to_unassigned(tmp_db):
    """An id this operator does not own is not honoured — and does not 500.

    The scan still runs and is still saved; it is simply Unassigned, the same
    fallback a deleted project gets everywhere else.
    """
    assert _resolve_project("4242", _FakeRequest()) is None
    assert _resolve_project("not-a-number", _FakeRequest()) is None
    assert _resolve_project("-1", _FakeRequest()) is None


# ── Through the routes ──────────────────────────────────────────────────

def test_scans_data_endpoint_is_project_scoped(client):
    a = create_project(name="Acme")
    _scan(target="10.0.0.1", project_id=a["id"])
    _scan(target="10.0.0.2")

    client.cookies.set("argus_project", str(a["id"]))
    rows = client.get("/api/scans/data").json()
    assert [r["target"] for r in rows] == ["10.0.0.1"]

    # The filter must be applied in the query, not by the browser: Tabulator's
    # CSV export writes the rows it was handed.
    client.cookies.delete("argus_project")
    assert len(client.get("/api/scans/data").json()) == 2


def test_history_data_alias_matches_scans_data(client):
    """An alias returning a different row set would not be an alias."""
    a = create_project(name="Acme")
    _scan(target="10.0.0.1", project_id=a["id"])
    _scan(target="10.0.0.2")

    client.cookies.set("argus_project", str(a["id"]))
    assert client.get("/api/history/data").json() == client.get("/api/scans/data").json()


def test_scan_form_preselects_the_current_project(client):
    a = create_project(name="Acme")
    create_project(name="Beta")

    client.cookies.set("argus_project", str(a["id"]))
    body = client.get("/scan").text
    assert f'value="{a["id"]}" selected' in body


def test_scan_form_has_no_project_field_without_projects(client):
    """A one-option picker reading "Unassigned" is a question with no answer."""
    assert 'name="project_id"' not in client.get("/scan").text


def test_stale_cookie_does_not_break_the_pages(client):
    """A cookie naming a deleted project reads as "All projects" everywhere,
    rather than 500ing or filtering to nothing."""
    _scan(target="10.0.0.1")
    client.cookies.set("argus_project", "9999")

    assert client.get("/").status_code == 200
    assert client.get("/scans").status_code == 200
    assert client.get("/scan").status_code == 200
    # The scan is unassigned and the cookie resolves to nothing, so the
    # unfiltered list is the honest answer.
    assert len(client.get("/api/scans/data").json()) == 1
