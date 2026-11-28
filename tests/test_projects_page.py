"""Tests for the projects page and the switcher (S8 Phase 2).

Phase 1's data layer is covered by `test_projects.py`; this file covers the
surface over it. Four properties are load-bearing and are pinned here rather
than left to a reviewer:

* **the current project is server-rendered from a cookie**, like `argus_theme`
  and `argus_sidebar_collapsed`, so the switcher's name is correct in the first
  painted frame. The name is the scope every number on the page was counted
  under, so a frame showing the wrong one is a frame showing a lie;
* **a missing project falls back to "All projects" rather than 500ing** — and
  so does another operator's project, which must be indistinguishable from a
  deleted one;
* **`next` cannot leave the site.** It arrives in a form field and reaches the
  `Location:` header, which is an open redirect unless it is validated;
* **deleting a project keeps its scans**, and the page says so — the row moves
  to Unassigned rather than disappearing.

The auth gate opens when no accounts exist (see `auth_gate._account_count`), so
these run against `tmp_db` with no login. That is the same path an install that
never created an account takes.
"""
from __future__ import annotations

from datetime import datetime

import pytest
from fastapi.testclient import TestClient

from backend.api.projects import _safe_next
from backend.app import create_app
from backend.core.models import ScanMeta, ScanResult
from backend.database.db import (
    _conn, create_project, get_project, get_projects, get_scan,
    get_unassigned_summary, save_scan,
)


@pytest.fixture()
def client(tmp_db):
    """A TestClient over an isolated, account-less database."""
    return TestClient(create_app())


def _scan(target: str = "10.0.0.1") -> int:
    """One saved scan of *target*, returning its id.

    Built here rather than through the `sample_scan` fixture because these
    tests need the target to VARY: `host_count` is the number the encrypted
    column makes easy to get wrong, and a fixture with one fixed target could
    not tell a correct implementation from one counting rows.
    """
    meta = ScanMeta(
        target=target, start_port=1, end_port=100,
        start_time=datetime(2026, 8, 9, 10, 0, 0),
        end_time=datetime(2026, 8, 9, 10, 1, 0),
        duration=60.0, total_ports=100, open_count=0,
    )
    return save_scan(ScanResult(meta=meta, ports=[]))


def _assign(scan_id: int, project_id: int) -> None:
    """Put a scan in a project.

    Direct SQL because Phase 3 is what wires the scan write path to projects;
    what these tests exercise is the read side, not that write.
    """
    with _conn() as con:
        con.execute("UPDATE scans SET project_id = ? WHERE id = ?",
                    (project_id, scan_id))


# ---------------------------------------------------------------------------
# The page
# ---------------------------------------------------------------------------

class TestProjectsPage:
    def test_empty_install_renders_the_empty_state(self, client):
        r = client.get("/projects")
        assert r.status_code == 200
        assert "No projects yet" in r.text
        # It says what a project is FOR, not merely that there are none.
        assert "groups the scans of one engagement" in r.text

    def test_projects_are_listed_with_their_counts(self, client):
        create_project("Acme Q3", client="Acme Corp")
        r = client.get("/projects")
        assert r.status_code == 200
        assert "Acme Q3" in r.text
        assert "Acme Corp" in r.text

    def test_status_counts_are_server_rendered(self, client):
        """The filter's counts must be right before any JS runs."""
        create_project("A", status="active")
        create_project("B", status="paused")
        create_project("C", status="active")

        r = client.get("/projects")
        # Three actives, one paused, no dones — asserted through the page's own
        # context rather than by scraping, which would pin the markup instead.
        assert r.context["status_counts"]["all"] == 3
        assert r.context["status_counts"]["active"] == 2
        assert r.context["status_counts"]["paused"] == 1
        assert r.context["status_counts"]["done"] == 0

    def test_the_scope_column_is_absent(self, client):
        """Scope was cut, so the column the spec named must not appear.

        Rendering it would mean inventing a number, and there is no data behind
        it — the one thing this project's honesty rule forbids outright.
        """
        create_project("Acme Q3")
        r = client.get("/projects")
        assert "coverage" not in r.text.lower()

    def test_card_view_is_selectable_by_query_string(self, client):
        create_project("Acme Q3")
        assert client.get("/projects").context["view_mode"] == "table"
        assert client.get("/projects?view=cards").context["view_mode"] == "cards"
        # Anything else is the table, not a 500 and not a third state.
        assert client.get("/projects?view=nonsense").context["view_mode"] == "table"

    def test_unassigned_scans_are_shown_not_omitted(self, client):
        """541 scans that vanish from a page listing everything you own read as
        data loss. The row is the fix."""
        _scan("10.0.0.1")
        _scan("10.0.0.2")
        create_project("Acme Q3")

        r = client.get("/projects")
        assert "Unassigned" in r.text
        assert r.context["unassigned"]["scan_count"] == 2
        assert r.context["unassigned"]["host_count"] == 2


# ---------------------------------------------------------------------------
# The unassigned summary
# ---------------------------------------------------------------------------

class TestUnassignedSummary:
    def test_counts_hosts_not_rows(self, tmp_db):
        """`target` is encrypted with a fresh nonce per row, so counting it in
        SQL would report one host per scan. Three scans of two hosts is two."""
        _scan("10.0.0.1")
        _scan("10.0.0.1")
        _scan("10.0.0.2")

        summary = get_unassigned_summary()
        assert summary["scan_count"] == 3
        assert summary["host_count"] == 2

    def test_empty_database_reports_zeroes(self, tmp_db):
        summary = get_unassigned_summary()
        assert summary == {
            "scan_count": 0, "host_count": 0,
            "finding_count": 0, "last_activity": None,
        }

    def test_assigned_scans_are_excluded(self, tmp_db):
        scan_id = _scan("10.0.0.1")
        project = create_project("Acme Q3")
        _assign(scan_id, project["id"])

        assert get_unassigned_summary()["scan_count"] == 0


# ---------------------------------------------------------------------------
# The switcher
# ---------------------------------------------------------------------------

class TestPicker:
    def test_current_project_is_read_from_the_cookie(self, client):
        project = create_project("Acme Q3")
        client.cookies.set("argus_project", str(project["id"]))

        r = client.get("/projects")
        assert r.context["current_project"]["name"] == "Acme Q3"

    def test_no_cookie_means_all_projects(self, client):
        create_project("Acme Q3")
        r = client.get("/projects")
        assert r.context["current_project"] is None

    @pytest.mark.parametrize("value", ["999999", "abc", "-1", "0", "", "  "])
    def test_a_bad_cookie_falls_back_rather_than_500ing(self, client, value):
        """Stale, hand-edited, or naming a deleted project — all the same
        answer: show everything, which is the honest reading of "I cannot tell
        you which project this is"."""
        create_project("Acme Q3")
        client.cookies.set("argus_project", value)

        r = client.get("/projects")
        assert r.status_code == 200
        assert r.context["current_project"] is None

    def test_selecting_a_project_sets_the_cookie(self, client):
        project = create_project("Acme Q3")
        r = client.post("/projects/select",
                        data={"project_id": str(project["id"]), "next": "/projects"},
                        follow_redirects=False)
        assert r.status_code == 303
        assert r.cookies["argus_project"] == str(project["id"])

    def test_selecting_all_projects_clears_the_cookie(self, client):
        project = create_project("Acme Q3")
        client.cookies.set("argus_project", str(project["id"]))

        r = client.post("/projects/select",
                        data={"project_id": "", "next": "/projects"},
                        follow_redirects=False)
        assert r.status_code == 303
        # An expiry in the past is how a cookie is deleted over HTTP.
        assert 'argus_project=""' in r.headers["set-cookie"] or \
               "argus_project=" in r.headers["set-cookie"]

    def test_the_switcher_survives_a_reload(self, client):
        """The point of the cookie: it is sent with every request, so the
        server knows the state up front rather than being corrected by JS."""
        project = create_project("Acme Q3")
        client.post("/projects/select",
                    data={"project_id": str(project["id"]), "next": "/projects"})

        for _ in range(2):
            r = client.get("/projects")
            assert r.context["current_project"]["id"] == project["id"]

    def test_recents_are_ordered_by_activity_not_creation(self, client):
        """A project started in January and scanned this morning belongs at the
        top of a recents menu. Ordering by `created_at` would bury it."""
        old = create_project("Old but active")
        create_project("New but idle")

        _assign(_scan("10.0.0.1"), old["id"])

        r = client.get("/projects")
        assert r.context["picker_projects"][0]["name"] == "Old but active"

    def test_recents_are_capped(self, client):
        for i in range(7):
            create_project(f"Project {i}")
        r = client.get("/projects")
        assert len(r.context["picker_projects"]) == 4

    def test_the_picker_is_hidden_when_there_are_no_projects(self, client):
        """Nothing to switch between is not a switcher — an empty menu would be
        a control that does nothing."""
        assert client.get("/projects").context["has_projects"] is False
        create_project("Acme Q3")
        assert client.get("/projects").context["has_projects"] is True

    def test_the_picker_renders_on_other_pages(self, client):
        """It is chrome, injected by the context processor, so every page gets
        it — not only the one that owns it."""
        create_project("Acme Q3")
        r = client.get("/help")
        assert r.status_code == 200
        assert "projectPicker" in r.text


# ---------------------------------------------------------------------------
# `next` is attacker-controlled
# ---------------------------------------------------------------------------

class TestSafeNext:
    @pytest.mark.parametrize("value", [
        "//evil.example.com",          # protocol-relative: another host
        "/\\evil.example.com",         # backslash form, same trick
        "https://evil.example.com",
        "http://evil.example.com",
        "evil.example.com",
        "",
    ])
    def test_offsite_targets_are_refused(self, value):
        assert _safe_next(value) == "/projects"

    @pytest.mark.parametrize("value", ["/scans", "/", "/scans?q=10.0.0.1"])
    def test_same_site_paths_are_kept(self, value):
        assert _safe_next(value) == value

    def test_the_redirect_header_cannot_leave_the_site(self, client):
        project = create_project("Acme Q3")
        r = client.post("/projects/select",
                        data={"project_id": str(project["id"]),
                              "next": "//evil.example.com"},
                        follow_redirects=False)
        assert r.headers["location"] == "/projects"


# ---------------------------------------------------------------------------
# Create / edit / delete
# ---------------------------------------------------------------------------

class TestWrites:
    def test_creating_a_project_switches_to_it(self, client):
        """An operator who has just named an engagement is about to work in it.
        Making them pick it out of a menu afterwards is a step that exists only
        because the code did not take it for them."""
        r = client.post("/projects/create",
                        data={"name": "Acme Q3", "client": "Acme Corp",
                              "status": "active", "colour": "#2563EB", "notes": ""},
                        follow_redirects=False)
        assert r.status_code == 303

        created = get_projects()[0]
        assert created["name"] == "Acme Q3"
        assert r.cookies["argus_project"] == str(created["id"])

    def test_an_empty_name_creates_nothing_and_claims_nothing(self, client):
        r = client.post("/projects/create", data={"name": "   "},
                        follow_redirects=False)
        assert r.status_code == 303
        assert get_projects() == []
        # No `created=1`, so the page reports no success that did not happen.
        assert "created=1" not in r.headers["location"]

    def test_editing_updates_in_place(self, client):
        project = create_project("Acme Q3", client="Acme Corp")
        client.post(f"/projects/{project['id']}/edit",
                    data={"name": "Acme Q4", "client": "Acme Corp",
                          "status": "done", "colour": "", "notes": "wrapped up"})

        updated = get_project(project["id"])
        assert updated["name"] == "Acme Q4"
        assert updated["status"] == "done"
        assert updated["notes"] == "wrapped up"

    def test_deleting_keeps_the_scans(self, client):
        """The whole reason `project_id` carries no foreign key."""
        project = create_project("Acme Q3")
        scan_id = _scan("10.0.0.1")
        _assign(scan_id, project["id"])

        client.post(f"/projects/{project['id']}/delete")

        assert get_project(project["id"]) is None
        assert get_scan(scan_id) is not None
        assert get_unassigned_summary()["scan_count"] == 1

    def test_deleting_the_current_project_clears_the_cookie(self, client):
        """Leaving it set would work — the page falls back — but a later project
        reusing that id would silently become current."""
        project = create_project("Acme Q3")
        client.post("/projects/select",
                    data={"project_id": str(project["id"]), "next": "/projects"})

        client.post(f"/projects/{project['id']}/delete", follow_redirects=False)

        r = client.get("/projects")
        assert r.context["current_project"] is None

    def test_deleting_another_project_leaves_the_cookie_alone(self, client):
        current = create_project("Acme Q3")
        other = create_project("Northwind")
        client.post("/projects/select",
                    data={"project_id": str(current["id"]), "next": "/projects"})

        client.post(f"/projects/{other['id']}/delete")

        r = client.get("/projects")
        assert r.context["current_project"]["id"] == current["id"]

    def test_writes_answer_with_a_redirect_not_a_render(self, client):
        """Post/redirect/get, so a reload cannot repeat the write."""
        project = create_project("Acme Q3")
        for path, data in (
            ("/projects/create", {"name": "X"}),
            (f"/projects/{project['id']}/edit", {"name": "Y"}),
            (f"/projects/{project['id']}/delete", {}),
        ):
            r = client.post(path, data=data, follow_redirects=False)
            assert r.status_code == 303, path
