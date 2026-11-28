"""Tests for the console shell (S8 Phase 6): breadcrumbs and /api/palette.

The sidebar regrouping is markup-only (headings, no new data or route) and is
covered by `audit_console_shell.py`'s real-browser check instead — there is no
server-side behaviour to pin here beyond "the six pages are still linked",
which `test_web_auth.py` and friends already prove by exercising every route.

What IS worth pinning at this layer, because getting it wrong ships a page
that lies or a route that leaks data across projects:

* the breadcrumb's project prefix appears only when a project is selected,
  and never doubles up on /projects itself;
* `/api/palette` is owner- and project-scoped exactly like `/hosts` — it must
  not become a second, unscoped way to read another operator's projects or
  another engagement's hosts;
* a host containing characters that need escaping (e.g. `/`) still produces a
  URL `/hosts/{host}` will actually resolve, matching hosts.html's own
  `| urlencode` link.
"""
from __future__ import annotations

from datetime import datetime

import pytest
from fastapi.testclient import TestClient

from backend.app import create_app
from backend.core.models import PortResult, ScanMeta, ScanResult
from backend.database.db import create_project, save_scan


@pytest.fixture()
def client(tmp_db):
    """A TestClient over an isolated, account-less database."""
    return TestClient(create_app())


def _scan(target: str = "10.0.0.1", project_id=None) -> int:
    meta = ScanMeta(
        target=target, start_port=1, end_port=100,
        start_time=datetime(2026, 8, 9, 10, 0, 0),
        end_time=datetime(2026, 8, 9, 10, 1, 0),
        duration=60.0, total_ports=100, open_count=1,
    )
    ports = [PortResult(port=22, service="ssh", banner="OpenSSH", vulnerabilities=[])]
    return save_scan(ScanResult(meta=meta, ports=ports), project_id=project_id)


# ---------------------------------------------------------------------------
# Breadcrumbs
# ---------------------------------------------------------------------------

class TestBreadcrumbProjectPrefix:
    def test_no_prefix_when_no_project_is_selected(self, client):
        r = client.get("/hosts")
        assert 'class="crumb-project"' not in r.text

    def test_prefix_appears_once_a_project_is_selected(self, client):
        project = create_project("Acme Q3")
        client.cookies.set("argus_project", str(project["id"]))

        r = client.get("/hosts")
        assert 'class="crumb-project"' in r.text
        assert "Acme Q3" in r.text
        # The link back to the index is real, not decorative text.
        assert '<a href="/projects">Projects</a>' in r.text

    def test_no_doubled_crumb_on_the_projects_page_itself(self, client):
        project = create_project("Acme Q3")
        client.cookies.set("argus_project", str(project["id"]))

        r = client.get("/projects")
        assert 'class="crumb-project"' not in r.text
        # "Projects" still appears exactly once, as the page's own crumb.
        assert r.text.count('<span class="crumb-current">Projects</span>') == 1

    def test_a_stale_cookie_shows_no_prefix(self, client):
        """Same fallback as the switcher: a deleted project reads as "All
        projects", not as a name the trail then claims to be scoped to."""
        client.cookies.set("argus_project", "999999")
        r = client.get("/hosts")
        assert 'class="crumb-project"' not in r.text

    def test_host_detail_carries_the_prefix_too(self, client):
        project = create_project("Acme Q3")
        _scan("10.0.0.1", project_id=project["id"])
        client.cookies.set("argus_project", str(project["id"]))

        r = client.get("/hosts/10.0.0.1")
        assert r.status_code == 200
        assert 'class="crumb-project"' in r.text
        assert "Acme Q3" in r.text


# ---------------------------------------------------------------------------
# /api/palette
# ---------------------------------------------------------------------------

class TestPaletteData:
    def test_lists_the_six_static_pages(self, client):
        r = client.get("/api/palette")
        assert r.status_code == 200
        urls = {p["url"] for p in r.json()["pages"]}
        assert {"/", "/scan", "/scans", "/hosts", "/findings",
                "/projects", "/network-discovery", "/help"} <= urls

    def test_lists_projects(self, client):
        create_project("Acme Q3")
        create_project("Northwind")
        r = client.get("/api/palette")
        names = {p["label"] for p in r.json()["projects"]}
        assert names == {"Acme Q3", "Northwind"}

    def test_hosts_are_scoped_to_the_current_project(self, client):
        """The whole reason this isn't just /hosts as JSON: a result list
        mixing hosts from other engagements would let an operator jump to a
        host whose own page then filters it back out."""
        a = create_project("Acme Q3")
        b = create_project("Northwind")
        _scan("10.0.0.1", project_id=a["id"])
        _scan("10.0.0.2", project_id=b["id"])

        client.cookies.set("argus_project", str(a["id"]))
        r = client.get("/api/palette")
        hosts = {h["label"] for h in r.json()["hosts"]}
        assert hosts == {"10.0.0.1"}

    def test_no_project_selected_shows_every_owned_host(self, client):
        a = create_project("Acme Q3")
        b = create_project("Northwind")
        _scan("10.0.0.1", project_id=a["id"])
        _scan("10.0.0.2", project_id=b["id"])

        r = client.get("/api/palette")
        hosts = {h["label"] for h in r.json()["hosts"]}
        assert hosts == {"10.0.0.1", "10.0.0.2"}

    def test_a_stale_project_cookie_falls_back_to_all_hosts(self, client):
        _scan("10.0.0.1")
        client.cookies.set("argus_project", "999999")
        r = client.get("/api/palette")
        hosts = {h["label"] for h in r.json()["hosts"]}
        assert hosts == {"10.0.0.1"}

    def test_host_urls_are_encoded_like_the_hosts_page(self, client):
        """Matches hosts.html's `{{ h.host | urlencode }}` link — a target
        containing a character `/hosts/{raw}` would mis-split on."""
        _scan("fe80::1/64")
        r = client.get("/api/palette")
        entry = next(h for h in r.json()["hosts"] if h["label"] == "fe80::1/64")
        assert entry["url"] == "/hosts/fe80%3A%3A1%2F64"

    def test_empty_database_returns_empty_lists_not_an_error(self, client):
        r = client.get("/api/palette")
        assert r.status_code == 200
        body = r.json()
        assert body["projects"] == []
        assert body["hosts"] == []
        assert len(body["pages"]) > 0
