"""S7 Phase 1 #19a — the scan URL surface is pinned so the router consolidation
that folds `scan.py` into `scans.py` cannot silently drop or move a route.

`scan.py` (one page route), `scan_api.py` (the /api scan engine) and `scans.py`
(history pages + the /history back-compat redirects) were three routers whose
names — scan / scans / scan_api — gave no hint which owned which URL. #19a merges
the page routes into one module without changing a single URL. This file is the
proof of "without changing a single URL": it asserts every path still resolves,
so a refactor that renames a handler or forgets a redirect fails here loudly
rather than in a user's bookmark.

It checks *routing*, not scan behaviour — the DB is empty and no scan is started,
so every path that needs data is exercised for "does this URL still exist and
respond sensibly", which is exactly the guarantee the refactor must keep.
"""
from fastapi.testclient import TestClient

import pytest

from backend.app import create_app


@pytest.fixture
def client():
    # follow_redirects=False so the /history -> /scans redirects are observable
    # as 3xx here rather than transparently followed to their 200 target.
    return TestClient(create_app(), follow_redirects=False)


class TestScanPages:
    def test_scan_form_page(self, client):
        assert client.get("/scan").status_code == 200

    def test_scans_index_page(self, client):
        assert client.get("/scans").status_code == 200

    def test_scans_index_accepts_query_prefill(self, client):
        # `q` pre-fills the search box; the route must accept it, not 422.
        assert client.get("/scans?q=192.168").status_code == 200

    def test_scan_detail_unknown_id_is_404(self, client):
        # Empty DB: any id is unknown, and the handler renders the 404 template.
        assert client.get("/scans/999999").status_code == 404


class TestScanApi:
    def test_scan_data_endpoint(self, client):
        r = client.get("/api/scans/data")
        assert r.status_code == 200
        assert isinstance(r.json(), list)

    def test_start_scan_requires_target(self, client):
        # Empty target -> 422, proving the POST route is wired and validates.
        r = client.post("/api/scan", data={"target": ""})
        assert r.status_code == 422

    def test_scan_stream_unknown_task_is_404(self, client):
        assert client.get("/api/scan/does-not-exist/stream").status_code == 404


class TestBackCompatRedirects:
    def test_history_redirects_to_scans(self, client):
        r = client.get("/history")
        assert r.status_code in (302, 303, 307)
        assert r.headers["location"].startswith("/scans")

    def test_history_preserves_query(self, client):
        r = client.get("/history?q=router")
        assert r.status_code in (302, 303, 307)
        assert "q=router" in r.headers["location"]

    def test_history_detail_redirects(self, client):
        r = client.get("/history/42")
        assert r.status_code in (302, 303, 307)
        assert r.headers["location"] == "/scans/42"

    def test_history_data_still_served(self, client):
        r = client.get("/api/history/data")
        assert r.status_code == 200
        assert isinstance(r.json(), list)
