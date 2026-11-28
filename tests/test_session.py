"""S7 Phase 1 #20 — the `.argus` discovery session: round-trip + honest refusals.

Two properties earn tests, and they are the two the format promises:

1. **Round-trips the view.** Nodes, stats, meta and embedded findings that go
   into `save_session` come back out of `load_session` unchanged — that is what
   makes the file a capture rather than a lossy summary.

2. **Refuses what it cannot honestly read.** Bad JSON, the wrong kind, and — the
   load-bearing one — a *newer* format version are each rejected with a message,
   not silently misread. A future file quietly half-parsed by an old build is
   the failure mode a version field exists to prevent.

Findings are embedded from the DB at save time via the identity key, so the API
save/load routes are exercised against a live app to prove that join happens
server-side and survives the file.
"""
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app import create_app
from backend.core.discovery import session as S


# ---------------------------------------------------------------------------
# Core: save/load round-trip and validation. No DB, no network.
# ---------------------------------------------------------------------------

class TestRoundTrip:
    def test_save_load_preserves_nodes(self, tmp_path):
        nodes = [
            {"ip": "192.168.1.1", "mac": "aa:bb:cc:dd:ee:ff", "open_ports": [80, 443],
             "device_name": "router", "findings": []},
            {"ip": "192.168.1.50", "mac": "", "open_ports": [], "findings": []},
        ]
        stats = {"total": 2}
        meta = {"subnet": "192.168.1.0/24", "host_count": 2}

        out = S.save_session(nodes, tmp_path / "cap", stats=stats, meta=meta,
                             embed_findings=False)
        # .argus suffix is appended when missing — it's the format's only signal.
        assert out.suffix == ".argus"

        loaded = S.load_session(out)
        assert loaded["nodes"] == nodes
        assert loaded["stats"] == stats
        assert loaded["meta"] == meta
        assert loaded["saved_at"]  # a timestamp was stamped

    def test_existing_suffix_not_doubled(self, tmp_path):
        out = S.save_session([{"ip": "10.0.0.1", "findings": []}],
                             tmp_path / "eng.argus", embed_findings=False)
        assert out.name == "eng.argus"

    def test_embedded_findings_survive(self, tmp_path):
        """A node's findings ride inside the file, so it is self-contained on a
        machine whose DB never saw the device."""
        nodes = [{"ip": "10.0.0.9", "mac": "", "findings":
                  [{"title": "default creds", "severity": "high"}]}]
        out = S.save_session(nodes, tmp_path / "f", embed_findings=False)
        loaded = S.load_session(out)
        assert loaded["nodes"][0]["findings"][0]["title"] == "default creds"

    def test_build_session_does_not_overwrite_present_findings(self):
        """A node that already carries findings keeps them — re-saving a loaded
        session must not blank notes the current DB no longer knows."""
        doc = S.build_session(
            [{"ip": "10.0.0.1", "findings": [{"title": "keep me"}]}],
            embed_findings=False,
        )
        assert doc["nodes"][0]["findings"] == [{"title": "keep me"}]


class TestRefusals:
    def test_bad_json_refused(self, tmp_path):
        p = tmp_path / "broken.argus"
        p.write_text("{not json", encoding="utf-8")
        with pytest.raises(S.SessionError):
            S.load_session(p)

    def test_missing_version_refused(self, tmp_path):
        p = tmp_path / "nover.argus"
        p.write_text(json.dumps({"kind": "network-discovery", "nodes": []}),
                     encoding="utf-8")
        with pytest.raises(S.SessionError):
            S.load_session(p)

    def test_future_version_refused(self, tmp_path):
        """The load-bearing refusal: a file from a newer Argus is rejected, not
        misread with fields this build never learned about."""
        p = tmp_path / "future.argus"
        p.write_text(json.dumps({
            "argus_session": S.SESSION_VERSION + 1,
            "kind": "network-discovery",
            "nodes": [],
        }), encoding="utf-8")
        with pytest.raises(S.SessionError) as exc:
            S.load_session(p)
        assert "newer" in str(exc.value).lower()

    def test_wrong_kind_refused(self, tmp_path):
        p = tmp_path / "wrong.argus"
        p.write_text(json.dumps({
            "argus_session": S.SESSION_VERSION,
            "kind": "something-else",
            "nodes": [],
        }), encoding="utf-8")
        with pytest.raises(S.SessionError):
            S.load_session(p)

    def test_current_version_accepted(self, tmp_path):
        """Guard the boundary: the exact current version must load, so the
        future-version check is `>` and not `>=`."""
        p = tmp_path / "cur.argus"
        p.write_text(json.dumps({
            "argus_session": S.SESSION_VERSION,
            "kind": "network-discovery",
            "nodes": [{"ip": "1.2.3.4"}],
        }), encoding="utf-8")
        loaded = S.load_session(p)
        assert len(loaded["nodes"]) == 1


# ---------------------------------------------------------------------------
# API: /session/save and /session/load round-trip over HTTP.
# ---------------------------------------------------------------------------

@pytest.fixture
def client():
    return TestClient(create_app())


class TestSessionApi:
    def test_save_then_load_round_trips(self, client):
        nodes = [{"ip": "192.168.0.5", "mac": "", "open_ports": [22],
                  "device_name": "nas"}]
        save = client.post("/api/network-discovery/session/save",
                           json={"nodes": nodes, "stats": {"total": 1},
                                 "meta": {"subnet": "192.168.0.0/24"}})
        assert save.status_code == 200
        # It hands back a downloadable .argus file...
        assert ".argus" in save.headers.get("content-disposition", "")

        # ...and that exact file loads back into the same nodes.
        load = client.post("/api/network-discovery/session/load",
                          content=save.content)
        assert load.status_code == 200
        body = load.json()
        assert body["nodes"][0]["ip"] == "192.168.0.5"
        assert body["meta"]["subnet"] == "192.168.0.0/24"

    def test_save_empty_is_400(self, client):
        r = client.post("/api/network-discovery/session/save",
                       json={"nodes": []})
        assert r.status_code == 400

    def test_load_garbage_is_400_with_message(self, client):
        r = client.post("/api/network-discovery/session/load",
                       content=b"{not a session")
        assert r.status_code == 400
        assert "error" in r.json()

    def test_load_future_version_is_400(self, client):
        future = json.dumps({
            "argus_session": S.SESSION_VERSION + 1,
            "kind": "network-discovery", "nodes": [],
        }).encode()
        r = client.post("/api/network-discovery/session/load", content=future)
        assert r.status_code == 400
        assert "newer" in r.json()["error"].lower()

    def test_save_embeds_findings_from_db(self, client, monkeypatch):
        """The save route joins findings server-side by identity key — the
        browser sends only nodes, and the file comes back with findings on
        them."""
        from backend.core.discovery import session as sess_mod

        monkeypatch.setattr(
            sess_mod, "_join_findings",
            lambda node: [{"title": "server-side finding", "severity": "info"}],
        )
        save = client.post("/api/network-discovery/session/save",
                          json={"nodes": [{"ip": "10.0.0.1", "mac": ""}]})
        assert save.status_code == 200
        doc = json.loads(save.content)
        assert doc["nodes"][0]["findings"][0]["title"] == "server-side finding"
