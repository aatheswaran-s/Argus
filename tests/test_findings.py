"""Tests for the findings layer — DB CRUD + API (S6 Phase 6.1).

Findings are the operator's own conclusions about a device, as opposed to the
observations every other field carries. Two properties are load-bearing and are
pinned here rather than left to reviewers:

* a finding is keyed to the *device*, not to its address, so it survives DHCP
  reassignment — the same rule tags and sightings already follow;
* a device must have been sighted before it can be annotated, so a note can
  never conjure a host no scan ever found.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from backend.app import create_app
from backend.core.network import DiscoveredHost
from backend.database.db import (
    FINDING_SEVERITIES, _device_identity_key, add_finding, count_findings,
    delete_finding, get_findings, record_sighting, update_finding,
    _FINDINGS_PER_DEVICE_MAX,
)


@pytest.fixture
def client():
    return TestClient(create_app())


def _host(**overrides) -> DiscoveredHost:
    base = dict(ip="192.168.0.42", mac="aa:bb:cc:dd:ee:ff", vendor="Dell",
                device_type="desktop", custom_name="", hostname="", mdns_name="",
                open_ports=[80, 443])
    base.update(overrides)
    return DiscoveredHost(**base)


def _known_device(**overrides) -> str:
    """Record a sighting and return the device's identity key."""
    h = _host(**overrides)
    record_sighting(h)
    return _device_identity_key(h.mac or "", h.ip)


# ---------------------------------------------------------------------------
# DB layer
# ---------------------------------------------------------------------------

class TestAddFinding:
    def test_add_returns_the_created_finding(self, tmp_db):
        key = _known_device()
        f = add_finding(key, "Default creds on admin panel", "critical",
                        "admin/admin works on :8080")
        assert f["title"] == "Default creds on admin panel"
        assert f["severity"] == "critical"
        assert f["body"] == "admin/admin works on :8080"
        assert f["created_at"] == f["updated_at"]
        assert f["id"] > 0

    def test_unknown_device_is_refused(self, tmp_db):
        """No device row means nothing to attach a conclusion to. Creating one
        here would put a host on the map that no scan ever found."""
        assert add_finding("mac:00:00:00:00:00:00", "orphan note") is None

    def test_empty_title_is_refused(self, tmp_db):
        key = _known_device()
        assert add_finding(key, "   ") is None
        assert count_findings(key) == 0

    def test_body_is_optional(self, tmp_db):
        key = _known_device()
        assert add_finding(key, "Owner confirmed at desk")["body"] == ""

    def test_title_and_body_are_capped(self, tmp_db):
        key = _known_device()
        f = add_finding(key, "T" * 500, "info", "B" * 9000)
        assert len(f["title"]) == 120
        assert len(f["body"]) == 4000

    def test_per_device_cap_is_enforced(self, tmp_db):
        key = _known_device()
        for i in range(_FINDINGS_PER_DEVICE_MAX):
            assert add_finding(key, f"finding {i}") is not None
        assert add_finding(key, "one too many") is None
        assert count_findings(key) == _FINDINGS_PER_DEVICE_MAX


class TestSeverity:
    @pytest.mark.parametrize("sev", FINDING_SEVERITIES)
    def test_every_scale_value_round_trips(self, tmp_db, sev):
        key = _known_device()
        assert add_finding(key, f"note {sev}", sev)["severity"] == sev

    def test_case_is_normalized(self, tmp_db):
        key = _known_device()
        assert add_finding(key, "shouty", "CRITICAL")["severity"] == "critical"

    def test_unknown_severity_falls_back_to_info(self, tmp_db):
        """An unreadable severity must not lose the note. "info" asserts least,
        which is the honest fallback for "we could not read the level"."""
        key = _known_device()
        assert add_finding(key, "bogus sev", "catastrophic")["severity"] == "info"
        assert add_finding(key, "empty sev", "")["severity"] == "info"


class TestGetAndCount:
    def test_newest_first(self, tmp_db):
        key = _known_device()
        for t in ("first", "second", "third"):
            add_finding(key, t)
        assert [f["title"] for f in get_findings(key)] == ["third", "second", "first"]

    def test_empty_for_device_with_none(self, tmp_db):
        assert get_findings(_known_device()) == []

    def test_count_matches_list_length(self, tmp_db):
        key = _known_device()
        for i in range(3):
            add_finding(key, f"n{i}")
        assert count_findings(key) == len(get_findings(key)) == 3

    def test_findings_are_scoped_to_their_device(self, tmp_db):
        a = _known_device(ip="192.168.0.42", mac="aa:bb:cc:dd:ee:ff")
        b = _known_device(ip="192.168.0.43", mac="11:22:33:44:55:66")
        add_finding(a, "belongs to A")
        assert [f["title"] for f in get_findings(a)] == ["belongs to A"]
        assert get_findings(b) == []
        assert count_findings(b) == 0


class TestUpdateFinding:
    def test_partial_update_preserves_untouched_fields(self, tmp_db):
        """The panel's severity picker sends only the severity. If that blanked
        the body, editing a note's level would silently destroy the note."""
        key = _known_device()
        f = add_finding(key, "SMB signing not required", "medium", "confirmed via smbclient")
        u = update_finding(f["id"], severity="high")
        assert u["severity"] == "high"
        assert u["body"] == "confirmed via smbclient"
        assert u["title"] == "SMB signing not required"

    def test_created_at_never_moves(self, tmp_db):
        key = _known_device()
        f = add_finding(key, "original")
        u = update_finding(f["id"], title="edited")
        assert u["created_at"] == f["created_at"]
        assert u["updated_at"] >= f["updated_at"]

    def test_body_can_be_cleared_explicitly(self, tmp_db):
        key = _known_device()
        f = add_finding(key, "t", "info", "some detail")
        assert update_finding(f["id"], body="")["body"] == ""

    def test_missing_finding_returns_none(self, tmp_db):
        assert update_finding(99999, title="nope") is None

    def test_blank_title_is_refused(self, tmp_db):
        key = _known_device()
        f = add_finding(key, "keep me")
        assert update_finding(f["id"], title="   ") is None
        assert get_findings(key)[0]["title"] == "keep me"


class TestDeleteFinding:
    def test_delete_removes_one_row(self, tmp_db):
        key = _known_device()
        a = add_finding(key, "a")
        add_finding(key, "b")
        assert delete_finding(a["id"]) is True
        assert [f["title"] for f in get_findings(key)] == ["b"]

    def test_delete_is_idempotent_after_the_first(self, tmp_db):
        key = _known_device()
        f = add_finding(key, "gone")
        assert delete_finding(f["id"]) is True
        assert delete_finding(f["id"]) is False


class TestIdentityKeying:
    def test_finding_survives_a_new_ip_on_the_same_mac(self, tmp_db):
        """The whole point of keying MAC-first: a note written about a phone is
        still that phone's note after DHCP moves it."""
        h = _host(ip="192.168.0.42", mac="aa:bb:cc:dd:ee:ff")
        record_sighting(h)
        key = _device_identity_key(h.mac, h.ip)
        add_finding(key, "belongs to this phone")

        moved = _host(ip="192.168.0.99", mac="aa:bb:cc:dd:ee:ff")
        record_sighting(moved)
        assert _device_identity_key(moved.mac, moved.ip) == key
        assert [f["title"] for f in get_findings(key)] == ["belongs to this phone"]

    def test_macless_host_keys_by_ip(self, tmp_db):
        h = _host(ip="10.0.0.5", mac="")
        record_sighting(h)
        key = _device_identity_key("", h.ip)
        assert key == "ip:10.0.0.5"
        assert add_finding(key, "remote host note") is not None

    def test_dropping_the_mac_targets_a_different_device(self, tmp_db):
        """Why the panel captures the MAC when it opens rather than re-reading it.

        A caller that loses the MAC does not fail — it silently addresses a
        *different* device row, so the note is written and then never found
        again under the key that host's tags and sightings live under. Pinned
        because the failure is invisible at the API boundary: both calls return
        200, and only the key differs.
        """
        h = _host(ip="192.168.0.42", mac="aa:bb:cc:dd:ee:ff")
        record_sighting(h)
        with_mac = _device_identity_key(h.mac, h.ip)
        without_mac = _device_identity_key("", h.ip)
        assert with_mac != without_mac

        add_finding(with_mac, "written against the real device")
        # The MAC-less key names a device that was never sighted, so the write
        # is refused outright rather than landing somewhere unfindable.
        assert add_finding(without_mac, "written against a ghost") is None
        assert [f["title"] for f in get_findings(with_mac)] == \
            ["written against the real device"]


class TestSchemaConstraints:
    """Device-existence and delete-cascade are pinned here so the claim cannot
    quietly become false — `add_finding`'s own guard would keep the tests above
    passing even if enforcement were dropped, which is exactly how a stale
    comment survives.

    **S7 1.75 changed the mechanism, not the guarantee.** These were previously
    enforced by `findings`' FK to `devices(identity_key)`. That FK had to go
    when several operators could each hold a row for the same host:
    `identity_key` stopped being globally unique, and SQLite requires an FK
    target to be unique — keeping it made every findings write fail with
    "foreign key mismatch". Both behaviours are now enforced in code
    (`add_finding`'s visibility check, and `delete_device`), so the assertions
    below target those instead of the constraint.
    """

    def test_a_finding_cannot_be_attached_to_an_unknown_device(self, tmp_db):
        """The orphan guarantee: no device row, no finding."""
        assert add_finding("mac:no:such:device", "orphan") is None
        assert get_findings("mac:no:such:device") == []

    def test_deleting_a_device_takes_its_findings_with_it(self, tmp_db):
        """The cascade guarantee, now performed by `delete_device`."""
        from backend.database.db import delete_device
        key = _known_device()
        add_finding(key, "goes with the device")
        assert delete_device(key) is True
        assert get_findings(key) == []

    def test_deleting_a_device_leaves_other_devices_findings_alone(self, tmp_db):
        """A hand-rolled cascade is easy to over-delete; pin the boundary."""
        from backend.database.db import delete_device
        keep = _known_device()
        add_finding(keep, "should survive")

        other = _known_device(mac="11:22:33:44:55:66", ip="10.0.0.99")
        add_finding(other, "should be removed")

        assert delete_device(other) is True
        assert [f["title"] for f in get_findings(keep)] == ["should survive"]


# ---------------------------------------------------------------------------
# API layer
# ---------------------------------------------------------------------------

_MAC = "aa:bb:cc:dd:ee:ff"
_IP = "192.168.0.42"
_URL = "/api/network-discovery/device/findings"


class TestFindingsAPI:
    def test_create_then_list(self, tmp_db, client):
        record_sighting(_host())
        res = client.post(_URL, json={"mac": _MAC, "ip": _IP,
                                      "title": "Telnet open", "severity": "high",
                                      "body": "banner confirms"})
        assert res.status_code == 200
        assert res.json()["finding"]["title"] == "Telnet open"

        listed = client.get(_URL, params={"mac": _MAC, "ip": _IP})
        assert listed.status_code == 200
        assert [f["title"] for f in listed.json()["findings"]] == ["Telnet open"]

    def test_create_returns_the_full_list_too(self, tmp_db, client):
        """The panel re-renders from one response rather than following a write
        with a read, so the write has to carry the new list."""
        record_sighting(_host())
        client.post(_URL, json={"mac": _MAC, "ip": _IP, "title": "first"})
        res = client.post(_URL, json={"mac": _MAC, "ip": _IP, "title": "second"})
        assert [f["title"] for f in res.json()["findings"]] == ["second", "first"]

    def test_create_on_unknown_device_404s(self, tmp_db, client):
        res = client.post(_URL, json={"mac": "ff:ff:ff:ff:ff:ff", "ip": "10.9.9.9",
                                      "title": "orphan"})
        assert res.status_code == 404

    def test_create_requires_a_title(self, tmp_db, client):
        record_sighting(_host())
        res = client.post(_URL, json={"mac": _MAC, "ip": _IP, "title": "  "})
        assert res.status_code == 400

    def test_create_requires_mac_or_ip(self, tmp_db, client):
        res = client.post(_URL, json={"title": "no target"})
        assert res.status_code == 400

    def test_list_requires_mac_or_ip(self, tmp_db, client):
        assert client.get(_URL).status_code == 400

    def test_list_is_empty_for_unknown_device(self, tmp_db, client):
        res = client.get(_URL, params={"mac": "", "ip": "10.9.9.9"})
        assert res.status_code == 200
        assert res.json()["findings"] == []

    def test_edit_finding(self, tmp_db, client):
        record_sighting(_host())
        created = client.post(_URL, json={"mac": _MAC, "ip": _IP, "title": "draft",
                                          "severity": "low", "body": "keep me"}).json()
        fid = created["finding"]["id"]

        res = client.post(f"{_URL}/{fid}", json={"mac": _MAC, "ip": _IP,
                                                 "severity": "critical"})
        assert res.status_code == 200
        assert res.json()["finding"]["severity"] == "critical"
        # Fields the request did not mention must survive it.
        assert res.json()["finding"]["body"] == "keep me"
        assert res.json()["finding"]["title"] == "draft"

    def test_edit_missing_finding_404s(self, tmp_db, client):
        record_sighting(_host())
        res = client.post(f"{_URL}/4242", json={"mac": _MAC, "ip": _IP, "title": "x"})
        assert res.status_code == 404

    def test_delete_finding(self, tmp_db, client):
        record_sighting(_host())
        fid = client.post(_URL, json={"mac": _MAC, "ip": _IP,
                                      "title": "temp"}).json()["finding"]["id"]
        res = client.delete(f"{_URL}/{fid}", params={"mac": _MAC, "ip": _IP})
        assert res.status_code == 200
        assert res.json()["findings"] == []

    def test_delete_missing_finding_404s(self, tmp_db, client):
        res = client.delete(f"{_URL}/4242", params={"mac": _MAC, "ip": _IP})
        assert res.status_code == 404

    def test_severity_is_normalized_through_the_api(self, tmp_db, client):
        record_sighting(_host())
        res = client.post(_URL, json={"mac": _MAC, "ip": _IP, "title": "t",
                                      "severity": "NONSENSE"})
        assert res.json()["finding"]["severity"] == "info"


class TestFindingsCountOnNodes:
    def test_node_payload_carries_the_count(self, tmp_db):
        """The map marks annotated hosts from this field, so it has to be on the
        node — and it has to be a count, not the findings themselves."""
        from backend.api.network_discovery import _host_node
        h = _host()
        record_sighting(h)
        assert _host_node(h)["findings_count"] == 0

        add_finding(_device_identity_key(h.mac, h.ip), "something")
        assert _host_node(h)["findings_count"] == 1

    def test_count_is_per_device(self, tmp_db):
        from backend.api.network_discovery import _host_node
        a = _host(ip="192.168.0.42", mac="aa:bb:cc:dd:ee:ff")
        b = _host(ip="192.168.0.43", mac="11:22:33:44:55:66")
        record_sighting(a)
        record_sighting(b)
        add_finding(_device_identity_key(a.mac, a.ip), "only on A")
        assert _host_node(a)["findings_count"] == 1
        assert _host_node(b)["findings_count"] == 0
