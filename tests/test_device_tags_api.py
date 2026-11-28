"""Tests for POST /api/network-discovery/device/tags (S2 Phase F)."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from backend.app import create_app
from backend.core.network import DiscoveredHost
from backend.database.db import record_sighting


@pytest.fixture
def client():
    return TestClient(create_app())


def _host(**overrides) -> DiscoveredHost:
    base = dict(ip="192.168.0.42", mac="aa:bb:cc:dd:ee:ff", vendor="Cisco",
                device_type="router", custom_name="", hostname="", mdns_name="",
                open_ports=[80, 443])
    base.update(overrides)
    return DiscoveredHost(**base)


class TestSaveDeviceTags:
    def test_save_tags_on_known_device(self, tmp_db, client):
        record_sighting(_host())
        res = client.post("/api/network-discovery/device/tags",
                           json={"mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.0.42",
                                  "tags": ["my-router", "trusted"]})
        assert res.status_code == 200
        assert res.json()["tags"] == ["my-router", "trusted"]

    def test_save_tags_unknown_device_404s(self, tmp_db, client):
        res = client.post("/api/network-discovery/device/tags",
                           json={"mac": "ff:ff:ff:ff:ff:ff", "ip": "10.0.0.1", "tags": ["x"]})
        assert res.status_code == 404

    def test_save_tags_requires_ip_or_mac(self, tmp_db, client):
        res = client.post("/api/network-discovery/device/tags", json={"tags": ["x"]})
        assert res.status_code == 400

    def test_save_tags_rejects_non_list(self, tmp_db, client):
        res = client.post("/api/network-discovery/device/tags",
                           json={"ip": "192.168.0.42", "tags": "not-a-list"})
        assert res.status_code == 400

    def test_ip_only_falls_back_to_ip_identity(self, tmp_db, client):
        record_sighting(_host(mac="", ip="203.0.113.9"))
        res = client.post("/api/network-discovery/device/tags",
                           json={"ip": "203.0.113.9", "tags": ["remote"]})
        assert res.status_code == 200
        assert res.json()["tags"] == ["remote"]
