"""Tests for backend.database.db device-memory persistence (S2 Phase B/F)."""
from backend.core.network import DiscoveredHost
from backend.database.db import (
    record_sighting, get_device, get_all_devices, get_device_tags, set_device_tags,
)


def _host(**overrides) -> DiscoveredHost:
    base = dict(ip="192.168.0.42", mac="aa:bb:cc:dd:ee:ff", vendor="Cisco",
                device_type="router", custom_name="", hostname="", mdns_name="",
                open_ports=[80, 443])
    base.update(overrides)
    return DiscoveredHost(**base)


class TestDeviceMemory:
    def test_first_sighting_creates_row(self, tmp_db):
        record_sighting(_host())
        device = get_device("mac:aa:bb:cc:dd:ee:ff")
        assert device is not None
        assert device["ip"] == "192.168.0.42"
        assert device["vendor"] == "Cisco"
        assert device["device_type"] == "router"
        assert device["sighting_count"] == 1
        assert device["services"] == ["80/tcp", "443/tcp"]
        assert device["first_seen"] == device["last_seen"]

    def test_repeat_sighting_increments_count(self, tmp_db):
        record_sighting(_host())
        record_sighting(_host())
        device = get_device("mac:aa:bb:cc:dd:ee:ff")
        assert device["sighting_count"] == 2

    def test_names_accumulate_and_dedupe(self, tmp_db):
        record_sighting(_host(custom_name="Living Room TV"))
        record_sighting(_host(hostname="tv.lan"))
        record_sighting(_host(custom_name="Living Room TV"))  # duplicate, should not repeat
        device = get_device("mac:aa:bb:cc:dd:ee:ff")
        assert device["names"] == ["Living Room TV", "tv.lan"]

    def test_services_accumulate_across_scans(self, tmp_db):
        record_sighting(_host(open_ports=[80]))
        record_sighting(_host(open_ports=[80, 22]))
        device = get_device("mac:aa:bb:cc:dd:ee:ff")
        assert device["services"] == ["80/tcp", "22/tcp"]

    def test_ip_fallback_identity_when_no_mac(self, tmp_db):
        record_sighting(_host(mac="", ip="203.0.113.5"))
        assert get_device("mac:aa:bb:cc:dd:ee:ff") is None
        device = get_device("ip:203.0.113.5")
        assert device is not None
        assert device["mac"] == ""

    def test_mac_identity_survives_ip_change(self, tmp_db):
        record_sighting(_host(ip="192.168.0.42"))
        record_sighting(_host(ip="192.168.0.99"))  # DHCP reassignment
        devices = get_all_devices()
        assert len(devices) == 1
        assert devices[0]["ip"] == "192.168.0.99"
        assert devices[0]["sighting_count"] == 2

    def test_get_all_devices_orders_newest_first(self, tmp_db):
        record_sighting(_host(mac="11:11:11:11:11:11", ip="192.168.0.1"))
        record_sighting(_host(mac="22:22:22:22:22:22", ip="192.168.0.2"))
        devices = get_all_devices()
        assert [d["mac"] for d in devices] == ["22:22:22:22:22:22", "11:11:11:11:11:11"]

    def test_get_device_missing_returns_none(self, tmp_db):
        assert get_device("mac:00:00:00:00:00:00") is None

    def test_new_device_has_no_tags(self, tmp_db):
        record_sighting(_host())
        device = get_device("mac:aa:bb:cc:dd:ee:ff")
        assert device["tags"] == []


class TestDeviceTags:
    """S2 Phase F: user-assigned free-text tags."""

    def test_set_tags_on_known_device(self, tmp_db):
        record_sighting(_host())
        ok = set_device_tags("mac:aa:bb:cc:dd:ee:ff", ["my-router", "trusted"])
        assert ok is True
        assert get_device_tags("mac:aa:bb:cc:dd:ee:ff") == ["my-router", "trusted"]

    def test_set_tags_on_unknown_device_returns_false(self, tmp_db):
        assert set_device_tags("mac:00:00:00:00:00:00", ["x"]) is False

    def test_set_tags_replaces_not_appends(self, tmp_db):
        record_sighting(_host())
        key = "mac:aa:bb:cc:dd:ee:ff"
        set_device_tags(key, ["a", "b"])
        set_device_tags(key, ["c"])
        assert get_device_tags(key) == ["c"]

    def test_tags_dedupe_strip_and_drop_empty(self, tmp_db):
        record_sighting(_host())
        key = "mac:aa:bb:cc:dd:ee:ff"
        set_device_tags(key, [" trusted ", "trusted", "", "   ", "guest"])
        assert get_device_tags(key) == ["trusted", "guest"]

    def test_tags_survive_a_later_sighting(self, tmp_db):
        record_sighting(_host())
        key = "mac:aa:bb:cc:dd:ee:ff"
        set_device_tags(key, ["trusted"])
        record_sighting(_host())  # a second scan must not clobber tags
        assert get_device_tags(key) == ["trusted"]

    def test_get_tags_for_unknown_device_is_empty(self, tmp_db):
        assert get_device_tags("mac:ff:ff:ff:ff:ff:ff") == []

    def test_tag_count_is_capped(self, tmp_db):
        record_sighting(_host())
        key = "mac:aa:bb:cc:dd:ee:ff"
        set_device_tags(key, [f"tag{i}" for i in range(30)])
        assert len(get_device_tags(key)) == 20

    def test_tag_length_is_capped(self, tmp_db):
        record_sighting(_host())
        key = "mac:aa:bb:cc:dd:ee:ff"
        set_device_tags(key, ["x" * 100])
        assert len(get_device_tags(key)[0]) == 40
