"""Tests for R4 local-vs-remote scanning (backend.core.network).

All tests are pure/offline: local-subnet detection, per-host probing, and
fingerprinting are monkeypatched so no packets leave the machine.
"""
from backend.core import network as net


# ---------------------------------------------------------------------------
# is_local_target
# ---------------------------------------------------------------------------

class TestIsLocalTarget:
    def _pin_subnet(self, monkeypatch, subnet="192.168.1.10/24"):
        ip = subnet.split("/")[0]
        monkeypatch.setattr(net, "get_local_subnet",
                            lambda: (ip, "192.168.1.0/24"))

    def test_ip_inside_local_subnet(self, monkeypatch):
        self._pin_subnet(monkeypatch)
        assert net.is_local_target("192.168.1.55") is True

    def test_ip_outside_local_subnet(self, monkeypatch):
        self._pin_subnet(monkeypatch)
        assert net.is_local_target("8.8.8.8") is False

    def test_cidr_overlapping_local_is_local(self, monkeypatch):
        self._pin_subnet(monkeypatch)
        assert net.is_local_target("192.168.1.0/26") is True

    def test_cidr_off_segment_is_remote(self, monkeypatch):
        self._pin_subnet(monkeypatch)
        assert net.is_local_target("10.0.5.0/28") is False

    def test_hostname_resolving_off_segment_is_remote(self, monkeypatch):
        self._pin_subnet(monkeypatch)
        monkeypatch.setattr(net.socket, "gethostbyname", lambda h: "93.184.216.34")
        assert net.is_local_target("example.com") is False

    def test_unresolvable_hostname_is_remote(self, monkeypatch):
        self._pin_subnet(monkeypatch)
        def _boom(h):
            raise net.socket.gaierror("no such host")
        monkeypatch.setattr(net.socket, "gethostbyname", _boom)
        assert net.is_local_target("does-not-exist.invalid") is False

    def test_garbage_target_is_remote(self, monkeypatch):
        self._pin_subnet(monkeypatch)
        monkeypatch.setattr(net.socket, "gethostbyname",
                            lambda h: (_ for _ in ()).throw(net.socket.gaierror()))
        assert net.is_local_target("!!!not an ip!!!") is False


# ---------------------------------------------------------------------------
# scan_remote_target
# ---------------------------------------------------------------------------

def _fake_host(ip):
    return net.DiscoveredHost(ip=ip, discovery_method="ping")


class TestScanRemoteTarget:
    def _wire(self, monkeypatch, alive_ips):
        """Make _probe_host report only *alive_ips* as reachable, and stub the
        scan/fingerprint step so no network is touched."""
        def _probe(ip):
            if ip in alive_ips:
                return True, 5.0, "ping", 64
            return False, 0.0, "ping", 0
        monkeypatch.setattr(net, "_probe_host", _probe)
        monkeypatch.setattr(
            net, "_scan_and_fingerprint_host",
            lambda ip, mac, is_gw, is_self, disc_method, ttl, ms: _fake_host(ip),
        )

    def test_reachable_single_ip(self, monkeypatch):
        self._wire(monkeypatch, {"93.184.216.34"})
        hosts, unreachable = net.scan_remote_target("93.184.216.34")
        assert [h.ip for h in hosts] == ["93.184.216.34"]
        assert unreachable == []

    def test_unreachable_single_ip(self, monkeypatch):
        self._wire(monkeypatch, set())
        hosts, unreachable = net.scan_remote_target("203.0.113.9")
        assert hosts == []
        assert unreachable == ["203.0.113.9"]

    def test_remote_host_has_no_mac(self, monkeypatch):
        self._wire(monkeypatch, {"93.184.216.34"})
        hosts, _ = net.scan_remote_target("93.184.216.34")
        assert hosts[0].mac == ""
        assert hosts[0].vendor == ""
        assert hosts[0].is_gateway is False

    def test_range_mixed_reachability(self, monkeypatch):
        # /30 → 2 usable hosts (.1, .2); only .1 answers.
        self._wire(monkeypatch, {"10.0.5.1"})
        hosts, unreachable = net.scan_remote_target("10.0.5.0/30")
        assert [h.ip for h in hosts] == ["10.0.5.1"]
        assert unreachable == ["10.0.5.2"]

    def test_slash32_treated_as_single_host(self, monkeypatch):
        self._wire(monkeypatch, {"93.184.216.34"})
        hosts, _ = net.scan_remote_target("93.184.216.34/32")
        assert [h.ip for h in hosts] == ["93.184.216.34"]

    def test_unresolvable_hostname_yields_nothing(self, monkeypatch):
        self._wire(monkeypatch, set())
        monkeypatch.setattr(net.socket, "gethostbyname",
                            lambda h: (_ for _ in ()).throw(net.socket.gaierror()))
        hosts, unreachable = net.scan_remote_target("nope.invalid")
        assert hosts == []
        assert unreachable == []
