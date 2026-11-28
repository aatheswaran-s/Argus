"""Tests for the consolidated core helpers (docs 03 §C).

Covers the single-source connectivity primitives and the shared OS
fingerprint heuristic that scanner.py now owns and network.py delegates to.
"""
import socket

import pytest

from backend.core import scanner
from backend.core.models import PortResult
from backend.core.risk import RISK_LABELS, risk_bucket


# ---------------------------------------------------------------------------
# Shared OS fingerprint heuristic
# ---------------------------------------------------------------------------

class TestOsFingerprint:
    def test_windows_by_rdp(self):
        assert scanner.os_from_ports({3389}) == "Windows"

    def test_windows_by_smb_pair(self):
        assert scanner.os_from_ports({135, 445}) == "Windows"

    def test_linux_by_ssh_and_web(self):
        assert scanner.os_from_ports({22, 443}) == "Linux"

    def test_bare_ssh_is_linux(self):
        assert scanner.os_from_ports({22}) == "Linux"

    def test_database_server(self):
        assert scanner.os_from_ports({3306}) == "Database Server"

    def test_printer(self):
        assert scanner.os_from_ports({9100}) == "Printer"

    def test_web_server(self):
        assert scanner.os_from_ports({80}) == "Web Server"

    def test_unknown_is_empty(self):
        assert scanner.os_from_ports(set()) == ""

    def test_accepts_port_result_objects(self):
        ports = [PortResult(port=3389), PortResult(port=135)]
        assert scanner.fingerprint_os(ports) == "Windows"

    def test_fingerprint_os_accepts_ints(self):
        assert scanner.fingerprint_os([22, 80]) == "Linux"


# ---------------------------------------------------------------------------
# Connectivity primitives
# ---------------------------------------------------------------------------

class TestConnectivity:
    def test_tcp_connect_open_port(self):
        """A live listener on loopback should register as open with latency."""
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        try:
            ok, latency = scanner.tcp_connect("127.0.0.1", port, timeout=1.0)
            assert ok is True
            assert latency >= 0.0
        finally:
            srv.close()

    def test_tcp_connect_closed_port(self):
        # Pick a port nothing is listening on (bind then close to free it).
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        ok, latency = scanner.tcp_connect("127.0.0.1", port, timeout=0.3)
        assert ok is False
        assert latency == 0.0

    def test_icmp_ping_loopback(self):
        alive, latency, ttl = scanner.icmp_ping("127.0.0.1", timeout=2.0)
        # Loopback should always answer; ttl may be 0 on some platforms.
        assert alive is True
        assert latency >= 0.0
        assert isinstance(ttl, int)

    def test_ping_host_returns_pair(self):
        alive, latency = scanner.ping_host("127.0.0.1", timeout=2.0)
        assert alive is True
        assert isinstance(latency, float)


# ---------------------------------------------------------------------------
# Shared risk-tier classifier (dashboard + reports)
# ---------------------------------------------------------------------------

class TestRiskBucket:
    @pytest.mark.parametrize("count,label,css", [
        (0, "None", "success"),
        (1, "Low", "warning"),
        (2, "Low", "warning"),
        (3, "Medium", "high"),
        (5, "Medium", "high"),
        (6, "High", "danger"),
        (10, "High", "danger"),
        (11, "Critical", "danger"),
        (999, "Critical", "danger"),
    ])
    def test_buckets(self, count, label, css):
        assert risk_bucket(count) == (label, css)

    def test_labels_stable_order(self):
        assert RISK_LABELS == ["None", "Low", "Medium", "High", "Critical"]
        # Every label must be produced by some count.
        produced = {risk_bucket(c)[0] for c in range(0, 20)}
        assert produced == set(RISK_LABELS)


# ---------------------------------------------------------------------------
# network.py delegates to the shared helpers
# ---------------------------------------------------------------------------

class TestNetworkDelegation:
    def test_detect_os_uses_shared_heuristic(self):
        from backend.core import network
        # No vendor/mobile/ttl signal → falls through to os_from_ports.
        # S3 Phase 3: returns (label, evidence_tier) rather than a bare label.
        assert network._detect_os([22, 80], ttl=0, vendor="") == \
            ("Linux", network.OS_SOURCE_PORTS)

    def test_detect_os_vendor_override(self):
        from backend.core import network
        assert network._detect_os([80], ttl=64, vendor="Apple") == \
            ("iOS", network.OS_SOURCE_VENDOR)

    def test_ping_wrapper_delegates(self):
        from backend.core import network
        alive, latency, ttl = network._ping("127.0.0.1")
        assert alive is True
        assert isinstance(ttl, int)
