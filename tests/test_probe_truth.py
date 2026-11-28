"""Session 5 Phase 2: the probe layer must only report hosts that answered.

**The bug this pins.** `icmp_ping` used to return alive on `returncode == 0`
alone, parsing the TTL opportunistically and reporting `ttl = 0` when the output
carried none. Windows `ping.exe` exits 0 for outcomes that are *not* an echo
reply, and under the discovery sweep's 150-thread load it did so for addresses
that were not there. Measured on a real /24: `192.168.0.99` probed serially
returned `(False, 0.0, 'none', 0)` and under load returned
`method=ping, latency=954ms, ttl=0` — drawn on the map as a device. Device
memory had recorded 54 such hosts in a single second, and 47 more the next.

Every case below is real `ping` output, so the check is verified against what
the tool actually prints rather than against an idea of it. All offline: the
decision now lives in a pure function precisely so it can be tested this way.
"""
from __future__ import annotations

import subprocess

import pytest

from backend.core import network, scanner


# ── Real captured output ──────────────────────────────────────────────────
# Windows (this project's primary platform) and Linux/macOS forms of each case.

WIN_REPLY = (
    "\nPinging 192.168.0.1 with 32 bytes of data:\n"
    "Reply from 192.168.0.1: bytes=32 time=3ms TTL=64\n\n"
    "Ping statistics for 192.168.0.1:\n"
    "    Packets: Sent = 1, Received = 1, Lost = 0 (0% loss),\n"
)
WIN_REPLY_SUB_MS = (
    "\nPinging 192.168.0.203 with 32 bytes of data:\n"
    "Reply from 192.168.0.203: bytes=32 time<1ms TTL=128\n"
)
WIN_TIMEOUT = (
    "\nPinging 192.168.0.11 with 32 bytes of data:\n"
    "Request timed out.\n\n"
    "Ping statistics for 192.168.0.11:\n"
    "    Packets: Sent = 1, Received = 0, Lost = 1 (100% loss),\n"
)
# The two Windows exits 0 for — the actual cause of the phantom devices.
WIN_HOST_UNREACHABLE = (
    "\nPinging 192.168.0.99 with 32 bytes of data:\n"
    "Reply from 192.168.0.203: Destination host unreachable.\n\n"
    "Ping statistics for 192.168.0.99:\n"
    "    Packets: Sent = 1, Received = 1, Lost = 0 (0% loss),\n"
)
WIN_NET_UNREACHABLE = (
    "\nPinging 10.9.9.9 with 32 bytes of data:\n"
    "Reply from 192.168.0.1: Destination net unreachable.\n"
)
WIN_TTL_EXPIRED = (
    "\nPinging 10.9.9.9 with 32 bytes of data:\n"
    "Reply from 192.168.0.1: TTL expired in transit.\n"
)
WIN_GENERAL_FAILURE = (
    "\nPinging 192.168.0.50 with 32 bytes of data:\n"
    "PING: transmit failed. General failure.\n"
)

NIX_REPLY = (
    "PING 192.168.0.1 (192.168.0.1) 56(84) bytes of data.\n"
    "64 bytes from 192.168.0.1: icmp_seq=1 ttl=64 time=3.21 ms\n\n"
    "--- 192.168.0.1 ping statistics ---\n"
    "1 packets transmitted, 1 received, 0% packet loss, time 0ms\n"
)
NIX_UNREACHABLE = (
    "PING 192.168.0.99 (192.168.0.99) 56(84) bytes of data.\n"
    "From 192.168.0.203 icmp_seq=1 Destination Host Unreachable\n\n"
    "1 packets transmitted, 0 received, +1 errors, 100% packet loss, time 0ms\n"
)
NIX_TIMEOUT = (
    "PING 192.168.0.11 (192.168.0.11) 56(84) bytes of data.\n\n"
    "--- 192.168.0.11 ping statistics ---\n"
    "1 packets transmitted, 0 received, 100% packet loss, time 0ms\n"
)


class TestPingReplyTtl:
    """The pure decision: did anything actually reply?"""

    @pytest.mark.parametrize("output,expected", [
        (WIN_REPLY, 64),
        (WIN_REPLY_SUB_MS, 128),
        (NIX_REPLY, 64),
    ])
    def test_genuine_reply_yields_its_ttl(self, output, expected):
        assert scanner.ping_reply_ttl(output) == expected

    @pytest.mark.parametrize("name,output", [
        ("windows timeout", WIN_TIMEOUT),
        ("windows host unreachable", WIN_HOST_UNREACHABLE),
        ("windows net unreachable", WIN_NET_UNREACHABLE),
        ("windows ttl expired", WIN_TTL_EXPIRED),
        ("windows general failure", WIN_GENERAL_FAILURE),
        ("linux unreachable", NIX_UNREACHABLE),
        ("linux timeout", NIX_TIMEOUT),
        ("empty", ""),
        ("whitespace", "   \n\n  "),
    ])
    def test_non_reply_yields_none(self, name, output):
        assert scanner.ping_reply_ttl(output) is None, name

    def test_hostname_containing_an_error_word_still_resolves(self):
        """The reject words are matched on the TTL line only.

        `ping unreachable.example.com` echoes the name into its header line. A
        whole-blob substring check would reject a host that plainly answered.
        """
        out = (
            "\nPinging unreachable.example.com [10.0.0.5] with 32 bytes of data:\n"
            "Reply from 10.0.0.5: bytes=32 time=2ms TTL=57\n"
        )
        assert scanner.ping_reply_ttl(out) == 57

    def test_never_raises_on_hostile_input(self):
        for junk in ("ttl=", "TTL=abc", "ttl=999", "ttl=0", "ttl=-1", "\x00\xff"):
            assert scanner.ping_reply_ttl(junk) is None

    def test_implausible_ttl_rejected(self):
        """TTL is one byte, and 0 is never a received value."""
        assert scanner.ping_reply_ttl("Reply from x: TTL=0") is None
        assert scanner.ping_reply_ttl("Reply from x: TTL=256") is None
        assert scanner.ping_reply_ttl("Reply from x: TTL=255") == 255


class TestIcmpPingUsesTheReply:
    """`icmp_ping` must consult the output, not just the exit status."""

    def _fake_run(self, monkeypatch, returncode, stdout):
        def _run(*_a, **_kw):
            return subprocess.CompletedProcess(
                args=["ping"], returncode=returncode, stdout=stdout, stderr="")
        monkeypatch.setattr(subprocess, "run", _run)

    def test_zero_exit_without_a_reply_is_not_alive(self, monkeypatch):
        """The regression itself: exit 0, no reply, previously reported alive."""
        self._fake_run(monkeypatch, 0, WIN_HOST_UNREACHABLE)
        alive, latency, ttl = scanner.icmp_ping("192.168.0.99", timeout=0.1)
        assert alive is False
        assert (latency, ttl) == (0.0, 0)

    def test_zero_exit_with_a_reply_is_alive(self, monkeypatch):
        self._fake_run(monkeypatch, 0, WIN_REPLY)
        alive, latency, ttl = scanner.icmp_ping("192.168.0.1", timeout=0.1)
        assert alive is True
        assert ttl == 64
        assert latency >= 0.0

    def test_nonzero_exit_is_not_alive(self, monkeypatch):
        self._fake_run(monkeypatch, 1, WIN_TIMEOUT)
        assert scanner.icmp_ping("192.168.0.11", timeout=0.1)[0] is False

    def test_alive_never_reports_a_zero_ttl(self, monkeypatch):
        """`ttl == 0` was the phantom signature — alive with no measured TTL.

        On the alive path a TTL is now always a real received value, so nothing
        downstream (`identity.ttl_class`, `_detect_os`) has to treat 0 as a
        "present but unknown" case that only phantoms produced.
        """
        for stdout in (WIN_REPLY, WIN_REPLY_SUB_MS, NIX_REPLY):
            self._fake_run(monkeypatch, 0, stdout)
            alive, _ms, ttl = scanner.icmp_ping("h", timeout=0.1)
            assert alive is True and ttl > 0

    def test_subprocess_failure_is_not_alive(self, monkeypatch):
        def _boom(*_a, **_kw):
            raise subprocess.TimeoutExpired(cmd="ping", timeout=1)
        monkeypatch.setattr(subprocess, "run", _boom)
        assert scanner.icmp_ping("192.168.0.11", timeout=0.1) == (False, 0.0, 0)


class TestPingHostFallsBackToTcp:
    """A stricter ICMP check must not lose hosts that merely block ICMP."""

    def test_icmp_silent_host_still_found_over_tcp(self, monkeypatch):
        monkeypatch.setattr(scanner, "icmp_ping", lambda *a, **k: (False, 0.0, 0))
        monkeypatch.setattr(scanner, "tcp_connect",
                            lambda h, p, t: (p == 443, 12.5 if p == 443 else 0.0))
        alive, latency = scanner.ping_host("10.0.0.5", timeout=0.1)
        assert alive is True and latency == 12.5

    def test_host_answering_nothing_is_reported_dead(self, monkeypatch):
        monkeypatch.setattr(scanner, "icmp_ping", lambda *a, **k: (False, 0.0, 0))
        monkeypatch.setattr(scanner, "tcp_connect", lambda h, p, t: (False, 0.0))
        assert scanner.ping_host("10.0.0.5", timeout=0.1) == (False, 0.0)


class TestLivenessPortsAreReported:
    def test_fingerprint_covers_every_liveness_port(self):
        """A port good enough to prove a host is alive must also be scanned.

        7547 / 8008 / 8888 proved liveness without being in FINGERPRINT_PORTS,
        so such a host rendered as "alive, no open ports" — contradicting the
        evidence that put it on the map.
        """
        missing = set(network._LIVENESS_PORTS) - set(network.FINGERPRINT_PORTS)
        assert not missing, f"liveness ports not fingerprinted: {sorted(missing)}"


class TestArpCacheEntriesNeedAMac:
    """An ARP entry is a resolved IP↔MAC pair. Anything else is not an entry."""

    def _cache(self, monkeypatch, stdout):
        def _run(*_a, **_kw):
            return subprocess.CompletedProcess(
                args=["arp", "-a"], returncode=0, stdout=stdout, stderr="")
        monkeypatch.setattr(subprocess, "run", _run)

    def test_windows_interface_header_is_not_an_entry(self, monkeypatch):
        """`Interface: 192.168.0.203 --- 0x17` carries an in-subnet IP, no MAC.

        Taking it as an entry registered this machine under an empty MAC on
        every scan, splitting its device-memory identity in two.
        """
        self._cache(monkeypatch, (
            "\nInterface: 192.168.0.203 --- 0x17\n"
            "  Internet Address      Physical Address      Type\n"
            "  192.168.0.1           cc-2d-21-a1-b2-c3     dynamic\n"
            "  192.168.0.204         34-6f-24-a7-b8-c9     dynamic\n"
        ))
        got = network.read_arp_cache("192.168.0.0/24")
        assert ("192.168.0.203", "") not in got
        assert got == [("192.168.0.1", "cc-2d-21-a1-b2-c3"),
                       ("192.168.0.204", "34-6f-24-a7-b8-c9")]

    def test_incomplete_linux_neighbour_is_not_an_entry(self, monkeypatch):
        self._cache(monkeypatch, (
            "? (192.168.0.1) at cc:2d:21:a1:b2:c3 [ether] on wlan0\n"
            "? (192.168.0.55) at <incomplete> on wlan0\n"
        ))
        got = network.read_arp_cache("192.168.0.0/24")
        assert got == [("192.168.0.1", "cc:2d:21:a1:b2:c3")]

    def test_every_returned_entry_has_a_mac(self, monkeypatch):
        self._cache(monkeypatch, (
            "\nInterface: 192.168.0.203 --- 0x17\n"
            "  192.168.0.1           cc-2d-21-a1-b2-c3     dynamic\n"
            "  192.168.0.255         ff-ff-ff-ff-ff-ff     static\n"
            "  192.168.0.9           <incomplete>\n"
        ))
        assert all(mac for _ip, mac in network.read_arp_cache("192.168.0.0/24"))
