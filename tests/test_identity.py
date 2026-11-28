"""Tests for backend.core.identity — MAC flag bits + TTL OS class (S2 Phase C).

Everything under test is pure and offline, so these are real assertions about
wire-format reality rather than mocked stand-ins. The MACs below are chosen so
the U/L bit is checkable by hand:

    f8:54:f6:…  0xf8 = 1111 1000  → U/L clear → globally assigned (AzureWave)
    52:xx:…     0x52 = 0101 0010  → U/L set   → locally administered
    12:xx:…     0x12 = 0001 0010  → U/L set
    8e:xx:…     0x8e = 1000 1110  → U/L set
    d6:xx:…     0xd6 = 1101 0110  → U/L set

The four locally-administered prefixes are the ones actually measured on the
user's network during the Session 2 investigation — the hosts that resolved to
no vendor because there was nothing to resolve.
"""
import pytest

from backend.core import identity
from backend.core.fingerprint import classify
from backend.core.identity import (
    KIND_GLOBAL, KIND_LOCAL, KIND_MULTICAST, KIND_UNKNOWN,
    is_locally_administered, mac_identity, os_class_from_ttl, ttl_class,
)


class TestMacIdentity:
    @pytest.mark.parametrize("mac", [
        "52:9a:1b:2c:3d:4e",   # the four randomized prefixes measured live
        "d6:11:22:33:44:55",
        "12:aa:bb:cc:dd:ee",
        "8e:00:11:22:33:44",
    ])
    def test_locally_administered_detected(self, mac):
        ident = mac_identity(mac)
        assert ident.kind == KIND_LOCAL
        assert ident.randomized is True
        # The point of the whole phase: an empty vendor is CORRECT here.
        assert ident.vendor_possible is False
        assert is_locally_administered(mac) is True

    @pytest.mark.parametrize("mac", [
        "f8:54:f6:d4:e5:f6",   # a PC — AzureWave, a real OUI
        "cc:2d:21:a1:b2:c3",   # a router — Tenda
        "00:1a:11:22:33:44",
    ])
    def test_globally_assigned_detected(self, mac):
        ident = mac_identity(mac)
        assert ident.kind == KIND_GLOBAL
        assert ident.randomized is False
        assert ident.vendor_possible is True
        assert is_locally_administered(mac) is False

    def test_label_is_a_finding_not_a_blank(self):
        ident = mac_identity("52:9a:1b:2c:3d:4e")
        assert ident.label == identity.PRIVATE_LABEL
        assert "randomized MAC" in ident.label
        assert "concealing manufacturer" in ident.label
        # The explainer must name the cause, so the user doesn't read it as a
        # scan failure — that framing is the whole deliverable.
        assert "privacy feature" in ident.detail
        assert "not a scan failure" in ident.detail

    def test_globally_assigned_carries_no_note(self):
        # A normal device must not get a "private device" banner.
        ident = mac_identity("f8:54:f6:d4:e5:f6")
        assert ident.label == ""
        assert ident.detail == ""

    @pytest.mark.parametrize("mac", ["", None, "not-a-mac", "aa:bb", "aabbccddee"])
    def test_absent_or_partial_mac_is_unknown_not_randomized(self, mac):
        # "We don't know" must never render as "randomized" — that would be a
        # confident wrong answer, which the R2 accuracy bar forbids.
        ident = mac_identity(mac)
        assert ident.kind == KIND_UNKNOWN
        assert ident.randomized is False
        assert ident.label == ""
        assert is_locally_administered(mac) is False

    def test_multicast_bit_is_not_a_device_identity(self):
        # 0x01 = multicast bit set, 0x02 clear.
        ident = mac_identity("01:00:5e:00:00:fb")
        assert ident.kind == KIND_MULTICAST
        assert ident.multicast is True
        assert ident.vendor_possible is False

    @pytest.mark.parametrize("mac", [
        "52:9a:1b:2c:3d:4e", "52-9A-1B-2C-3D-4E",
        "529a.1b2c.3d4e", "529A1B2C3D4E",
    ])
    def test_accepts_every_common_mac_format(self, mac):
        # Must agree with oui._normalize_prefix's permissiveness, or the two
        # modules disagree about whether the same MAC is usable.
        assert mac_identity(mac).randomized is True

    def test_never_raises_on_hostile_input(self):
        for junk in ("\x00" * 50, "z" * 200, ":::::", "0x52", "52:", 12345):
            assert mac_identity(junk) is not None


class TestTtlClass:
    @pytest.mark.parametrize("ttl,expected", [
        (64,  "Linux / Android / macOS"),   # same segment
        (63,  "Linux / Android / macOS"),   # 1 hop
        (128, "Windows"),
        (127, "Windows"),
        (255, "Network Device"),
        (250, "Network Device"),
    ])
    def test_initial_ttl_recovered(self, ttl, expected):
        assert os_class_from_ttl(ttl) == expected

    def test_hop_count_derived(self):
        t = ttl_class(61)
        assert t.observed == 61
        assert t.initial == 64
        assert t.hops == 3
        assert t.os_class == "Linux / Android / macOS"

    def test_distant_windows_host_not_misread_as_linux(self):
        # The bug this fixes: the old `ttl > 100 → Windows` threshold reported
        # a Windows host 30 hops out (TTL 98) as Linux. Rounding up to the
        # nearest initial TTL is the correct operation.
        assert os_class_from_ttl(98) == "Windows"
        assert ttl_class(98).initial == 128
        assert ttl_class(98).hops == 30

    def test_network_device_not_misread_as_windows(self):
        # Likewise TTL 240 sits above the old >200 threshold by luck; here it
        # is derived from initial 255.
        t = ttl_class(240)
        assert t.initial == 255
        assert t.hops == 15

    @pytest.mark.parametrize("ttl", [0, -1, 256, 1000])
    def test_absent_or_impossible_ttl_yields_no_signal(self, ttl):
        # 0 is the codebase's "unavailable" value (ARP-discovered hosts).
        t = ttl_class(ttl)
        assert t.os_class == ""
        assert t.initial == 0
        assert os_class_from_ttl(ttl) == ""

    def test_implausible_hop_count_rejected_rather_than_guessed(self):
        # TTL 5 fits the 64 bucket arithmetically but implies 59 hops. On a LAN
        # scan that is a mangled/crafted packet, not a real path.
        t = ttl_class(5)
        assert t.observed == 5
        assert t.os_class == ""
        assert t.initial == 0


class TestRandomizedMacInClassifier:
    def test_randomized_mac_leans_mobile_when_nothing_else_known(self):
        # The silent-host case: no ports, no vendor, no name. Randomization is
        # a personal-device default, so "mobile / low" beats a bare unknown.
        dtype, conf = classify(ports=[], vendor="", mac_randomized=True)
        assert dtype == "mobile"
        assert conf == "low"      # a hint, never a claim

    def test_without_randomization_the_same_host_stays_unknown(self):
        dtype, conf = classify(ports=[], vendor="", mac_randomized=False)
        assert (dtype, conf) == ("unknown", "unknown")

    def test_randomized_mac_never_overrides_a_real_signal(self):
        # A printer that happens to randomize must still classify as a printer.
        dtype, _ = classify(ports=[9100, 631], vendor="", mac_randomized=True)
        assert dtype == "printer"

    def test_randomized_mac_does_not_outvote_a_gateway(self):
        dtype, _ = classify(ports=[80], vendor="", is_gateway=True,
                            mac_randomized=True)
        assert dtype == "router"

    def test_default_keeps_existing_callers_unchanged(self):
        # mac_randomized is keyword-only-by-default; omitting it must behave
        # exactly as before this phase.
        assert classify(ports=[3389, 135, 445]) == classify(
            ports=[3389, 135, 445], mac_randomized=False)


class TestIdentityReachesTheDeviceRecord:
    """The discovery seam — pure logic is worthless if it never reaches a host.

    The Phase A audit found exactly this class of defect (working code wired to
    nothing), so the seam gets covered here rather than trusted.
    """

    @staticmethod
    def _quiet(monkeypatch):
        """Silence every network probe so only identity logic is under test."""
        from backend.core import network as net
        monkeypatch.setattr(net, "_quick_scan", lambda ip: [])
        monkeypatch.setattr(net, "_get_hostname", lambda ip: "")
        monkeypatch.setattr(net, "_netbios_name", lambda ip: "")
        monkeypatch.setattr(net, "_upnp_name", lambda ip: "")
        return net

    def test_randomized_mac_host_is_labelled_not_left_blank(self, monkeypatch):
        # The exact live-network case: a phone that answers nothing and whose
        # MAC resolves to no vendor. Before this phase it rendered as a blank.
        net = self._quiet(monkeypatch)
        host = net._scan_and_fingerprint_host(
            "192.168.0.201", mac="52:9a:1b:2c:3d:4e", is_gw=False,
            is_self=False, disc_method="arp_table", ttl=0, ms=1.0,
        )
        assert host.mac_randomized is True
        assert host.mac_kind == KIND_LOCAL
        assert host.identity_note == identity.PRIVATE_LABEL
        assert host.vendor == ""              # correct — nothing is registered
        assert host.device_name == "Private device"   # not a bare IP

    def test_normal_host_carries_no_private_label(self, monkeypatch):
        net = self._quiet(monkeypatch)
        host = net._scan_and_fingerprint_host(
            "192.168.0.5", mac="cc:2d:21:a1:b2:c3", is_gw=True, is_self=False,
            disc_method="arp_table", ttl=64, ms=1.0,
        )
        assert host.mac_randomized is False
        assert host.mac_kind == KIND_GLOBAL
        assert host.identity_note == ""

    def test_ttl_evidence_lands_on_the_host(self, monkeypatch):
        net = self._quiet(monkeypatch)
        host = net._scan_and_fingerprint_host(
            "192.168.0.7", mac="", is_gw=False, is_self=False,
            disc_method="ping", ttl=125, ms=2.0,
        )
        assert host.ttl_initial == 128
        assert host.ttl_hops == 3
        assert host.os_hint == "Windows"

    def test_arp_discovered_host_has_no_ttl_evidence(self, monkeypatch):
        # ttl=0 means "no ICMP reply", not "TTL was zero" — must stay empty
        # rather than inventing a hop count.
        net = self._quiet(monkeypatch)
        host = net._scan_and_fingerprint_host(
            "192.168.0.8", mac="", is_gw=False, is_self=False,
            disc_method="arp_table", ttl=0, ms=1.0,
        )
        assert host.ttl_initial == 0 and host.ttl_hops == 0

    def test_missing_mac_does_not_claim_randomization(self, monkeypatch):
        # Remote hosts carry no MAC at all (routing reality). "No MAC" must not
        # render as "concealed" — that would invent a finding.
        net = self._quiet(monkeypatch)
        host = net._scan_and_fingerprint_host(
            "8.8.8.8", mac="", is_gw=False, is_self=False,
            disc_method="tcp", ttl=0, ms=10.0,
        )
        assert host.mac_randomized is False
        assert host.mac_kind == KIND_UNKNOWN
        assert host.identity_note == ""

    def test_api_node_serialises_the_identity_fields(self, monkeypatch):
        from backend.api.network_discovery import _host_node
        net = self._quiet(monkeypatch)
        host = net._scan_and_fingerprint_host(
            "192.168.0.201", mac="8e:00:11:22:33:44", is_gw=False,
            is_self=False, disc_method="arp_table", ttl=63, ms=1.0,
        )
        node = _host_node(host)
        assert node["mac_randomized"] is True
        assert node["mac_kind"] == KIND_LOCAL
        assert "randomized MAC" in node["identity_note"]
        assert node["ttl_initial"] == 64
        assert node["ttl_hops"] == 1
