"""Tests for S2 Phase D — classifier bug fixes + the is_self hard-pin.

Three distinct defects are covered here, and the first two are the reason the
phase exists:

1. **monitor → server.** A Windows machine advertising `_smb` over mDNS and
   running SSH beside a web port scored server 1 + server 1 = 2 against
   desktop's 1, so the user's own PC was drawn on the map as a server.

2. **Dishonest confidence.** `contenders` only counted votes of weight >= 2, so
   a losing weight-1 vote registered as *no disagreement at all* — the wrong
   answer above was reported as "high".

3. **is_self was inert.** The flag was plumbed from discovery into
   `DiscoveredHost` and consumed by nothing. The local machine is the one host
   whose chassis the OS will simply state, and we were guessing at it.

The chassis probes are exercised through their pure `_from_*` mappers so the
suite stays offline and platform-independent; `local_device_type()` itself is
tested via monkeypatched platform dispatch.
"""
import pytest

from backend.core import fingerprint as fp
from backend.core import selfhost as sh
from backend.core.fingerprint import ServiceInfo


def _svc(*services) -> ServiceInfo:
    """A ServiceInfo advertising the given mDNS service types."""
    info = ServiceInfo()
    info.mdns_services = list(services)
    return info


# ---------------------------------------------------------------------------
# 1. The monitor → server misclassification
# ---------------------------------------------------------------------------

class TestWindowsNotServer:
    """Windows signals must dominate stacked weak server heuristics."""

    def test_the_reported_bug(self):
        # The exact shape that mislabelled the user's PC: Windows RPC/SMB +
        # NetBIOS, `_smb` advertised over Bonjour, and SSH beside port 80.
        dtype, conf = fp.classify(
            ports=[22, 80, 135, 445, 139], vendor="", info=_svc("_smb._tcp"),
        )
        assert dtype == "desktop"
        assert conf == "high"

    def test_smb_advertisement_alone_is_not_a_server(self):
        # Every Windows box with a shared folder advertises _smb.
        dtype, _ = fp.classify(ports=[135, 445], vendor="", info=_svc("_smb._tcp"))
        assert dtype == "desktop"

    def test_ssh_plus_web_does_not_beat_windows(self):
        # OpenSSH is a Windows optional feature and any dev server opens 80.
        dtype, _ = fp.classify(ports=[22, 80, 135, 445], vendor="")
        assert dtype == "desktop"

    def test_time_machine_on_a_mac_is_not_a_server(self):
        dtype, _ = fp.classify(
            ports=[139, 445], vendor="", info=_svc("_adisk._tcp", "_smb._tcp"),
        )
        assert dtype == "desktop"

    def test_laptop_name_still_wins_over_desktop(self):
        dtype, _ = fp.classify(ports=[135, 445], vendor="Lenovo",
                               custom_name="Johns-ThinkPad", info=_svc("_smb._tcp"))
        assert dtype == "laptop"

    # ── the signals that must still reach "server" ───────────────────────

    def test_real_nas_still_classifies_as_server(self):
        # Same _smb + ssh/web evidence, but with no Windows stack behind it —
        # nothing suppresses the server vote and it should still win.
        dtype, _ = fp.classify(ports=[22, 80], vendor="", info=_svc("_smb._tcp"))
        assert dtype == "server"

    def test_linux_ssh_plus_web_still_server(self):
        dtype, _ = fp.classify(ports=[22, 80], vendor="")
        assert dtype == "server"

    def test_esxi_on_windows_ports_still_server(self):
        # A purpose signal (hypervisor) outranks the OS stack it runs on.
        dtype, _ = fp.classify(ports=[902, 443, 135, 445], vendor="")
        assert dtype == "server"

    def test_database_engine_still_server(self):
        dtype, _ = fp.classify(ports=[1433, 135, 445], vendor="")
        assert dtype == "server"

    def test_server_hostname_plus_windows_is_not_deadlocked(self):
        # weight 2 (windows) vs weight 1 (name) → desktop, not "unknown".
        dtype, _ = fp.classify(ports=[135, 445], vendor="", hostname="fileserver")
        assert dtype in ("desktop", "server")
        assert dtype != "unknown"


# ---------------------------------------------------------------------------
# 2. Confidence must account for every disagreeing vote
# ---------------------------------------------------------------------------

class TestHonestConfidence:

    def test_contested_win_is_not_high(self):
        # ESXi (3) vs the Windows stack (2): server wins, but something real
        # disagrees, so "high" would overstate it.
        dtype, conf = fp.classify(ports=[902, 135, 445], vendor="")
        assert dtype == "server"
        assert conf == "medium"

    def test_uncontested_win_is_still_high(self):
        dtype, conf = fp.classify(ports=[135, 445], vendor="")
        assert dtype == "desktop"
        assert conf == "high"

    def test_weak_losing_vote_now_counts_as_disagreement(self):
        # printer (2, from port 9100) against a weight-1 iot vendor hint.
        dtype, conf = fp.classify(ports=[9100], vendor="espressif")
        assert conf != "high"

    def test_strong_tie_still_returns_unknown(self):
        # Two weight-2 signals deadlocked → we are not sure enough to answer.
        dtype, conf = fp.classify(
            ports=[9100], vendor="", info=_svc("_airplay._tcp"),
        )
        assert dtype == "unknown"
        assert conf == "low"

    def test_no_signal_still_unknown(self):
        assert fp.classify(ports=[], vendor="") == ("unknown", "unknown")


# ---------------------------------------------------------------------------
# 3. Chassis mapping — SMBIOS codes (Windows CIM + Linux DMI share this table)
# ---------------------------------------------------------------------------

class TestChassisMapping:

    @pytest.mark.parametrize("code,expected", [
        ("3", "desktop"),    # Desktop
        ("6", "desktop"),    # Mini tower
        ("7", "desktop"),    # Tower
        ("13", "desktop"),   # All-in-one
        ("35", "desktop"),   # Mini PC
        ("9", "laptop"),     # Laptop
        ("10", "laptop"),    # Notebook — what the dev machine reports
        ("14", "laptop"),    # Sub-notebook
        ("30", "laptop"),    # Tablet
        ("31", "laptop"),    # Convertible
        ("17", "server"),    # Main server chassis
        ("23", "server"),    # Rack mount
        ("28", "server"),    # Blade
    ])
    def test_known_codes(self, code, expected):
        assert sh._from_chassis_code(code).device_type == expected

    @pytest.mark.parametrize("code", [
        "",      # field absent
        "1",     # "Other" — what most VMs report
        "2",     # "Unknown"
        "12",    # Docking station — an enclosure, not a computer
        "18",    # Expansion chassis
        "21",    # Peripheral chassis
        "x",     # not a number
        "999",   # outside the spec
    ])
    def test_vague_or_bad_codes_yield_nothing(self, code):
        """An unsure probe must return empty so the classifier still decides."""
        result = sh._from_chassis_code(code)
        assert result.device_type == ""
        assert not result.known

    def test_windows_returns_an_array(self):
        # Win32_SystemEnclosure.ChassisTypes is an array; we join it with commas.
        assert sh._from_chassis_code("10,3").device_type == "laptop"

    def test_tolerates_whitespace_and_braces(self):
        assert sh._from_chassis_code("  {10}\n").device_type == "laptop"

    def test_first_mappable_code_wins(self):
        # A leading vague code must not block a usable one behind it.
        assert sh._from_chassis_code("1,17").device_type == "server"

    def test_records_its_evidence(self):
        result = sh._from_chassis_code("10")
        assert result.source == "chassis"
        assert result.detail == "chassis 10"
        assert result.known


class TestMacModelMapping:

    @pytest.mark.parametrize("model,expected", [
        ("MacBookPro18,3", "laptop"),
        ("MacBookAir10,1", "laptop"),
        ("Macmini9,1", "desktop"),
        ("iMac21,1", "desktop"),
        ("MacStudio13,1", "desktop"),
        ("MacPro7,1", "desktop"),
        ("Xserve3,1", "server"),
    ])
    def test_known_models(self, model, expected):
        assert sh._from_mac_model(model).device_type == expected

    @pytest.mark.parametrize("model", ["", "   ", "VMware7,1", "Unknown"])
    def test_unknown_models_yield_nothing(self, model):
        assert sh._from_mac_model(model).device_type == ""

    def test_records_its_evidence(self):
        result = sh._from_mac_model("MacBookPro18,3")
        assert result.source == "hw.model"
        assert result.detail == "MacBookPro18,3"


# ---------------------------------------------------------------------------
# 4. Platform dispatch + failure behaviour
# ---------------------------------------------------------------------------

class TestLocalDeviceType:

    @pytest.fixture(autouse=True)
    def _clear_cache(self):
        # local_device_type() is lru_cached for the process lifetime, so each
        # test must start from a cold probe.
        sh.local_device_type.cache_clear()
        yield
        sh.local_device_type.cache_clear()

    def test_dispatches_to_windows(self, monkeypatch):
        monkeypatch.setattr(sh.platform, "system", lambda: "Windows")
        monkeypatch.setattr(sh, "_run", lambda *a, **k: "10")
        assert sh.local_device_type().device_type == "laptop"

    def test_dispatches_to_macos(self, monkeypatch):
        monkeypatch.setattr(sh.platform, "system", lambda: "Darwin")
        monkeypatch.setattr(sh, "_run", lambda *a, **k: "Macmini9,1")
        assert sh.local_device_type().device_type == "desktop"

    def test_dispatches_to_linux(self, monkeypatch, tmp_path):
        monkeypatch.setattr(sh.platform, "system", lambda: "Linux")
        monkeypatch.setattr(sh, "_probe_linux",
                            lambda: sh._from_chassis_code("17"))
        assert sh.local_device_type().device_type == "server"

    def test_unknown_platform_yields_nothing(self, monkeypatch):
        monkeypatch.setattr(sh.platform, "system", lambda: "FreeBSD")
        assert not sh.local_device_type().known

    def test_probe_failure_never_raises(self, monkeypatch):
        """A dead WMI service must degrade to "" — never into discovery."""
        monkeypatch.setattr(sh.platform, "system", lambda: "Windows")

        def _boom(*a, **k):
            raise OSError("wmi is having a day")

        monkeypatch.setattr(sh, "_run", _boom)
        assert not sh.local_device_type().known

    def test_result_is_cached(self, monkeypatch):
        """One /24 sweep must not spawn 254 PowerShell processes."""
        calls = []
        monkeypatch.setattr(sh.platform, "system", lambda: "Windows")
        monkeypatch.setattr(sh, "_run",
                            lambda *a, **k: (calls.append(1), "10")[1])
        for _ in range(50):
            sh.local_device_type()
        assert len(calls) == 1

    def test_run_swallows_a_missing_binary(self):
        assert sh._run(["definitely-not-a-real-binary-xyz"]) == ""


# ---------------------------------------------------------------------------
# 5. The discovery seam — is_self actually overrides the classifier
# ---------------------------------------------------------------------------

class TestIsSelfHardPin:
    """`_scan_and_fingerprint_host` must prefer the OS's answer for is_self."""

    @pytest.fixture(autouse=True)
    def _no_network(self, monkeypatch):
        """Stub every probe so the seam is tested without touching the wire."""
        from backend.core import network as nw
        # Ports that would otherwise classify this host as a server.
        monkeypatch.setattr(nw, "_quick_scan", lambda ip: [22, 80, 135, 445])
        monkeypatch.setattr(nw, "_get_hostname", lambda ip: "")
        monkeypatch.setattr(nw, "_netbios_name", lambda ip: "")
        monkeypatch.setattr(nw, "_upnp_name", lambda ip: "")
        self.nw = nw
        yield

    def _host(self, is_self=True, is_gw=False):
        return self.nw._scan_and_fingerprint_host(
            "192.168.0.50", "aa:bb:cc:dd:ee:ff", is_gw, is_self, "arp_table", 0, 1.0,
        )

    def test_self_is_pinned_to_the_chassis_type(self, monkeypatch):
        monkeypatch.setattr(self.nw._selfhost, "local_device_type",
                            lambda: sh.SelfHost("laptop", "chassis", "chassis 10"))
        h = self._host(is_self=True)
        assert h.device_type == "laptop"
        assert h.confidence == "high"
        assert h.type_source == "chassis"
        assert h.type_evidence == "chassis 10"

    def test_other_hosts_are_untouched(self, monkeypatch):
        monkeypatch.setattr(self.nw._selfhost, "local_device_type",
                            lambda: sh.SelfHost("laptop", "chassis", "chassis 10"))
        h = self._host(is_self=False)
        # The classifier's own verdict, and no borrowed evidence.
        assert h.type_source == ""
        assert h.type_evidence == ""
        assert h.device_type != "laptop"

    def test_falls_back_to_the_classifier_when_the_probe_is_unsure(self, monkeypatch):
        """An empty probe must leave the classifier's answer alone."""
        monkeypatch.setattr(self.nw._selfhost, "local_device_type", sh.SelfHost)
        h = self._host(is_self=True)
        assert h.device_type == "desktop"      # classifier, not the pin
        assert h.type_source == ""

    def test_gateway_wins_over_the_chassis_pin(self, monkeypatch):
        """A machine routing the segment is a router whatever box it ships in."""
        monkeypatch.setattr(self.nw._selfhost, "local_device_type",
                            lambda: sh.SelfHost("laptop", "chassis", "chassis 10"))
        h = self._host(is_self=True, is_gw=True)
        assert h.device_type == "router"
        assert h.type_source == ""


# ---------------------------------------------------------------------------
# S5 Phase 2 — the local machine's own MAC
#
# A machine never appears in its own ARP cache (there is nothing to resolve), so
# the local host reached discovery with an empty MAC and no vendor on every
# scan. That is the wrong *source*, not a failed lookup — the OS knows its own
# hardware address. Same pattern as the chassis probes: pure parsers over real
# command output, "" when unsure.
# ---------------------------------------------------------------------------

# Real `ipconfig /all` shape, trimmed. Note the machine has three adapters, two
# of them virtual — picking the first would report a VMware MAC as the host's.
_IPCONFIG = """
Windows IP Configuration

   Host Name . . . . . . . . . . . . : DESKTOP-ARGUS

Ethernet adapter VMware Network Adapter VMnet1:

   Description . . . . . . . . . . . : VMware Virtual Ethernet Adapter
   Physical Address. . . . . . . . . : 00-50-56-C0-00-01
   IPv4 Address. . . . . . . . . . . : 192.168.198.1(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0

Wireless LAN adapter Wi-Fi:

   Description . . . . . . . . . . . : Intel(R) Wi-Fi 6 AX201
   Physical Address. . . . . . . . . : F8-54-F6-d4-e5-f6
   DHCP Enabled. . . . . . . . . . . : Yes
   IPv4 Address. . . . . . . . . . . : 192.168.0.203(Preferred)
   Default Gateway . . . . . . . . . : 192.168.0.1

Ethernet adapter Ethernet:

   Media State . . . . . . . . . . . : Media disconnected
   Physical Address. . . . . . . . . : 54-05-DB-11-22-33
"""

_IP_OUT = r"""
1: lo: <LOOPBACK,UP> mtu 65536 state UNKNOWN \    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
2: wlan0: <BROADCAST,MULTICAST,UP> mtu 1500 state UP \    link/ether f8:54:f6:d4:e5:f6 brd ff:ff:ff:ff:ff:ff
3: docker0: <NO-CARRIER,BROADCAST> mtu 1500 state DOWN \    link/ether 02:42:9d:1b:aa:bb brd ff:ff:ff:ff:ff:ff
1: lo    inet 127.0.0.1/8 scope host lo\       valid_lft forever preferred_lft forever
2: wlan0    inet 192.168.0.203/24 brd 192.168.0.255 scope global dynamic wlan0\       valid_lft 3000sec
3: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\       valid_lft forever
"""

_IFCONFIG = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether f8:54:f6:d4:e5:f6
\tinet 192.168.0.203 netmask 0xffffff00 broadcast 192.168.0.255
en1: flags=8863<UP,BROADCAST,RUNNING> mtu 1500
\tether aa:bb:cc:dd:ee:ff
\tinet 10.211.55.2 netmask 0xffffff00
"""


class TestLocalMacParsers:
    def test_windows_picks_the_adapter_holding_the_ip(self):
        assert sh._mac_from_ipconfig(_IPCONFIG, "192.168.0.203") == "F8-54-F6-d4-e5-f6"

    def test_windows_does_not_pick_a_virtual_adapter(self):
        """The VMware block comes first and would win a naive first-match."""
        assert sh._mac_from_ipconfig(_IPCONFIG, "192.168.198.1") == "00-50-56-C0-00-01"

    def test_linux_matches_iface_by_ip_then_back_to_its_ether(self):
        assert sh._mac_from_ip_addr(_IP_OUT, "192.168.0.203") == "f8:54:f6:d4:e5:f6"

    def test_linux_does_not_return_the_docker_bridge(self):
        assert sh._mac_from_ip_addr(_IP_OUT, "172.17.0.1") == "02:42:9d:1b:aa:bb"

    def test_macos_matches_the_right_interface_block(self):
        assert sh._mac_from_ifconfig(_IFCONFIG, "192.168.0.203") == "f8:54:f6:d4:e5:f6"
        assert sh._mac_from_ifconfig(_IFCONFIG, "10.211.55.2") == "aa:bb:cc:dd:ee:ff"

    def test_loopback_has_no_ether_line(self):
        assert sh._mac_from_ifconfig(_IFCONFIG, "127.0.0.1") == ""

    def test_unknown_ip_yields_empty_not_a_guess(self):
        for fn, out in ((sh._mac_from_ipconfig, _IPCONFIG),
                        (sh._mac_from_ip_addr, _IP_OUT),
                        (sh._mac_from_ifconfig, _IFCONFIG)):
            assert fn(out, "10.99.99.99") == ""
            assert fn(out, "") == ""

    def test_parsers_never_raise(self):
        for fn in (sh._mac_from_ipconfig, sh._mac_from_ip_addr, sh._mac_from_ifconfig):
            for junk in ("", "   ", "\x00\xff", "no macs here", "::::::"):
                assert fn(junk, "192.168.0.1") == ""


class TestSelfHostGetsItsMac:
    """The whole point: `is_self` must stop rendering with a blank MAC/vendor."""

    def test_discovery_fills_the_local_mac_when_arp_could_not(self, monkeypatch):
        from backend.core import network as nw
        monkeypatch.setattr(nw._selfhost, "local_mac", lambda ip: "F8-54-F6-d4-e5-f6")
        monkeypatch.setattr(nw, "_quick_scan", lambda ip: [])
        monkeypatch.setattr(nw, "_get_hostname", lambda ip: "")
        monkeypatch.setattr(nw, "_netbios_name", lambda ip: "")
        h = nw._scan_and_fingerprint_host("192.168.0.203", "", False, True, "ping", 128, 1.0)
        assert h.mac == "F8-54-F6-d4-e5-f6"
        assert h.vendor == "AzureWave"      # resolved through the real OUI table

    def test_a_non_self_host_is_never_given_the_local_mac(self, monkeypatch):
        from backend.core import network as nw
        monkeypatch.setattr(nw._selfhost, "local_mac",
                            lambda ip: (_ for _ in ()).throw(
                                AssertionError("must not be called for a stranger")))
        monkeypatch.setattr(nw, "_quick_scan", lambda ip: [])
        monkeypatch.setattr(nw, "_get_hostname", lambda ip: "")
        monkeypatch.setattr(nw, "_netbios_name", lambda ip: "")
        h = nw._scan_and_fingerprint_host("192.168.0.55", "", False, False, "ping", 64, 1.0)
        assert h.mac == ""

    def test_an_arp_resolved_mac_is_not_overwritten(self, monkeypatch):
        from backend.core import network as nw
        monkeypatch.setattr(nw._selfhost, "local_mac",
                            lambda ip: (_ for _ in ()).throw(
                                AssertionError("must not be called when a MAC is known")))
        monkeypatch.setattr(nw, "_quick_scan", lambda ip: [])
        monkeypatch.setattr(nw, "_get_hostname", lambda ip: "")
        monkeypatch.setattr(nw, "_netbios_name", lambda ip: "")
        h = nw._scan_and_fingerprint_host("192.168.0.203", "cc-2d-21-a1-b2-c3",
                                          False, True, "arp_table", 128, 1.0)
        assert h.mac == "cc-2d-21-a1-b2-c3"
