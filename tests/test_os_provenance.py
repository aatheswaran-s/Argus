"""Session 3 Phase 3 — detail-panel honesty: OS provenance + TTL-64 synthesis.

Job 7 in two halves, both backend-side because that is where the evidence
actually lives:

* **The panel showed every OS label as an equally solid fact.** An OS a service
  announced in its own banner and an OS guessed from a packet TTL were rendered
  identically. `_detect_os` now returns the *tier* that produced the label
  alongside it (`OS_SOURCE_*`), which the UI uses to mark an inference as one.
* **TTL 64 was shown raw beside a device type that already narrowed it.**
  TTL 64 is genuinely Linux / Android / macOS — `identity` is right to say so
  when TTL is the only evidence. But when the classifier has independently
  settled on "mobile", the panel had two findings and refused to combine them.
  `_TTL64_BY_TYPE` intersects the two, and only for types where the
  intersection is actually narrower.
* **This machine is the one host that can be asked rather than inferred.**
  `selfhost.local_os_name()` reads the real OS, tagged `self` so the UI can
  present it as fact — the same honesty `type_source` already gives the type.

Everything here is offline: no probe is sent and no host is contacted. The one
test that touches the real platform asserts only shape, not this machine's
identity, so it holds on any CI runner.
"""
from __future__ import annotations

import platform

from backend.core import network, selfhost


# ── Evidence tiers: the label AND where it came from ──────────────────────

class TestOsSourceTiers:
    """Every tier reports itself, so the UI never has to guess how solid a
    label is. The order matters: a stronger signal must win outright."""

    def test_banner_is_first_hand(self):
        class Info:
            http_server = "Ubuntu"
            ssh_banner = ""
            http_title = ""
            ftp_banner = ""
            tls_issuer = ""
        os_hint, src = network._detect_os([80], ttl=64, vendor="", info=Info())
        assert src == network.OS_SOURCE_BANNER
        assert os_hint

    def test_vendor_tier(self):
        assert network._detect_os([80], ttl=64, vendor="Apple") == \
            ("iOS", network.OS_SOURCE_VENDOR)

    def test_ports_tier(self):
        os_hint, src = network._detect_os([22, 80], ttl=0, vendor="")
        assert (os_hint, src) == ("Linux", network.OS_SOURCE_PORTS)

    def test_ttl_tier_when_nothing_else_speaks(self):
        # No ports, no vendor, no banner — TTL is all we have.
        os_hint, src = network._detect_os([], ttl=128, vendor="")
        assert (os_hint, src) == ("Windows", network.OS_SOURCE_TTL)

    def test_type_tier_is_the_weakest_and_last(self):
        # ARP-discovered host: no TTL, no ports, no banner. Only the classified
        # type remains, and it is reported as such rather than as a finding.
        os_hint, src = network._detect_os([], ttl=0, vendor="", device_type="printer")
        assert src == network.OS_SOURCE_TYPE
        assert os_hint

    def test_no_signal_at_all_reports_no_source(self):
        # An unclassified silent host must yield "" for BOTH — a blank label
        # with a source attached would let the UI render provenance for nothing.
        assert network._detect_os([], ttl=0, vendor="") == ("", "")

    def test_banner_outranks_ttl(self):
        """The tier is not just a label — it must reflect who actually won."""
        class Info:
            http_server = "Ubuntu"
            ssh_banner = ""
            http_title = ""
            ftp_banner = ""
            tls_issuer = ""
        # TTL 128 says Windows; the banner says otherwise and must win.
        os_hint, src = network._detect_os([80], ttl=128, vendor="", info=Info())
        assert src == network.OS_SOURCE_BANNER
        assert os_hint != "Windows"


# ── Job 7: TTL 64 narrowed by an independently-classified device type ─────

class TestTtl64Synthesis:
    def test_mobile_collapses_the_three_way_ambiguity(self):
        os_hint, src = network._detect_os([], ttl=64, vendor="", device_type="mobile")
        assert src == network.OS_SOURCE_TTL_TYPE
        assert os_hint == "Android (likely)"
        # The raw three-way string is exactly what this job removed.
        assert "/" not in os_hint

    def test_narrowed_label_is_marked_as_inference(self):
        """Two weak signals agreeing is still not a fact — say "likely"."""
        for dtype in ("mobile", "tv", "printer", "iot", "router"):
            os_hint, _ = network._detect_os([], ttl=64, vendor="", device_type=dtype)
            assert "likely" in os_hint.lower(), dtype

    def test_unknown_type_keeps_the_honest_three_way_label(self):
        # Nothing narrows it, so listing all three families is correct.
        os_hint, src = network._detect_os([], ttl=64, vendor="", device_type="")
        assert (os_hint, src) == ("Linux / Android / macOS", network.OS_SOURCE_TTL)

    def test_desktop_is_deliberately_not_narrowed(self):
        """A desktop on TTL 64 is still Linux-or-macOS. Narrowing it would be
        inventing precision the evidence does not support."""
        os_hint, src = network._detect_os([], ttl=64, vendor="", device_type="desktop")
        assert (os_hint, src) == ("Linux / Android / macOS", network.OS_SOURCE_TTL)

    def test_windows_ttl_is_untouched_by_type(self):
        # Only TTL 64 is ambiguous. 128 already means Windows on its own, so the
        # device type must not be allowed to rewrite it.
        os_hint, src = network._detect_os([], ttl=128, vendor="", device_type="mobile")
        assert (os_hint, src) == ("Windows", network.OS_SOURCE_TTL)

    def test_network_device_ttl_is_untouched_by_type(self):
        os_hint, src = network._detect_os([], ttl=255, vendor="", device_type="router")
        assert (os_hint, src) == ("Network Device", network.OS_SOURCE_TTL)

    def test_synthesis_does_not_outrank_a_real_signal(self):
        """The narrowing lives at the TTL tier and must not jump the queue —
        a port heuristic that names an OS still wins."""
        os_hint, src = network._detect_os([22, 80], ttl=64, vendor="",
                                          device_type="mobile")
        assert src == network.OS_SOURCE_PORTS

    def test_hops_do_not_break_the_narrowing(self):
        # Observed 62 → initial 64, 2 hops. The bucket is what matters, not the
        # raw value, so the synthesis must still fire.
        os_hint, src = network._detect_os([], ttl=62, vendor="", device_type="mobile")
        assert (os_hint, src) == ("Android (likely)", network.OS_SOURCE_TTL_TYPE)


# ── The one host that can be asked instead of inferred ────────────────────

class TestLocalOsName:
    def test_returns_a_plausible_name_on_this_platform(self):
        selfhost.local_os_name.cache_clear()
        name = selfhost.local_os_name()
        system = platform.system().lower()
        if system in ("windows", "linux", "darwin"):
            assert name, "a supported platform must name itself"
            assert name.startswith(
                {"windows": "Windows", "linux": "Linux", "darwin": "macOS"}[system])
        else:
            assert name == ""

    def test_linux_release_is_not_appended(self):
        """Linux's release is the kernel string. "Linux 6.8.0-45-generic" is
        true but useless here; "Linux" is the honest answer at this
        granularity."""
        selfhost.local_os_name.cache_clear()
        name = selfhost.local_os_name()
        if platform.system().lower() == "linux":
            assert name == "Linux"

    def test_never_raises_when_the_platform_lies(self, monkeypatch):
        selfhost.local_os_name.cache_clear()
        monkeypatch.setattr(platform, "system", lambda: (_ for _ in ()).throw(OSError))
        assert selfhost.local_os_name() == ""
        selfhost.local_os_name.cache_clear()

    def test_unknown_platform_degrades_to_empty(self, monkeypatch):
        """Falling back to the inference chain is correct; guessing is not."""
        selfhost.local_os_name.cache_clear()
        monkeypatch.setattr(platform, "system", lambda: "Plan9")
        assert selfhost.local_os_name() == ""
        selfhost.local_os_name.cache_clear()

    def test_is_cached_like_local_device_type(self):
        """Discovery calls this once per scanned host; a /24 sweep must not
        re-probe 254 times. Same reasoning as local_device_type."""
        selfhost.local_os_name.cache_clear()
        selfhost.local_os_name()
        assert selfhost.local_os_name.cache_info().currsize == 1


# ── The field survives to the API payload ─────────────────────────────────

class TestOsSourceReachesThePayload:
    def test_discovered_host_carries_os_source(self):
        h = network.DiscoveredHost(ip="10.0.0.5", os_source=network.OS_SOURCE_TTL)
        assert h.os_source == network.OS_SOURCE_TTL

    def test_defaults_to_empty_so_old_paths_stay_valid(self):
        # Synthetic hosts and the inferred-gateway node never set it; an empty
        # source must mean "no provenance shown", not a crash or a fake tier.
        assert network.DiscoveredHost(ip="10.0.0.5").os_source == ""

    def test_host_node_serialises_os_source(self):
        from backend.api.network_discovery import _host_node
        h = network.DiscoveredHost(ip="10.0.0.5", os_hint="Android (likely)",
                                   os_source=network.OS_SOURCE_TTL_TYPE)
        node = _host_node(h)
        assert node["os_source"] == network.OS_SOURCE_TTL_TYPE
        assert node["os_hint"] == "Android (likely)"
