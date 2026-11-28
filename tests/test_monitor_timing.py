"""Session 3 Phase 2 — monitor loop timing: interruptible Stop + quiet timer.

Two jobs, one structural fix to `_run_monitor()`. What these tests protect:

* **Stop was not interruptible.** The loop blocked inside `discover_network()`,
  which has no cancel hook, so a Stop pressed mid-scan was ignored until that
  scan returned — measured 37-47s on a real /24. `discover_network` now takes a
  `should_stop` predicate polled between units of work.
* **Nothing ever went quiet on its own.** The redraw was gated behind
  `if not changed: continue`, and a device going quiet produces no change — its
  silence *is* the event. On a settled network an unplugged device stayed drawn
  as live indefinitely.
* **The two questions are separate.** "Is it on the map?" stays
  `PRESENCE_WINDOW` (600s); "is it talking?" is the new `QUIET_WINDOW` (40s).
  Collapsing them into one short window would drop present devices between
  their own announcements (SSDP max-age=60, mDNS ~120s) — the regression this
  design exists to avoid.

Everything here is offline: no sensor is started, no socket is opened, and the
clock is passed in wherever a rule depends on it.
"""
from __future__ import annotations

import time

from backend.core import network, passive
from backend.core.passive import Observation, PRESENCE_WINDOW, QUIET_WINDOW


# ── The two-tier presence rule ────────────────────────────────────────────

def test_quiet_window_is_shorter_than_presence_window():
    """The tiers must not be collapsed into one.

    If these ever became equal, "quiet" and "gone" would be the same event and
    the design would be back to trading presence accuracy against UI latency.
    """
    assert QUIET_WINDOW < PRESENCE_WINDOW


def test_quiet_window_lands_in_the_requested_band():
    """User asked for a device going quiet to show within 30-45s."""
    assert 30.0 <= QUIET_WINDOW <= 45.0


def test_recently_heard_host_is_present_and_not_quiet():
    now = 1_000_000.0
    obs = Observation(ip="10.0.0.5", last_seen=now - 5)
    assert obs.is_fresh(now) is True
    assert obs.is_quiet(now) is False


def test_host_silent_past_quiet_window_is_quiet_but_still_present():
    """The whole point of two tiers: quiet does not mean removed.

    A device silent for 60s is normal — SSDP announcements carry max-age=60 and
    mDNS records ~120s — so it must dim without leaving the map.
    """
    now = 1_000_000.0
    obs = Observation(ip="10.0.0.5", last_seen=now - (QUIET_WINDOW + 20))
    assert obs.is_quiet(now) is True
    assert obs.is_fresh(now) is True, "a quiet device must stay on the map"


def test_host_silent_past_presence_window_is_both_quiet_and_absent():
    now = 1_000_000.0
    obs = Observation(ip="10.0.0.5", last_seen=now - (PRESENCE_WINDOW + 60))
    assert obs.is_quiet(now) is True
    assert obs.is_fresh(now) is False


def test_never_heard_host_is_not_quiet():
    """`last_seen == 0` means the sensor never heard it — not that it went quiet.

    Hosts found by ARP or ping are never overheard at all. Reporting them quiet
    would dim the entire map on a network where multicast is blocked.
    """
    obs = Observation(ip="10.0.0.5", last_seen=0.0)
    assert obs.is_quiet() is False
    assert obs.is_fresh() is False


def test_is_quiet_boundary_is_exclusive():
    """Exactly at the window is still talking; past it is quiet."""
    now = 1_000_000.0
    assert Observation(ip="a", last_seen=now - QUIET_WINDOW).is_quiet(now) is False
    assert Observation(ip="a", last_seen=now - QUIET_WINDOW - 0.1).is_quiet(now) is True


# ── The API-side helper that flattens the same rule ───────────────────────

class _FakeHost:
    """Minimal stand-in for a DiscoveredHost — only the fields `_is_quiet` reads."""

    def __init__(self, last_seen=0.0, is_self=False, latency_ms=0.0, open_ports=None):
        self.last_seen = last_seen
        self.is_self = is_self
        self.latency_ms = latency_ms
        self.open_ports = open_ports or []


def test_api_is_quiet_matches_observation_rule_for_passive_only_hosts():
    """`_host_node` has only flattened fields, not an Observation.

    For a host with no active evidence, the API-layer wrapper must fall back
    to exactly the Observation rule, or a node could render quiet while the
    sensor considers it talking.
    """
    from backend.api.network_discovery import _is_quiet

    now = time.time()
    assert _is_quiet(_FakeHost(last_seen=0.0)) is False                    # never heard
    assert _is_quiet(_FakeHost(last_seen=now)) is False                    # just heard
    assert _is_quiet(_FakeHost(last_seen=now - QUIET_WINDOW - 5)) is True  # gone quiet

    # Same inputs, same answers as the Observation rule.
    for age in (0.0, 5.0, QUIET_WINDOW - 1, QUIET_WINDOW + 1, 300.0):
        ts = now - age
        obs = Observation(ip="10.0.0.9", last_seen=ts)
        assert _is_quiet(_FakeHost(last_seen=ts)) == obs.is_quiet(now), f"disagreement at age {age}"


def test_is_self_host_never_quiet_even_when_long_silent():
    """The host running Argus cannot be absent — S4 P1's main fix.

    A router or the user's own laptop rarely announces over mDNS and can sit
    well past QUIET_WINDOW without a single broadcast; `is_self` must outrank
    that silence.
    """
    from backend.api.network_discovery import _is_quiet

    now = time.time()
    h = _FakeHost(last_seen=now - QUIET_WINDOW - 500, is_self=True)
    assert _is_quiet(h) is False


def test_probe_answered_host_never_quiet_even_when_long_silent():
    """A direct probe response outranks passive silence.

    latency_ms == 0 is the "not measured" sentinel (S3 P3), not a real 0ms
    reading — only a truthy latency or a non-empty open_ports list counts as
    an answer.
    """
    from backend.api.network_discovery import _is_quiet

    now = time.time()
    stale = now - QUIET_WINDOW - 500

    assert _is_quiet(_FakeHost(last_seen=stale, latency_ms=12.5)) is False
    assert _is_quiet(_FakeHost(last_seen=stale, open_ports=[80, 443])) is False

    # latency_ms == 0 (the sentinel) must NOT be treated as an answer.
    assert _is_quiet(_FakeHost(last_seen=stale, latency_ms=0.0)) is True


def test_quiet_sweep_interval_is_short_enough_to_hit_the_band():
    """The independent timer must fire well inside QUIET_WINDOW.

    If the sweep were slower than the window, a device could sit quiet for a
    whole extra interval before anything re-evaluated it, pushing the visible
    transition outside the 30-45s the user asked for.
    """
    from backend.api.network_discovery import QUIET_SWEEP_INTERVAL

    assert QUIET_SWEEP_INTERVAL < QUIET_WINDOW


# ── discover_network's cancel hook ────────────────────────────────────────

def test_discover_network_accepts_should_stop():
    """The parameter exists and is keyword-callable (the monitor passes it so)."""
    import inspect

    sig = inspect.signature(network.discover_network)
    assert "should_stop" in sig.parameters
    assert sig.parameters["should_stop"].default is None


def test_discover_network_stops_before_fingerprinting(monkeypatch):
    """A cancel must abandon the scan, not run it to completion.

    The fingerprint loop is the dominant cost (TCP connects, banner reads, TLS
    per host), so a canceller that returns True must prevent those calls
    entirely rather than merely discarding their results.
    """
    monkeypatch.setattr(network, "get_local_subnet", lambda: ("10.0.0.2", "10.0.0.0/30"))
    monkeypatch.setattr(network, "get_discovery_mode", lambda: "ping")
    monkeypatch.setattr(network, "_arp_table_read", lambda subnet: [("10.0.0.1", "aa:bb:cc:dd:ee:ff")])
    monkeypatch.setattr(network, "_probe_host", lambda ip: (True, 1.0, "ping", 64))
    monkeypatch.setattr(network, "_mdns_by_ip", lambda: {})
    monkeypatch.setattr(network, "_passive_by_ip", lambda: {})

    called = []

    def _never(*a, **kw):
        called.append(a)
        raise AssertionError("fingerprint ran despite cancellation")

    monkeypatch.setattr(network, "_scan_and_fingerprint_host", _never)

    hosts, _mode, _gw = network.discover_network(
        subnet="10.0.0.0/30", should_stop=lambda: True,
    )
    assert hosts == []
    assert called == []


def test_discover_network_completes_when_not_cancelled(monkeypatch):
    """The cancel path must not break the normal one."""
    monkeypatch.setattr(network, "get_local_subnet", lambda: ("10.0.0.2", "10.0.0.0/30"))
    monkeypatch.setattr(network, "get_discovery_mode", lambda: "ping")
    monkeypatch.setattr(network, "_arp_table_read", lambda subnet: [("10.0.0.1", "aa:bb:cc:dd:ee:ff")])
    monkeypatch.setattr(network, "_probe_host", lambda ip: (False, 0.0, "", 0))
    monkeypatch.setattr(network, "_mdns_by_ip", lambda: {})
    monkeypatch.setattr(network, "_passive_by_ip", lambda: {})
    monkeypatch.setattr(
        network, "_scan_and_fingerprint_host",
        lambda ip, mac, is_gw, is_self, m, ttl, ms, **kw:
            network.DiscoveredHost(ip=ip, mac=mac),
    )

    hosts, _mode, _gw = network.discover_network(subnet="10.0.0.0/30")
    assert [h.ip for h in hosts] == ["10.0.0.1"]

    # …and an explicit "keep going" predicate behaves identically.
    hosts2, _, _ = network.discover_network(
        subnet="10.0.0.0/30", should_stop=lambda: False,
    )
    assert [h.ip for h in hosts2] == ["10.0.0.1"]


def test_broken_should_stop_does_not_kill_the_scan(monkeypatch):
    """A raising predicate must fail toward "keep going", not abort the scan."""
    monkeypatch.setattr(network, "get_local_subnet", lambda: ("10.0.0.2", "10.0.0.0/30"))
    monkeypatch.setattr(network, "get_discovery_mode", lambda: "ping")
    monkeypatch.setattr(network, "_arp_table_read", lambda subnet: [("10.0.0.1", "aa:bb:cc:dd:ee:ff")])
    monkeypatch.setattr(network, "_probe_host", lambda ip: (False, 0.0, "", 0))
    monkeypatch.setattr(network, "_mdns_by_ip", lambda: {})
    monkeypatch.setattr(network, "_passive_by_ip", lambda: {})
    monkeypatch.setattr(
        network, "_scan_and_fingerprint_host",
        lambda ip, mac, is_gw, is_self, m, ttl, ms, **kw:
            network.DiscoveredHost(ip=ip, mac=mac),
    )

    def _explode():
        raise RuntimeError("canceller blew up")

    hosts, _, _ = network.discover_network(subnet="10.0.0.0/30", should_stop=_explode)
    assert [h.ip for h in hosts] == ["10.0.0.1"]


# ── The node payload carries the flag ─────────────────────────────────────

def test_host_node_reports_quiet(monkeypatch):
    """The frontend dims from this field, so it must be on every node."""
    from backend.api.network_discovery import _host_node

    heard = network.DiscoveredHost(ip="10.0.0.7", last_seen=time.time())
    silent = network.DiscoveredHost(ip="10.0.0.8",
                                    last_seen=time.time() - QUIET_WINDOW - 30)
    never = network.DiscoveredHost(ip="10.0.0.9", last_seen=0.0)

    assert _host_node(heard)["quiet"] is False
    assert _host_node(silent)["quiet"] is True
    assert _host_node(never)["quiet"] is False
