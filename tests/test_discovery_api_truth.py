"""Session 5 Phase 4 — the discovery API's claims about what it found.

Three defects, one theme: the API reported something it had not established.

1. **Two gateways.** `discover_network` classified against `all_hosts[0]` — the
   `.1` assumption — while `_build_local_map` drew the map around
   `get_default_gateway()`, the real routing-table answer. On any network whose
   gateway is not `.1` these disagree: `.1` gets the router hint that decides
   its device type, and a *different* host is drawn as the gateway. The map and
   the classifier standing behind it named two different machines.

2. **An event delivered twice.** Both SSE endpoints drain the live queue and
   then replay the buffer, which is correct only if an emit cannot straddle the
   two steps. It could: `emit` appends to the buffer *before* enqueueing, so an
   event emitted in that gap was in both the snapshot and the queue. `API.md`
   promises each event exactly once.

3. **Stats computed for nobody.** `listened_for`, `heard_while_listening` and
   `quiet` were all computed and rendered nowhere. Rendering them made a fourth
   defect matter: `listened_for` reported the *requested* window, so a scan
   stopped 12 seconds into a 75-second wait would have claimed 75.

Everything here runs offline — no interface is touched, and the passive sensor
is never started.
"""
from __future__ import annotations

import queue
import threading
import time
from unittest.mock import patch

import pytest

from backend.api.network_discovery import _build_local_map
from backend.core import network
from backend.core.network import DiscoveredHost
from backend.network_discovery_tasks import NetworkDiscoveryTask
from backend.scan_tasks import ScanTask


# ══ 1. One gateway, detected once ════════════════════════════════════════

def _stub_sweep(monkeypatch, gateway, alive=("10.0.0.1", "10.0.0.9")):
    """A discovery sweep with the network removed, on a /24 whose gateway is
    deliberately **not** `.1` unless a test asks for it."""
    monkeypatch.setattr(network, "get_local_subnet", lambda: ("10.0.0.50", "10.0.0.0/24"))
    monkeypatch.setattr(network, "get_discovery_mode", lambda: "ping")
    monkeypatch.setattr(network, "_arp_table_read",
                        lambda subnet: [(ip, "aa:bb:cc:dd:ee:ff") for ip in alive])
    monkeypatch.setattr(network, "_probe_host", lambda ip: (False, 0.0, "", 0))
    monkeypatch.setattr(network, "_mdns_by_ip", lambda: {})
    monkeypatch.setattr(network, "_passive_by_ip", lambda: {})
    monkeypatch.setattr(network, "get_default_gateway", lambda subnet=None: gateway)

    seen: dict[str, bool] = {}

    def _fake_fingerprint(ip, mac, is_gw, is_self, m, ttl, ms, **kw):
        seen[ip] = is_gw
        return DiscoveredHost(ip=ip, mac=mac, is_gateway=is_gw)

    monkeypatch.setattr(network, "_scan_and_fingerprint_host", _fake_fingerprint)
    return seen


def test_classifier_uses_the_real_gateway_not_dot_one(monkeypatch):
    """The defect itself. `.9` is the routing table's answer, so `.9` — and
    only `.9` — may be told it is the gateway."""
    seen = _stub_sweep(monkeypatch, gateway=("10.0.0.9", True))

    hosts, _mode, gw = network.discover_network(subnet="10.0.0.0/24")

    assert seen["10.0.0.9"] is True, "the real gateway must get the router hint"
    assert seen["10.0.0.1"] is False, "the .1 assumption must not get it"
    assert gw == ("10.0.0.9", True)


def test_discovery_returns_the_gateway_it_used(monkeypatch):
    """It is returned rather than recomputed downstream — that is what stops
    the map and the classifier from drifting apart again."""
    _stub_sweep(monkeypatch, gateway=("10.0.0.9", True))
    result = network.discover_network(subnet="10.0.0.0/24")
    assert len(result) == 3, "hosts, mode, gateway"
    assert result[2] == ("10.0.0.9", True)


def test_assumed_gateway_is_still_labelled_as_assumed(monkeypatch):
    """Degrading to `.1` is allowed; claiming it was detected is not."""
    _stub_sweep(monkeypatch, gateway=("10.0.0.1", False))
    _hosts, _mode, gw = network.discover_network(subnet="10.0.0.0/24")
    assert gw == ("10.0.0.1", False)


def test_subnet_with_no_usable_hosts_does_not_raise(monkeypatch):
    """`all_hosts[0]` would have raised IndexError here. `get_default_gateway`
    guards the empty case and returns "" instead."""
    _stub_sweep(monkeypatch, gateway=("", False), alive=())
    monkeypatch.setattr(network, "get_local_subnet", lambda: ("10.0.0.1", "10.0.0.1/32"))
    hosts, _mode, gw = network.discover_network(subnet="10.0.0.1/32")
    assert hosts == []
    assert gw == ("", False)


def test_build_local_map_does_not_detect_a_gateway_of_its_own(monkeypatch):
    """The second detection is gone, not merely agreeing by luck: the builder
    must not call `get_default_gateway` at all."""
    calls = []
    monkeypatch.setattr(network, "get_default_gateway",
                        lambda subnet=None: calls.append(subnet) or ("10.0.0.1", True))

    with patch("backend.api.network_discovery.record_sighting"):
        payload = _build_local_map(
            [DiscoveredHost(ip="10.0.0.9"), DiscoveredHost(ip="10.0.0.20")],
            "10.0.0.0/24", "ping", ("10.0.0.9", True),
        )

    assert calls == [], "the builder detected a gateway instead of using the one it was given"
    gw_nodes = [n for n in payload["nodes"] if n["is_gateway"]]
    assert [n["ip"] for n in gw_nodes] == ["10.0.0.9"]


def test_map_and_edges_agree_with_the_classifier(monkeypatch):
    """End to end: the host the sweep classified as the gateway is the host the
    map marks, and the host every edge points at."""
    seen = _stub_sweep(monkeypatch, gateway=("10.0.0.9", True))
    hosts, mode, gw = network.discover_network(subnet="10.0.0.0/24")

    with patch("backend.api.network_discovery.record_sighting"):
        payload = _build_local_map(hosts, "10.0.0.0/24", mode, gw)

    classified_gw = [ip for ip, is_gw in seen.items() if is_gw]
    drawn_gw = [n["ip"] for n in payload["nodes"] if n["is_gateway"]]
    assert classified_gw == drawn_gw == ["10.0.0.9"]
    assert {e["target"] for e in payload["edges"]} == {"10.0.0.9"}


def test_inferred_gateway_node_is_not_added_twice(monkeypatch):
    """The trap the phase spec named: now that discovery returns the gateway,
    a gateway that *did* answer must not also get an inferred anchor node."""
    with patch("backend.api.network_discovery.record_sighting"):
        payload = _build_local_map(
            [DiscoveredHost(ip="10.0.0.9"), DiscoveredHost(ip="10.0.0.20")],
            "10.0.0.0/24", "ping", ("10.0.0.9", True),
        )
    assert [n["ip"] for n in payload["nodes"]] == ["10.0.0.9", "10.0.0.20"]
    assert not any(n.get("gateway_inferred") for n in payload["nodes"])


# ══ 2. Drain-then-replay cannot deliver an event twice ═══════════════════
#
# The race is a timing bug, so testing it needs the timing forced rather than
# hoped for: `replay()` is wrapped so a competing emit is attempted at exactly
# the moment that used to be unprotected — after the drain, before the
# snapshot. With the lock the emitter blocks there; without it, it succeeds and
# the event lands in both halves.

def _race(task, emit_one, drain, queue_drain_all):
    emitted = threading.Event()

    inner = task.replay.replay

    def _replay_racing():
        t = threading.Thread(target=lambda: (emit_one(), emitted.set()), daemon=True)
        t.start()
        t.join(timeout=0.5)      # blocked by the lock → times out (the fix)
        return inner()

    task.replay.replay = _replay_racing
    try:
        replayed = drain()
    finally:
        task.replay.replay = inner

    emitted.wait(2)              # let the emitter finish once the lock is free
    return replayed, queue_drain_all()


def _drain_queue(task):
    out = []
    while True:
        try:
            out.append(task.events.get_nowait())
        except queue.Empty:
            return out


def test_scan_stream_never_sees_an_event_twice():
    task = ScanTask(task_id="t", target="127.0.0.1", start_port=1, end_port=10)
    task.emit({"type": "open_port", "port": 22})

    replayed, live = _race(
        task,
        emit_one=lambda: task.emit({"type": "open_port", "port": 8080}),
        drain=task.drain_and_replay,
        queue_drain_all=lambda: _drain_queue(task),
    )

    delivered = [e["port"] for e in replayed] + [e["port"] for e in live]
    assert sorted(delivered) == [22, 8080], f"duplicate delivery: {delivered}"


def test_discovery_stream_never_sees_an_event_twice():
    task = NetworkDiscoveryTask(task_id="t", subnet="10.0.0.0/24")
    task.emit(("host", {"ip": "10.0.0.1"}))

    replayed, live = _race(
        task,
        emit_one=lambda: task.emit(("host", {"ip": "10.0.0.2"})),
        drain=task.drain_and_replay,
        queue_drain_all=lambda: _drain_queue(task),
    )

    delivered = [d["ip"] for _t, d in replayed] + [d["ip"] for _t, d in live]
    assert sorted(delivered) == ["10.0.0.1", "10.0.0.2"], f"duplicate: {delivered}"


def test_drain_and_replay_still_returns_everything_missed():
    """Closing the race must not cost the reconnect its history."""
    task = ScanTask(task_id="t", target="127.0.0.1", start_port=1, end_port=10)
    for port in (22, 80, 443):
        task.emit({"type": "open_port", "port": port})
    task.emit({"type": "progress", "pct": 50.0})
    task.emit({"type": "done", "ports": 3})

    replayed = task.drain_and_replay()
    assert [e["port"] for e in replayed if e["type"] == "open_port"] == [22, 80, 443]
    assert replayed[-1]["type"] == "done"
    assert task.events.empty(), "the live queue must be drained, not left to replay again"


def test_concurrent_emits_are_never_duplicated():
    """The invariant, hammered: over many emits racing many reconnects, no
    event is ever both replayed and delivered live."""
    task = ScanTask(task_id="t", target="127.0.0.1", start_port=1, end_port=10)
    stop = threading.Event()

    def _emitter():
        for port in range(500):
            task.emit({"type": "open_port", "port": port})
        stop.set()

    t = threading.Thread(target=_emitter, daemon=True)
    t.start()

    while not stop.is_set():
        replayed = task.drain_and_replay()
        live = _drain_queue(task)
        both = {e["port"] for e in replayed} & {e["port"] for e in live}
        assert not both, f"delivered twice: {sorted(both)}"
    t.join(5)


# ══ 3. Stats that are computed are stats that are shown ══════════════════

def test_listened_for_reports_the_measured_window(monkeypatch):
    """It used to report the *requested* window. Now that the number is on
    screen, a window cut short by Stop must not claim the full duration."""
    import backend.api.network_discovery as topo

    monkeypatch.setattr(topo, "is_local_target", lambda t: True)
    monkeypatch.setattr(topo, "discover_network",
                        lambda **kw: ([DiscoveredHost(ip="10.0.0.9")], "ping", ("10.0.0.9", True)))
    monkeypatch.setattr(topo, "record_sighting", lambda h: None)
    # A 75-second window that in fact returns almost immediately — the stand-in
    # for a user pressing Stop three seconds in.
    monkeypatch.setattr(topo, "_listen_window", lambda task, seconds: 0)

    from fastapi.testclient import TestClient
    from backend.app import create_app
    from backend.network_discovery_tasks import get_network_discovery_task

    client = TestClient(create_app())
    res = client.post("/api/network-discovery/discover",
                      json={"target": "10.0.0.0/24", "listen": 75})
    task = get_network_discovery_task(res.json()["task_id"])

    deadline = time.monotonic() + 5
    while not task.done and time.monotonic() < deadline:
        time.sleep(0.02)
    assert task.done

    _etype, payload = task.replay.terminal
    assert payload["stats"]["listened_for"] < 75, "claimed a window it did not wait out"
    assert payload["stats"]["heard_while_listening"] == 0


def test_monitor_mode_reports_no_listen_window(monkeypatch):
    """A monitor never runs a bounded window, so the sidebar block must stay
    hidden rather than showing "listened 0 s"."""
    import backend.api.network_discovery as topo

    monkeypatch.setattr(topo, "is_local_target", lambda t: True)
    monkeypatch.setattr(topo, "discover_network",
                        lambda **kw: ([DiscoveredHost(ip="10.0.0.9")], "ping", ("10.0.0.9", True)))
    monkeypatch.setattr(topo, "record_sighting", lambda h: None)
    monkeypatch.setattr(topo, "_run_monitor", lambda task, ui_mode: None)

    from fastapi.testclient import TestClient
    from backend.app import create_app
    from backend.network_discovery_tasks import get_network_discovery_task

    client = TestClient(create_app())
    res = client.post("/api/network-discovery/discover",
                      json={"target": "10.0.0.0/24", "mode": "monitor"})
    task = get_network_discovery_task(res.json()["task_id"])

    deadline = time.monotonic() + 5
    while task.replay.snapshot is None and time.monotonic() < deadline:
        time.sleep(0.02)

    _etype, payload = task.replay.snapshot
    assert payload["stats"]["listened_for"] == 0


@pytest.mark.parametrize("field", ["listened_for", "heard_while_listening"])
def test_quick_scan_always_carries_the_listen_fields(monkeypatch, field):
    """The frontend hides the block on a falsy value, so the fields must be
    present and numeric rather than absent on a scan that skipped the wait."""
    import backend.api.network_discovery as topo

    monkeypatch.setattr(topo, "is_local_target", lambda t: True)
    monkeypatch.setattr(topo, "discover_network",
                        lambda **kw: ([DiscoveredHost(ip="10.0.0.9")], "ping", ("10.0.0.9", True)))
    monkeypatch.setattr(topo, "record_sighting", lambda h: None)

    from fastapi.testclient import TestClient
    from backend.app import create_app
    from backend.network_discovery_tasks import get_network_discovery_task

    client = TestClient(create_app())
    res = client.post("/api/network-discovery/discover",
                      json={"target": "10.0.0.0/24", "listen": 0})
    task = get_network_discovery_task(res.json()["task_id"])

    deadline = time.monotonic() + 5
    while not task.done and time.monotonic() < deadline:
        time.sleep(0.02)

    _etype, payload = task.replay.terminal
    assert isinstance(payload["stats"][field], int)
    assert payload["stats"][field] == 0
