"""Session 2 Phase G — Quick Scan vs Monitor Mode.

Two lifetimes over one sensor. What these tests are actually protecting:

* **The thread leak.** A monitor task never finishes, so the pre-G prune rule
  ("collect tasks that are done") collected nothing and an abandoned monitor
  held its thread for the life of the server. The stop endpoint, the idle
  timeout and the runtime ceiling are three independent ways out, and all three
  are tested because relying on the client to be polite is exactly the mistake.
* **Progress that assumes an ending.** `pct` and the UI's bands both assumed a
  scan that finishes. Monitor Mode has no percentage at all, and Quick Scan's
  listen window needed a band of its own or the bar sat at 100% for 75s.
* **The replay cap.** A monitor emits a whole map every few seconds forever;
  keeping the history would fill a 5,000-slot buffer in hours and then replay
  thousands of obsolete maps to a reattaching client.

Everything here runs offline: the sensor is never started, and the network
layer is stubbed. Nothing in this file touches a real interface.
"""
from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient

from backend.app import create_app
from backend.core.passive import Observation, PassiveSensor
from backend.task_replay import ReplayBuffer
from backend.network_discovery_tasks import (
    MONITOR_IDLE_TIMEOUT, MONITOR_MAX_RUNTIME, NetworkDiscoveryTask,
    create_network_discovery_task, get_network_discovery_task, monitor_tasks, reap_abandoned,
    _prune_old, _tasks,
)


@pytest.fixture
def client():
    return TestClient(create_app())


def _topo_buf(**kw) -> ReplayBuffer:
    return ReplayBuffer(lambda e: e[0], **kw)


# ── The sensor's "what changed" query ────────────────────────────────────

def test_changed_since_returns_only_newer_observations():
    """Monitor Mode asks this every tick; a full snapshot each time would not
    scale, and would not distinguish "new" from "already knew that"."""
    sensor = PassiveSensor()
    sensor._obs = {
        "10.0.0.1": Observation(ip="10.0.0.1", last_seen=100.0),
        "10.0.0.2": Observation(ip="10.0.0.2", last_seen=200.0),
    }
    assert set(sensor.changed_since(150.0)) == {"10.0.0.2"}
    assert set(sensor.changed_since(250.0)) == set()


def test_changed_since_zero_returns_everything():
    """A first tick has no previous mark, and wants the lot."""
    sensor = PassiveSensor()
    sensor._obs = {"10.0.0.1": Observation(ip="10.0.0.1", last_seen=1.0)}
    assert set(sensor.changed_since(0)) == {"10.0.0.1"}


def test_changed_since_catches_a_name_resolving_on_a_known_host():
    """The demo moment. A host we already had is *not* new, but its record
    moving is the update Monitor Mode exists to show — so it must come back."""
    sensor = PassiveSensor()
    obs = Observation(ip="10.0.0.5", last_seen=100.0)
    sensor._obs = {"10.0.0.5": obs}
    assert set(sensor.changed_since(150.0)) == set()

    obs.names.append("living-room-tv")
    obs.last_seen = 200.0
    changed = sensor.changed_since(150.0)
    assert set(changed) == {"10.0.0.5"}
    assert changed["10.0.0.5"].names == ["living-room-tv"]


def test_changed_since_returns_copies():
    """Same contract as observations(): mutating the result must not corrupt
    the sensor's own state while its listener threads keep writing."""
    sensor = PassiveSensor()
    sensor._obs = {"10.0.0.1": Observation(ip="10.0.0.1", last_seen=1.0)}
    sensor.changed_since(0)["10.0.0.1"].names.append("injected")
    assert sensor._obs["10.0.0.1"].names == []


def test_module_level_changed_since_never_raises(monkeypatch):
    """A sensor that never started must degrade to empty, not into discovery."""
    from backend.core import passive
    monkeypatch.setattr(passive, "get_sensor", lambda: (_ for _ in ()).throw(RuntimeError))
    assert passive.changed_since(0) == {}


# ── Replay: a monitor's snapshots must not fill the buffer ───────────────

def test_snapshots_are_coalesced_to_the_latest():
    """A monitor running for hours would otherwise blow the 5,000 cap, then
    replay thousands of obsolete maps to a client that only wants the newest."""
    buf = _topo_buf()
    for i in range(3000):
        buf.append(("snapshot", {"stats": {"total": i}}))
    events = list(buf.replay())
    assert len(events) == 1
    assert events[0][1]["stats"]["total"] == 2999
    assert not buf.truncated       # coalesced, never overflowed


def test_progress_and_snapshot_do_not_overwrite_each_other():
    """They are separate gauges. One shared slot would let each destroy the
    other, and a reattaching client would silently lose whichever came first."""
    buf = _topo_buf()
    buf.append(("progress", {"phase": "listen"}))
    buf.append(("snapshot", {"stats": {"total": 4}}))
    types = [etype for etype, _ in buf.replay()]
    assert types == ["progress", "snapshot"]       # bar first, then its data


def test_terminal_still_wins_over_gauges():
    """A stopped monitor's final map must survive alongside its last snapshot."""
    buf = _topo_buf()
    buf.append(("snapshot", {"stats": {"total": 1}}))
    buf.append(("done", {"stats": {"stopped": True}}))
    assert buf.terminal[0] == "done"
    assert list(buf.replay())[-1][0] == "done"


def test_snapshot_property_exposes_the_latest_map():
    buf = _topo_buf()
    buf.append(("snapshot", {"stats": {"total": 7}}))
    assert buf.snapshot[1]["stats"]["total"] == 7


# ── Progress: monitors have no percentage ────────────────────────────────

def test_monitor_pct_is_negative_not_zero():
    """Returning 0 (or a creeping number) would claim progress towards a
    completion that does not exist. -1 makes every consumer render "live"."""
    task = NetworkDiscoveryTask(task_id="t", subnet="10.0.0.0/24", mode="monitor")
    task.emit(("progress", {"phase": "ping", "completed": 5, "total": 10}))
    assert task.pct == -1.0
    assert task.status()["monitor"] is True


def test_listen_phase_occupies_the_top_band():
    """The listen window is the longest single part of a Quick Scan. Without a
    band it finished at 100% and then waited 75s, which reads as a hang."""
    task = NetworkDiscoveryTask(task_id="t", subnet="10.0.0.0/24")
    task.emit(("progress", {"phase": "listen", "completed": 0, "total": 75}))
    assert task.pct == 85.0
    task.emit(("progress", {"phase": "listen", "completed": 75, "total": 75}))
    assert task.pct == 100.0


def test_quick_scan_reaches_only_85_before_listening():
    """Anything less would let the bar hit 100% with the window still to run."""
    task = NetworkDiscoveryTask(task_id="t", subnet="10.0.0.0/24")
    task.emit(("progress", {"phase": "scan", "completed": 10, "total": 10}))
    assert task.pct == 85.0


# ── Monitor lifetime: the thread-leak trap ───────────────────────────────

def test_idle_monitor_stops_itself():
    """The client cannot be relied on to be polite — a closed tab asks for
    nothing. This is the brake that catches it."""
    task = NetworkDiscoveryTask(task_id="t", subnet="10.0.0.0/24", mode="monitor")
    task.last_read = time.monotonic() - (MONITOR_IDLE_TIMEOUT + 1)
    assert task.should_stop() is True
    assert task.stop_reason == "idle"
    assert task.stop.is_set()


def test_a_watched_monitor_keeps_running():
    task = NetworkDiscoveryTask(task_id="t", subnet="10.0.0.0/24", mode="monitor")
    task.touch()
    assert task.should_stop() is False


def test_touch_disarms_the_idle_brake():
    """A reattaching client that was away longer than the timeout must not be
    reaped in the moment it comes back."""
    task = NetworkDiscoveryTask(task_id="t", subnet="10.0.0.0/24", mode="monitor")
    task.last_read = time.monotonic() - (MONITOR_IDLE_TIMEOUT + 1)
    task.touch()
    assert task.should_stop() is False


def test_monitor_stops_at_the_runtime_ceiling_even_while_watched():
    """A monitor left open over a weekend is far likelier to be forgotten than
    genuinely wanted — and it must end by saying so, not by going quiet."""
    task = NetworkDiscoveryTask(task_id="t", subnet="10.0.0.0/24", mode="monitor")
    task.created_at = time.monotonic() - (MONITOR_MAX_RUNTIME + 1)
    task.touch()                       # someone IS watching
    assert task.should_stop() is True
    assert task.stop_reason == "runtime"


def test_a_quick_scan_is_never_reaped_for_idleness():
    """Quick Scan has a natural end; the brakes are for tasks that do not."""
    task = NetworkDiscoveryTask(task_id="t", subnet="10.0.0.0/24", mode="quick")
    task.last_read = time.monotonic() - (MONITOR_IDLE_TIMEOUT * 10)
    task.created_at = time.monotonic() - (MONITOR_MAX_RUNTIME * 2)
    assert task.should_stop() is False


def test_request_stop_keeps_the_first_reason():
    """An idle timeout that fires while a stop is in flight must not relabel
    why the session ended."""
    task = NetworkDiscoveryTask(task_id="t", subnet="10.0.0.0/24", mode="monitor")
    task.request_stop("stopped")
    task.request_stop("idle")
    assert task.stop_reason == "stopped"


def test_reap_abandoned_signals_only_dead_monitors():
    _tasks.clear()
    live = create_network_discovery_task("10.0.0.0/24", mode="monitor")
    live.touch()
    dead = create_network_discovery_task("10.0.0.0/24", mode="monitor")
    dead.last_read = time.monotonic() - (MONITOR_IDLE_TIMEOUT + 1)
    quick = create_network_discovery_task("10.0.0.0/24")

    reaped = {t.task_id for t in reap_abandoned()}
    assert reaped == {dead.task_id}
    assert not live.stop.is_set()
    assert not quick.stop.is_set()
    _tasks.clear()


def test_prune_reaps_abandoned_monitors_before_the_ttl_check():
    """The actual leak: `done` never became true for a monitor, so the TTL
    sweep never saw it. Reaping first is what makes it collectable."""
    _tasks.clear()
    task = create_network_discovery_task("10.0.0.0/24", mode="monitor")
    task.last_read = time.monotonic() - (MONITOR_IDLE_TIMEOUT + 1)
    _prune_old()
    assert task.stop.is_set()
    assert task.stop_reason == "idle"
    _tasks.clear()


def test_monitor_tasks_lists_only_running_monitors():
    _tasks.clear()
    mon = create_network_discovery_task("10.0.0.0/24", mode="monitor")
    mon.touch()
    create_network_discovery_task("10.0.0.0/24")            # quick, excluded
    finished = create_network_discovery_task("10.0.0.0/24", mode="monitor")
    finished.done = True                           # excluded
    assert [t.task_id for t in monitor_tasks()] == [mon.task_id]
    _tasks.clear()


def test_create_task_rejects_an_unknown_mode():
    """Anything that is not "monitor" is a Quick Scan — a typo must not create
    a task with no lifetime rules attached to it."""
    _tasks.clear()
    assert create_network_discovery_task("10.0.0.0/24", mode="banana").mode == "quick"
    assert create_network_discovery_task("10.0.0.0/24").mode == "quick"
    _tasks.clear()


# ── Endpoints ────────────────────────────────────────────────────────────

def test_stop_endpoint_signals_the_task(client):
    _tasks.clear()
    task = create_network_discovery_task("10.0.0.0/24", mode="monitor")
    res = client.post(f"/api/network-discovery/stop/{task.task_id}")
    assert res.status_code == 200
    assert res.json()["stopped"] is True
    assert task.stop.is_set()
    assert task.stop_reason == "stopped"
    _tasks.clear()


def test_stop_endpoint_404s_on_an_unknown_task(client):
    res = client.post("/api/network-discovery/stop/does-not-exist")
    assert res.status_code == 404
    assert res.json()["expired"] is True


def test_stop_endpoint_is_idempotent_on_a_finished_task(client):
    _tasks.clear()
    task = create_network_discovery_task("10.0.0.0/24", mode="monitor")
    task.done = True
    res = client.post(f"/api/network-discovery/stop/{task.task_id}")
    assert res.status_code == 200
    assert res.json()["already_done"] is True
    _tasks.clear()


def test_task_status_reports_mode_so_a_reattaching_page_knows(client):
    """The page cannot infer this: a fresh load defaults to Quick Scan, and
    would draw a progress bar for a task that has no percentage."""
    _tasks.clear()
    task = create_network_discovery_task("10.0.0.0/24", mode="monitor")
    body = client.get(f"/api/tasks/{task.task_id}").json()
    assert body["mode"] == "monitor"
    assert body["monitor"] is True
    assert body["pct"] == -1.0
    _tasks.clear()


def test_discover_defaults_to_quick_mode(client, monkeypatch):
    """Every pre-G caller sent no mode at all and must keep working."""
    import backend.api.network_discovery as topo
    monkeypatch.setattr(topo, "is_local_target", lambda t: False)
    monkeypatch.setattr(topo, "scan_remote_target",
                        lambda t, on_progress=None: ([], []))
    body = client.post("/api/network-discovery/discover", json={"target": "10.0.0.5"}).json()
    assert body["mode"] == "quick"


def test_discover_accepts_monitor_mode(client, monkeypatch):
    import backend.api.network_discovery as topo
    monkeypatch.setattr(topo, "is_local_target", lambda t: False)
    monkeypatch.setattr(topo, "scan_remote_target",
                        lambda t, on_progress=None: ([], []))
    body = client.post("/api/network-discovery/discover",
                       json={"target": "10.0.0.5", "mode": "monitor"}).json()
    assert body["mode"] == "monitor"


def test_a_remote_target_never_monitors(client, monkeypatch):
    """Multicast does not route. There is nothing off-segment to overhear, so
    claiming to watch one would be claiming a capability Argus does not have."""
    import backend.api.network_discovery as topo
    monkeypatch.setattr(topo, "is_local_target", lambda t: False)
    monkeypatch.setattr(topo, "scan_remote_target",
                        lambda t, on_progress=None: ([], []))
    body = client.post("/api/network-discovery/discover",
                       json={"target": "8.8.8.8", "mode": "monitor"}).json()
    task = get_network_discovery_task(body["task_id"])
    deadline = time.monotonic() + 5
    while not task.done and time.monotonic() < deadline:
        time.sleep(0.02)
    assert task.done                       # finished, did not sit watching
    assert task.replay.terminal[0] == "done"


# ── The listen window ────────────────────────────────────────────────────

def test_listen_window_emits_progress_and_can_be_cut_short(monkeypatch):
    """The window must report every tick (or the bar looks frozen) and must
    honour Stop immediately rather than at the end of the current tick."""
    import backend.api.network_discovery as topo
    from backend.core import passive
    monkeypatch.setattr(passive, "observations", lambda: {})
    monkeypatch.setattr(passive, "changed_since", lambda since: {})
    monkeypatch.setattr(topo, "LISTEN_TICK", 0.01)

    task = NetworkDiscoveryTask(task_id="t", subnet="10.0.0.0/24")
    heard = topo._listen_window(task, seconds=0.05)

    assert heard == 0
    phases = [d["phase"] for etype, d in [task.replay.progress] if etype == "progress"]
    assert phases == ["listen"]


def test_listen_window_counts_what_it_overheard(monkeypatch):
    """What waiting actually bought — the honest answer to "why did that take
    75 seconds", and the evidence for the whole passive thesis."""
    import backend.api.network_discovery as topo
    from backend.core import passive
    monkeypatch.setattr(passive, "observations", lambda: {})
    monkeypatch.setattr(
        passive, "changed_since",
        lambda since: {"10.0.0.7": Observation(ip="10.0.0.7", last_seen=1.0)},
    )
    monkeypatch.setattr(topo, "LISTEN_TICK", 0.01)

    task = NetworkDiscoveryTask(task_id="t", subnet="10.0.0.0/24")
    assert topo._listen_window(task, seconds=0.05) == 1


def test_listen_window_returns_immediately_when_stopped(monkeypatch):
    import backend.api.network_discovery as topo
    from backend.core import passive
    monkeypatch.setattr(passive, "observations", lambda: {})
    monkeypatch.setattr(passive, "changed_since", lambda since: {})

    task = NetworkDiscoveryTask(task_id="t", subnet="10.0.0.0/24")
    task.request_stop()
    started = time.monotonic()
    topo._listen_window(task, seconds=30)
    assert time.monotonic() - started < 1.0


def test_zero_listen_window_is_allowed(client, monkeypatch):
    """A caller that genuinely wants the pre-G finish-immediately behaviour can
    ask for it rather than being made to wait 75 seconds."""
    import backend.api.network_discovery as topo
    monkeypatch.setattr(topo, "is_local_target", lambda t: False)
    monkeypatch.setattr(topo, "scan_remote_target",
                        lambda t, on_progress=None: ([], []))
    res = client.post("/api/network-discovery/discover",
                      json={"target": "10.0.0.5", "listen": 0})
    assert res.status_code == 200


# ── S4 P3 (job 8): Quick Scan is now stoppable, not just Monitor ──────────

def test_quick_scan_honours_should_stop_during_the_sweep(client, monkeypatch):
    """Before this phase, `discover_network()`'s initial Quick Scan call never
    received `should_stop`, so pressing Stop mid-sweep did nothing until the
    scan finished on its own. A stopped scan must report an honest "stopped"
    result — zero nodes, not whatever partial list the sweep had collected —
    since an incomplete map rendered as if finished would misrepresent what
    was actually found."""
    import backend.api.network_discovery as topo
    monkeypatch.setattr(topo, "is_local_target", lambda t: True)

    def _fake_discover(subnet=None, on_progress=None, should_stop=None,
                       snmp=False):
        assert should_stop is not None
        # Wait for the test to call request_stop rather than assuming it has
        # already happened — the background thread starts as soon as the POST
        # returns, before the test gets a handle on the task.
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not should_stop():
            time.sleep(0.01)
        assert should_stop()
        return [], "ping", ("10.0.0.1", True)

    monkeypatch.setattr(topo, "discover_network", _fake_discover)

    res = client.post("/api/network-discovery/discover",
                      json={"target": "10.0.0.0/30"})
    task_id = res.json()["task_id"]
    task = get_network_discovery_task(task_id)
    task.request_stop("stopped")

    deadline = time.monotonic() + 5
    while not task.done and time.monotonic() < deadline:
        time.sleep(0.02)

    assert task.done
    etype, payload = task.replay.terminal
    assert etype == "done"
    assert payload["stats"]["stopped"] is True
    assert payload["stats"]["total"] == 0
    assert payload["nodes"] == []


def test_stop_endpoint_works_on_a_running_quick_scan(client, monkeypatch):
    """The stop endpoint was only ever exercised against a monitor task in
    existing tests; it must work identically for a plain Quick Scan, since the
    frontend now shows the same Stop control for both modes."""
    import backend.api.network_discovery as topo
    monkeypatch.setattr(topo, "is_local_target", lambda t: True)

    started = topo.threading.Event()

    def _slow_discover(subnet=None, on_progress=None, should_stop=None,
                       snmp=False):
        started.set()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not should_stop():
            time.sleep(0.01)
        return [], "ping", ("10.0.0.1", True)

    monkeypatch.setattr(topo, "discover_network", _slow_discover)

    res = client.post("/api/network-discovery/discover", json={"target": "10.0.0.0/30"})
    task_id = res.json()["task_id"]
    assert started.wait(2)

    stop_res = client.post(f"/api/network-discovery/stop/{task_id}")
    assert stop_res.status_code == 200

    task = get_network_discovery_task(task_id)
    deadline = time.monotonic() + 5
    while not task.done and time.monotonic() < deadline:
        time.sleep(0.02)

    assert task.done
    assert task.replay.terminal[1]["stats"]["stopped"] is True
