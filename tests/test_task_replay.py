"""Replay-buffer and background-task tests.

These cover the two independent bugs behind "Connection to server lost. The scan
may still be running": the task handle was unrecoverable, and a reconnect would
have resumed mid-stream anyway because the event queue is a destructive read.
"""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from backend.app import create_app
from backend.scan_tasks import ScanTask, create_task, get_task
from backend.task_replay import ReplayBuffer
from backend.network_discovery_tasks import NetworkDiscoveryTask, create_network_discovery_task


@pytest.fixture
def client():
    return TestClient(create_app())


# ── ReplayBuffer ─────────────────────────────────────────────────────────

def _dict_buf(**kw) -> ReplayBuffer:
    return ReplayBuffer(lambda e: e.get("type", ""), **kw)


def test_results_are_kept_in_order():
    buf = _dict_buf()
    buf.append({"type": "open_port", "port": 22})
    buf.append({"type": "open_port", "port": 80})
    assert [e["port"] for e in buf.replay()] == [22, 80]


def test_progress_is_coalesced_to_the_latest():
    """Progress is a gauge, not a log — replaying 40k of them is pointless."""
    buf = _dict_buf()
    for i in range(1000):
        buf.append({"type": "progress", "pct": i / 10})
    events = list(buf.replay())
    assert len(events) == 1
    assert events[0]["pct"] == 99.9


def test_results_survive_a_flood_of_progress():
    buf = _dict_buf()
    buf.append({"type": "open_port", "port": 22})
    for i in range(5000):
        buf.append({"type": "progress", "pct": i})
    types = [e["type"] for e in buf.replay()]
    assert types == ["open_port", "progress"]


def test_terminal_event_is_retained_and_last():
    buf = _dict_buf()
    buf.append({"type": "open_port", "port": 22})
    buf.append({"type": "progress", "pct": 50})
    buf.append({"type": "done", "open_count": 1})
    assert [e["type"] for e in buf.replay()] == ["open_port", "progress", "done"]
    assert buf.terminal == {"type": "done", "open_count": 1}


def test_first_terminal_event_wins():
    """A late error must not clobber a real result."""
    buf = _dict_buf()
    buf.append({"type": "done", "open_count": 3})
    buf.append({"type": "error", "message": "too late"})
    assert buf.terminal["type"] == "done"


def test_history_cap_drops_oldest_results():
    buf = _dict_buf(max_history=10)
    for i in range(25):
        buf.append({"type": "open_port", "port": i})
    ports = [e["port"] for e in buf.replay()]
    assert ports == list(range(15, 25))
    assert buf.truncated is True


def test_replay_snapshot_is_isolated_from_later_appends():
    buf = _dict_buf()
    buf.append({"type": "open_port", "port": 22})
    snapshot = buf.replay()
    buf.append({"type": "open_port", "port": 80})
    assert len(list(snapshot)) == 1


# ── ScanTask ─────────────────────────────────────────────────────────────

def test_scan_emit_writes_both_queue_and_replay():
    task = ScanTask(task_id="t", target="127.0.0.1", start_port=1, end_port=10)
    task.emit({"type": "open_port", "port": 22})
    assert task.events.get_nowait() == {"type": "open_port", "port": 22}
    # Consuming the queue is destructive; the replay copy must be unaffected.
    assert [e["port"] for e in task.replay.replay()] == [22]


def test_scan_emit_survives_a_full_queue():
    """A dropped enqueue must not lose the event — that's the whole point."""
    task = ScanTask(task_id="t", target="127.0.0.1", start_port=1, end_port=10)
    task.events.maxsize = 1
    task.emit({"type": "open_port", "port": 22})
    task.emit({"type": "open_port", "port": 80})   # queue full, dropped
    assert [e["port"] for e in task.replay.replay()] == [22, 80]


def test_scan_status_tracks_progress():
    task = ScanTask(task_id="t", target="127.0.0.1", start_port=1, end_port=100)
    task.emit({"type": "progress", "pct": 42.0, "scanned": 42, "total": 100})
    status = task.status()
    assert status["pct"] == 42.0
    assert status["kind"] == "scan"
    assert status["target"] == "127.0.0.1"
    assert task.task_id in status["url"]


# ── NetworkDiscoveryTask ─────────────────────────────────────────────────────────

def test_network_discovery_done_survives_with_no_listener():
    """The worst case: a 2-minute discovery finishing with nobody attached."""
    task = NetworkDiscoveryTask(task_id="t", subnet="192.168.1.0/24")
    payload = {"nodes": [{"id": "192.168.1.5"}], "edges": [], "stats": {"total": 1}}
    task.emit(("done", payload))
    task.done = True

    etype, data = task.replay.terminal
    assert etype == "done"
    assert data["nodes"][0]["id"] == "192.168.1.5"


def test_network_discovery_pct_uses_phase_bands():
    task = NetworkDiscoveryTask(task_id="t", subnet="192.168.1.0/24")
    task.emit(("progress", {"phase": "ping", "completed": 128, "total": 256}))
    # S6 P6.5: ping gave up its tail (15-55 → 15-51) to make room for the ipv6
    # band, so halfway through the sweep is 33%, not 35%.
    assert task.pct == pytest.approx(33.0)   # ping band 15-51, halfway


def test_network_discovery_pct_covers_the_ipv6_phase():
    """An unbanded phase falls back to (0, 8) and drags the bar backwards.

    The IPv6 tier runs *after* the ping sweep, so without a band of its own the
    pill would jump from 51% back to single digits mid-scan.
    """
    task = NetworkDiscoveryTask(task_id="t", subnet="192.168.1.0/24")
    task.emit(("progress", {"phase": "ipv6", "completed": 256, "total": 256}))
    assert task.pct == pytest.approx(55.0)   # ipv6 band 51-55, complete


def test_network_discovery_pct_is_zero_before_any_progress():
    task = NetworkDiscoveryTask(task_id="t", subnet="192.168.1.0/24")
    assert task.pct == 0.0


# ── Reattach endpoints ───────────────────────────────────────────────────

def test_active_tasks_lists_running_and_omits_finished(client):
    running = create_task("10.0.0.1", 1, 100)
    finished = create_task("10.0.0.2", 1, 100)
    finished.done = True

    body = client.get("/api/tasks/active").json()
    ids = {t["task_id"] for t in body["tasks"]}
    assert running.task_id in ids
    assert finished.task_id not in ids

    running.done = True   # don't leak into other tests


def test_active_tasks_includes_network_discovery(client):
    task = create_network_discovery_task("192.168.1.0/24")
    body = client.get("/api/tasks/active").json()
    entry = next(t for t in body["tasks"] if t["task_id"] == task.task_id)
    assert entry["kind"] == "network_discovery"
    task.done = True


def test_task_status_reports_unknown_id_as_expired(client):
    res = client.get("/api/tasks/does-not-exist")
    assert res.status_code == 404
    assert res.json()["expired"] is True


def test_task_status_found_for_finished_task(client):
    task = create_task("10.0.0.3", 1, 100)
    task.done = True
    body = client.get(f"/api/tasks/{task.task_id}").json()
    assert body["done"] is True
    assert body["target"] == "10.0.0.3"


def test_scan_stream_replays_a_finished_task(client):
    """Reattaching after completion must yield the full result, not nothing."""
    task = create_task("10.0.0.4", 1, 100)
    task.emit({"type": "open_port", "port": 22, "service": "ssh"})
    task.emit({"type": "progress", "pct": 100.0, "scanned": 100, "total": 100})
    task.emit({"type": "done", "db_id": 7, "open_count": 1, "duration": 1.0})
    task.done = True

    with client.stream("GET", f"/api/scan/{task.task_id}/stream") as res:
        payload = "".join(res.iter_text())

    events = [json.loads(line[6:]) for line in payload.splitlines() if line.startswith("data: ")]
    types = [e["type"] for e in events]
    assert types == ["open_port", "progress", "done"]
    assert events[-1]["db_id"] == 7


def test_scan_stream_does_not_duplicate_queued_events(client):
    """The queue holds a subset of the buffer; replaying both would double up."""
    task = create_task("10.0.0.5", 1, 100)
    task.emit({"type": "open_port", "port": 22})
    task.emit({"type": "done", "db_id": 1, "open_count": 1, "duration": 1.0})
    task.done = True
    assert not task.events.empty()   # nothing consumed it yet

    with client.stream("GET", f"/api/scan/{task.task_id}/stream") as res:
        payload = "".join(res.iter_text())

    assert payload.count('"open_port"') == 1


def test_network_discovery_stream_replays_result_after_completion(client):
    task = create_network_discovery_task("192.168.9.0/24")
    task.emit(("progress", {"phase": "scan", "completed": 1, "total": 1}))
    task.emit(("done", {"nodes": [{"id": "192.168.9.5"}], "edges": [],
                        "stats": {"total": 1}}))
    task.done = True

    with client.stream("GET", f"/api/network-discovery/stream/{task.task_id}") as res:
        payload = "".join(res.iter_text())

    assert "event: done" in payload
    assert "192.168.9.5" in payload
    assert payload.count("event: done") == 1


def test_network_discovery_stream_flags_unknown_task_as_expired(client):
    with client.stream("GET", "/api/network-discovery/stream/nope") as res:
        payload = "".join(res.iter_text())
    assert "event: error" in payload
    assert '"expired": true' in payload


def test_two_consecutive_clients_both_get_the_result(client):
    """The core regression: a second reader used to find the queue drained."""
    task = create_task("10.0.0.6", 1, 100)
    task.emit({"type": "open_port", "port": 443})
    task.emit({"type": "done", "db_id": 2, "open_count": 1, "duration": 1.0})
    task.done = True

    payloads = []
    for _ in range(2):
        with client.stream("GET", f"/api/scan/{task.task_id}/stream") as res:
            payloads.append("".join(res.iter_text()))

    for p in payloads:
        assert '"port": 443' in p
        assert '"type": "done"' in p


def test_get_task_returns_none_for_unknown_id():
    assert get_task("no-such-task") is None
