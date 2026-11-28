"""In-memory scan task registry for SSE streaming."""
from __future__ import annotations

import queue
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Optional

from backend.task_replay import ReplayBuffer

_TASK_TTL = 3600  # seconds; prune completed tasks older than this


def _scan_event_type(event: dict) -> str:
    return str(event.get("type", ""))


@dataclass
class ScanTask:
    task_id: str
    target: str
    start_port: int
    end_port: int
    created_at: float = field(default_factory=time.monotonic)
    events: queue.Queue = field(default_factory=lambda: queue.Queue(maxsize=20_000))
    # Durable copy of the stream. The queue is a destructive read, so without
    # this a client that navigates away and comes back resumes mid-flight with
    # every earlier result gone. See backend/task_replay.py.
    replay: ReplayBuffer = field(
        default_factory=lambda: ReplayBuffer(_scan_event_type, max_history=20_000)
    )
    # Makes an emit atomic with respect to a stream's drain-then-replay. See
    # `drain_and_replay` — without it the two halves of an emit can straddle a
    # reconnect and the event is delivered twice.
    emit_lock: threading.Lock = field(default_factory=threading.Lock)
    db_id: Optional[int] = None
    # The engagement this scan will be filed under, captured at submit (S8 P3).
    # Carried on the task rather than resolved when the scan finishes, because
    # the operator can switch projects in another tab while this one runs — and
    # a scan belongs to the project it was started in, not to whichever one
    # happened to be selected when the last port came back.
    project_id: Optional[int] = None
    done: bool = False
    # Last progress numbers, mirrored out for the topbar indicator so it can
    # report "45%" without draining or replaying anything.
    pct: float = 0.0
    scanned: int = 0
    total: int = 0

    def emit(self, event: dict) -> None:
        """Record an event durably, then hand it to any live listener.

        Order matters: append first. If the queue is full (client gone or too
        slow) the enqueue is dropped, but the replay copy must survive that —
        it is the whole point of having one.

        Both halves run under `emit_lock` so the pair is indivisible from
        `drain_and_replay`'s point of view.
        """
        with self.emit_lock:
            self.replay.append(event)
            if event.get("type") == "progress":
                self.pct = float(event.get("pct") or 0.0)
                self.scanned = int(event.get("scanned") or 0)
                self.total = int(event.get("total") or 0)
            try:
                self.events.put_nowait(event)
            except queue.Full:
                pass  # no live listener keeping up — replay still has it

    def drain_and_replay(self) -> list[dict]:
        """Empty the live queue and return everything a reconnecting client missed.

        S5 P4. The queue holds a subset of the buffer, so a stream drains it
        before replaying — but `emit` appends to the buffer *before* enqueueing,
        and those two steps used to be separately observable. An event emitted
        in the gap between the drain and the buffer snapshot landed in **both**:
        replayed once, then delivered again off the queue. The visible symptom
        was a duplicated `open_port` row after navigating away and back, and it
        falsified `API.md`'s "each event exactly once" guarantee.

        Taking both steps under the same lock `emit` holds makes the pair
        atomic: any given event is either already in the buffer *and* drained
        from the queue, or in neither yet and still to arrive live.
        """
        with self.emit_lock:
            while True:
                try:
                    self.events.get_nowait()
                except queue.Empty:
                    break
            return list(self.replay.replay())

    def status(self) -> dict[str, Any]:
        """Compact snapshot for the cross-page "scan running" indicator."""
        return {
            "task_id": self.task_id,
            "kind": "scan",
            "label": f"{self.target}:{self.start_port}-{self.end_port}",
            "target": self.target,
            "pct": round(self.pct, 1),
            "done": self.done,
            "db_id": self.db_id,
            "url": f"/scan?task={self.task_id}",
        }


_tasks: dict[str, ScanTask] = {}
_lock = threading.Lock()


def create_task(target: str, start_port: int, end_port: int,
                project_id: Optional[int] = None) -> ScanTask:
    _prune_old()
    tid = str(uuid.uuid4())
    task = ScanTask(task_id=tid, target=target, start_port=start_port,
                    end_port=end_port, project_id=project_id)
    with _lock:
        _tasks[tid] = task
    return task


def get_task(task_id: str) -> Optional[ScanTask]:
    return _tasks.get(task_id)


def active_tasks() -> list[ScanTask]:
    """Every scan still running, oldest first."""
    with _lock:
        running = [t for t in _tasks.values() if not t.done]
    return sorted(running, key=lambda t: t.created_at)


def _prune_old() -> None:
    cutoff = time.monotonic() - _TASK_TTL
    with _lock:
        stale = [tid for tid, t in _tasks.items() if t.done and t.created_at < cutoff]
        for tid in stale:
            del _tasks[tid]
