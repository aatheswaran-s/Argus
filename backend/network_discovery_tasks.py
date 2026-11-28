"""SSE task registry for network discovery jobs."""
from __future__ import annotations

import queue
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Optional

from backend.task_replay import ReplayBuffer

_TASK_TTL = 3600  # seconds; prune completed tasks older than this

# S2 G — Monitor Mode lifetime.
#
# A monitor task never completes on its own, so the usual "prune when done"
# rule collects nothing and an abandoned monitor would hold its thread for the
# life of the server. Two independent brakes, because neither alone is enough:
#
#   * `MONITOR_IDLE_TIMEOUT` — nobody has read the stream for this long, so the
#     tab was closed or crashed. The client is asked to stop politely via the
#     stop endpoint, but a closed browser cannot ask for anything; this is what
#     catches it. Refreshed on every SSE read (see `touch`).
#   * `MONITOR_MAX_RUNTIME` — a hard ceiling even with someone watching. A
#     monitor left open over a weekend is far likelier to be forgotten than
#     genuinely wanted, and it ends by *saying so* rather than by silently
#     going quiet.
MONITOR_IDLE_TIMEOUT = 120.0     # seconds with no stream reader
MONITOR_MAX_RUNTIME = 6 * 3600   # seconds; hard stop regardless of readers


def _network_discovery_event_type(event: tuple[str, dict]) -> str:
    return event[0]


@dataclass
class NetworkDiscoveryTask:
    task_id: str
    subnet: str
    # S2 G: "quick" (active sweep + a listen window, then finishes) or "monitor"
    # (the same sensor, watched until stopped). One sensor, two lifetimes.
    mode: str = "quick"
    created_at: float = field(default_factory=time.monotonic)
    events: queue.Queue = field(default_factory=lambda: queue.Queue(maxsize=5_000))
    # Discovery emits its ENTIRE result set as a single `done` event. On a bare
    # queue that meant a scan finishing with nobody listening destroyed a
    # two-minute result outright. The buffer retains terminal events forever,
    # so the answer survives until the client comes back for it.
    replay: ReplayBuffer = field(
        default_factory=lambda: ReplayBuffer(_network_discovery_event_type, max_history=5_000)
    )
    # Makes an emit atomic with respect to a stream's drain-then-replay
    # (S5 P4). See `drain_and_replay`.
    emit_lock: threading.Lock = field(default_factory=threading.Lock)
    done: bool = False
    # Mirrored progress for the topbar indicator.
    phase: str = ""
    completed: int = 0
    total: int = 0
    # S2 G — monitor lifetime. `stop` is the cooperative signal every long loop
    # waits on (an Event, so a sleeping loop wakes the instant it is set rather
    # than at the end of its tick), and `last_read` is when a stream reader was
    # last seen.
    stop: threading.Event = field(default_factory=threading.Event)
    last_read: float = field(default_factory=time.monotonic)
    # How the task ended, for an honest final message: "" while running,
    # "stopped" (user asked), "idle" / "runtime" (a brake above fired).
    stop_reason: str = ""
    # Devices currently on the live map, for the topbar pill's count.
    seen: int = 0

    def touch(self) -> None:
        """Record that a client is still reading this task's stream.

        The idle brake is armed by absence, so this is what disarms it. Called
        on every SSE read — including the 1s keepalive path, so a monitor that
        is simply quiet (no announcements to report) is not mistaken for one
        nobody is watching.
        """
        self.last_read = time.monotonic()

    def should_stop(self) -> bool:
        """True when this task must wind up — and records *why* it must.

        Checked by the monitor loop each tick. Setting `stop_reason` here rather
        than at each call site means every exit path gets an accurate reason
        without the loop having to work one out.
        """
        if self.stop.is_set():
            if not self.stop_reason:
                self.stop_reason = "stopped"
            return True
        if self.mode != "monitor":
            return False
        now = time.monotonic()
        if now - self.last_read > MONITOR_IDLE_TIMEOUT:
            self.stop_reason = "idle"
            self.stop.set()
            return True
        if now - self.created_at > MONITOR_MAX_RUNTIME:
            self.stop_reason = "runtime"
            self.stop.set()
            return True
        return False

    def request_stop(self, reason: str = "stopped") -> None:
        """Ask the task to wind up at its next tick. Idempotent."""
        if not self.stop_reason:
            self.stop_reason = reason
        self.stop.set()

    def emit(self, event: tuple[str, dict]) -> None:
        """Record durably, then hand to any live listener (see ScanTask.emit)."""
        with self.emit_lock:
            self.replay.append(event)
            etype, data = event
            if etype == "progress":
                self.phase = str(data.get("phase") or "")
                self.completed = int(data.get("completed") or 0)
                self.total = int(data.get("total") or 0)
            try:
                self.events.put_nowait(event)
            except queue.Full:
                pass  # no live listener keeping up — replay still has it

    def drain_and_replay(self) -> list[tuple[str, dict]]:
        """Empty the live queue and return what a reconnecting client missed.

        S5 P4, same fix and same reasoning as `ScanTask.drain_and_replay` —
        see there. Discovery's exposure is smaller in count and larger in
        consequence: it emits few events, but one of them is the entire map.
        """
        with self.emit_lock:
            while True:
                try:
                    self.events.get_nowait()
                except queue.Empty:
                    break
            return list(self.replay.replay())

    @property
    def pct(self) -> float:
        """Rough overall percentage, using the same phase bands as the UI.

        The frontend owns the authoritative version of this (network_discovery.html,
        PROG_BANDS); this is the coarse copy the topbar pill needs to show a
        number from any page without running the discovery view.

        S2 G: Monitor Mode has no percentage — it is not progressing towards
        anything, it is watching. Returning a fabricated number (0, or a
        creeping one) would claim a completion that does not exist, so monitors
        return -1 and every consumer renders "live" instead of a bar.
        """
        if self.mode == "monitor":
            return -1.0
        bands = {
            "arp": (0, 8), "arp_table": (8, 15), "ping": (15, 51),
            # S6 P6.5: IPv6 neighbour discovery, between the sweep and the scan.
            "ipv6": (51, 55),
            # S6 P6.6: the opt-in SNMP tier, carved out of `scan` rather than
            # appended — an unbanded phase falls through to the `(0, 8)` default
            # and would drag the bar backwards to the start mid-sweep. It sits
            # in the band table unconditionally even though the phase only fires
            # when the operator opted in: a scan without it simply never emits
            # `snmp`, and jumps 55 → 58 the way it always jumped 55 → 55.
            "snmp": (55, 58),
            "scan": (58, 85),
            # S2 G: the listen window is real elapsed time at the *end* of a
            # Quick Scan, and the largest single block of it. Without a band of
            # its own the bar sat at 100% for 90 seconds looking frozen — the
            # active phases give up their tail to pay for it.
            "listen": (85, 100),
        }
        lo, hi = bands.get(self.phase, (0, 8))
        frac = min(1.0, self.completed / self.total) if self.total else 0.0
        return round(lo + (hi - lo) * frac, 1)

    def status(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "kind": "network_discovery",
            "label": self.subnet,
            "target": self.subnet,
            "pct": self.pct,
            "done": self.done,
            # S2 G: a monitor is a different kind of running job to a scan, and
            # anything showing a progress bar needs to know before it draws one.
            "mode": self.mode,
            "monitor": self.mode == "monitor",
            "seen": self.seen,
            "stop_reason": self.stop_reason,
            "url": f"/network-discovery?task={self.task_id}",
        }


_tasks: dict[str, NetworkDiscoveryTask] = {}
_lock = threading.Lock()


def create_network_discovery_task(subnet: str, mode: str = "quick") -> NetworkDiscoveryTask:
    _prune_old()
    task_id = str(uuid.uuid4())
    task = NetworkDiscoveryTask(task_id=task_id, subnet=subnet,
                        mode="monitor" if mode == "monitor" else "quick")
    with _lock:
        _tasks[task_id] = task
    return task


def get_network_discovery_task(task_id: str) -> Optional[NetworkDiscoveryTask]:
    return _tasks.get(task_id)


def active_tasks() -> list[NetworkDiscoveryTask]:
    """Every discovery still running, oldest first."""
    with _lock:
        running = [t for t in _tasks.values() if not t.done]
    return sorted(running, key=lambda t: t.created_at)


def monitor_tasks() -> list[NetworkDiscoveryTask]:
    """Every Monitor Mode task still running, oldest first."""
    with _lock:
        running = [t for t in _tasks.values()
                   if t.mode == "monitor" and not t.done]
    return sorted(running, key=lambda t: t.created_at)


def reap_abandoned() -> list[NetworkDiscoveryTask]:
    """Signal any monitor whose client has gone away to wind up (S2 G).

    The monitor loop checks `should_stop()` itself every tick, so in the normal
    case it retires without help. This is the backstop for the case that check
    cannot cover: a monitor blocked or wedged somewhere between ticks still gets
    its stop flag set from the outside, by whoever next touches the registry.

    Returns the tasks signalled, so a caller can log or test it.
    """
    reaped = []
    for task in monitor_tasks():
        if task.should_stop():
            reaped.append(task)
    return reaped


def stop_all(timeout: float = 2.0) -> None:
    """Ask every running task to stop. Called at server shutdown.

    Discovery threads are daemons, so the process can exit without this — but
    exiting mid-emit leaves a monitor's last snapshot half-written, and a clean
    "stopped" is the honest end state. Never raises: shutdown must not fail
    because a task was already gone.
    """
    with _lock:
        tasks = [t for t in _tasks.values() if not t.done]
    for task in tasks:
        try:
            task.request_stop("shutdown")
        except Exception:
            pass
    deadline = time.monotonic() + timeout
    for task in tasks:
        while not task.done and time.monotonic() < deadline:
            time.sleep(0.02)


def _prune_old() -> None:
    """Drop finished tasks past the TTL, and reap abandoned monitors.

    Retaining terminal events forever is what makes a finished-while-away result
    recoverable, but "forever" has to end somewhere or a long-lived server keeps
    every map it ever built. An hour is long enough to come back for it.

    S2 G: this used to collect only `done` tasks, which was correct while every
    task finished on its own. A monitor never does — so an abandoned one was
    never `done`, was therefore never pruned, and held its thread for the life
    of the server. Reaping first turns those into `done` tasks that this same
    TTL then collects normally.
    """
    reap_abandoned()
    cutoff = time.monotonic() - _TASK_TTL
    with _lock:
        stale = [tid for tid, t in _tasks.items() if t.done and t.created_at < cutoff]
        for tid in stale:
            del _tasks[tid]
