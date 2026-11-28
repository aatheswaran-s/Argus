"""Append-only replay buffer shared by the scan and network discovery task registries.

Why this exists
---------------
Both registries used to hand every SSE consumer the *same* ``queue.Queue``, and
a queue read is destructive. That made a running job unwatchable a second time:

* Navigate away mid-scan and back, and the events consumed by the first stream
  are gone — the reconnect resumes mid-flight with every earlier result lost.
* Network discovery is worse. It emits its **entire** result set as one ``done`` event.
  If nobody is listening when that fires, a two-minute discovery is destroyed
  outright — the work completed and the answer went nowhere.

``ReplayBuffer`` keeps a durable copy beside the live queue. Every emit appends
here *and* enqueues there, so a reconnecting client can replay what it missed
and then follow along live.

What is kept
------------
Not everything, deliberately. A 65k-port scan emits tens of thousands of
progress events, and progress is a *gauge*, not a log — replaying 40,000 of them
would only fast-forward the same bar to the same number. So:

* **Result events** (open_port, ping_result, …) — every one, they are the data.
* **Progress** — the latest only, held in a single slot that is overwritten in
  place. A reattaching client wants the current percentage, not the history of
  percentages.
* **Terminal event** (``done`` / ``error``) — retained forever, separate from the
  history list, and never evicted. This is what makes a finished-while-you-were-
  away network discovery result recoverable.

The result list is still capped (``max_history``) so a pathological job cannot
grow without bound; overflow drops the oldest results and sets ``truncated``.
"""
from __future__ import annotations

import threading
from typing import Any, Callable, Iterator, Optional

# Event types whose payload is a live gauge rather than a datum. Only the most
# recent one is worth replaying.
#
# S2 G adds `snapshot`: Monitor Mode emits the *whole current map* every few
# seconds, forever. Each one supersedes the last completely, so keeping the
# history would be keeping 5,000 copies of a map to show the newest — the
# buffer's cap would be reached in about four hours and a reattaching client
# would then replay thousands of obsolete maps before catching up. One slot,
# overwritten in place, is both correct and what a late joiner actually wants.
_PROGRESS_TYPES = frozenset({"progress", "snapshot"})

# Replay order for the gauges above: the bar's position before the data it
# describes, so a late joiner never sees a stale percentage land last.
_GAUGE_ORDER = ("progress", "snapshot")

# Event types that end a stream. Retained out-of-band so they survive both the
# history cap and having had no listener at all.
_TERMINAL_TYPES = frozenset({"done", "error"})


class ReplayBuffer:
    """Durable, bounded record of a task's event stream.

    Events are stored in the registry's own shape. ``type_of`` extracts the
    event type from one, because the two registries disagree on shape: scan
    events are dicts with a ``"type"`` key, network discovery events are
    ``(event_type, payload)`` tuples.
    """

    def __init__(
        self,
        type_of: Callable[[Any], str],
        max_history: int = 5_000,
    ) -> None:
        self._type_of = type_of
        self._max_history = max_history
        self._lock = threading.Lock()

        self._results: list[Any] = []
        # One slot *per gauge type*, not one slot overall. S2 G made this matter:
        # a monitor emits both `progress` and `snapshot`, and a single shared
        # slot would let each overwrite the other — a reattaching client would
        # get whichever fired last and lose the other entirely.
        self._gauges: dict[str, Any] = {}
        self._terminal: Optional[Any] = None
        self.truncated = False

    # ── writing ──────────────────────────────────────────────────────────
    def append(self, event: Any) -> None:
        etype = self._type_of(event)
        with self._lock:
            if etype in _TERMINAL_TYPES:
                # First terminal event wins. A task cannot finish twice, and
                # keeping the first means an `error` after a `done` (or a late
                # duplicate) can't overwrite the real result.
                if self._terminal is None:
                    self._terminal = event
            elif etype in _PROGRESS_TYPES:
                self._gauges[etype] = event
            else:
                self._results.append(event)
                if len(self._results) > self._max_history:
                    # Drop oldest results rather than refuse new ones: recent
                    # findings are likelier to still be on screen.
                    overflow = len(self._results) - self._max_history
                    del self._results[:overflow]
                    self.truncated = True

    # ── reading ──────────────────────────────────────────────────────────
    def replay(self) -> Iterator[Any]:
        """Snapshot of everything a late joiner missed, in a sensible order.

        Results first (they build the table/map), then each gauge's latest value,
        then the terminal event if the task has already finished. Gauges go in
        ``_GAUGE_ORDER`` — progress before snapshot — so a reattaching monitor
        client paints its bar and *then* receives the map, rather than having a
        stale percentage arrive after the data it describes.

        Returns a copied list, so a concurrent ``append`` during iteration
        cannot mutate what the caller is walking.
        """
        with self._lock:
            events = list(self._results)
            for etype in _GAUGE_ORDER:
                gauge = self._gauges.get(etype)
                if gauge is not None:
                    events.append(gauge)
            if self._terminal is not None:
                events.append(self._terminal)
        return iter(events)

    @property
    def terminal(self) -> Optional[Any]:
        with self._lock:
            return self._terminal

    @property
    def progress(self) -> Optional[Any]:
        with self._lock:
            return self._gauges.get("progress")

    @property
    def snapshot(self) -> Optional[Any]:
        """S2 G: the latest Monitor Mode map, or None. See `_PROGRESS_TYPES`."""
        with self._lock:
            return self._gauges.get("snapshot")

    def __len__(self) -> int:
        with self._lock:
            n = len(self._results) + len(self._gauges)
            if self._terminal is not None:
                n += 1
            return n
