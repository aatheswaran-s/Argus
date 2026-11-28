"""S5 Phase 3, job 4 — decoy scan reported results before its workers finished.

`DecoyScanner.scan()` polled `port_queue.empty()` to decide when the scan was
done, but each worker removes its port from the queue *before* probing it
(`_worker`: `.get()` then `scanner.tcp_connect(...)`), so the queue can read
empty while the last round of probes — and the `open_ports.append()` calls
they make — is still in flight. The 2-second poll interval made this unlikely
to observe, not impossible.

Verified here without Scapy or admin: the fallback path (`SCAPY_AVAILABLE =
False`) still runs `scanner.tcp_connect` for every port, and a slow, patched
`tcp_connect` reliably reproduces the race — the queue empties (all workers
have already popped their one port each) while every worker is still asleep
inside its probe.
"""
import time

import pytest

from backend.core import _decoy_impl
from backend.core import scanner as core_scanner
from backend.core._decoy_impl import DecoyScanner


@pytest.fixture(autouse=True)
def _isolate_records_dir(tmp_path, monkeypatch):
    from backend.config.settings import Settings
    monkeypatch.setattr(Settings, "RECORDS_DIR", tmp_path)
    yield


@pytest.fixture(autouse=True)
def _no_scapy(monkeypatch):
    """Force the tcp_connect fallback path regardless of whether Scapy is
    actually installed in this environment — the trap this phase's spec
    calls out: the join fix must be verifiable without it."""
    monkeypatch.setattr(_decoy_impl, "SCAPY_AVAILABLE", False)


class TestDecoyJoinBeforeReport:
    def test_slow_probes_all_land_before_results_are_reported(self, monkeypatch):
        def _slow_open(target, port, timeout):
            time.sleep(0.3)
            return True, 1.0

        monkeypatch.setattr(core_scanner, "tcp_connect", _slow_open)

        # One thread per port: every worker grabs its single item almost
        # instantly, so the queue is empty long before any probe returns —
        # exactly the window the bug lived in.
        ds = DecoyScanner("127.0.0.1", "1-5", num_decoys=1, timeout=1.0, threads=5)
        result = ds.scan()

        assert sorted(result) == [1, 2, 3, 4, 5]
        assert sorted(ds.open_ports) == [1, 2, 3, 4, 5]

    def test_slow_closed_ports_do_not_appear(self, monkeypatch):
        """Same race, opposite evidence: a slow *closed* probe must not be
        reported open just because it hadn't finished when the queue emptied."""
        def _slow_closed(target, port, timeout):
            time.sleep(0.3)
            return False, 0.0

        monkeypatch.setattr(core_scanner, "tcp_connect", _slow_closed)

        ds = DecoyScanner("127.0.0.1", "1-5", num_decoys=1, timeout=1.0, threads=5)
        result = ds.scan()

        assert result == []

    def test_fast_scan_still_completes_immediately(self):
        """Regression guard: the join must not turn a normal, fast scan into
        a slow one — real tcp_connect against loopback closed ports returns
        quickly, and joining already-finished threads is a no-op wait."""
        start = time.time()
        ds = DecoyScanner("127.0.0.1", "65530-65533", num_decoys=1, timeout=0.2, threads=4)
        ds.scan()
        assert time.time() - start < 3.0
