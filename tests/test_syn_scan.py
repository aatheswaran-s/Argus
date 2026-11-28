"""S7 Phase 1 — stealth SYN scanner: honest refusal + three-state classification.

Two things earn a test here, and they are the two promises the feature makes:

1. **It refuses rather than downgrades.** When no raw packet layer is available
   `run_syn_scan` must raise `SynScanUnavailable` carrying an actionable reason,
   and must *not* fall back to a connect scan. This is the whole reason the
   module exists as something separate from `scanner.tcp_connect`, and it is
   verified without admin/Npcap — the exact environment where a downgrade would
   have been tempting.

2. **It preserves the third state.** A SYN/ACK is open, a RST is closed, and
   *no reply* is filtered — the distinction a connect scan collapses. Verified
   by mocking `sr1` so the classifier runs with no packets on the wire.

The classifier tests import `backend.core.synscan`, which imports Scapy at load.
Where Scapy is genuinely absent the whole class is skipped; the refusal tests do
not import it and always run.
"""
import importlib

import pytest

from backend.core import privileges
from backend.core.syn import (
    run_syn_scan,
    syn_scan_available,
    SynScanUnavailable,
)


# ---------------------------------------------------------------------------
# The refusal: no raw layer -> raise, never downgrade. No Scapy needed.
# ---------------------------------------------------------------------------

class TestHonestRefusal:
    def test_refuses_without_admin(self, monkeypatch):
        """No admin -> SynScanUnavailable naming the privilege problem."""
        monkeypatch.setattr(privileges, "is_admin", lambda: False)
        monkeypatch.setattr(privileges, "has_raw_socket_layer", lambda: True)

        with pytest.raises(SynScanUnavailable) as exc:
            run_syn_scan("127.0.0.1", [80], timeout=0.1)

        # The message must name *which* half is missing, not a generic failure.
        assert "admin" in str(exc.value).lower() or "root" in str(exc.value).lower()

    def test_refuses_without_raw_layer(self, monkeypatch):
        """Admin but no Npcap/raw layer -> refusal naming the raw-layer problem."""
        monkeypatch.setattr(privileges, "is_admin", lambda: True)
        monkeypatch.setattr(privileges, "has_raw_socket_layer", lambda: False)

        with pytest.raises(SynScanUnavailable) as exc:
            run_syn_scan("127.0.0.1", [80], timeout=0.1)

        msg = str(exc.value).lower()
        assert "npcap" in msg or "scapy" in msg or "raw" in msg

    def test_refusal_does_not_import_scapy_core(self, monkeypatch):
        """The refusal must fire before backend.core.synscan (which imports
        Scapy) is ever touched. Proven by poisoning that import: if the gate let
        execution reach it, an ImportError would surface instead of the
        actionable SynScanUnavailable. It doesn't — the refusal happens first."""
        import builtins

        monkeypatch.setattr(privileges, "is_admin", lambda: False)

        import sys
        sys.modules.pop("backend.core.synscan", None)

        real_import = builtins.__import__

        def _poison(name, *args, **kwargs):
            if name == "backend.core.synscan" or name.endswith(".synscan"):
                raise ImportError("synscan must not be imported after a refusal")
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", _poison)

        # Raises SynScanUnavailable (the gate), not ImportError (the poison).
        with pytest.raises(SynScanUnavailable):
            run_syn_scan("127.0.0.1", [80], timeout=0.1)

    def test_available_tracks_privileges_gate(self, monkeypatch):
        """syn_scan_available is a pass-through to the shared privileges gate,
        not a second, drifting copy of the same check."""
        monkeypatch.setattr(privileges, "can_arp_scan", lambda: True)
        assert syn_scan_available() is True
        monkeypatch.setattr(privileges, "can_arp_scan", lambda: False)
        assert syn_scan_available() is False


# ---------------------------------------------------------------------------
# The classifier: SYN/ACK=open, RST=closed, no reply=filtered.
# Needs backend.core.synscan, which imports Scapy — skip cleanly if absent.
# ---------------------------------------------------------------------------

synscan = pytest.importorskip(
    "backend.core.synscan",
    reason="Scapy not installed — SYN classifier tests need it to build packets",
)


class _FakeTCP:
    """Stand-in for a received TCP layer with a given flags byte."""

    def __init__(self, flags: int):
        self.flags = flags


class _FakeReply:
    """Stand-in for a Scapy packet: answers haslayer/__getitem__ for TCP."""

    def __init__(self, tcp_flags):
        self._tcp = _FakeTCP(tcp_flags) if tcp_flags is not None else None

    def haslayer(self, _layer):
        return self._tcp is not None

    def __getitem__(self, _layer):
        return self._tcp


class TestClassifier:
    def _scanner(self):
        return synscan.SynScanner("127.0.0.1", [80], timeout=0.1, threads=1)

    def test_syn_ack_is_open(self, monkeypatch):
        # 0x12 = SYN(0x02) | ACK(0x10)
        monkeypatch.setattr(synscan, "sr1", lambda *a, **k: _FakeReply(0x12))
        assert self._scanner()._probe(80) == synscan.OPEN

    def test_rst_is_closed(self, monkeypatch):
        # 0x14 = RST(0x04) | ACK(0x10) — a typical RST/ACK to a closed port
        monkeypatch.setattr(synscan, "sr1", lambda *a, **k: _FakeReply(0x14))
        assert self._scanner()._probe(80) == synscan.CLOSED

    def test_bare_rst_is_closed(self, monkeypatch):
        monkeypatch.setattr(synscan, "sr1", lambda *a, **k: _FakeReply(0x04))
        assert self._scanner()._probe(80) == synscan.CLOSED

    def test_no_reply_is_filtered(self, monkeypatch):
        """The state a connect scan cannot produce: silence -> filtered."""
        monkeypatch.setattr(synscan, "sr1", lambda *a, **k: None)
        assert self._scanner()._probe(80) == synscan.FILTERED

    def test_non_tcp_reply_is_filtered(self, monkeypatch):
        """An ICMP-style reply (no TCP layer) is filtered, not closed."""
        monkeypatch.setattr(synscan, "sr1", lambda *a, **k: _FakeReply(None))
        assert self._scanner()._probe(80) == synscan.FILTERED

    def test_send_exception_is_filtered(self, monkeypatch):
        """A raising send means we learned nothing — filtered, never a false
        'closed'."""
        def _boom(*a, **k):
            raise OSError("interface gone")

        monkeypatch.setattr(synscan, "sr1", _boom)
        assert self._scanner()._probe(80) == synscan.FILTERED

    def test_open_port_sends_rst_teardown(self, monkeypatch):
        """An open port must be followed by a RST so the target does not sit in
        SYN-RECV holding a half-open connection we never complete."""
        sent_flags = []

        def _fake_sr1(pkt, *a, **k):
            # Record the flags of every packet we transmit, then answer the
            # first (the SYN probe) with a SYN/ACK and the second (the RST
            # teardown) with nothing.
            try:
                sent_flags.append(str(pkt["TCP"].flags))
            except Exception:
                sent_flags.append("?")
            return _FakeReply(0x12) if len(sent_flags) == 1 else None

        monkeypatch.setattr(synscan, "sr1", _fake_sr1)
        state = self._scanner()._probe(80)

        assert state == synscan.OPEN
        # Two transmits: the SYN probe, then the RST teardown.
        assert len(sent_flags) == 2
        assert "R" in sent_flags[1]

    def test_scan_returns_state_for_every_port(self, monkeypatch):
        """scan() reports closed/filtered too, not only open ports — dropping
        them would discard the whole point of the scanner."""
        monkeypatch.setattr(synscan, "sr1", lambda *a, **k: _FakeReply(0x14))
        s = synscan.SynScanner("127.0.0.1", [80, 443, 8080], timeout=0.1, threads=3)
        result = s.scan()
        assert set(result.keys()) == {80, 443, 8080}
        assert all(v == synscan.CLOSED for v in result.values())
