"""Internal: half-open (SYN) TCP scan implementation.

Do not import this directly — use ``backend.core.syn.run_syn_scan`` instead,
which is the honest gate: it consults :mod:`backend.core.privileges` and refuses
before this module is ever reached when a raw packet layer is not available.

Why a separate scanner at all, when :func:`backend.core.scanner.tcp_connect`
already answers "is this port open?". A connect scan completes the three-way
handshake, so the target's application layer sees a real, logged connection. A
SYN scan sends the opening ``SYN`` and reads the reply *without* completing the
handshake, so it is faster and quieter — and, more importantly here, its replies
distinguish three states a connect scan collapses into two:

    SYN/ACK          -> open      (something is listening)
    RST  (or RST/ACK)-> closed    (host is up, nothing on this port)
    no reply         -> filtered  (a firewall silently dropped the probe)

``tcp_connect`` cannot tell *closed* from *filtered*: both surface as "not
open". "filtered" is the finding an operator actually wants — it names a firewall
rather than an absent service — so preserving that third state is the whole point
of paying the raw-socket cost.

**This module never falls back to a connect scan.** If Scapy or the raw layer is
missing the import below fails, and :mod:`backend.core.syn` refuses up front with
a message naming what to install. A silent downgrade to ``tcp_connect`` would
hand back "open/closed" while the caller believed it was getting
"open/closed/filtered", and would complete handshakes the operator specifically
chose a SYN scan to avoid — a correctness *and* a stealth failure. Refusing is
the honest answer.
"""
from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List

# Imported at module load so an environment without a raw packet layer fails
# here — surfaced by run_syn_scan as an honest refusal — rather than mid-scan.
# backend.core.syn gates on privileges before importing this module, so in
# normal use this import has already been proven to succeed.
from scapy.all import IP, TCP, conf, sr1  # noqa: E402


# TCP control-bit values as they appear in a received segment's `flags` field.
# Scapy exposes flags as a FlagValue; testing membership with these masks reads
# the same whether the peer sent a bare RST or an RST/ACK.
_SYN = 0x02
_ACK = 0x10
_RST = 0x04

# Result states. These three strings are the module's contract — the CLI, the
# tests and any future API surface match on them, so they live in one place.
OPEN = "open"
CLOSED = "closed"
FILTERED = "filtered"


class SynScanner:
    """Half-open TCP scanner. One instance per target; :meth:`scan` is reusable.

    ``timeout`` is per-probe: how long to wait for a SYN/ACK or RST before
    calling a port *filtered*. A filtered port always costs the full timeout
    (there is nothing to wait for), so a wide range over a firewalled host is
    dominated by it — hence the thread pool.
    """

    def __init__(self, target: str, ports: List[int], timeout: float = 2.0, threads: int = 100):
        self.target = target
        self.ports = ports
        self.timeout = timeout
        # Never spin up more workers than there are ports, and never zero.
        self.threads = max(1, min(threads, len(ports) or 1))
        self.results: Dict[int, str] = {}
        self._lock = threading.Lock()
        # Silence Scapy's own stdout; the caller owns all user-facing output.
        conf.verb = 0

    def _probe(self, port: int) -> str:
        """Send one SYN and classify the reply into open / closed / filtered.

        A returned SYN/ACK means open; to be a well-behaved half-open scanner we
        send a RST back so the target does not sit in SYN-RECV holding a
        half-open connection we never intend to complete. A bare RST (with or
        without ACK) means closed. Anything else — no reply, or an ICMP
        unreachable, both of which `sr1` surfaces as `None` here — means the
        probe was dropped: filtered.
        """
        try:
            pkt = IP(dst=self.target) / TCP(dport=port, flags="S")
            reply = sr1(pkt, timeout=self.timeout, verbose=0)
        except Exception:
            # A send that raises (interface gone, target unroutable) is not a
            # closed port — we learned nothing about the port, so "filtered" is
            # the honest state rather than a false "closed".
            return FILTERED

        if reply is None:
            return FILTERED

        if reply.haslayer(TCP):
            flags = int(reply[TCP].flags)
            if flags & _SYN and flags & _ACK:
                # Tear down the half-open connection we just created.
                try:
                    rst = IP(dst=self.target) / TCP(dport=port, flags="R")
                    sr1(rst, timeout=self.timeout, verbose=0)
                except Exception:
                    pass
                return OPEN
            if flags & _RST:
                return CLOSED

        # A TCP reply that is neither SYN/ACK nor RST, or a non-TCP reply
        # (e.g. an ICMP administratively-prohibited message) — treat as
        # filtered: the port did not confirm itself open or closed.
        return FILTERED

    def _worker(self, port: int) -> None:
        state = self._probe(port)
        with self._lock:
            self.results[port] = state

    def scan(self) -> Dict[int, str]:
        """Scan every port and return ``{port: state}`` for all of them.

        Unlike a connect scan, the result includes *closed* and *filtered*
        ports, not only open ones — dropping them would discard the exact
        distinction this scanner exists to make.
        """
        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            pool.map(self._worker, self.ports)
        return dict(self.results)
