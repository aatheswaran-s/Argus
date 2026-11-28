"""Stealth SYN scan — the wrapper that gates the half-open scanner honestly.

Mirrors :mod:`backend.core.decoy`: a thin callable in front of the Scapy
implementation in :mod:`backend.core.synscan`. The one thing it adds over the
decoy wrapper is the *refusal*. A SYN scan needs a raw packet layer (admin/root
plus Npcap on Windows), and the promise this module makes is that when that layer
is missing it says so and stops — it never silently downgrades to a connect scan.

That downgrade would be two failures at once. A connect scan completes the TCP
handshake, so it is neither stealthy (the target logs a real connection) nor able
to report *filtered* — it collapses closed and filtered into a single "not open".
A caller that asked for a SYN scan chose it for exactly those two properties, so
quietly giving them a connect scan hands back a weaker answer under the stronger
answer's name. Refusing with a message that names what to install is the honest
outcome; :func:`backend.core.privileges.raw_socket_refusal` produces that message.
"""
from __future__ import annotations

from typing import Dict, List


class SynScanUnavailable(RuntimeError):
    """Raised when a SYN scan cannot run because the raw layer is missing.

    Carries the same human-readable reason the UI shows on a disabled scan-mode
    card, so the CLI and any API surface print one consistent explanation
    ("run as administrator" vs. "install Npcap") instead of inventing their own.
    """


def syn_scan_available() -> bool:
    """True when a SYN scan can actually run right now.

    A straight pass-through to :func:`privileges.can_arp_scan`: a SYN scan needs
    exactly what an ARP scan needs — admin/root *and* a working raw packet layer
    (Npcap on Windows). Reading the shared gate rather than re-deriving it is the
    whole reason :mod:`backend.core.privileges` exists.
    """
    from backend.core import privileges

    return privileges.can_arp_scan()


def run_syn_scan(
    target: str,
    ports: List[int],
    timeout: float = 2.0,
    threads: int = 100,
) -> Dict[int, str]:
    """Run a half-open SYN scan and return ``{port: "open"|"closed"|"filtered"}``.

    Refuses — raising :class:`SynScanUnavailable` — before touching Scapy when
    the raw packet layer is missing, rather than falling back to a connect scan.
    The caller is expected to catch it and surface ``str(exc)``, which already
    names what to install.

    ``ports`` is a list of integers. Parsing a ``"1-1024"`` / ``"22,80,443"``
    spec into that list is the CLI's job (it already does so for every other
    scan mode), so this core takes the resolved list and stays free of string
    parsing.
    """
    from backend.core import privileges

    if not syn_scan_available():
        # raw_socket_refusal() names *which* half is missing (privileges vs.
        # Npcap) so the message is actionable, not a generic "unavailable".
        raise SynScanUnavailable(
            privileges.raw_socket_refusal()
            or "SYN scan requires a raw packet layer that is not available."
        )

    # Imported only after the gate passes: backend.core.synscan imports Scapy at
    # module load, and importing it before the refusal check would raise a raw
    # ImportError instead of the actionable SynScanUnavailable message.
    from backend.core.synscan import SynScanner

    scanner = SynScanner(target, ports, timeout=timeout, threads=threads)
    return scanner.scan()
