"""Tier 3: ICMP + TCP liveness — always available, misses firewalled hosts."""
from __future__ import annotations

import concurrent.futures
import sys

from backend.core import scanner
from backend.core.discovery.ports import _LIVENESS_PORTS


def _ping(ip: str, timeout_ms: int = 800) -> tuple[bool, float, int]:
    """Returns (alive, latency_ms, ttl). TTL is 0 if unavailable.

    Thin wrapper over the canonical scanner.icmp_ping (see docs 03 §C).
    """
    return scanner.icmp_ping(ip, timeout_ms / 1000.0)


def _tcp_liveness(ip: str) -> tuple[bool, float]:
    """Try TCP connect on common ports. Returns (alive, latency_ms)."""
    for port in _LIVENESS_PORTS:
        ok, ms = scanner.tcp_connect(ip, port, 0.5)
        if ok:
            return True, ms
    return False, 0.0


def _probe_host(ip: str) -> tuple[bool, float, str, int]:
    """Check if a host is alive via ICMP or TCP. Returns (alive, latency_ms, method, ttl)."""
    # Resolved off the module rather than closed over at import time, so a test
    # that patches `network._ping` / `network._tcp_liveness` still reaches the
    # code this function actually runs. The re-export shim in core/network.py
    # rebinds these same attributes here, which is what makes that hold.
    _mod = sys.modules[__name__]
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
        ping_fut = ex.submit(_mod._ping, ip)
        tcp_fut  = ex.submit(_mod._tcp_liveness, ip)
        ping_ok, ping_ms, ttl = ping_fut.result()
        tcp_ok, tcp_ms        = tcp_fut.result()

    if ping_ok:
        return True, ping_ms, "ping", ttl
    if tcp_ok:
        return True, tcp_ms, "tcp", 0
    return False, 0.0, "none", 0
