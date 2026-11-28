"""Tier 1: Scapy ARP scan — admin + Npcap only, but finds every device."""
from __future__ import annotations

import time


def _arp_scan_scapy(subnet: str) -> list[tuple[str, str, float]]:
    """ARP broadcast scan via Scapy. Returns [(ip, mac, latency_ms)].
    Only works when running as admin/root with Scapy + Npcap installed.
    """
    try:
        from scapy.all import ARP, Ether, srp, conf  # type: ignore
        conf.verb = 0
        t0 = time.monotonic()
        ans, _ = srp(
            Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet),
            timeout=3,
        )
        results = []
        for _, received in ans:
            ms = round((time.monotonic() - t0) * 1000, 1)
            results.append((received.psrc, received.hwsrc, ms))
        return results
    except Exception:
        return []
