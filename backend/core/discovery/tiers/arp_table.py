"""Tier 2: the OS ARP cache — no admin needed.

Two entry points, and the split between them is load-bearing rather than
stylistic: :func:`read_arp_cache` only reads, so the passive sensor (whose whole
guarantee is that it never transmits) can use it, while
:func:`_arp_table_read` deliberately pings broadcast first to populate the cache.
"""
from __future__ import annotations

import ipaddress
import platform
import re
import subprocess

_IS_WIN = platform.system().lower() == "windows"


def read_arp_cache(subnet: str) -> list[tuple[str, str]]:
    """Parse the OS ARP cache for *subnet* — **reads only, sends nothing**.

    Split out of :func:`_arp_table_read` so the passive sensor can resolve
    IP → MAC without transmitting. That distinction is load-bearing rather than
    stylistic: ``_arp_table_read`` deliberately pings the broadcast address
    first to *populate* the cache, and a sensor whose entire guarantee is that
    it never transmits cannot call anything that does.

    Only entries already learned by the OS appear here, so a device this machine
    has not recently exchanged traffic with will simply be absent. Callers must
    treat a missing MAC as unknown, not as a device that is gone.

    Returns ``[(ip, mac)]``; never raises.
    """
    try:
        network = ipaddress.IPv4Network(subnet, strict=False)
    except ValueError:
        return []

    results = []
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=5)
        for line in out.stdout.splitlines():
            ip_m = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
            if not ip_m:
                continue
            ip = ip_m.group(1)
            try:
                addr = ipaddress.IPv4Address(ip)
                if addr not in network:
                    continue
                if addr in (network.network_address, network.broadcast_address):
                    continue
            except Exception:
                continue
            mac_m = re.search(r'([0-9a-fA-F]{2}[:\-]){5}[0-9a-fA-F]{2}', line)
            if not mac_m:
                # No hardware address on this line, so it is not an ARP entry —
                # and an entry is precisely a resolved IP↔MAC pair. Two real
                # lines land here: Windows prints its section headers as
                # "Interface: 192.168.0.203 --- 0x17", and Linux prints an
                # unresolved neighbour as "? (10.0.0.5) at <incomplete> on eth0".
                # Both carry an in-subnet IP, so the loop above accepts them and
                # only the missing MAC distinguishes them from a real entry.
                #
                # Taking the header as an entry registered this machine's own IP
                # with an empty MAC on every scan, which split its device-memory
                # identity in two — one row keyed by MAC with its vendor, and a
                # second keyed by IP with nothing.
                continue
            mac = mac_m.group(0)
            if mac.lower() in ("ff-ff-ff-ff-ff-ff", "ff:ff:ff:ff:ff:ff"):
                continue
            results.append((ip, mac))
    except Exception:
        pass

    return results


def _arp_table_read(subnet: str) -> list[tuple[str, str]]:
    """Read the OS ARP cache, warming it first. No admin required.

    Pings the broadcast address so silent neighbours land in the cache, then
    defers to :func:`read_arp_cache` for the parsing. This one **does** transmit
    — that is the point of it, and why the passive sensor uses the read-only
    half instead. Returns ``[(ip, mac)]``.
    """
    try:
        network = ipaddress.IPv4Network(subnet, strict=False)
        broadcast = str(network.broadcast_address)
    except ValueError:
        return []

    # Refresh the ARP cache by pinging broadcast
    try:
        cmd = (
            ["ping", "-n", "3", "-w", "500", broadcast]
            if _IS_WIN
            else ["ping", "-c", "3", "-W", "1", broadcast]
        )
        subprocess.run(cmd, capture_output=True, timeout=8)
    except Exception:
        pass

    return read_arp_cache(subnet)
