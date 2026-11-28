"""Tier 4: what the passive sensor already overheard — costs nothing, sends nothing.

The tier that finds what active probing cannot. A phone that refuses ICMP, every
TCP port, reverse DNS, NetBIOS and unicast mDNS still announces itself on
multicast, and the sensor has been listening since the app started.
"""
from __future__ import annotations

import ipaddress


def _mdns_by_ip() -> dict:
    """Run one mDNS/Bonjour burst and index the results by source IP (R5).

    Best-effort and isolated: any failure (no multicast, blocked socket) yields
    an empty map so discovery proceeds exactly as before. Local segment only.
    """
    try:
        from backend.core import mdns as _mdns
        return {rec.ip: rec for rec in _mdns.discover_mdns()}
    except Exception:
        return {}


def _passive_by_ip() -> dict:
    """Snapshot the passive sensor's accumulated observations, keyed by IP (S2 A).

    Unlike ``_mdns_by_ip`` this costs nothing and sends nothing: the sensor has
    been listening since the app started, so this is a read of what it already
    overheard. Best-effort and isolated — if the sensor never started, or every
    listener was blocked, this is an empty map and discovery behaves exactly as
    it did before.
    """
    try:
        from backend.core import passive as _passive
        return _passive.observations()
    except Exception:
        return {}


def _passive_present(passive_map: dict, network, now: float | None = None) -> dict:
    """Filter overheard hosts down to those genuinely present on *network* now.

    Two gates, both of which matter:

    * **Recency.** The sensor accumulates for the whole app lifetime, but a scan
      answers "what is here *now*". A device that announced itself this morning
      and left must not be drawn on an afternoon map, so only observations
      inside ``PRESENCE_WINDOW`` count as presence. Older ones stay in the
      sensor as history and for naming — they just do not conjure a host.
    * **Scope.** An address heard from another segment is not this scan's
      business.

    Pure apart from the clock, so the presence rule is testable without a
    network. Returns ``{ip: observation}``.
    """
    present = {}
    for ip, obs in (passive_map or {}).items():
        try:
            if ipaddress.ip_address(ip) not in network:
                continue
        except ValueError:
            continue
        if not obs.is_fresh(now):
            continue
        present[ip] = obs
    return present
