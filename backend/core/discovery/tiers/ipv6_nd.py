"""Tier 5: IPv6 neighbour discovery — reaches hosts IPv4's ARP cache has lost.

Joined to the IPv4 tiers by MAC, because that is the identity that survives the
address-family change: the same NIC answers ARP as 192.168.0.24 and ND as
fe80::…, and only the MAC says they are one device.
"""
from __future__ import annotations

from backend.core import identity as _identity
from backend.core.discovery.model import DiscoveredHost
from backend.core.oui import lookup_vendor as _oui_vendor


def _mac_key(mac: str) -> str:
    """Reduce a MAC to bare lowercase hex for cross-tier comparison.

    The discovery tiers do not agree on separators: the OS ARP cache hands back
    ``cc-2d-21-a1-b2-c3`` on Windows and ``cc:2d:21:a1:b2:c3`` on Linux, while
    the IPv6 neighbour cache is normalised to colons. Comparing the strings as
    written makes the same NIC look like two devices, so identity comparisons
    go through here. Returns "" for anything that is not 12 hex digits, and
    callers must treat that as "no usable MAC" rather than as a key.
    """
    if not mac:
        return ""
    hex_only = "".join(c for c in mac if c in "0123456789abcdefABCDEF").lower()
    return hex_only if len(hex_only) == 12 else ""


def _ipv6_host(nb) -> DiscoveredHost:
    """Build a DiscoveredHost from an IPv6 neighbour and nothing else.

    Deliberately *not* routed through `_scan_and_fingerprint_host`: that
    function's job is to interrogate a host over IPv4, and this host has no
    IPv4 address to interrogate. Everything it would infer — open ports, OS,
    device type, risk — has no evidence behind it here, and a fabricated
    "0 open ports" reads to an operator as a scanned host that came back clean
    rather than one that was never scanned.

    So this reports exactly what neighbour discovery proved: the address
    answered, and it belongs to this MAC. `device_type` stays "host" and
    `risk_level` "none" — the dataclass defaults, meaning unclassified, which
    is the truth. Vendor and the MAC flag-bit identity are pure lookups on the
    MAC we already hold, so those are free and honest.
    """
    vendor = _oui_vendor(nb.mac)
    mac_id = _identity.mac_identity(nb.mac)

    device_name = vendor if vendor else ""
    if not device_name and mac_id.randomized:
        device_name = "Private device"
    if not device_name:
        device_name = "Unknown device"

    return DiscoveredHost(
        ip=nb.ip,
        mac=nb.mac,
        vendor=vendor,
        ipv6=nb.ip,
        is_gateway=nb.is_router,
        discovery_method="ipv6_nd",
        device_name=device_name,
        confidence="low",          # presence is certain; identity is not
        mac_randomized=mac_id.randomized,
        mac_kind=mac_id.kind,
        identity_note=mac_id.label,
    )
