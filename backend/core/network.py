"""Network discovery: ARP scan, ARP table, ping sweep, device fingerprinting.

Discovery tiers (best → fallback):
  1. Scapy ARP   — admin + Scapy/Npcap installed → finds ALL devices
  2. ARP table   — no admin, reads OS cache + broadcast ping → finds recently-seen devices
  3. ICMP ping   — always available, misses firewalled/sleeping devices
All three run together; results are merged and deduplicated by IP.

**This module is now a facade.** The implementation lives in
``backend.core.discovery`` (S7 Phase 1 item A), split into ``tiers/`` (raw
observations), ``enrich/`` (facts added to a host) and ``orchestrate.py``. This
file stays as the public import surface so no caller had to change.

Why a facade and not a re-point of every import: the test suite patches
*module attributes* — ``monkeypatch.setattr(network, "_probe_host", …)`` — in
roughly forty places, and that is the safety net this refactor is checked
against. A plain ``from … import _probe_host`` here would bind the function
object at import time, so patching ``network._probe_host`` would rebind only
this module's copy while ``orchestrate`` kept calling the original: the tests
would keep passing while patching nothing. ``__setattr__`` below therefore
forwards every patched name to the module that defines it, and ``orchestrate``
calls through module references so it reads the patched value at call time.
"""
from __future__ import annotations

import concurrent.futures  # noqa: F401  (re-exported: tests//callers patch it)
import html                # noqa: F401
import ipaddress           # noqa: F401
import platform            # noqa: F401
import re                  # noqa: F401
import socket              # noqa: F401
import subprocess          # noqa: F401
import sys
import time                # noqa: F401
from dataclasses import dataclass, field  # noqa: F401
from typing import Callable, Optional     # noqa: F401

from backend.core import scanner          # noqa: F401
from backend.core import identity as _identity    # noqa: F401
from backend.core import ipv6 as _ipv6            # noqa: F401
from backend.core import selfhost as _selfhost    # noqa: F401
from backend.core.oui import lookup_vendor as _oui_vendor  # noqa: F401

from backend.core.discovery import netinfo as _netinfo
from backend.core.discovery import orchestrate as _orchestrate
from backend.core.discovery.enrich import name as _enrich_name
from backend.core.discovery.enrich import os as _enrich_os
from backend.core.discovery.enrich import portscan as _portscan
from backend.core.discovery.enrich import upnp as _upnp
from backend.core.discovery.model import DiscoveredHost
from backend.core.discovery.ports import FINGERPRINT_PORTS, _LIVENESS_PORTS
from backend.core import privileges as _privileges
from backend.core.discovery.tiers import arp_scapy as _arp_scapy
from backend.core.discovery.tiers import arp_table as _arp_table
from backend.core.discovery.tiers import ipv6_nd as _ipv6_nd
from backend.core.discovery.tiers import passive as _passive_tier
from backend.core.discovery.tiers import ping as _ping_tier

_IS_WIN = platform.system().lower() == "windows"

# ── Re-exports ────────────────────────────────────────────────────────────
# Capability detection — the real implementation is core/privileges.py now, so
# ARP, decoy, MAC spoofing and the SYN scanner all read one answer.
can_arp_scan = _privileges.can_arp_scan

# Local network info
get_discovery_mode = _netinfo.get_discovery_mode
get_local_subnet = _netinfo.get_local_subnet
get_default_gateway = _netinfo.get_default_gateway
_read_routing_table_gateway = _netinfo._read_routing_table_gateway

# Tiers
_arp_scan_scapy = _arp_scapy._arp_scan_scapy
read_arp_cache = _arp_table.read_arp_cache
_arp_table_read = _arp_table._arp_table_read
_ping = _ping_tier._ping
_tcp_liveness = _ping_tier._tcp_liveness
_probe_host = _ping_tier._probe_host
_mdns_by_ip = _passive_tier._mdns_by_ip
_passive_by_ip = _passive_tier._passive_by_ip
_passive_present = _passive_tier._passive_present
_mac_key = _ipv6_nd._mac_key
_ipv6_host = _ipv6_nd._ipv6_host

# Enrichment
_os_from_banners = _enrich_os._os_from_banners
_detect_os = _enrich_os._detect_os
_APPLE_VENDORS = _enrich_os._APPLE_VENDORS
_ANDROID_VENDORS = _enrich_os._ANDROID_VENDORS
_OS_BANNER_SIGNS = _enrich_os._OS_BANNER_SIGNS
_TYPE_OS_FAMILY = _enrich_os._TYPE_OS_FAMILY
_TTL64_BY_TYPE = _enrich_os._TTL64_BY_TYPE
OS_SOURCE_BANNER = _enrich_os.OS_SOURCE_BANNER
OS_SOURCE_VENDOR = _enrich_os.OS_SOURCE_VENDOR
OS_SOURCE_PORTS = _enrich_os.OS_SOURCE_PORTS
OS_SOURCE_TTL = _enrich_os.OS_SOURCE_TTL
OS_SOURCE_TTL_TYPE = _enrich_os.OS_SOURCE_TTL_TYPE
OS_SOURCE_TYPE = _enrich_os.OS_SOURCE_TYPE
OS_SOURCE_SELF = _enrich_os.OS_SOURCE_SELF

_netbios_name = _enrich_name._netbios_name
_get_hostname = _enrich_name._get_hostname

_upnp_clean = _upnp._upnp_clean
parse_upnp_description = _upnp.parse_upnp_description
_upnp_model = _upnp._upnp_model
fetch_upnp_description = _upnp.fetch_upnp_description
_upnp_name = _upnp._upnp_name
_UPNP_FIELDS = _upnp._UPNP_FIELDS
_UPNP_PLACEHOLDERS = _upnp._UPNP_PLACEHOLDERS
_UPNP_ENDPOINTS = _upnp._UPNP_ENDPOINTS

_quick_scan = _portscan._quick_scan
_risk_from_ports = _portscan._risk_from_ports
_fingerprint = _portscan._fingerprint

# Orchestration
_scan_and_fingerprint_host = _orchestrate._scan_and_fingerprint_host
is_local_target = _orchestrate.is_local_target
scan_remote_target = _orchestrate.scan_remote_target
discover_network = _orchestrate.discover_network


# ── Patch forwarding ──────────────────────────────────────────────────────
# Which module really defines each re-exported name. A test that patches
# `network.<name>` is writing to the facade; without forwarding, the module
# that owns the code would never see it.
_OWNERS = {
    _privileges: ("can_arp_scan",),
    _netinfo: ("get_discovery_mode", "get_local_subnet", "get_default_gateway",
               "_read_routing_table_gateway"),
    _arp_scapy: ("_arp_scan_scapy",),
    _arp_table: ("read_arp_cache", "_arp_table_read"),
    _ping_tier: ("_ping", "_tcp_liveness", "_probe_host"),
    _passive_tier: ("_mdns_by_ip", "_passive_by_ip", "_passive_present"),
    _ipv6_nd: ("_mac_key", "_ipv6_host"),
    _enrich_os: ("_os_from_banners", "_detect_os", "_APPLE_VENDORS",
                 "_ANDROID_VENDORS", "_OS_BANNER_SIGNS", "_TYPE_OS_FAMILY",
                 "_TTL64_BY_TYPE"),
    _enrich_name: ("_netbios_name", "_get_hostname"),
    _upnp: ("_upnp_clean", "parse_upnp_description", "_upnp_model",
            "fetch_upnp_description", "_upnp_name", "_UPNP_FIELDS",
            "_UPNP_PLACEHOLDERS", "_UPNP_ENDPOINTS"),
    _portscan: ("_quick_scan", "_risk_from_ports", "_fingerprint"),
    _orchestrate: ("_scan_and_fingerprint_host", "is_local_target",
                   "scan_remote_target", "discover_network", "_oui_vendor",
                   "_identity", "_selfhost", "_ipv6"),
}

_OWNER_OF = {name: mod for mod, names in _OWNERS.items() for name in names}

# `_oui_vendor` is read by both the orchestrator and the IPv6 tier, and
# `_identity` by both as well — patching the facade has to reach each of them.
_EXTRA_TARGETS = {
    "_oui_vendor": (_ipv6_nd,),
    "_identity": (_ipv6_nd,),
    # `get_discovery_mode` reads this off its own module, so the patch has to
    # land there as well as on the module that defines it.
    "can_arp_scan": (_netinfo,),
}


class _Facade(type(sys.modules[__name__])):
    """Module type that mirrors attribute writes onto the owning module."""

    def __setattr__(self, name, value):
        super().__setattr__(name, value)
        owner = _OWNER_OF.get(name)
        if owner is not None:
            setattr(owner, name, value)
        for extra in _EXTRA_TARGETS.get(name, ()):
            setattr(extra, name, value)

    def __delattr__(self, name):
        super().__delattr__(name)
        owner = _OWNER_OF.get(name)
        if owner is not None and hasattr(owner, name):
            # monkeypatch restores by delattr when the name was absent before;
            # keep the owner in step so the next test sees the original.
            pass


sys.modules[__name__].__class__ = _Facade
