"""MAC address -> hardware vendor lookup, backed by the IEEE OUI registry.

The first three bytes of a MAC address (the OUI) are assigned by the IEEE to a
manufacturer. Resolving them turns a bare MAC into "Apple", "Raspberry Pi",
"TP-Link", etc. — the single most useful signal for identifying a device.

Data source: `data/oui/oui.tsv`, a compact tab-separated `PREFIX\tVendor` file
built from the public IEEE registry (see scripts/build_oui.py). It is bundled so
lookups are fully offline — no network call at runtime.

The database (~40k entries) is loaded lazily on first lookup and cached for the
process lifetime. If the file is missing or unreadable, we fall back to the small
built-in `MAC_PREFIXES` table from mac.py so vendor lookup degrades instead of
breaking.
"""
from __future__ import annotations

import threading

from backend.config.settings import Settings

# prefix (6 uppercase hex chars) -> vendor name
_LOOKUP: dict[str, str] | None = None
_LOCK = threading.Lock()


def _normalize_prefix(mac: str) -> str:
    """Return the 6-hex-digit OUI prefix (uppercase, no separators) from a MAC.

    Accepts any common formatting: 'aa:bb:cc:dd:ee:ff', 'AA-BB-CC-...',
    'aabb.ccdd.eeff', etc. Returns '' if fewer than 3 usable octets are present.
    """
    if not mac:
        return ""
    hex_only = "".join(c for c in mac if c in "0123456789abcdefABCDEF")
    if len(hex_only) < 6:
        return ""
    return hex_only[:6].upper()


def _fallback_lookup() -> dict[str, str]:
    """Build a lookup from the small built-in MAC_PREFIXES table (spoofing list).

    Used only when the bundled IEEE file can't be loaded.
    """
    table: dict[str, str] = {}
    try:
        from backend.core.mac import MAC_PREFIXES
        for vendor, prefixes in MAC_PREFIXES.items():
            for prefix in prefixes:
                key = _normalize_prefix(prefix)
                if key:
                    table[key] = vendor
    except Exception:
        pass
    return table


def _load() -> dict[str, str]:
    """Load and cache the OUI database (thread-safe, once per process)."""
    global _LOOKUP
    if _LOOKUP is not None:
        return _LOOKUP
    with _LOCK:
        if _LOOKUP is not None:  # another thread won the race
            return _LOOKUP
        table: dict[str, str] = {}
        path = Settings.OUI_DB_PATH
        try:
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    prefix, _, vendor = line.partition("\t")
                    vendor = vendor.strip()
                    if len(prefix) == 6 and vendor:
                        table[prefix] = vendor
        except Exception:
            table = {}

        if not table:
            # File missing/empty/corrupt — degrade to the built-in table.
            table = _fallback_lookup()

        _LOOKUP = table
        return _LOOKUP


def lookup_vendor(mac: str) -> str:
    """Return the manufacturer name for a MAC address, or '' if unknown."""
    prefix = _normalize_prefix(mac)
    if not prefix:
        return ""
    return _load().get(prefix, "")
