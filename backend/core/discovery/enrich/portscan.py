"""Port scan, exposure risk, and the device-type classifier call."""
from __future__ import annotations

import concurrent.futures
from typing import Optional

from backend.core import scanner
from backend.core.discovery.ports import FINGERPRINT_PORTS


def _quick_scan(ip: str) -> list[int]:
    open_ports: list[int] = []

    def _chk(port: int) -> Optional[int]:
        ok, _ = scanner.tcp_connect(ip, port, 0.5)
        return port if ok else None

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as ex:
        futs = {ex.submit(_chk, p): p for p in FINGERPRINT_PORTS}
        for fut in concurrent.futures.as_completed(futs):
            r = fut.result()
            if r is not None:
                open_ports.append(r)
    return sorted(open_ports)


def _risk_from_ports(ports: list[int]) -> str:
    """Port-based risk level — the same heuristic as before the R2 rewrite.

    Kept independent of device-type classification: risk is about exposure
    (telnet/ftp/SMB/DB open), not about what kind of device it is.
    """
    p = set(ports)
    if 23 in p or 21 in p:
        # cleartext admin protocols exposed
        return "high" if (445 in p or 3389 in p) else "medium"
    if 1433 in p or 3306 in p or 5432 in p:
        return "high"                       # database engine exposed
    if 445 in p or 3389 in p:
        return "medium"                     # SMB / RDP exposed
    if 902 in p:
        return "medium"                     # ESXi management
    if p & {80, 443, 8080, 22}:
        return "low"
    return "none" if not ports else "low"


def _fingerprint(
    ports: list[int],
    is_gateway: bool,
    vendor: str = "",
    info=None,
    hostname: str = "",
    custom_name: str = "",
    ttl: int = 0,
    mac_randomized: bool = False,
) -> tuple[str, str, str, str]:
    """Return (device_type, os_hint, risk_level, confidence).

    Device type + confidence come from the R2 classifier (MAC-vendor + ports +
    parsed banners + hostname). Risk level stays a pure port-exposure heuristic.
    """
    from backend.core import fingerprint as _fp

    dtype, confidence = _fp.classify(
        ports=ports, vendor=vendor, info=info,
        hostname=hostname, custom_name=custom_name,
        is_gateway=is_gateway, ttl=ttl,
        mac_randomized=mac_randomized,
    )
    risk = _risk_from_ports(ports)
    # os_hint is filled by _detect_os() at the call site; return "" here.
    return dtype, "", risk, confidence
