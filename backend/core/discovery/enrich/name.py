"""Name enrichment — NetBIOS computer name and reverse DNS."""
from __future__ import annotations

import platform
import socket
import subprocess

_IS_WIN = platform.system().lower() == "windows"


def _netbios_name(ip: str) -> str:
    """Query the NetBIOS computer name for *ip* (cross-platform).

    Primary path is a raw NBNS node-status query over UDP/137 (works on every
    platform, no admin, one datagram) — the single strongest name signal for
    Windows / SMB hosts. Falls back to Windows' ``nbtstat`` only if the raw
    query returns nothing (e.g. a firewall dropped the UDP reply but the local
    ARP-primed cache still has the name). Never raises.
    """
    try:
        from backend.core import netbios as _nb
        name = _nb.query_netbios_name(ip, timeout=1.0)
        if name:
            return name
    except Exception:
        pass

    if not _IS_WIN:
        return ""
    try:
        r = subprocess.run(
            ['nbtstat', '-A', ip],
            capture_output=True, text=True, timeout=3,
        )
        for line in r.stdout.splitlines():
            line = line.strip()
            if '<00>' in line and 'UNIQUE' in line:
                name = line.split('<')[0].strip()
                if name:
                    return name
    except Exception:
        pass
    return ""


def _get_hostname(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""
