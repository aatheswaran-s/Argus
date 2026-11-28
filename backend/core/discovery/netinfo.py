"""Local network facts: this machine's subnet, and the real default gateway.

Not a tier — nothing here discovers a host. It answers "where are we scanning
from", which every tier needs before it can start.
"""
from __future__ import annotations

import ipaddress
import platform
import re
import socket
import subprocess
import sys

from backend.core.privileges import can_arp_scan


def get_discovery_mode() -> str:
    """Return the best available discovery mode label."""
    # Read off this module rather than the import binding, so a test patching
    # `network.can_arp_scan` (forwarded here by the facade) reaches this call.
    if sys.modules[__name__].can_arp_scan():
        return "arp_scapy"
    return "arp_table"   # We always do ARP table + ping together


def get_local_subnet() -> tuple[str, str]:
    """Return (local_ip, subnet_cidr) e.g. ('192.168.1.5', '192.168.1.0/24')."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
    except Exception:
        local_ip = "127.0.0.1"
    finally:
        s.close()
    network = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
    return local_ip, str(network)


def get_default_gateway(subnet: str | None = None) -> tuple[str, bool]:
    """Return (gateway_ip, detected) — the machine's real default gateway.

    Reads the OS routing table rather than assuming the first host in the
    subnet. ``detected`` is True when the value came from the routing table,
    False when we fell back to the ``.1`` assumption (so callers can label it
    honestly). Never raises: on any failure it degrades to the assumption.
    """
    gw = _read_routing_table_gateway()
    if gw:
        # If a subnet was given, only trust a gateway that lives inside it —
        # otherwise a VPN/secondary route could hand us an off-subnet address.
        if subnet is None:
            return gw, True
        try:
            if ipaddress.ip_address(gw) in ipaddress.IPv4Network(subnet, strict=False):
                return gw, True
        except ValueError:
            pass
    # Fallback: assume the first usable host in the subnet.
    if subnet is None:
        _, subnet = get_local_subnet()
    try:
        first = str(list(ipaddress.IPv4Network(subnet, strict=False).hosts())[0])
    except (ValueError, IndexError):
        first = ""
    return first, False


def _read_routing_table_gateway() -> str:
    """Parse the OS default route → gateway IP, or '' if unavailable."""
    try:
        if platform.system() == "Windows":
            out = subprocess.run(
                ["route", "print", "0.0.0.0"],
                capture_output=True, text=True, timeout=5,
            ).stdout
            # Rows: "  0.0.0.0  0.0.0.0  <gateway>  <iface>  <metric>"
            best: tuple[int, str] | None = None
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    gw = parts[2]
                    try:
                        metric = int(parts[4])
                        ipaddress.ip_address(gw)
                    except ValueError:
                        continue
                    if best is None or metric < best[0]:
                        best = (metric, gw)
            if best:
                return best[1]
        else:
            # Linux / macOS: `ip route` first, then BSD-style `netstat -rn`.
            out = subprocess.run(
                ["ip", "route", "show", "default"],
                capture_output=True, text=True, timeout=5,
            ).stdout
            m = re.search(r"default\s+via\s+(\d+\.\d+\.\d+\.\d+)", out)
            if m:
                return m.group(1)
            out = subprocess.run(
                ["netstat", "-rn"], capture_output=True, text=True, timeout=5,
            ).stdout
            for line in out.splitlines():
                parts = line.split()
                if parts and parts[0] in ("default", "0.0.0.0") and len(parts) >= 2:
                    try:
                        ipaddress.ip_address(parts[1])
                        return parts[1]
                    except ValueError:
                        continue
    except (subprocess.SubprocessError, OSError, ValueError):
        pass
    return ""
