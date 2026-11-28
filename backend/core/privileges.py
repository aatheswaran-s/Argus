"""Privilege + raw-socket capability detection — the one gate every mode reads.

Extracted from ``network.can_arp_scan`` (S7 Phase 1). ARP, decoy, MAC spoofing
and the SYN scanner all need the same two facts — *are we admin* and *is a raw
packet layer actually installed* — and each used to answer them for itself, so a
UI that greys a card out and an engine that refuses a scan could disagree about
why.

Nothing here is cached. The answers are cheap, and a cached "no" would survive
the user relaunching as admin — the single most likely thing to happen between
two calls, and the one a stale answer gets wrong.
"""
from __future__ import annotations

import platform

_IS_WIN = platform.system().lower() == "windows"


def is_admin() -> bool:
    """True when this process holds administrator / root privileges.

    Never raises: a platform that answers neither question is treated as
    unprivileged, which is the safe direction — the caller refuses a scan it
    might have been allowed to run, rather than attempting one that fails
    halfway through with a raw-socket error.
    """
    try:
        if _IS_WIN:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        import os
        return os.geteuid() == 0
    except Exception:
        return False


def has_raw_socket_layer() -> bool:
    """True when Scapy imports and can build a raw L2 packet.

    On Windows this is really a test for Npcap: Scapy installs happily without
    it and only fails when a send is attempted. Importing the L2 send primitives
    is what surfaces that difference here rather than mid-scan.
    """
    try:
        from scapy.all import ARP, Ether, srp  # noqa: F401
        return True
    except Exception:
        return False


def can_arp_scan() -> bool:
    """True if a Scapy ARP scan is available (admin + Scapy + Npcap on Windows).

    Preserves the exact semantics of the original ``network.can_arp_scan``: both
    conditions, checked in the same order, any failure meaning False.
    """
    return is_admin() and has_raw_socket_layer()


def raw_socket_refusal() -> str:
    """Why a raw-socket scan cannot run, or '' when it can.

    The honesty-first counterpart to the booleans above: a capability that is
    unavailable has to be able to say *which* half is missing, so the UI can
    tell "run as administrator" apart from "install Npcap" instead of showing
    one disabled control for two unrelated causes.
    """
    if not is_admin():
        return (
            "Requires administrator privileges — relaunch Argus elevated."
            if _IS_WIN else
            "Requires root privileges — run with sudo."
        )
    if not has_raw_socket_layer():
        return (
            "Requires Npcap — install it from npcap.com, then restart Argus."
            if _IS_WIN else
            "Requires Scapy with raw-socket support — pip install scapy."
        )
    return ""
