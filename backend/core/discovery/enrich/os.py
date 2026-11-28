"""OS detection — banner facts first, then vendor/port/TTL inference.

Every tier below `banner` is inference, and ``os_source`` names which one
produced the label so the UI can mark it as such instead of presenting a TTL
guess with the same weight as a host that named its own OS.
"""
from __future__ import annotations

from backend.core import identity as _identity
from backend.core import scanner

_APPLE_VENDORS   = ('apple',)
_ANDROID_VENDORS = (
    'samsung', 'xiaomi', 'huawei', 'oneplus', 'oppo', 'vivo',
    'realme', 'motorola', 'google', 'asus mobile', 'lenovo mobile',
    'lg electronics', 'nothing tech', 'tecno', 'infinix', 'wiko',
)


# Banner substrings → concrete OS label. Checked before the weaker port/TTL
# heuristics because a service banner naming the OS is a first-hand signal.
_OS_BANNER_SIGNS = (
    ("windows", "Windows"), ("microsoft", "Windows"), ("win32", "Windows"),
    ("win64", "Windows"), ("ubuntu", "Linux (Ubuntu)"), ("debian", "Linux (Debian)"),
    ("raspbian", "Linux (Raspberry Pi OS)"), ("centos", "Linux (CentOS)"),
    ("fedora", "Linux (Fedora)"), ("red hat", "Linux (RHEL)"), ("rhel", "Linux (RHEL)"),
    ("alpine", "Linux (Alpine)"), ("openwrt", "Linux (OpenWrt)"),
    ("dd-wrt", "Linux (DD-WRT)"), ("mikrotik", "RouterOS"), ("routeros", "RouterOS"),
    ("freebsd", "FreeBSD"), ("openbsd", "OpenBSD"), ("netbsd", "NetBSD"),
    ("darwin", "macOS"), ("mac os", "macOS"), ("macos", "macOS"),
    ("android", "Android"), ("ios", "iOS"), ("synology", "Linux (Synology DSM)"),
    ("qnap", "Linux (QNAP QTS)"), ("unix", "Unix"), ("linux", "Linux"),
)


def _os_from_banners(info) -> str:
    """Concrete OS label pulled from parsed service banners, or ''.

    Reads the SSH software string, HTTP Server header, and any collected tokens
    (mDNS device-info, TLS names) — the same first-hand facts nmap's ``-sV``
    surfaces — and maps a naming substring to a canonical OS label.
    """
    if not info:
        return ""
    # S6 6.3: the NTLM challenge carries the kernel version as a number, not as
    # prose to be pattern-matched, so it is returned verbatim and ahead of the
    # substring table below. That table could only ever degrade "Windows
    # 10/Server 2016-2019 (build 19045)" to "Windows" — a first-hand fact
    # rounded down to a vaguer version of itself.
    smb_os = getattr(info, "smb_os", "")
    if smb_os:
        return smb_os
    blob = " ".join(filter(None, (
        getattr(info, "ssh_software", ""),
        getattr(info, "http_server", ""),
        getattr(info, "http_powered_by", ""),
        " ".join(getattr(info, "tokens", []) or []),
    ))).lower()
    if not blob:
        return ""
    for needle, label in _OS_BANNER_SIGNS:
        if needle in blob:
            return label
    return ""


# Coarse, honest OS-family label implied by a device *type* the classifier
# already settled on. Used only as a last resort when no banner/port/TTL signal
# names an OS — so a well-classified printer/router/TV never shows a blank OS.
# These are device-class realities (a network printer runs embedded firmware),
# not fabricated specifics — the label stays deliberately coarse.
_TYPE_OS_FAMILY = {
    "router":  "Embedded / RouterOS",
    "printer": "Embedded (printer firmware)",
    "tv":      "Smart-TV OS (Android/Tizen/webOS)",
    "iot":     "Embedded / IoT firmware",
    "mobile":  "Mobile (iOS / Android)",
    "server":  "Server OS (Linux / Windows)",
}


# S3 Phase 3 (job 7): TTL 64 is genuinely shared by Linux, Android and macOS —
# `identity.os_class_from_ttl` is right to return all three when TTL is the only
# evidence. But when the classifier has *independently* settled on a device type,
# that second signal narrows the set, and showing the raw three-way string beside
# a confident "mobile" is the panel refusing to combine two findings it already
# has. Each entry is the intersection of the TTL-64 family with the type, and is
# marked "(likely)" because it stays an inference — two weak signals agreeing is
# not a first-hand fact.
#
# Only listed for types where the intersection is genuinely narrower. A `server`
# or `desktop` on TTL 64 is still Linux-or-macOS, so it is deliberately absent
# and falls through to the unmodified three-way label.
_TTL64_BY_TYPE = {
    "mobile":  "Android (likely)",
    "tv":      "Android TV / Linux-based (likely)",
    "printer": "Linux-based firmware (likely)",
    "iot":     "Linux-based firmware (likely)",
    "router":  "Linux-based firmware (likely)",
}

# Evidence tier for an OS label, weakest-last. The UI renders `banner` as a
# stated fact and everything else as an inference, so the reader can tell
# "the host told us" from "we worked it out". `self` is set at the call site.
OS_SOURCE_BANNER = "banner"     # a service named its own OS — first-hand
OS_SOURCE_VENDOR = "vendor"     # MAC vendor / platform-specific port
OS_SOURCE_PORTS = "ports"       # port-combination heuristic
OS_SOURCE_TTL = "ttl"           # initial-TTL family
OS_SOURCE_TTL_TYPE = "ttl+type"  # TTL family narrowed by the classified type
OS_SOURCE_TYPE = "type"         # OS family implied by device type alone
OS_SOURCE_SELF = "self"         # read from this machine directly


def _detect_os(ports: list, ttl: int, vendor: str, info=None,
               device_type: str = "") -> tuple[str, str]:
    """OS detection layering first-hand banner facts + MAC-vendor + mobile hints
    on top of the canonical port heuristic (scanner.os_from_ports). TTL is used
    when present; when every direct signal is inconclusive we fall back to the
    OS *family* implied by the already-classified device type (honest + coarse)
    rather than returning a blank. See docs 03 §C.

    Why the type fallback matters: on a typical LAN most hosts are found via ARP
    (ttl=0) and answer no OS-naming banner, so TTL/banner both come up empty —
    that is the "blank OS in network discovery mode" symptom. The device type we already
    inferred still tells us the OS *class* truthfully.

    Returns ``(os_hint, os_source)``. *os_source* is one of the ``OS_SOURCE_*``
    constants naming which tier produced the label, or ``""`` when nothing did.
    The caller surfaces it so the UI can mark an inference as an inference
    instead of presenting every tier as an equally solid fact (S3 Phase 3).
    """
    p = set(ports)
    v = (vendor or "").lower()

    # 1) First-hand signal: a service banner that names the OS (strongest).
    banner_os = _os_from_banners(info)
    if banner_os:
        return banner_os, OS_SOURCE_BANNER

    # 2) Vendor / mobile signals the port heuristic can't see
    if any(k in v for k in _APPLE_VENDORS):
        return ("macOS" if (22 in p or (80 in p and 443 in p)) else "iOS"), OS_SOURCE_VENDOR
    if any(k in v for k in _ANDROID_VENDORS):
        return "Android", OS_SOURCE_VENDOR
    if 62078 in p:                          # iTunes Wi-Fi sync → iPhone
        return "iOS", OS_SOURCE_VENDOR
    if 5555 in p:                           # Android Debug Bridge
        return "Android", OS_SOURCE_VENDOR

    # 3) Shared port-based heuristic
    base = scanner.os_from_ports(p)
    if base:
        return base, OS_SOURCE_PORTS

    # 4) TTL signal when present (ICMP-discovered hosts only).
    #
    # S2 C: this used to compare the *observed* TTL against raw thresholds
    # (>200, >100). That silently mis-reads at distance, because the observed
    # value is `initial - hops` — a Windows host far enough away drops under
    # 100 and was reported as Linux. `identity.os_class_from_ttl` rounds up to
    # the nearest real initial TTL (64/128/255) instead, which is the correct
    # operation and also rejects implausible values rather than guessing.
    ttl_info = _identity.ttl_class(ttl)
    if ttl_info.os_class:
        # S3 job 7: fold in the device type when it narrows the TTL-64 family.
        # Only TTL 64 is ambiguous — 128 is Windows and 255 is a network device,
        # and neither gains anything from the type.
        if ttl_info.initial == 64:
            narrowed = _TTL64_BY_TYPE.get((device_type or "").lower())
            if narrowed:
                return narrowed, OS_SOURCE_TTL_TYPE
        return ttl_info.os_class, OS_SOURCE_TTL

    # 5) Last resort: OS family implied by the classified device type. This is
    # what keeps ARP-discovered hosts (ttl=0, no banner) from showing a blank OS.
    fam = _TYPE_OS_FAMILY.get((device_type or "").lower())
    if fam:
        return fam, OS_SOURCE_TYPE
    return "", ""
