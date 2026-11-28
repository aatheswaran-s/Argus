"""What kind of machine is Argus itself running on? (S2 Phase D)

**Why this module exists.** Every other host on the segment has to be *guessed*
at — we see open ports, a MAC prefix, whatever the device volunteers on
multicast, and we infer. Exactly one host is not like that: the machine running
Argus. We are inside it. Its chassis type is a fact the operating system will
simply tell us, and the classifier was throwing that away and guessing about the
local machine with the same weak port heuristics it uses on a stranger — which
is how a developer's own laptop ended up drawn on the map as a "server".

``is_self`` was already plumbed all the way from ``discover_network`` into
``DiscoveredHost``; nothing consumed it. This module gives it something to say.

**The honesty rule.** DMI/SMBIOS chassis data is set by the board vendor and is
occasionally wrong or unset (virtual machines report ``Other``, some OEMs never
populate it). So every probe here returns ``""`` rather than a guess when it is
unsure, and the caller falls back to the ordinary classifier. A wrong
hard-pin would be worse than the inference it replaced, because it would carry
"high" confidence.

Platform sources, all read-only and none needing admin:

* **Windows** — ``Win32_SystemEnclosure.ChassisTypes`` via PowerShell/CIM.
* **Linux** — ``/sys/class/dmi/id/chassis_type``, a plain file, same SMBIOS
  integer. No subprocess at all on the common path.
* **macOS** — ``sysctl hw.model``; Apple does not expose a chassis code, but the
  model identifier is unambiguous (``MacBookPro18,3`` vs ``Macmini9,1``).

Pure-ish: one short subprocess on Windows/macOS, one file read on Linux, all
wrapped so they can never raise into discovery. Everything else is table lookup
and is unit-testable offline via the ``_from_*`` helpers.
"""
from __future__ import annotations

import functools
import platform
import re
import subprocess
from dataclasses import dataclass

# ---------------------------------------------------------------------------
# SMBIOS chassis type codes (DMTF SMBIOS spec, table 17 "System Enclosure")
#
# Shared verbatim by Windows' Win32_SystemEnclosure.ChassisTypes and Linux's
# /sys/class/dmi/id/chassis_type — same firmware field, two readers.
#
# Only codes that map to a device type Argus can actually draw are listed. A
# code that is absent, or one of the deliberately-vague ones (1 "Other",
# 2 "Unknown"), yields "" so the caller falls back to the classifier rather than
# inventing an answer. Virtual machines typically report 1 — which is the
# correct outcome here, since a VM's chassis says nothing about its role.
# ---------------------------------------------------------------------------

_CHASSIS_DESKTOP = (3, 4, 5, 6, 7, 13, 15, 16, 24, 35)
# 3 Desktop · 4 Low-profile desktop · 5 Pizza box · 6 Mini tower · 7 Tower
# 13 All-in-one · 15 Space-saving · 16 Lunch box · 24 Sealed-case PC
# 35 Mini PC

_CHASSIS_LAPTOP = (8, 9, 10, 11, 14, 30, 31, 32)
# 8 Portable · 9 Laptop · 10 Notebook · 11 Hand held · 14 Sub-notebook
# 30 Tablet · 31 Convertible · 32 Detachable
#
# Deliberately excluded: 12 "Docking station", 18 "Expansion chassis" and
# 21 "Peripheral chassis" are enclosures a computer plugs *into*, not computers.
# A board reporting one of those tells us nothing about the machine, so it falls
# through to "" and the classifier decides.

_CHASSIS_SERVER = (17, 22, 23, 25, 28, 29)
# 17 Main server chassis · 22 Rack-mount chassis · 23 Rack mount
# 25 Multi-system chassis · 28 Blade · 29 Blade enclosure
# (25 counts as server: in practice a multi-system chassis is rack gear.)

_CHASSIS_MAP: dict[int, str] = {
    **{c: "desktop" for c in _CHASSIS_DESKTOP},
    **{c: "laptop" for c in _CHASSIS_LAPTOP},
    **{c: "server" for c in _CHASSIS_SERVER},
}


@dataclass(frozen=True)
class SelfHost:
    """What the local machine is, read from the OS rather than inferred.

    ``device_type`` is "" when the platform could not answer confidently — the
    caller must then fall back to the normal classifier, not to a default.
    """
    device_type: str = ""     # "desktop" | "laptop" | "server" | ""
    source: str = ""          # which probe answered, for the evidence trail
    detail: str = ""          # raw value read, e.g. "chassis 10" / "MacBookPro18,3"

    @property
    def known(self) -> bool:
        return bool(self.device_type)


# ---------------------------------------------------------------------------
# Pure mappers — the testable core of each platform probe
# ---------------------------------------------------------------------------

def _from_chassis_code(raw: str) -> SelfHost:
    """Map an SMBIOS chassis code (Windows CIM or Linux DMI) to a device type.

    Accepts the messy shapes both sources produce: a bare ``"10"``, a
    comma-joined list ``"10,3"`` (Win32_SystemEnclosure.ChassisTypes is an
    array), or surrounding whitespace/newlines. The first code that maps to a
    known type wins; an unmappable or vague code yields an empty result.
    """
    text = (raw or "").strip()
    if not text:
        return SelfHost()
    for chunk in text.replace("\n", ",").replace(" ", ",").split(","):
        chunk = chunk.strip().strip("{}[]")
        if not chunk.isdigit():
            continue
        dtype = _CHASSIS_MAP.get(int(chunk))
        if dtype:
            return SelfHost(device_type=dtype, source="chassis",
                            detail=f"chassis {int(chunk)}")
    return SelfHost()


# Apple model identifiers → device type. Apple exposes no chassis code, but the
# model string is unambiguous and stable across every Mac ever shipped.
_MAC_MODEL_SIGNS = (
    ("macbook", "laptop"),      # MacBookPro18,3 / MacBookAir10,1 / MacBook10,1
    ("macmini", "desktop"),
    ("imac", "desktop"),
    ("macstudio", "desktop"),
    ("macpro", "desktop"),      # a tower; "server" would overstate it
    ("xserve", "server"),
)


def _from_mac_model(raw: str) -> SelfHost:
    """Map a macOS ``hw.model`` identifier to a device type."""
    model = (raw or "").strip()
    if not model:
        return SelfHost()
    key = model.lower().replace(" ", "").replace("-", "")
    for needle, dtype in _MAC_MODEL_SIGNS:
        if key.startswith(needle):
            return SelfHost(device_type=dtype, source="hw.model", detail=model)
    return SelfHost()


# ---------------------------------------------------------------------------
# Platform probes — the only part that touches the OS
# ---------------------------------------------------------------------------

def _run(cmd: list[str], timeout: float = 4.0) -> str:
    """Run a short read-only command, returning "" on any failure at all.

    Deliberately total: discovery calls into this module on the hot path, and a
    missing binary, a locked-down WMI service or a slow VM must degrade to "the
    classifier decides", never to an exception or a hang.
    """
    try:
        out = subprocess.run(
            cmd, capture_output=True, timeout=timeout, check=False,
        )
    except Exception:
        return ""
    return (out.stdout or b"").decode("utf-8", errors="ignore").strip()


def _probe_windows() -> SelfHost:
    """Read Win32_SystemEnclosure.ChassisTypes via PowerShell CIM."""
    out = _run([
        "powershell", "-NoProfile", "-NonInteractive", "-Command",
        "(Get-CimInstance Win32_SystemEnclosure).ChassisTypes -join ','",
    ])
    return _from_chassis_code(out)


def _probe_linux() -> SelfHost:
    """Read /sys/class/dmi/id/chassis_type — a plain file, no subprocess."""
    try:
        with open("/sys/class/dmi/id/chassis_type", "r", encoding="utf-8") as fh:
            return _from_chassis_code(fh.read())
    except Exception:
        return SelfHost()


def _probe_macos() -> SelfHost:
    """Read the Mac model identifier via ``sysctl -n hw.model``."""
    return _from_mac_model(_run(["sysctl", "-n", "hw.model"]))


@functools.lru_cache(maxsize=1)
def local_device_type() -> SelfHost:
    """Return what kind of machine Argus is running on.

    Never raises. Returns an empty :class:`SelfHost` when the platform has no
    usable answer, which the caller must treat as "fall back to the classifier".

    Cached for the process lifetime: discovery calls this once per scanned host,
    and the answer cannot change while Argus is running — a machine does not
    become a different chassis mid-scan. Without the cache a /24 sweep would
    spawn 254 PowerShell processes. Call ``local_device_type.cache_clear()`` in
    tests that need to re-probe.
    """
    system = platform.system().lower()
    try:
        if system == "windows":
            return _probe_windows()
        if system == "linux":
            return _probe_linux()
        if system == "darwin":
            return _probe_macos()
    except Exception:
        return SelfHost()
    return SelfHost()


# Human-facing OS name per platform. `platform.system()` returns the kernel
# name ("Darwin"), which is not what a user calls their machine.
_OS_DISPLAY = {"windows": "Windows", "linux": "Linux", "darwin": "macOS"}


# ---------------------------------------------------------------------------
# The local machine's own MAC (S5 Phase 2)
#
# **Why this cannot come from ARP.** Every other host on the segment is resolved
# through the ARP cache, but a machine never ARPs its own address — there is
# nothing to resolve, so the local host is discovered by ping with an empty MAC
# and therefore no vendor. That is not a lookup failure to paper over; it is the
# wrong source. The right one is the same as the rest of this module: ask the OS,
# which knows its own hardware address for a fact.
#
# Matched **by IP** rather than by taking the first adapter. A developer machine
# routinely has several — Wi-Fi, Ethernet, VMware/Hyper-V virtual switches, a
# VPN — and this one showed three. The address discovery actually used is the
# one `get_local_subnet()` picked, so that is what we match against; anything
# else would confidently report a virtual adapter's MAC as the machine's.
#
# Every parser below is pure `text -> mac`, testable offline against real command
# output, and returns "" when unsure — same honesty rule as the chassis probes.
# ---------------------------------------------------------------------------

_MAC_RE = re.compile(r"\b((?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2})\b")


def _mac_from_ipconfig(output: str, local_ip: str) -> str:
    """Windows ``ipconfig /all``: find the adapter block holding *local_ip*.

    Blocks are separated by a header line that starts in column 0; the
    ``Physical Address`` and ``IPv4 Address`` rows within one are indented. So a
    block is accumulated until the next unindented line, then checked — reading
    forward from the MAC would break because the IPv4 row comes *after* it.
    """
    if not local_ip:
        return ""
    block: list[str] = []
    for line in (output or "").splitlines() + ["END"]:
        if line[:1].strip() and not line.startswith(" "):
            joined = "\n".join(block)
            if local_ip in joined:
                m = _MAC_RE.search(joined)
                if m:
                    return m.group(1)
            block = []
        block.append(line)
    return ""


def _mac_from_ip_addr(output: str, local_ip: str) -> str:
    """Linux ``ip -o link`` + ``ip -o -4 addr``, concatenated.

    ``ip -o`` prints one record per line prefixed by the interface index and
    name, so the interface owning *local_ip* can be found and then matched back
    to its ``link/ether`` line without tracking block state.
    """
    if not local_ip:
        return ""
    iface = ""
    for line in (output or "").splitlines():
        if f" inet {local_ip}/" in line or f" inet {local_ip} " in line:
            parts = line.split()
            if len(parts) >= 2:
                iface = parts[1]
                break
    if not iface:
        return ""
    for line in (output or "").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].rstrip(":") == iface and "link/ether" in line:
            m = _MAC_RE.search(line)
            if m:
                return m.group(1)
    return ""


def _mac_from_ifconfig(output: str, local_ip: str) -> str:
    """macOS/BSD ``ifconfig``: blocks keyed by an unindented interface header."""
    if not local_ip:
        return ""
    block: list[str] = []
    for line in (output or "").splitlines() + ["end:"]:
        if line[:1].strip() and not line.startswith((" ", "\t")):
            joined = "\n".join(block)
            if f"inet {local_ip} " in joined or joined.rstrip().endswith(f"inet {local_ip}"):
                for bline in block:
                    if "ether" in bline:
                        m = _MAC_RE.search(bline)
                        if m:
                            return m.group(1)
            block = []
        block.append(line)
    return ""


@functools.lru_cache(maxsize=4)
def local_mac(local_ip: str) -> str:
    """This machine's hardware address on the adapter holding *local_ip*, or "".

    Cached like the other probes here: the answer cannot change mid-scan, and
    discovery would otherwise shell out once per scanned host. Never raises —
    an unparseable or unavailable answer is "", and the caller keeps the empty
    MAC it already had.
    """
    system = platform.system().lower()
    try:
        if system == "windows":
            return _mac_from_ipconfig(_run(["ipconfig", "/all"]), local_ip)
        if system == "linux":
            out = _run(["ip", "-o", "link"]) + "\n" + _run(["ip", "-o", "-4", "addr"])
            return _mac_from_ip_addr(out, local_ip)
        if system == "darwin":
            return _mac_from_ifconfig(_run(["ifconfig"]), local_ip)
    except Exception:
        return ""
    return ""


@functools.lru_cache(maxsize=1)
def local_os_name() -> str:
    """Return this machine's real OS name and release, e.g. ``"Windows 11"``.

    S3 Phase 3 (job 7): OS detection is *inference* for every host on the
    network except this one — only the local machine can be asked directly.
    This is that direct answer, so the UI can present it as a fact rather than
    a TTL/banner guess.

    Stdlib only (no subprocess, so it cannot hang on a locked-down box) and
    total: returns "" on any failure, which the caller treats as "fall back to
    the normal inference chain". Cached for the same reason as
    :func:`local_device_type` — the answer cannot change mid-scan.
    """
    try:
        name = _OS_DISPLAY.get(platform.system().lower(), "")
        if not name:
            return ""
        release = (platform.release() or "").strip()
        # Only append a release that reads as a version. Linux's release is the
        # kernel string ("6.8.0-45-generic") — true, but "Linux 6.8.0-45-generic"
        # is noise where "Linux" is the honest answer at this granularity.
        if release and name != "Linux" and len(release) <= 12:
            return f"{name} {release}"
        return name
    except Exception:
        return ""
