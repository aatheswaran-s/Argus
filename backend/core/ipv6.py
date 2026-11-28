"""IPv6 neighbour discovery — find devices that answer IPv6 but hide from IPv4.

S6 Phase 6.5. A fourth discovery tier alongside ARP/ping, built on the one thing
IPv4 cannot do here: reach every host on the segment with a single packet that
needs no admin rights. Pinging the all-nodes multicast group ``ff02::1`` makes
every IPv6-speaking neighbour answer, and the OS files each responder in its
neighbour cache with a MAC. Reading that cache back is the discovery.

Why this earns a tier: measured on the user's own network (2026-08-04), the
multicast ping surfaced a laptop that IPv4's ARP cache had already aged out.
Presence and a real MAC, no admin, no extra scanning.

Two hard-won details drive the shape of this module:

**The cache is mostly not devices.** Of 18 entries on the author's Wi-Fi
adapter, 17 were multicast group memberships this machine had joined itself —
``ff02::1:ff0a:0a01`` at ``33-33-ff-0a-0a-01`` and friends. They are the local
IPv6 stack talking about itself, not neighbours. A parser that took the cache at
face value would invent seventeen devices per scan. Everything here is built to
report *fewer* rows than the cache holds, never more.

**A link-local address often already contains the MAC.** ``fe80::ce2d:21ff:
fea1:b2c3`` is EUI-64: the MAC ``cc:2d:21:a1:b2:c3`` with ``ff:fe`` inserted
mid-way and one bit flipped. So even a cache line whose hardware-address column
is blank can still yield a real, vendor-resolvable MAC.

Everything that parses text here is pure and total — it takes a string and
returns data, never raises, and never touches the network. The subprocess calls
are isolated in thin wrappers so the parsers can be tested against captured
output on any OS.
"""
from __future__ import annotations

import ipaddress
import platform
import re
import subprocess
from dataclasses import dataclass

_IS_WIN = platform.system().lower() == "windows"

# The all-nodes link-local multicast group: every IPv6 host on the segment is
# required to join it (RFC 4291 §2.7.1). One ping, every neighbour answers.
ALL_NODES = "ff02::1"

# Neighbour-cache states that mean "this address resolved to this MAC at some
# point". INCOMPLETE/FAILED entries carry no usable hardware address, and
# Windows' PERMANENT rows are the static multicast memberships we reject
# anyway. Compared casefolded; Linux prints these uppercase, Windows titlecase.
_USABLE_STATES = frozenset({
    "reachable", "stale", "delay", "probe", "permanent", "router", "noarp",
})


@dataclass(frozen=True)
class Neighbor:
    """One IPv6 neighbour worth reporting: a unicast address and its MAC."""
    ip: str            # the IPv6 address, scope-zone stripped
    mac: str           # normalised 'aa:bb:cc:dd:ee:ff', '' if unresolved
    is_router: bool = False


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------

def normalize_mac(raw: str) -> str:
    """Return ``'aa:bb:cc:dd:ee:ff'`` from any common MAC spelling, else ``''``.

    Windows prints ``cc-2d-21-a1-b2-c3``, Linux ``cc:2d:21:a1:b2:c3``. Anything
    that is not exactly 12 hex digits is rejected rather than padded — a partial
    MAC would resolve to a wrong vendor, which is worse than no vendor.
    """
    if not raw:
        return ""
    hex_only = "".join(c for c in raw if c in "0123456789abcdefABCDEF")
    if len(hex_only) != 12:
        return ""
    hex_only = hex_only.lower()
    return ":".join(hex_only[i:i + 2] for i in range(0, 12, 2))


def strip_zone(addr: str) -> str:
    """Drop the scope-zone suffix: ``'fe80::1%23'`` → ``'fe80::1'``.

    The zone identifies the *local interface* the address was seen on, not the
    remote host, so it is meaningless to anyone reading the result and differs
    between the two machines on either end of the same link.
    """
    return addr.split("%", 1)[0].strip()


def mac_from_eui64(addr: str) -> str:
    """Recover the MAC embedded in an EUI-64 IPv6 address, or ``''``.

    An interface identifier built per RFC 4291 §2.5.1 takes the 48-bit MAC,
    inserts ``ff:fe`` between its two halves, and inverts the universal/local
    bit. Undoing that is exact and offline.

    Only addresses that actually carry the ``ff:fe`` marker qualify. Privacy
    addresses (RFC 4941), which most phones and modern desktops use by default,
    are random and yield ``''`` — the honest answer, since there is no MAC in
    them to find. Returning a made-up MAC here would poison the vendor lookup
    and the identity key the rest of the app dedupes on.
    """
    try:
        packed = ipaddress.IPv6Address(strip_zone(addr)).packed
    except Exception:
        return ""
    iid = packed[8:]                      # low 64 bits = interface identifier
    if iid[3] != 0xFF or iid[4] != 0xFE:  # the inserted marker
        return ""
    first = iid[0] ^ 0x02                 # undo the U/L bit inversion
    octets = bytes([first]) + iid[1:3] + iid[5:]
    return ":".join(f"{b:02x}" for b in octets)


def is_reportable(addr: str) -> bool:
    """True when *addr* is a real neighbour worth showing as a device.

    This is the filter that keeps the tier honest. Rejected:

    * **multicast** (``ff00::/8``) — group memberships, not hosts. These are the
      bulk of a real cache and the reason this function exists.
    * **unspecified / loopback** (``::``, ``::1``) — not neighbours.
    * anything unparseable.

    Kept: link-local unicast (``fe80::/10``), which is where neighbours actually
    live, and global unicast, so a network with real IPv6 routing still reports.
    """
    try:
        ip = ipaddress.IPv6Address(strip_zone(addr))
    except Exception:
        return False
    if ip.is_multicast or ip.is_unspecified or ip.is_loopback:
        return False
    return True


# ---------------------------------------------------------------------------
# Per-OS neighbour-cache parsers (pure: text in, neighbours out)
# ---------------------------------------------------------------------------

# Windows `netsh interface ipv6 show neighbors`:
#   fe80::ce2d:21ff:fea1:b2c3    cc-2d-21-a1-b2-c3  Reachable (Router)
#   ff02::1                      33-33-00-00-00-01  Permanent
# Interface headers and the dashed rule between them carry no address and fall
# out naturally: the address column must parse as an IPv6 address to survive.
_WIN_ROW = re.compile(
    r'^\s*([0-9a-fA-F:]+(?:%\w+)?)\s+'      # address
    r'([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})?\s*'  # MAC (may be absent)
    r'(.*)$'                                # state, e.g. "Reachable (Router)"
)

# Linux/macOS `ip -6 neigh` / `ndp -an`:
#   fe80::ce2d:21ff:fea1:b2c3 dev wlan0 lladdr cc:2d:21:a1:b2:c3 router REACHABLE
#   fe80::1 dev wlan0  FAILED
_NIX_ROW = re.compile(
    r'^\s*([0-9a-fA-F:]+(?:%\w+)?)\s+'
    r'(?:dev\s+\S+\s+)?'
    r'(?:lladdr\s+([0-9a-fA-F:]{17})\s*)?'
    r'(.*)$'
)


def _keep(addr: str, mac: str, state: str, out: list, seen: set) -> None:
    """Validate one parsed row and append it if it describes a real neighbour."""
    addr = strip_zone(addr)
    if not is_reportable(addr):
        return
    state_l = state.casefold()
    # An explicitly dead entry proves the address did *not* resolve. Windows
    # spells it "Unreachable", Linux "FAILED"/"INCOMPLETE".
    if any(bad in state_l for bad in ("incomplete", "failed", "unreachable")):
        return
    if state_l.strip() and not any(s in state_l for s in _USABLE_STATES):
        return
    mac = normalize_mac(mac)
    if not mac:
        # No hardware column, but a link-local address may still carry the MAC
        # in its own bits. This is pure arithmetic on a string we already have.
        mac = mac_from_eui64(addr)
    if addr in seen:
        return
    seen.add(addr)
    out.append(Neighbor(ip=addr, mac=mac, is_router="router" in state_l))


def parse_windows_neighbors(text: str) -> list[Neighbor]:
    """Parse `netsh interface ipv6 show neighbors` output. Never raises."""
    out: list[Neighbor] = []
    seen: set = set()
    for line in (text or "").splitlines():
        if ":" not in line:          # every IPv6 address has one; headers don't
            continue
        m = _WIN_ROW.match(line)
        if not m:
            continue
        _keep(m.group(1), m.group(2) or "", m.group(3) or "", out, seen)
    return out


def parse_unix_neighbors(text: str) -> list[Neighbor]:
    """Parse `ip -6 neigh show` / `ndp -an` output. Never raises."""
    out: list[Neighbor] = []
    seen: set = set()
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        m = _NIX_ROW.match(line)
        if not m:
            continue
        _keep(m.group(1), m.group(2) or "", m.group(3) or "", out, seen)
    return out


def parse_neighbors(text: str, is_windows: bool | None = None) -> list[Neighbor]:
    """Parse a neighbour cache using the current platform's format."""
    if is_windows is None:
        is_windows = _IS_WIN
    return (parse_windows_neighbors if is_windows else parse_unix_neighbors)(text)


# ---------------------------------------------------------------------------
# Thin subprocess wrappers (the only impure part)
# ---------------------------------------------------------------------------

def list_interface_zones(text: str) -> list[str]:
    """Extract connected interface indices from `netsh ipv6 show interfaces`.

    A Windows link-local ping needs the zone (``ff02::1%23``) because ``fe80::/10``
    is ambiguous across adapters. Only *connected* interfaces are returned;
    pinging through a disconnected or loopback adapter just burns the timeout.
    """
    zones: list[str] = []
    for line in (text or "").splitlines():
        m = re.match(r'^\s*(\d+)\s+\d+\s+\d+\s+(\S+)\s+(.*)$', line)
        if not m:
            continue
        idx, state, name = m.group(1), m.group(2).casefold(), m.group(3).strip()
        if state != "connected":
            continue
        if "loopback" in name.casefold():
            continue
        zones.append(idx)
    return zones


def _run(cmd: list[str], timeout: int = 6) -> str:
    """Run *cmd* and return stdout; '' on any failure. Never raises."""
    try:
        out = subprocess.run(cmd, capture_output=True, text=True,
                             timeout=timeout, errors="replace")
        return out.stdout or ""
    except Exception:
        return ""


def ping_all_nodes(timeout_s: int = 6) -> None:
    """Ping the all-nodes group so silent neighbours land in the cache.

    Best-effort and deliberately result-free: the replies are not parsed. On
    Windows only the first responder is even printed, while *every* responder is
    filed in the neighbour cache regardless — so the cache is the real output of
    this call and the ping's own stdout is worthless.
    """
    if _IS_WIN:
        zones = list_interface_zones(
            _run(["netsh", "interface", "ipv6", "show", "interfaces"]))
        if not zones:
            return
        # Fan out across adapters. A machine here had three "connected" zones,
        # two of them idle VMware host-only adapters that answer nothing but
        # still burn the full timeout — serially that made the tier cost 7s for
        # one real link. The pings are independent and the OS serialises the
        # cache writes, so running them together costs one timeout, not N.
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(
                max_workers=min(len(zones), 8)) as ex:
            list(ex.map(
                lambda z: _run(
                    ["ping", "-6", "-n", "2", "-w", "1000", f"{ALL_NODES}%{z}"],
                    timeout=timeout_s),
                zones))
    else:
        # -I is required for a link-local destination; without an interface the
        # kernel cannot pick a route. Try the common tool names in turn.
        for cmd in (["ping6", "-c", "2", "-w", "2", ALL_NODES],
                    ["ping", "-6", "-c", "2", "-w", "2", ALL_NODES]):
            if _run(cmd, timeout=timeout_s):
                break


def read_neighbor_cache() -> list[Neighbor]:
    """Read the OS IPv6 neighbour cache — **reads only, sends nothing**.

    Mirrors the read/transmit split of :func:`network.read_arp_cache`, for the
    same reason: the passive sensor's guarantee is that it never transmits, so
    the reading half has to be callable on its own.
    """
    if _IS_WIN:
        return parse_windows_neighbors(
            _run(["netsh", "interface", "ipv6", "show", "neighbors"]))
    text = _run(["ip", "-6", "neigh", "show"])
    if not text:
        text = _run(["ndp", "-an"])          # macOS / BSD
    return parse_unix_neighbors(text)


def discover_ipv6(should_stop=None) -> list[Neighbor]:
    """Full IPv6 tier: warm the neighbour cache, then read it back.

    Returns the neighbours worth reporting — multicast noise already filtered,
    MACs normalised or recovered from EUI-64. Never raises: a machine with IPv6
    disabled simply yields ``[]`` and the sweep carries on with IPv4.
    """
    try:
        if should_stop and should_stop():
            return []
        ping_all_nodes()
        if should_stop and should_stop():
            return []
        return read_neighbor_cache()
    except Exception:
        return []
