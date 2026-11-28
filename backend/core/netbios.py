"""NetBIOS name-service (NBNS) node-status query — cross-platform.

NetBIOS over TCP/IP (RFC 1001/1002) is *the* strongest identity signal for
Windows and SMB-speaking hosts (NAS boxes, Samba servers, printers): a single
UDP query to port 137 returns the machine's own NetBIOS computer name and its
workgroup/domain — the "computer name" a user actually recognises.

The old implementation shelled out to Windows' ``nbtstat``, so it returned
nothing on Linux/macOS and was slow + locale-dependent even on Windows. This
module speaks the wire protocol directly over a UDP socket, so it works on every
platform, needs no admin, and is fast (one datagram, short timeout).

Design mirrors :mod:`backend.core.mdns`:

* :func:`parse_nbstat_response` is a **pure** ``bytes -> facts`` function — no
  network, fully offline-testable, never raises on malformed input.
* :func:`query_netbios_name` is the one network side-effect: it sends a single
  NBSTAT ("node status") request and parses the reply. Any failure (blocked
  port, no reply, malformed packet) returns an empty :class:`NbnsInfo` — never
  an exception into discovery.
"""
from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field

_NBNS_PORT = 137

# NetBIOS name-flags (RFC 1002 §4.2.18): bit 15 set → group name, else unique.
_FLG_GROUP = 0x8000

# Suffix byte (last byte of the 16-byte NetBIOS name) → what the name means.
# 0x00 unique = the workstation/computer name; 0x20 = file-server service;
# 0x00 group / 0x1E = workgroup or domain name.
_SUFFIX_WORKSTATION = 0x00
_SUFFIX_FILE_SERVER = 0x20
_SUFFIX_DOMAIN_MASTER = 0x1B


@dataclass
class NbnsInfo:
    """Facts folded from a NetBIOS node-status reply."""
    name: str = ""              # best computer/workstation name
    group: str = ""            # workgroup or domain name
    is_server: bool = False    # advertises the file-server service (0x20)
    names: list = field(default_factory=list)  # all (name, suffix, is_group)


# ---------------------------------------------------------------------------
# Wire format — pure, offline-testable
# ---------------------------------------------------------------------------

def _build_nbstat_query() -> bytes:
    """Build a NBSTAT (node status) request for the wildcard name '*'.

    The queried name is the encoded wildcard ``*`` (RFC 1001 second-level
    encoding: each nibble mapped onto 'A'..'P'), question type NBSTAT (0x0021),
    class IN (0x0001).
    """
    header = struct.pack(
        ">HHHHHH",
        0x4321,   # transaction id (arbitrary)
        0x0000,   # flags: standard query, no recursion
        1,        # QDCOUNT
        0, 0, 0,  # ANCOUNT / NSCOUNT / ARCOUNT
    )
    # Encode the wildcard name '*' padded to 16 bytes with NULs, then map each
    # byte's two nibbles to 'A'+nibble (RFC 1001 first-level encoding).
    raw = b"*" + b"\x00" * 15
    encoded = bytearray()
    for byte in raw:
        encoded.append(ord("A") + (byte >> 4))
        encoded.append(ord("A") + (byte & 0x0F))
    question = bytes([len(encoded)]) + bytes(encoded) + b"\x00"
    question += struct.pack(">HH", 0x0021, 0x0001)  # QTYPE=NBSTAT, QCLASS=IN
    return header + question


def parse_nbstat_response(data: bytes) -> NbnsInfo:
    """Parse a NBSTAT reply into an :class:`NbnsInfo`. Never raises.

    Skips the echoed question, then reads the answer RR whose RDATA begins with
    a one-byte name count followed by that many 18-byte entries (16-byte padded
    name + 2-byte flags). Returns whatever it could decode.
    """
    info = NbnsInfo()
    if not data or len(data) < 12:
        return info
    try:
        (_id, _flags, _qd, ancount, _ns, _ar) = struct.unpack(">HHHHHH", data[:12])
    except struct.error:
        return info
    if ancount < 1:
        return info

    offset = 12
    # Skip the question name (length-prefixed labels ending in a 0 byte).
    guard = 0
    while offset < len(data) and guard < 64:
        length = data[offset]
        offset += 1
        if length == 0:
            break
        offset += length
        guard += 1
    offset += 4  # QTYPE + QCLASS

    # Skip the answer RR name (may be a compression pointer or labels).
    if offset < len(data) and (data[offset] & 0xC0) == 0xC0:
        offset += 2
    else:
        guard = 0
        while offset < len(data) and guard < 64:
            length = data[offset]
            offset += 1
            if length == 0:
                break
            offset += length
            guard += 1

    # RR fixed fields: TYPE(2) CLASS(2) TTL(4) RDLENGTH(2)
    if offset + 10 > len(data):
        return info
    offset += 8  # skip TYPE/CLASS/TTL
    (_rdlength,) = struct.unpack(">H", data[offset:offset + 2])
    offset += 2

    if offset >= len(data):
        return info
    num_names = data[offset]
    offset += 1

    for _ in range(num_names):
        if offset + 18 > len(data):
            break
        raw_name = data[offset:offset + 15]
        suffix = data[offset + 15]
        (flags,) = struct.unpack(">H", data[offset + 16:offset + 18])
        offset += 18
        try:
            name = raw_name.decode("ascii", "ignore").strip().strip("\x00").strip()
        except Exception:
            name = ""
        if not name:
            continue
        is_group = bool(flags & _FLG_GROUP)
        info.names.append((name, suffix, is_group))

        if suffix == _SUFFIX_FILE_SERVER:
            info.is_server = True
        # First unique workstation name (0x00) is the computer name we want.
        if suffix == _SUFFIX_WORKSTATION and not is_group and not info.name:
            info.name = name
        # A group 0x00 / domain-master 0x1B name is the workgroup/domain.
        if (is_group or suffix == _SUFFIX_DOMAIN_MASTER) and not info.group:
            info.group = name

    # Fall back to the first unique name of any suffix if no 0x00 name appeared.
    if not info.name:
        for name, _suffix, is_group in info.names:
            if not is_group:
                info.name = name
                break
    return info


# ---------------------------------------------------------------------------
# Network probe — the one side-effect
# ---------------------------------------------------------------------------

def query_netbios(ip: str, timeout: float = 1.0) -> NbnsInfo:
    """Send one NBSTAT query to *ip*:137 and return parsed facts.

    Returns an empty :class:`NbnsInfo` on any failure (no reply, blocked port,
    malformed packet). Cross-platform, no admin, single datagram.
    """
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(_build_nbstat_query(), (ip, _NBNS_PORT))
        data, _addr = sock.recvfrom(2048)
        return parse_nbstat_response(data)
    except (OSError, socket.timeout):
        return NbnsInfo()
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def query_netbios_name(ip: str, timeout: float = 1.0) -> str:
    """Convenience wrapper: just the NetBIOS computer name, or ''."""
    return query_netbios(ip, timeout).name


# ---------------------------------------------------------------------------
# Passive NBNS — decoding broadcasts nobody asked for (S2 A)
# ---------------------------------------------------------------------------
#
# Everything above assumes we *ask* a host for its name. Windows machines also
# shout their name on the local broadcast address unprompted: every NetBIOS name
# is registered when the machine joins the network and refreshed periodically.
# Overhearing one of those is the same fact obtained without sending anything —
# which is the entire premise of :mod:`backend.core.passive`.
#
# NBNS header flags (RFC 1002 §4.2.1.1), bits numbered from the MSB:
#     bit 15      R       0 = request, 1 = response
#     bits 14-11  OPCODE  0 query · 5 registration · 6 release · 7 WACK · 8 refresh
#
# The decisive distinction is *claiming* versus *asking*. A registration or
# refresh names the sender. A query names somebody the sender is looking for —
# and Windows queries constantly for `WPAD` and `ISATAP`, so treating a query
# name as the sender's name would invent devices called WPAD on every network.

_OPCODE_QUERY = 0
_OPCODE_REGISTRATION = 5
_OPCODE_RELEASE = 6
_OPCODE_REFRESH = 8
_OPCODE_REFRESH_ALT = 9

# Opcodes where a *request* asserts ownership of the name it carries.
_CLAIMING_OPCODES = (_OPCODE_REGISTRATION, _OPCODE_REFRESH, _OPCODE_REFRESH_ALT)


@dataclass
class NbnsBroadcast:
    """Facts decoded from a single overheard NBNS packet."""
    is_response: bool = False
    opcode: int = -1
    name: str = ""              # the NetBIOS name the packet carries
    suffix: int = -1            # service byte: 0x00 workstation, 0x20 file server
    claims_own_name: bool = False   # True when *this sender* owns `name`


def decode_netbios_name(encoded: bytes) -> tuple[str, int]:
    """Reverse RFC 1001 first-level encoding → ``(name, suffix)``.

    Each byte of the 16-byte NetBIOS name is split into two nibbles, and each
    nibble is sent as ``'A' + nibble`` — so 32 printable bytes on the wire carry
    16 real ones. The 16th is the *suffix*, which says what the name is for
    (0x00 workstation, 0x20 file server) rather than being part of the text.

    Never raises: anything undecodable yields ``("", -1)``.
    """
    if not encoded or len(encoded) < 32:
        return "", -1
    raw = bytearray()
    for i in range(0, 32, 2):
        hi = encoded[i] - ord("A")
        lo = encoded[i + 1] - ord("A")
        if not (0 <= hi <= 15) or not (0 <= lo <= 15):
            return "", -1
        raw.append((hi << 4) | lo)
    suffix = raw[15]
    try:
        name = bytes(raw[:15]).decode("ascii", "ignore")
    except Exception:
        return "", -1
    name = name.strip().strip("\x00").strip()
    # Reject control characters — a padded-but-empty or garbled name is not one.
    if any(ord(ch) < 32 for ch in name):
        return "", suffix
    return name, suffix


def parse_nbns_broadcast(data: bytes) -> NbnsBroadcast:
    """Parse an overheard NBNS datagram. Pure, offline-testable, never raises.

    Reads the header flags and the single encoded question name, and decides
    whether the sender is *claiming* that name (registration / refresh request,
    or a positive answer to a name query) or merely *asking* about it.

    A registration **response** is excluded from claiming: that reply comes from
    a WINS server on behalf of somebody else, so attributing the name to the
    responder would label the server as the device.
    """
    info = NbnsBroadcast()
    if not data or len(data) < 12:
        return info
    try:
        (_id, flags, qdcount, ancount, _ns, _ar) = struct.unpack(">HHHHHH", data[:12])
    except struct.error:
        return info

    info.is_response = bool(flags & 0x8000)
    info.opcode = (flags >> 11) & 0x0F

    if qdcount < 1:
        return info

    offset = 12
    length = data[offset]
    offset += 1
    # The question name is one length-prefixed label of 32 encoded bytes.
    if length != 32 or offset + 32 > len(data):
        return info
    name, suffix = decode_netbios_name(data[offset:offset + 32])
    info.name = name
    info.suffix = suffix

    if not name:
        return info
    if not info.is_response and info.opcode in _CLAIMING_OPCODES:
        info.claims_own_name = True
    elif info.is_response and info.opcode == _OPCODE_QUERY and ancount >= 1:
        # "Yes, that name is mine" — the strongest passive statement available.
        info.claims_own_name = True
    return info
