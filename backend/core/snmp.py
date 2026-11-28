"""SNMP v1/v2c recon — ask a device to describe itself (S6 Phase 6.6, opt-in).

Managed network gear — switches, printers, access points, NAS boxes, UPSs, most
enterprise-class anything — answers UDP/161 with a `sysDescr` string that names
its make, model and firmware in one line, and a `sysName` an administrator set
by hand. That is a better identification than any amount of banner-grabbing
inference: the device is *stating* what it is rather than being guessed at from
an open port.

**This tier never runs unless the operator asks for it.** Every other enrichment
in the recon layer either listens (passive, mDNS) or rides a connection the port
scan was making anyway. This one transmits a query nothing else would send, to a
port nothing else touches, using a community string the operator does not own.
On a managed network that is a logged event with someone's name attached to it,
so the decision to send it belongs to the operator and not to a default.

Scope kept deliberately narrow, for the same reason:

* **Community ``public`` only, and only ever read.** Retrying a second string
  after a silent first is credential guessing by another name, and the packets
  are indistinguishable from it to whatever is watching. One community, one
  chance to answer.
* **Two OIDs, both from ``system``.** `sysDescr.0` and `sysName.0` — the two
  objects every SNMP agent since RFC 1213 is required to implement, and the two
  that answer "what is this device". No walking, no tables, no per-interface
  enumeration.
* **GetRequest, never SetRequest.** Nothing here is capable of writing: the
  encoder emits one PDU type and it is a read.

Measured yield: **zero on the author's home network** (2026-08-04) — consumer
kit does not run SNMP agents, and that is the expected and correct result there.
The tier exists for the corporate segments where it is the single highest-value
identification available, and it reports honestly finding nothing everywhere
else rather than being tuned until it appears to work.

Structure follows :mod:`backend.core.ipv6` and :mod:`backend.core.mdns`: the
codec is pure ``bytes`` in / data out, total, and offline-testable; the socket
work is isolated in one function at the bottom. Stdlib only — no pysnmp.
"""
from __future__ import annotations

import concurrent.futures
import socket
from dataclasses import dataclass

SNMP_PORT = 161

# The only community string this module will ever send. See the module docstring
# for why there is exactly one and why it is read-only.
COMMUNITY = "public"

# RFC 1213 `system` group. `.0` is the instance suffix scalar objects require.
OID_SYS_DESCR = (1, 3, 6, 1, 2, 1, 1, 1, 0)   # sysDescr.0
OID_SYS_NAME = (1, 3, 6, 1, 2, 1, 1, 5, 0)    # sysName.0

# SNMP version field, per RFC 1901: 0 = v1, 1 = v2c. Sent as v2c because a v1
# agent that cannot parse it simply stays silent, whereas a v2c-only agent
# (common on modern gear) would reject a v1 request outright.
VERSION_V2C = 1

# BER identifier octets used here.
_T_INT = 0x02
_T_OCTET_STRING = 0x04
_T_NULL = 0x05
_T_OID = 0x06
_T_SEQUENCE = 0x30
_T_GET_REQUEST = 0xA0
_T_GET_RESPONSE = 0xA2

# Application-class types an agent may answer a system query with. They are not
# strings, so the decoder renders them rather than decoding them as text.
_T_IP_ADDRESS = 0x40
_T_COUNTER32 = 0x41
_T_GAUGE32 = 0x42
_T_TIMETICKS = 0x43

# SNMPv2 "no such object / instance / end of view" markers. An agent uses these
# to say the OID does not exist *while still answering* — a successful exchange
# that carries no value. Treated as absent rather than rendered, so a device
# never gets a name like "NoSuchObject".
_T_NO_SUCH_OBJECT = 0x80
_T_NO_SUCH_INSTANCE = 0x81
_T_END_OF_MIB_VIEW = 0x82

# Nothing legitimate in a system response approaches this. A length header
# claiming more caps the work a hostile or corrupt packet can cause.
_MAX_LEN = 65535


@dataclass(frozen=True)
class SnmpRecord:
    """What one host said about itself over SNMP."""
    ip: str = ""
    sys_descr: str = ""   # e.g. "HP ETHERNET MULTI-ENVIRONMENT,SN:CN..,FW:2.4"
    sys_name: str = ""    # administrator-set name, e.g. "sw-floor2-idf"

    def __bool__(self) -> bool:
        """Truthy only when the agent actually named something."""
        return bool(self.sys_descr or self.sys_name)


# ---------------------------------------------------------------------------
# BER encoding — pure
# ---------------------------------------------------------------------------

def encode_length(n: int) -> bytes:
    """BER length octets for *n*.

    Under 128 the length is a single byte; at or above it, a leading byte says
    how many bytes carry the count. Both forms appear in real agent replies, so
    both are produced here and understood by :func:`decode_length`.
    """
    if n < 0x80:
        return bytes([n])
    body = b""
    while n:
        body = bytes([n & 0xFF]) + body
        n >>= 8
    return bytes([0x80 | len(body)]) + body


def _tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + encode_length(len(value)) + value


def encode_integer(value: int) -> bytes:
    """BER INTEGER. Two's complement, minimal length, never empty."""
    body = value.to_bytes((value.bit_length() // 8) + 1, "big", signed=True)
    # Strip redundant leading 0x00 / 0xFF octets that BER forbids.
    while len(body) > 1 and (
        (body[0] == 0x00 and not body[1] & 0x80)
        or (body[0] == 0xFF and body[1] & 0x80)
    ):
        body = body[1:]
    return _tlv(_T_INT, body)


def encode_oid(oid: tuple[int, ...]) -> bytes:
    """BER OBJECT IDENTIFIER.

    The first two arcs share one octet as ``40*a + b`` (so ``1.3`` → ``0x2B``),
    and every arc after that is base-128 with the continuation bit set on all
    but the final octet.
    """
    if len(oid) < 2:
        return _tlv(_T_OID, b"")
    body = bytes([40 * oid[0] + oid[1]])
    for arc in oid[2:]:
        if arc < 0x80:
            body += bytes([arc])
            continue
        chunks = []
        while arc:
            chunks.insert(0, arc & 0x7F)
            arc >>= 7
        body += bytes([c | 0x80 for c in chunks[:-1]] + [chunks[-1]])
    return _tlv(_T_OID, body)


def build_get_request(oids, request_id: int = 1,
                      community: str = COMMUNITY) -> bytes:
    """Encode one SNMP GetRequest asking for every OID in *oids*.

    All the OIDs travel in a single PDU — one packet per host, not one per
    object. The varbind values are NULL because a GetRequest states the
    questions only; the agent fills them in on the way back.
    """
    varbinds = b"".join(
        _tlv(_T_SEQUENCE, encode_oid(tuple(oid)) + _tlv(_T_NULL, b""))
        for oid in oids
    )
    pdu = _tlv(_T_GET_REQUEST, (
        encode_integer(request_id)
        + encode_integer(0)          # error-status: none, this is a request
        + encode_integer(0)          # error-index
        + _tlv(_T_SEQUENCE, varbinds)
    ))
    return _tlv(_T_SEQUENCE, (
        encode_integer(VERSION_V2C)
        + _tlv(_T_OCTET_STRING, community.encode("ascii", "ignore"))
        + pdu
    ))


# ---------------------------------------------------------------------------
# BER decoding — pure, total, never raises
# ---------------------------------------------------------------------------

def decode_length(buf: bytes, offset: int) -> tuple[int, int]:
    """Read BER length octets at *offset* → ``(length, next_offset)``.

    Returns ``(-1, offset)`` for anything malformed — an indefinite-length form
    (0x80, not legal in SNMP), a truncated multi-byte count, or a length larger
    than the packet could hold. Callers stop on -1 rather than trusting a
    fabricated size.
    """
    if offset >= len(buf):
        return -1, offset
    first = buf[offset]
    offset += 1
    if first < 0x80:
        return first, offset
    count = first & 0x7F
    if count == 0 or count > 4 or offset + count > len(buf):
        return -1, offset
    length = int.from_bytes(buf[offset:offset + count], "big")
    if length > _MAX_LEN:
        return -1, offset + count
    return length, offset + count


def _decode_oid(body: bytes) -> tuple[int, ...]:
    """Decode OID content octets back to arcs. Never raises."""
    if not body:
        return ()
    arcs = [body[0] // 40, body[0] % 40]
    value = 0
    for byte in body[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(value)
            value = 0
    return tuple(arcs)


def _decode_value(tag: int, body: bytes) -> str:
    """Render a varbind value as the string a human would read.

    Only OCTET STRING is genuinely text. Integers and the application types are
    rendered as numbers so a device that answers `sysName` with something odd
    still produces something honest rather than mojibake, and the "no such
    object" markers render as empty so they never become a device's name.
    """
    if tag in (_T_NO_SUCH_OBJECT, _T_NO_SUCH_INSTANCE, _T_END_OF_MIB_VIEW,
               _T_NULL):
        return ""
    if tag == _T_OCTET_STRING:
        return _clean_text(body)
    if tag in (_T_INT, _T_COUNTER32, _T_GAUGE32, _T_TIMETICKS):
        return str(int.from_bytes(body, "big")) if body else ""
    if tag == _T_IP_ADDRESS and len(body) == 4:
        return ".".join(str(b) for b in body)
    if tag == _T_OID:
        return ".".join(str(a) for a in _decode_oid(body))
    return ""


def _clean_text(body: bytes) -> str:
    """Decode an agent's OCTET STRING into safe display text.

    Real `sysDescr` values are multi-line on Cisco IOS and often carry trailing
    NULs from a fixed-size buffer. Control characters are collapsed to spaces so
    the value renders as one line in a table cell, and the result is truncated —
    an agent is free to answer with kilobytes, and no device identification
    needs more than a couple of hundred characters of it.
    """
    text = body.decode("utf-8", "replace")
    text = "".join(" " if ch < " " or ch == "\x7f" else ch for ch in text)
    return " ".join(text.split())[:300]


def parse_response(data: bytes) -> dict[tuple[int, ...], str]:
    """Decode an SNMP GetResponse into ``{oid: value}``. Never raises.

    Returns ``{}`` for anything that is not a well-formed response — a truncated
    packet, a different PDU type, or bytes that were never SNMP. A partial
    packet yields the varbinds that did parse; there is no reason to discard a
    good `sysDescr` because a later varbind was cut off.
    """
    out: dict[tuple[int, ...], str] = {}
    try:
        if not data or data[0] != _T_SEQUENCE:
            return out
        length, pos = decode_length(data, 1)
        if length < 0:
            return out
        end = min(len(data), pos + length)

        # version INTEGER
        tag, body, pos = _read_tlv(data, pos, end)
        if tag != _T_INT:
            return out
        # community OCTET STRING
        tag, body, pos = _read_tlv(data, pos, end)
        if tag != _T_OCTET_STRING:
            return out
        # PDU — must be a response. A request echoed back by a misconfigured
        # middlebox is not an answer, and reading it as one would report the
        # OIDs we asked about as though a device had confirmed them.
        tag, body, pos = _read_tlv(data, pos, end)
        if tag != _T_GET_RESPONSE:
            return out

        # Inside the PDU: request-id, error-status, error-index, varbind list.
        p, pend = 0, len(body)
        for _ in range(3):
            t, _b, p = _read_tlv(body, p, pend)
            if t != _T_INT:
                return out
        tag, vb_list, _p = _read_tlv(body, p, pend)
        if tag != _T_SEQUENCE:
            return out

        # Each varbind: SEQUENCE { OID, value }.
        q, qend = 0, len(vb_list)
        while q < qend:
            tag, vb, q = _read_tlv(vb_list, q, qend)
            if tag < 0:
                break
            if tag != _T_SEQUENCE:
                continue
            r = 0
            t_oid, oid_body, r = _read_tlv(vb, r, len(vb))
            if t_oid != _T_OID:
                continue
            t_val, val_body, r = _read_tlv(vb, r, len(vb))
            if t_val < 0:
                continue
            value = _decode_value(t_val, val_body)
            if value:
                out[_decode_oid(oid_body)] = value
    except Exception:
        # The contract this module is built on: a hostile or corrupt reply from
        # an unauthenticated UDP port must never take a scan down.
        return out
    return out


def _read_tlv(buf: bytes, offset: int, end: int) -> tuple[int, bytes, int]:
    """Read one tag/length/value at *offset* → ``(tag, body, next_offset)``.

    ``tag`` is -1 when nothing readable is left, which is what stops every loop
    above.

    **A TLV whose declared length runs past the buffer is incomplete, not
    short.** Found by testing: clipping the body to the buffer end instead
    turned a reply cut off mid-value into a confident shorter one — a 40-byte
    `sysDescr` truncated in transit was reported as a genuine 20-byte device
    description, with nothing marking it as partial. An operator reading a
    device's own self-description has no way to tell it was cut, so the only
    honest answer is to report nothing for that varbind.
    """
    if offset >= end or offset >= len(buf):
        return -1, b"", offset
    tag = buf[offset]
    length, pos = decode_length(buf, offset + 1)
    if length < 0:
        return -1, b"", end
    stop = pos + length
    if stop > end or stop > len(buf):
        return -1, b"", end
    return tag, buf[pos:stop], stop


# ---------------------------------------------------------------------------
# Network probe — the only impure part
# ---------------------------------------------------------------------------

def query_host(ip: str, timeout: float = 1.0,
               community: str = COMMUNITY) -> SnmpRecord:
    """Send one GetRequest to *ip* and decode the reply. Never raises.

    One packet out, one short wait, one packet in. A host with no SNMP agent
    simply never answers — UDP gives no refusal to distinguish "closed" from
    "filtered", so silence is the overwhelmingly common outcome and costs
    exactly *timeout*. That is why the caller runs these concurrently.

    Returns an empty :class:`SnmpRecord` on timeout, refusal, or any reply that
    did not decode into a system value.
    """
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(
            build_get_request([OID_SYS_DESCR, OID_SYS_NAME],
                              community=community),
            (ip, SNMP_PORT),
        )
        data, _addr = sock.recvfrom(8192)
    except (OSError, socket.timeout):
        return SnmpRecord(ip=ip)
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    values = parse_response(data)
    return SnmpRecord(
        ip=ip,
        sys_descr=values.get(OID_SYS_DESCR, ""),
        sys_name=values.get(OID_SYS_NAME, ""),
    )


def query_hosts(ips, timeout: float = 1.0, should_stop=None,
                max_workers: int = 40) -> dict[str, SnmpRecord]:
    """Query every host in *ips*, concurrently, and index answers by IP.

    Only hosts that actually said something appear in the result — a silent host
    contributes no key, so a caller can treat the map as "who runs SNMP".

    Concurrency exists because the cost here is almost entirely waiting: on a
    /24 where nothing runs SNMP, serial queries would cost one timeout per host
    (four minutes at 1s) to learn nothing at all.
    """
    out: dict[str, SnmpRecord] = {}
    targets = [ip for ip in ips if ip]
    if not targets:
        return out
    try:
        with concurrent.futures.ThreadPoolExecutor(
                max_workers=min(max_workers, len(targets))) as ex:
            futs = {ex.submit(query_host, ip, timeout): ip for ip in targets}
            for fut in concurrent.futures.as_completed(futs):
                if should_stop and should_stop():
                    for pending in futs:
                        pending.cancel()
                    break
                try:
                    rec = fut.result()
                except Exception:
                    continue
                if rec:
                    out[rec.ip] = rec
    except Exception:
        return out
    return out
