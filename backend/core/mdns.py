"""mDNS / Bonjour discovery (Phase R5).

Multicast DNS (RFC 6762) + DNS-SD (RFC 6763) let devices announce a friendly
name and the services they offer on the local link — this is how Apple, Google
Cast, and most modern printers advertise themselves. Because it rides link-local
multicast (224.0.0.251:5353), it works **only on the local segment**; it does
not route, exactly like ARP/MAC. Discovery calls this opt-in for local scans.

Design mirrors the rest of the recon layer:

* ``parse_mdns_response`` is a **pure** ``bytes -> records`` function — no
  network, fully offline-testable. It decodes just enough of the DNS wire
  format to pull PTR / SRV / TXT / A names and service types out of a response
  packet; it never raises on malformed input (returns what it could parse).
* ``discover_mdns`` is the one network side-effect: it sends a small burst of
  DNS-SD queries to the multicast group, listens briefly, and folds the
  per-source-IP records into :class:`MdnsRecord` results. Any failure (no
  socket, blocked multicast, timeout) yields an empty list — never an
  exception into discovery.

Stdlib only — raw ``socket`` multicast, no ``zeroconf`` dependency, consistent
with how UPnP/TLS probes are already done here.
"""
from __future__ import annotations

import socket
import struct
import time
from dataclasses import dataclass, field

# Link-local mDNS multicast endpoint (RFC 6762).
_MDNS_ADDR = "224.0.0.251"
_MDNS_PORT = 5353

# DNS record types we care about.
_TYPE_A    = 1
_TYPE_PTR  = 12
_TYPE_TXT  = 16
_TYPE_SRV  = 33
_TYPE_AAAA = 28

# The DNS-SD meta-query ("what service types exist here?") plus a handful of
# common service types worth asking about directly — printers, Apple/Cast media,
# file sharing, smart-home. Kept short: each is one small multicast packet.
_QUERY_NAMES = (
    "_services._dns-sd._udp.local",
    "_ipp._tcp.local", "_printer._tcp.local", "_pdl-datastream._tcp.local",
    "_airplay._tcp.local", "_raop._tcp.local", "_googlecast._tcp.local",
    "_spotify-connect._tcp.local", "_companion-link._tcp.local",
    "_homekit._tcp.local", "_hap._tcp.local",
    "_smb._tcp.local", "_afpovertcp._tcp.local", "_device-info._tcp.local",
)


# S6 6.4: TXT keys that carry a device *model*, in preference order. DNS-SD
# TXT records are free-form `key=value` pairs, but these keys are conventional
# and each is defined to hold a model string:
#
#   usb_MDL  IPP/printer (RFC 3805 / Bonjour printing): the USB MODEL field,
#            e.g. "OfficeJet Pro 8020". `usb_MFG` holds the make separately,
#            so the two are joined when both are present.
#   ty       Bonjour printing's human "type" string — usually make + model
#            already joined, e.g. "HP OfficeJet Pro 8020 [A1B2C3]".
#   md       Google Cast / AirPlay: "Chromecast Ultra", "Nest Hub".
#   model    Apple `_device-info` and many others: "MacBookPro18,3", "J96AP".
#   am       AirPlay receiver model, same shape as `model`.
#
# Order is by how *specific* the key is to naming a model, not alphabetical.
_TXT_MODEL_KEYS = ("usb_mdl", "ty", "md", "model", "am")
_TXT_MAKE_KEYS = ("usb_mfg", "mfg")


@dataclass
class MdnsRecord:
    """Folded mDNS facts observed from a single host (by source IP)."""
    ip: str = ""
    name: str = ""                 # best friendly/instance/host name
    services: list = field(default_factory=list)  # service types, e.g. ["_ipp", "_airplay"]
    model: str = ""                # S6 6.4: model from a TXT record, e.g. "Chromecast Ultra"


# ---------------------------------------------------------------------------
# Wire-format decoding — pure, offline-testable
# ---------------------------------------------------------------------------

def _read_name(buf: bytes, offset: int) -> tuple[str, int]:
    """Decode a DNS name (with compression pointers) starting at *offset*.

    Returns ``(name, next_offset)`` where ``next_offset`` is the position right
    after the name in the record stream (following a pointer does not advance
    it). Never raises on malformed data — returns what it managed to read.
    """
    labels: list[str] = []
    jumped = False
    next_offset = offset
    # Guard against pointer loops in hostile/garbled packets.
    for _ in range(128):
        if offset >= len(buf):
            break
        length = buf[offset]
        if length == 0:
            offset += 1
            if not jumped:
                next_offset = offset
            break
        if (length & 0xC0) == 0xC0:
            # Compression pointer: two bytes, 14-bit offset into the packet.
            if offset + 1 >= len(buf):
                break
            pointer = ((length & 0x3F) << 8) | buf[offset + 1]
            if not jumped:
                next_offset = offset + 2
            offset = pointer
            jumped = True
            continue
        offset += 1
        label = buf[offset:offset + length]
        offset += length
        try:
            labels.append(label.decode("utf-8", "replace"))
        except Exception:
            labels.append("")
        if not jumped:
            next_offset = offset
    return ".".join(labels), next_offset


def _service_type(name: str) -> str:
    """Reduce a DNS-SD name to its bare service type, e.g. '_ipp'.

    ``_ipp._tcp.local`` and ``Office Printer._ipp._tcp.local`` both → ``_ipp``.
    Returns '' when there is no ``_service._proto`` structure.
    """
    parts = name.split(".")
    for i, part in enumerate(parts):
        if part.startswith("_") and part not in ("_tcp", "_udp"):
            # skip the meta-query enumerator itself
            if part == "_services":
                continue
            return part
    return ""


def parse_txt_rdata(rdata: bytes) -> dict:
    """Decode DNS-SD TXT rdata into a ``{key: value}`` map (RFC 6763 §6).

    TXT rdata is a sequence of length-prefixed strings, each conventionally
    ``key=value``. Keys are case-insensitive per the RFC, so they are lowered;
    values keep their case, because they are the thing we display. A string
    with no ``=`` is a valueless key and maps to ``""``.

    Pure and defensive, exactly like :func:`_read_name`: a length byte that
    overruns the buffer stops the walk and returns what was decoded so far.
    Never raises — this decodes bytes from an unauthenticated multicast packet
    that any host on the segment can forge.
    """
    out: dict = {}
    if not rdata:
        return out
    offset = 0
    # One iteration per string; the cap bounds a hostile record the same way
    # the pointer-loop guard bounds a hostile name.
    for _ in range(128):
        if offset >= len(rdata):
            break
        length = rdata[offset]
        offset += 1
        if length == 0:
            # Empty string: a lone zero byte is the canonical "no TXT data".
            continue
        chunk = rdata[offset:offset + length]
        if len(chunk) < length:
            break                      # truncated / lying length — stop here
        offset += length
        try:
            text = chunk.decode("utf-8", "replace")
        except Exception:
            continue
        key, sep, value = text.partition("=")
        key = key.strip().lower()
        if not key:
            continue
        # First occurrence wins, matching how names/services fold above.
        if key not in out:
            out[key] = value.strip() if sep else ""
    return out


def _model_from_txt(txt: dict) -> str:
    """Pick the best model string out of a decoded TXT map, or ''.

    When a printer gives the make and model in separate USB fields the two are
    joined, but only if the model does not already start with the make — HP
    reports ``usb_MFG=HP`` with ``usb_MDL=OfficeJet Pro 8020`` (join wanted)
    while others repeat the brand in both (join would stutter).
    """
    for key in _TXT_MODEL_KEYS:
        value = (txt.get(key) or "").strip()
        if not value:
            continue
        if key == "usb_mdl":
            for mkey in _TXT_MAKE_KEYS:
                make = (txt.get(mkey) or "").strip()
                if make and not value.lower().startswith(make.lower()):
                    return f"{make} {value}"
                if make:
                    break
        return value
    return ""


def parse_mdns_response(data: bytes) -> dict:
    """Parse one mDNS response packet into ``{"names", "services", "models"}``.

    Pure and defensive: any structural problem in the packet stops parsing and
    returns whatever was decoded so far. Names surfaced are friendly instance /
    host names (A-record owners and SRV/PTR targets), with the ``.local`` suffix
    and service-type labels stripped for display.

    S6 6.4: ``models`` collects device-model strings out of TXT records, which
    this parser previously walked past. These arrive in the same responses the
    burst already collects, so they cost no extra packet.
    """
    result = {"names": [], "services": [], "models": []}
    if not data or len(data) < 12:
        return result

    try:
        (_id, _flags, qdcount, ancount, nscount, arcount) = struct.unpack(
            ">HHHHHH", data[:12]
        )
    except struct.error:
        return result

    offset = 12
    # Skip the question section.
    for _ in range(qdcount):
        _qname, offset = _read_name(data, offset)
        offset += 4  # QTYPE + QCLASS
        if offset > len(data):
            return result

    total_rr = ancount + nscount + arcount
    for _ in range(total_rr):
        if offset >= len(data):
            break
        rname, offset = _read_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack(
            ">HHIH", data[offset:offset + 10]
        )
        offset += 10
        rdata_start = offset
        rdata_end = offset + rdlength
        if rdata_end > len(data):
            break

        svc = _service_type(rname)
        if svc and svc not in result["services"]:
            result["services"].append(svc)

        if rtype == _TYPE_PTR:
            target, _ = _read_name(data, rdata_start)
            tsvc = _service_type(target)
            if tsvc and tsvc not in result["services"]:
                result["services"].append(tsvc)
            _add_name(result, _instance_label(target))
        elif rtype == _TYPE_SRV:
            # SRV rdata: priority(2) weight(2) port(2) target(name)
            target, _ = _read_name(data, rdata_start + 6)
            _add_name(result, _host_label(target))
        elif rtype == _TYPE_A:
            _add_name(result, _host_label(rname))
        elif rtype == _TYPE_TXT:
            # S6 6.4: TXT is where a device states its model. The name is still
            # not taken from here — the TXT owner is a service instance, and
            # its label is already harvested from the PTR/SRV above.
            model = _model_from_txt(parse_txt_rdata(data[rdata_start:rdata_end]))
            if model and model not in result["models"]:
                result["models"].append(model)
        # AAAA carries no name we surface; service type (from rname) already
        # captured above.

        offset = rdata_end

    return result


def _instance_label(name: str) -> str:
    """The human instance label of a DNS-SD name: text before the first _service."""
    parts = name.split(".")
    label = []
    for part in parts:
        if part.startswith("_"):
            break
        label.append(part)
    return ".".join(label).strip()


def _host_label(name: str) -> str:
    """A hostname like 'living-room.local' → 'living-room'."""
    name = name.strip()
    if name.lower().endswith(".local"):
        name = name[: -len(".local")]
    # Drop any residual service-type structure.
    if "._" in name:
        name = name.split("._", 1)[0]
    return name.strip(". ")


def _add_name(result: dict, name: str) -> None:
    name = (name or "").strip()
    if name and name not in result["names"]:
        result["names"].append(name)


# ---------------------------------------------------------------------------
# Network probe — the one side-effect (local segment only, opt-in)
# ---------------------------------------------------------------------------

def _build_query(qname: str) -> bytes:
    """Build a minimal mDNS PTR query packet for *qname*."""
    header = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0)  # id 0, 1 question
    body = b""
    for label in qname.split("."):
        body += bytes([len(label)]) + label.encode("ascii", "ignore")
    body += b"\x00"                       # end of name
    body += struct.pack(">HH", _TYPE_PTR, 0x8001)  # QTYPE=PTR, QU + IN class
    return header + body


def discover_mdns(timeout: float = 1.5) -> list:
    """Send DNS-SD queries to the local multicast group and collect responses.

    Returns a list of :class:`MdnsRecord`, one per responding source IP, folding
    every service type and friendly name that host advertised. Local segment
    only — mDNS does not route. Returns ``[]`` on any failure; never raises.
    """
    records: dict[str, MdnsRecord] = {}
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        sock.bind(("", 0))
        sock.settimeout(0.4)

        for qname in _QUERY_NAMES:
            try:
                sock.sendto(_build_query(qname), (_MDNS_ADDR, _MDNS_PORT))
            except OSError:
                continue

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data, addr = sock.recvfrom(9000)
            except socket.timeout:
                continue
            except OSError:
                break
            src_ip = addr[0]
            parsed = parse_mdns_response(data)
            if not parsed["names"] and not parsed["services"] and not parsed["models"]:
                continue
            rec = records.setdefault(src_ip, MdnsRecord(ip=src_ip))
            for svc in parsed["services"]:
                if svc not in rec.services:
                    rec.services.append(svc)
            for name in parsed["names"]:
                if not rec.name:
                    rec.name = name
            # S6 6.4: first model wins, so a host fingerprints the same way
            # across runs regardless of which response packet arrives first
            # within one burst's set of answers for a given key.
            for model in parsed["models"]:
                if not rec.model:
                    rec.model = model
    except OSError:
        return []
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    return list(records.values())
