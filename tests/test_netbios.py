"""Tests for backend.core.netbios (cross-platform NBNS node-status parsing).

All tests are pure/offline — no UDP goes on the wire. They exercise the
wire-format request builder and the NBSTAT response parser by hand-building
reply packets, plus verify query_netbios fails soft when the host is
unreachable.
"""
import struct

from backend.core import netbios as nb


# ---------------------------------------------------------------------------
# Helpers to build a synthetic NBSTAT reply
# ---------------------------------------------------------------------------

def _nbname(name: str, suffix: int) -> bytes:
    """16-byte NetBIOS name entry name portion: 15 bytes name + 1 suffix byte."""
    return name.encode("ascii")[:15].ljust(15, b" ") + bytes([suffix])


def _reply(entries) -> bytes:
    """Build a full NBSTAT reply: header + echoed question + one answer RR.

    *entries* is a list of (name, suffix, flags).
    """
    query = nb._build_nbstat_query()
    qsection = query[12:]  # name + qtype + qclass echoed back
    header = struct.pack(">HHHHHH", 0x4321, 0x8400, 1, 1, 0, 0)

    rdata = bytes([len(entries)])
    for name, suffix, flags in entries:
        rdata += _nbname(name, suffix) + struct.pack(">H", flags)
    rdata += b"\x00" * 6  # statistics block (parser ignores)

    rr = b"\xc0\x0c" + struct.pack(">HHIH", 0x0021, 0x0001, 0, len(rdata)) + rdata
    return header + qsection + rr


# ---------------------------------------------------------------------------
# Request builder
# ---------------------------------------------------------------------------

def test_query_is_well_formed():
    q = nb._build_nbstat_query()
    # header(12) + len(1) + encoded name(32) + null(1) + qtype/qclass(4)
    assert len(q) == 50
    qtype, qclass = struct.unpack(">HH", q[-4:])
    assert qtype == 0x0021   # NBSTAT
    assert qclass == 0x0001  # IN


# ---------------------------------------------------------------------------
# Response parser
# ---------------------------------------------------------------------------

def test_parses_workstation_group_and_server():
    data = _reply([
        ("DESKTOP-ABC", 0x00, 0x0400),   # unique workstation → computer name
        ("WORKGROUP",   0x00, 0x8400),   # group → workgroup
        ("DESKTOP-ABC", 0x20, 0x0400),   # file-server service
    ])
    info = nb.parse_nbstat_response(data)
    assert info.name == "DESKTOP-ABC"
    assert info.group == "WORKGROUP"
    assert info.is_server is True
    assert len(info.names) == 3


def test_domain_master_becomes_group():
    data = _reply([
        ("FILESRV", 0x00, 0x0400),
        ("CORP",    0x1B, 0x0400),   # domain-master → domain name
    ])
    info = nb.parse_nbstat_response(data)
    assert info.name == "FILESRV"
    assert info.group == "CORP"
    assert info.is_server is False


def test_falls_back_to_first_unique_name():
    # No 0x00 workstation entry — still surface a unique name.
    data = _reply([("PRINTER01", 0x20, 0x0400)])
    info = nb.parse_nbstat_response(data)
    assert info.name == "PRINTER01"
    assert info.is_server is True


def test_malformed_never_raises():
    assert nb.parse_nbstat_response(b"") == nb.NbnsInfo()
    assert nb.parse_nbstat_response(b"\x00\x01") == nb.NbnsInfo()
    assert nb.parse_nbstat_response(b"\x00" * 12) == nb.NbnsInfo()  # ancount 0
    # Truncated RDATA mid-entry: returns what it could, no exception.
    truncated = _reply([("HOST", 0x00, 0x0400)])[:40]
    info = nb.parse_nbstat_response(truncated)
    assert isinstance(info, nb.NbnsInfo)


def test_query_netbios_unreachable_is_soft():
    # TEST-NET-1 (RFC 5737) — no NBNS responder; must return empty, not raise.
    info = nb.query_netbios("192.0.2.1", timeout=0.3)
    assert info == nb.NbnsInfo()
    assert nb.query_netbios_name("192.0.2.1", timeout=0.3) == ""
