"""SNMP recon tier — S6 Phase 6.6.

The codec is pure, so almost everything here is bytes in / data out with no
network at all. Three properties are worth stating up front, because they are
what the tests are actually defending:

* **Round-trip.** Everything this module encodes, it can decode. The strongest
  available check without a live agent: build a response the way an agent would,
  parse it, and require the values back.
* **Hostile input is survivable.** The reply arrives over unauthenticated UDP
  from whoever felt like answering. Every malformed shape must yield ``{}``, not
  an exception into the middle of a scan.
* **Off unless asked.** The tier transmits, so the default path must send
  nothing — tested by making the probe explode and requiring discovery to
  succeed anyway.
"""
import socket

import pytest

from backend.core import snmp


# ---------------------------------------------------------------------------
# Helpers: build the packets a real agent would send
# ---------------------------------------------------------------------------

def _tlv(tag, body):
    return bytes([tag]) + snmp.encode_length(len(body)) + body


def _varbind(oid, tag, value):
    return _tlv(0x30, snmp.encode_oid(oid) + _tlv(tag, value))


def _response(varbinds, pdu_tag=0xA2, version=1, community=b"public",
              error_status=0):
    pdu = _tlv(pdu_tag, (
        snmp.encode_integer(1)
        + snmp.encode_integer(error_status)
        + snmp.encode_integer(0)
        + _tlv(0x30, b"".join(varbinds))
    ))
    return _tlv(0x30, (
        snmp.encode_integer(version) + _tlv(0x04, community) + pdu
    ))


def _sys_response(descr=b"Test Device", name=b"test-host"):
    return _response([
        _varbind(snmp.OID_SYS_DESCR, 0x04, descr),
        _varbind(snmp.OID_SYS_NAME, 0x04, name),
    ])


# ---------------------------------------------------------------------------
# BER length encoding
# ---------------------------------------------------------------------------

def test_short_form_length_is_one_byte():
    assert snmp.encode_length(0) == b"\x00"
    assert snmp.encode_length(127) == b"\x7f"


def test_long_form_length_kicks_in_at_128():
    """128 is where BER switches forms — the exact boundary, not near it."""
    assert snmp.encode_length(128) == b"\x81\x80"
    assert snmp.encode_length(255) == b"\x81\xff"
    assert snmp.encode_length(256) == b"\x82\x01\x00"


@pytest.mark.parametrize("n", [0, 1, 127, 128, 200, 255, 256, 1000, 65535])
def test_length_round_trips(n):
    encoded = snmp.encode_length(n)
    length, offset = snmp.decode_length(encoded, 0)
    assert length == n
    assert offset == len(encoded)


def test_indefinite_length_is_rejected():
    """0x80 is BER's indefinite form. It is illegal in SNMP, and taking it at
    face value would mean scanning forward for an end-of-contents marker that a
    hostile packet need never supply."""
    assert snmp.decode_length(b"\x80\x01\x02", 0)[0] == -1


def test_truncated_long_form_length_is_rejected():
    """Header claims four length bytes and supplies one."""
    assert snmp.decode_length(b"\x84\x01", 0)[0] == -1


def test_absurd_length_is_rejected():
    """A five-byte count, and a four-byte count over the cap. Neither can
    describe a real system response; both are how a corrupt packet asks the
    decoder to trust a fabricated size."""
    assert snmp.decode_length(b"\x85\x01\x01\x01\x01\x01", 0)[0] == -1
    assert snmp.decode_length(b"\x84\xff\xff\xff\xff", 0)[0] == -1


def test_decode_length_past_end_of_buffer():
    assert snmp.decode_length(b"", 0)[0] == -1
    assert snmp.decode_length(b"\x30", 5)[0] == -1


# ---------------------------------------------------------------------------
# INTEGER / OID encoding
# ---------------------------------------------------------------------------

def test_integer_encoding_is_minimal():
    assert snmp.encode_integer(0) == b"\x02\x01\x00"
    assert snmp.encode_integer(1) == b"\x02\x01\x01"
    assert snmp.encode_integer(127) == b"\x02\x01\x7f"


def test_integer_128_keeps_its_sign_byte():
    """128 needs a leading 0x00 or it decodes as -128. The minimiser must strip
    redundant padding without stripping the byte that carries the sign."""
    assert snmp.encode_integer(128) == b"\x02\x02\x00\x80"


def test_oid_packs_first_two_arcs_into_one_octet():
    """1.3 → 40*1+3 = 43 = 0x2b. The rule that makes every SNMP OID start 0x2b."""
    assert snmp.encode_oid((1, 3, 6, 1)).startswith(b"\x06\x03\x2b\x06\x01")


def test_oid_arcs_over_127_use_multibyte_form():
    """MIB-II is full of arcs above 127 (enterprise numbers especially); a
    single-byte encoder would silently truncate them to a different OID."""
    encoded = snmp.encode_oid((1, 3, 6, 1, 4, 1, 2011))
    assert snmp._decode_oid(encoded[2:]) == (1, 3, 6, 1, 4, 1, 2011)


@pytest.mark.parametrize("oid", [
    snmp.OID_SYS_DESCR,
    snmp.OID_SYS_NAME,
    (1, 3, 6, 1, 4, 1, 9, 1, 1208),
    (1, 3, 6, 1, 2, 1, 1, 1, 0),
])
def test_oid_round_trips(oid):
    encoded = snmp.encode_oid(oid)
    assert snmp._decode_oid(encoded[2:]) == oid


# ---------------------------------------------------------------------------
# GetRequest construction
# ---------------------------------------------------------------------------

def test_request_is_a_get_not_a_set():
    """The security property of this module: it can only read. 0xA0 is
    GetRequest; 0xA3 (SetRequest) must appear nowhere in the packet."""
    pkt = snmp.build_get_request([snmp.OID_SYS_DESCR])
    assert 0xA0 in pkt
    assert 0xA3 not in pkt


def test_request_carries_the_community_and_version():
    pkt = snmp.build_get_request([snmp.OID_SYS_DESCR])
    assert b"public" in pkt
    assert pkt[0] == 0x30                       # outer SEQUENCE
    assert snmp.VERSION_V2C == 1                # v2c on the wire


def test_both_oids_travel_in_one_packet():
    """One packet per host, not one per object — the difference between 2 and
    2N packets on a /24."""
    pkt = snmp.build_get_request([snmp.OID_SYS_DESCR, snmp.OID_SYS_NAME])
    assert snmp.encode_oid(snmp.OID_SYS_DESCR)[2:] in pkt
    assert snmp.encode_oid(snmp.OID_SYS_NAME)[2:] in pkt


def test_request_declares_its_own_length_correctly():
    """A wrong outer length makes an agent drop the packet silently, which would
    look exactly like 'nothing here runs SNMP'."""
    pkt = snmp.build_get_request([snmp.OID_SYS_DESCR, snmp.OID_SYS_NAME])
    length, offset = snmp.decode_length(pkt, 1)
    assert offset + length == len(pkt)


# ---------------------------------------------------------------------------
# Response parsing — the happy path
# ---------------------------------------------------------------------------

def test_parses_both_system_values():
    values = snmp.parse_response(_sys_response(b"HP LaserJet 400", b"prn-2f"))
    assert values[snmp.OID_SYS_DESCR] == "HP LaserJet 400"
    assert values[snmp.OID_SYS_NAME] == "prn-2f"


def test_parses_a_realistic_cisco_sysdescr():
    """Multi-line and long — the shape IOS actually answers with."""
    descr = (b"Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), "
             b"Version 15.0(2)SE11\r\nCopyright (c) 1986-2017 by Cisco Systems")
    values = snmp.parse_response(_sys_response(descr, b"sw-idf-3"))
    got = values[snmp.OID_SYS_DESCR]
    assert got.startswith("Cisco IOS Software")
    assert "\r" not in got and "\n" not in got   # collapsed to one line


def test_long_form_lengths_parse():
    """A 300-byte sysDescr forces the long-form length path through the whole
    nested structure, not just the leaf."""
    values = snmp.parse_response(_sys_response(b"X" * 300, b"n"))
    assert values[snmp.OID_SYS_DESCR].startswith("XXX")


def test_value_is_truncated_not_unbounded():
    """An agent may answer with kilobytes; a device row does not need them."""
    values = snmp.parse_response(_sys_response(b"Y" * 5000, b"n"))
    assert len(values[snmp.OID_SYS_DESCR]) <= 300


def test_control_characters_and_trailing_nuls_are_cleaned():
    """Fixed-size agent buffers pad with NUL; raw NULs in a table cell render as
    garbage or truncate the string in the UI."""
    values = snmp.parse_response(_sys_response(b"Switch\x00\x00\x00", b"a\tb"))
    assert values[snmp.OID_SYS_DESCR] == "Switch"
    assert values[snmp.OID_SYS_NAME] == "a b"


def test_one_missing_value_does_not_lose_the_other():
    """Plenty of agents answer sysDescr and leave sysName unset. Reporting
    neither because one was absent would throw away the more useful of the two."""
    values = snmp.parse_response(_response([
        _varbind(snmp.OID_SYS_DESCR, 0x04, b"NAS"),
    ]))
    assert values[snmp.OID_SYS_DESCR] == "NAS"
    assert snmp.OID_SYS_NAME not in values


def test_non_string_value_types_render_as_numbers():
    """TimeTicks/Counter are not text; decoding their bytes as UTF-8 would emit
    mojibake into a device field."""
    values = snmp.parse_response(_response([
        _varbind((1, 3, 6, 1, 2, 1, 1, 3, 0), 0x43, b"\x00\x00\x30\x39"),
    ]))
    assert values[(1, 3, 6, 1, 2, 1, 1, 3, 0)] == "12345"


def test_no_such_object_markers_never_become_values():
    """An agent answering 'that OID does not exist' is a successful exchange
    carrying no value. Rendering the marker would name a device 'NoSuchObject'."""
    for tag in (0x80, 0x81, 0x82):
        values = snmp.parse_response(_response([
            _varbind(snmp.OID_SYS_NAME, tag, b""),
        ]))
        assert values == {}


# ---------------------------------------------------------------------------
# Response parsing — hostile and malformed input
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("data", [
    b"",
    b"\x00",
    b"\x30",                         # SEQUENCE with no length
    b"\x30\x80\x02\x01\x00",         # indefinite length
    b"\x30\x84\xff\xff\xff\xff",     # length beyond any real packet
    b"\x30\x05\x02\x01\x01",         # length claims more than is present
    b"not snmp at all, just text",
    b"\xff" * 64,
    bytes(range(256)),
])
def test_garbage_never_raises(data):
    assert snmp.parse_response(data) == {}


def test_a_request_echoed_back_is_not_an_answer():
    """A middlebox reflecting our own GetRequest must not be read as a device
    confirming the OIDs we asked about."""
    echoed = snmp.build_get_request([snmp.OID_SYS_DESCR, snmp.OID_SYS_NAME])
    assert snmp.parse_response(echoed) == {}


@pytest.mark.parametrize("pdu_tag", [0xA0, 0xA3, 0xA6, 0xA7])
def test_wrong_pdu_type_is_rejected(pdu_tag):
    """Only 0xA2 (GetResponse) is an answer to us. 0xA0/0xA3 are our own request
    shapes reflected back, 0xA6/0xA7 are Inform/Trap — well-formed SNMP that
    some other party sent for some other reason."""
    pkt = _response([_varbind(snmp.OID_SYS_DESCR, 0x04, b"X")], pdu_tag=pdu_tag)
    assert snmp.parse_response(pkt) == {}


def test_every_truncation_of_a_valid_reply_is_survivable():
    """Every prefix of a real packet, not a sampled few — this is the shape a
    reply cut short by a lost fragment actually arrives in."""
    full = _sys_response(b"Printer", b"prn")
    for cut in range(1, len(full)):
        values = snmp.parse_response(full[:cut])   # must not raise
        # Anything it does return must be genuine, never a partial artefact.
        assert set(values).issubset({snmp.OID_SYS_DESCR, snmp.OID_SYS_NAME})
        assert values.get(snmp.OID_SYS_DESCR, "Printer") == "Printer"


def test_a_varbind_cut_mid_value_contributes_nothing():
    """The last varbind is decapitated; a decoder that trusted its length header
    would read past the buffer or invent a shortened value."""
    pkt = _response([_varbind(snmp.OID_SYS_DESCR, 0x04, b"A" * 40)])
    assert snmp.parse_response(pkt[:len(pkt) - 20]) == {}


def test_oid_with_no_value_is_skipped():
    vb = _tlv(0x30, snmp.encode_oid(snmp.OID_SYS_DESCR))   # OID, no value TLV
    assert snmp.parse_response(_response([vb])) == {}


# ---------------------------------------------------------------------------
# SnmpRecord
# ---------------------------------------------------------------------------

def test_record_is_falsy_when_the_agent_said_nothing():
    """`query_hosts` uses truthiness to decide who runs SNMP; a silent host must
    not become a key."""
    assert not snmp.SnmpRecord(ip="10.0.0.1")
    assert snmp.SnmpRecord(ip="10.0.0.1", sys_name="sw1")
    assert snmp.SnmpRecord(ip="10.0.0.1", sys_descr="Cisco")


# ---------------------------------------------------------------------------
# The probe — socket stubbed, never live
# ---------------------------------------------------------------------------

class _FakeSocket:
    """A socket that replies with *payload*, or raises *error* instead."""
    def __init__(self, payload=b"", error=None):
        self.payload = payload
        self.error = error
        self.sent = []
        self.closed = False

    def settimeout(self, _t):
        pass

    def sendto(self, data, addr):
        self.sent.append((data, addr))

    def recvfrom(self, _n):
        if self.error:
            raise self.error
        return self.payload, ("10.0.0.5", 161)

    def close(self):
        self.closed = True


@pytest.fixture
def fake_socket(monkeypatch):
    """Install a fake socket factory; returns a list of sockets created."""
    made = []

    def _install(payload=b"", error=None):
        def _factory(*_a, **_kw):
            sock = _FakeSocket(payload, error)
            made.append(sock)
            return sock
        monkeypatch.setattr(snmp.socket, "socket", _factory)
        return made
    return _install


def test_query_host_decodes_a_reply(fake_socket):
    fake_socket(_sys_response(b"RICOH MP C3004", b"copier-1"))
    rec = snmp.query_host("10.0.0.5")
    assert rec.ip == "10.0.0.5"
    assert rec.sys_descr == "RICOH MP C3004"
    assert rec.sys_name == "copier-1"


def test_query_host_targets_udp_161(fake_socket):
    made = fake_socket(_sys_response())
    snmp.query_host("10.0.0.5")
    _data, addr = made[0].sent[0]
    assert addr == ("10.0.0.5", 161)


def test_query_host_sends_exactly_one_packet(fake_socket):
    """One community, one chance to answer — no retry with a second string,
    which is what would make this credential guessing."""
    made = fake_socket(_sys_response())
    snmp.query_host("10.0.0.5")
    assert len(made[0].sent) == 1


def test_timeout_is_an_empty_record_not_an_error(fake_socket):
    """Silence is the overwhelmingly common outcome on UDP/161."""
    fake_socket(error=socket.timeout())
    rec = snmp.query_host("10.0.0.5")
    assert not rec
    assert rec.ip == "10.0.0.5"


def test_icmp_unreachable_is_an_empty_record(fake_socket):
    fake_socket(error=OSError("connection refused"))
    assert not snmp.query_host("10.0.0.5")


def test_socket_is_closed_even_when_the_reply_fails(fake_socket):
    made = fake_socket(error=socket.timeout())
    snmp.query_host("10.0.0.5")
    assert made[0].closed


def test_query_hosts_indexes_only_hosts_that_answered(monkeypatch):
    def _fake(ip, timeout=1.0, community=snmp.COMMUNITY):
        if ip == "10.0.0.7":
            return snmp.SnmpRecord(ip=ip, sys_descr="Switch", sys_name="sw7")
        return snmp.SnmpRecord(ip=ip)
    monkeypatch.setattr(snmp, "query_host", _fake)

    out = snmp.query_hosts(["10.0.0.5", "10.0.0.6", "10.0.0.7"])
    assert set(out) == {"10.0.0.7"}
    assert out["10.0.0.7"].sys_name == "sw7"


def test_query_hosts_handles_an_empty_target_list(monkeypatch):
    monkeypatch.setattr(snmp, "query_host", lambda *a, **k: pytest.fail("sent"))
    assert snmp.query_hosts([]) == {}
    assert snmp.query_hosts(["", None]) == {}


def test_query_hosts_survives_a_worker_raising(monkeypatch):
    def _fake(ip, timeout=1.0, community=snmp.COMMUNITY):
        if ip == "10.0.0.6":
            raise RuntimeError("boom")
        return snmp.SnmpRecord(ip=ip, sys_name="ok")
    monkeypatch.setattr(snmp, "query_host", _fake)
    out = snmp.query_hosts(["10.0.0.5", "10.0.0.6"])
    assert "10.0.0.5" in out and "10.0.0.6" not in out


def test_query_hosts_honours_should_stop(monkeypatch):
    monkeypatch.setattr(snmp, "query_host",
                        lambda ip, **k: snmp.SnmpRecord(ip=ip, sys_name="x"))
    out = snmp.query_hosts([f"10.0.0.{i}" for i in range(1, 30)],
                           should_stop=lambda: True)
    assert len(out) < 29


# ---------------------------------------------------------------------------
# The discovery seam — is it really off by default, and wired when on?
# ---------------------------------------------------------------------------

from backend.core import network as N            # noqa: E402


@pytest.fixture
def sweep(monkeypatch):
    """Run discover_network with every network call stubbed out.

    Mirrors the IPv6 suite's fixture. `_no_live_ipv6` (conftest) already keeps
    that tier offline; everything else is stubbed here so the only live-looking
    thing left in the sweep is the SNMP tier under test.
    """
    def run(snmp_map=None, snmp_flag=False, arp_rows=None):
        rows = arp_rows if arp_rows is not None else [("192.168.0.1", "cc-2d-21-a1-b2-c3")]
        monkeypatch.setattr(N, "_arp_scan_scapy", lambda s: [])
        monkeypatch.setattr(N, "_arp_table_read", lambda s: rows)
        monkeypatch.setattr(N, "_probe_host", lambda ip: (False, 0, "ping", 0))
        monkeypatch.setattr(N, "_quick_scan", lambda ip: [])
        monkeypatch.setattr(N, "_get_hostname", lambda ip: "")
        monkeypatch.setattr(N, "_netbios_name", lambda ip: "")
        monkeypatch.setattr(N, "_mdns_by_ip", lambda: {})
        monkeypatch.setattr(N, "_passive_by_ip", lambda: {})
        monkeypatch.setattr(N, "fetch_upnp_description", lambda ip: {})
        if snmp_map is not None:
            monkeypatch.setattr(
                snmp, "query_hosts",
                lambda ips, **kw: {ip: r for ip, r in snmp_map.items()
                                   if ip in set(ips)})
        hosts, _mode, _gw = N.discover_network("192.168.0.0/30", snmp=snmp_flag)
        return hosts
    return run


def test_the_tier_sends_nothing_unless_asked(monkeypatch, sweep):
    """The headline property of this phase. An SNMP module that transmits on a
    default scan is the one outcome this design must not have — so the probe is
    made to explode and the default sweep is required to succeed anyway."""
    def _boom(*a, **k):
        pytest.fail("SNMP was queried on a scan that never opted in")
    monkeypatch.setattr(snmp, "query_hosts", _boom)
    monkeypatch.setattr(snmp, "query_host", _boom)

    hosts = sweep()
    assert len(hosts) == 1
    assert hosts[0].snmp_descr == "" and hosts[0].snmp_name == ""


def test_opting_in_reaches_the_host_record(sweep):
    rec = snmp.SnmpRecord(ip="192.168.0.1",
                          sys_descr="Cisco IOS Software, C2960",
                          sys_name="sw-idf-3")
    hosts = sweep({"192.168.0.1": rec}, snmp_flag=True)
    assert hosts[0].snmp_descr == "Cisco IOS Software, C2960"
    assert hosts[0].snmp_name == "sw-idf-3"


def test_sysdescr_becomes_the_model_hint(sweep):
    """The point of the tier: a device stating its own model outranks every
    inferred source, so it is what the operator sees under 'Model'."""
    rec = snmp.SnmpRecord(ip="192.168.0.1", sys_descr="HP LaserJet 400 M401")
    hosts = sweep({"192.168.0.1": rec}, snmp_flag=True)
    assert hosts[0].model_hint == "HP LaserJet 400 M401"


def test_sysname_becomes_the_device_name(sweep):
    """`sysName` is administrator-set, and on managed gear it is often the only
    name the device has — it must reach the label the map draws."""
    rec = snmp.SnmpRecord(ip="192.168.0.1", sys_name="sw-floor2-idf")
    hosts = sweep({"192.168.0.1": rec}, snmp_flag=True)
    assert hosts[0].custom_name == "sw-floor2-idf"
    assert hosts[0].device_name == "sw-floor2-idf"


# ---------------------------------------------------------------------------
# Classification — the yield the tier actually exists for
# ---------------------------------------------------------------------------

def _snmp_info(descr, name=""):
    from backend.core.fingerprint import ServiceInfo
    si = ServiceInfo()
    si.snmp_descr, si.snmp_name = descr, name
    si.add_token(descr)
    si.add_token(name)
    return si


@pytest.mark.parametrize("descr", [
    "HP LaserJet Pro M404dn, JETDIRECT, EEPROM V.36",
    "RICOH MP C3004ex printer",
])
def test_sysdescr_types_a_printer_that_was_otherwise_unknown(descr):
    from backend.core.fingerprint import classify
    assert classify([161])[0] == "unknown"
    assert classify([161], info=_snmp_info(descr))[0] == "printer"


@pytest.mark.parametrize("descr", [
    "Cisco IOS Software, Catalyst C2960, Version 15.0(2)SE11",
    "HP ProCurve J9085A Switch 2610-24",
    "ubnt UniFi AP-AC-Pro 4.3.28",
    "MikroTik RouterOS 6.49.7 (hEX S)",
    "Juniper Networks EX2300, JUNOS 21.4R3",
])
def test_managed_infrastructure_stops_being_unknown(descr):
    """The tier's highest-value case. A managed switch has no HTTP banner worth
    reading and announces nothing on mDNS — before SNMP it was a bare IP with
    one odd port. There is no `switch` type in the model, so `router` (network
    infrastructure) is the nearest honest answer."""
    from backend.core.fingerprint import classify
    assert classify([161])[0] == "unknown"
    assert classify([161], info=_snmp_info(descr))[0] == "router"


@pytest.mark.parametrize("descr", [
    "Nintendo Switch",              # the false positive a bare "switch" caused
    "KVM switch console server",
    "Linux mediabox 6.1 x86_64",
])
def test_the_word_switch_alone_does_not_make_infrastructure(descr):
    """Found while writing this phase: keying on the bare word "switch" typed a
    *games console* as network infrastructure. Every keyword in that list is now
    a product family that cannot plausibly mean anything else."""
    from backend.core.fingerprint import classify
    assert classify([161], info=_snmp_info(descr))[0] != "router"


def test_a_silent_host_is_unchanged_by_an_opted_in_scan(sweep):
    """Opting in must not alter a host that had no agent — the tier adds facts
    or it adds nothing, and never a placeholder."""
    on = sweep({}, snmp_flag=True)[0]
    off = sweep({}, snmp_flag=False)[0]
    assert on.snmp_descr == off.snmp_descr == ""
    assert on.device_name == off.device_name
    assert on.model_hint == off.model_hint


def test_only_the_alive_set_is_queried(monkeypatch, sweep):
    """A /30 has two hosts; only the one the sweep found alive may be asked.
    Querying the whole range would be a much noisier footprint for no gain."""
    asked = {}

    def _spy(ips, **kw):
        asked["ips"] = list(ips)
        return {}
    monkeypatch.setattr(snmp, "query_hosts", _spy)
    sweep(snmp_map=None, snmp_flag=True)
    assert asked["ips"] == ["192.168.0.1"]


def test_a_failing_snmp_tier_never_fails_the_scan(monkeypatch, sweep):
    """Same contract as every other enrichment tier: it costs the extra facts,
    never the map."""
    monkeypatch.setattr(snmp, "query_hosts",
                        lambda ips, **kw: (_ for _ in ()).throw(OSError("no udp")))
    hosts = sweep(snmp_map=None, snmp_flag=True)
    assert len(hosts) == 1
    assert hosts[0].snmp_descr == ""


# ---------------------------------------------------------------------------
# Recon export (S6 6.2) carries the facts
# ---------------------------------------------------------------------------

SNMP_DEVICE = {
    "ip": "10.0.0.7", "device_name": "sw-idf-3", "device_type": "router",
    "snmp_name": "sw-idf-3",
    "snmp_descr": "Cisco IOS Software, Catalyst C2960, Version 15.0(2)SE11",
}


def test_markdown_export_carries_both_snmp_facts():
    from backend.core.recon_export import build_export
    md, _mt, _fn = build_export([SNMP_DEVICE], {}, "md")
    assert "SNMP name" in md and "sw-idf-3" in md
    # The description is a row of its own, not paraphrased into Model — it
    # carries the firmware revision, which is often why it was asked for.
    assert "SNMP sysDescr" in md
    assert "Version 15.0(2)SE11" in md


def test_csv_columns_are_stable_whether_or_not_snmp_ran():
    """A spreadsheet whose columns shift depending on a scan option cannot be
    appended to or diffed, so the columns exist unconditionally."""
    from backend.core.recon_export import build_export
    with_snmp = build_export([SNMP_DEVICE], {}, "csv")[0].splitlines()[0]
    without = build_export([{"ip": "10.0.0.8"}], {}, "csv")[0].splitlines()[0]
    assert with_snmp == without
    assert "snmp_name" in with_snmp and "snmp_descr" in with_snmp


def test_csv_row_carries_the_values():
    from backend.core.recon_export import build_export
    rows = build_export([SNMP_DEVICE], {}, "csv")[0].splitlines()
    assert "sw-idf-3" in rows[1]
    assert "Catalyst C2960" in rows[1]


def test_json_export_projects_the_snmp_fields():
    import json as _json
    from backend.core.recon_export import build_export
    doc = _json.loads(build_export([SNMP_DEVICE], {}, "json")[0])
    dev = doc["devices"][0]
    assert dev["snmp_name"] == "sw-idf-3"
    assert dev["snmp_descr"].startswith("Cisco IOS Software")
    # A device that was never asked carries no SNMP keys at all. That is the
    # export's existing convention (absent keys are omitted, not emitted empty)
    # and it is the right one here: a null `snmp_name` would invite a consumer
    # to read "asked, no answer" where nothing was asked.
    doc2 = _json.loads(build_export([{"ip": "10.0.0.8"}], {}, "json")[0])
    assert "snmp_name" not in doc2["devices"][0]


# ---------------------------------------------------------------------------
# The API seam — consent must not be inferrable from a loose value
# ---------------------------------------------------------------------------

def test_progress_band_exists_so_the_bar_cannot_reset():
    """An unbanded phase falls through to the (0, 8) default and drags the bar
    back to the start mid-scan — the exact trap S6 6.5 documented for `ipv6`."""
    from backend.network_discovery_tasks import NetworkDiscoveryTask
    task = NetworkDiscoveryTask(task_id="t", subnet="10.0.0.0/24")
    task.phase, task.completed, task.total = "snmp", 10, 10
    assert task.pct == pytest.approx(58.0)
    task.phase, task.completed, task.total = "snmp", 0, 10
    assert task.pct == pytest.approx(55.0)


def test_bands_are_contiguous_with_their_neighbours():
    """`snmp` was carved out of `scan`, not appended. A gap or an overlap here
    means the bar jumps or stalls."""
    from backend.network_discovery_tasks import NetworkDiscoveryTask
    task = NetworkDiscoveryTask(task_id="t", subnet="10.0.0.0/24")

    def pct_at(phase, frac):
        task.phase, task.completed, task.total = phase, int(frac * 10), 10
        return task.pct

    assert pct_at("ipv6", 1.0) == pct_at("snmp", 0.0)
    assert pct_at("snmp", 1.0) == pct_at("scan", 0.0)


@pytest.mark.parametrize("body,expected", [
    ({"snmp": True}, True),
    ({"snmp": False}, False),
    ({}, False),
    ({"snmp": None}, False),
    ({"snmp": "true"}, False),      # a string is not consent
    ({"snmp": 1}, False),           # nor is a truthy number
    ({"snmp": "yes"}, False),
])
def test_only_a_literal_true_opts_in(monkeypatch, body, expected):
    """Consent to transmit takes an explicit `true` and nothing weaker. A
    truthy-coercion here would let a stray string arm active querying."""
    import backend.api.network_discovery as topo
    from fastapi.testclient import TestClient
    from backend.app import create_app

    seen = {}
    monkeypatch.setattr(topo, "is_local_target", lambda t: True)

    def _fake(subnet=None, on_progress=None, should_stop=None, snmp=False):
        seen["snmp"] = snmp
        return [], "ping", ("10.0.0.1", True)
    monkeypatch.setattr(topo, "discover_network", _fake)

    with TestClient(create_app()) as client:
        payload = {"target": "10.0.0.0/30", "listen": 0}
        payload.update(body)
        res = client.post("/api/network-discovery/discover", json=payload)
        task_id = res.json()["task_id"]
        from backend.network_discovery_tasks import get_network_discovery_task
        task = get_network_discovery_task(task_id)
        deadline = __import__("time").monotonic() + 5
        while not task.done and __import__("time").monotonic() < deadline:
            __import__("time").sleep(0.02)

    assert seen["snmp"] is expected


def test_monitor_mode_does_not_re_query_on_its_timer(monkeypatch):
    """Consent was given for *a scan*. The monitor loop re-runs on a timer for
    as long as the tab stays open — up to six hours — so passing the flag
    through would turn one authorised query into an unattended repeating one
    against the same managed gear.

    Asserted on behaviour, not on source text: the loop is driven until it has
    re-swept several times, and every one of those sweeps must arrive with the
    flag off. The *first* sweep, which the operator did authorise, happens
    before this loop and is not what is being checked here.
    """
    import backend.api.network_discovery as topo
    from backend.network_discovery_tasks import NetworkDiscoveryTask

    flags = []
    task = NetworkDiscoveryTask(task_id="t", subnet="10.0.0.0/30",
                                mode="monitor")

    def _fake(subnet=None, on_progress=None, should_stop=None, snmp=False):
        flags.append(snmp)
        if len(flags) >= 3:
            task.request_stop()
        return [], "ping", ("10.0.0.1", True)

    monkeypatch.setattr(topo, "discover_network", _fake)
    monkeypatch.setattr(topo, "MONITOR_INTERVAL", 0.01)
    monkeypatch.setattr(topo, "QUIET_SWEEP_INTERVAL", 0)
    monkeypatch.setattr(topo.passive, "changed_since", lambda _t: {})
    monkeypatch.setattr(topo, "_build_local_map",
                        lambda *a, **k: {"nodes": [], "stats": {"total": 0}})

    topo._run_monitor(task, "ping")

    assert flags, "the monitor never re-swept, so nothing was proven"
    assert not any(flags)
