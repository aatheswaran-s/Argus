"""Tests for backend.core.mdns (Phase R5 Bonjour/DNS-SD parsing).

All tests are pure/offline — no multicast. They exercise the wire-format
decoder (parse_mdns_response) and the name/service helpers by hand-building DNS
response packets, plus verify discover_mdns fails soft when the network is
unavailable. The one networked function is never actually put on the wire here.
"""
import struct

from backend.core import mdns


# ---------------------------------------------------------------------------
# Wire-format helpers (build DNS packets to feed the pure parser)
# ---------------------------------------------------------------------------

def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.split("."):
        if not label:
            continue
        out += bytes([len(label)]) + label.encode("ascii")
    return out + b"\x00"


def _rr(name: str, rtype: int, rdata: bytes) -> bytes:
    return (
        _encode_name(name)
        + struct.pack(">HHIH", rtype, 0x0001, 120, len(rdata))
        + rdata
    )


def _packet(answers: bytes, ancount: int) -> bytes:
    # id=0, flags=0x8400 (response, AA), 0 questions, ancount answers.
    header = struct.pack(">HHHHHH", 0, 0x8400, 0, ancount, 0, 0)
    return header + answers


# ---------------------------------------------------------------------------
# _service_type / label helpers
# ---------------------------------------------------------------------------

class TestServiceType:
    def test_bare_service(self):
        assert mdns._service_type("_ipp._tcp.local") == "_ipp"

    def test_instance_prefixed(self):
        assert mdns._service_type("Office Printer._ipp._tcp.local") == "_ipp"

    def test_meta_query_skipped(self):
        assert mdns._service_type("_services._dns-sd._udp.local") == "_dns-sd"

    def test_plain_host_has_no_service(self):
        assert mdns._service_type("living-room.local") == ""


class TestLabels:
    def test_host_label_strips_local(self):
        assert mdns._host_label("living-room.local") == "living-room"

    def test_instance_label(self):
        assert mdns._instance_label("Office Printer._ipp._tcp.local") == "Office Printer"


# ---------------------------------------------------------------------------
# parse_mdns_response — pure decoder
# ---------------------------------------------------------------------------

class TestParseResponse:
    def test_empty_and_short(self):
        empty = {"names": [], "services": [], "models": []}
        assert mdns.parse_mdns_response(b"") == empty
        assert mdns.parse_mdns_response(b"\x00\x01") == empty

    def test_ptr_yields_service_and_instance(self):
        rdata = _encode_name("Office Printer._ipp._tcp.local")
        pkt = _packet(_rr("_ipp._tcp.local", mdns._TYPE_PTR, rdata), 1)
        out = mdns.parse_mdns_response(pkt)
        assert "_ipp" in out["services"]
        assert "Office Printer" in out["names"]

    def test_a_record_yields_hostname(self):
        rdata = bytes([192, 168, 0, 42])
        pkt = _packet(_rr("living-room.local", mdns._TYPE_A, rdata), 1)
        out = mdns.parse_mdns_response(pkt)
        assert "living-room" in out["names"]

    def test_airplay_service(self):
        rdata = _encode_name("Apple TV._airplay._tcp.local")
        pkt = _packet(_rr("_airplay._tcp.local", mdns._TYPE_PTR, rdata), 1)
        out = mdns.parse_mdns_response(pkt)
        assert "_airplay" in out["services"]

    def test_malformed_rr_does_not_raise(self):
        # Claim 3 answers but provide garbage — parser must return, not throw.
        pkt = struct.pack(">HHHHHH", 0, 0x8400, 0, 3, 0, 0) + b"\xff\xff\xff"
        out = mdns.parse_mdns_response(pkt)
        assert out == {"names": [], "services": [], "models": []}

    def test_compression_pointer(self):
        # Answer 1: A record for full name. Answer 2: PTR whose rdata points back
        # via a compression pointer to the name in answer 1's owner.
        name_at = 12  # first RR owner name starts right after the 12-byte header
        a1 = _rr("host.local", mdns._TYPE_A, bytes([10, 0, 0, 1]))
        # PTR rdata = pointer (0xC0 0x0C) to offset 12
        ptr_rdata = b"\xc0" + bytes([name_at])
        a2 = _rr("_workstation._tcp.local", mdns._TYPE_PTR, ptr_rdata)
        pkt = _packet(a1 + a2, 2)
        out = mdns.parse_mdns_response(pkt)
        assert "_workstation" in out["services"]
        assert "host" in out["names"]


# ---------------------------------------------------------------------------
# S6 6.4 — TXT rdata harvest (model strings already in the response)
# ---------------------------------------------------------------------------

def _txt_rdata(*strings: str) -> bytes:
    """Encode DNS-SD TXT rdata: a sequence of length-prefixed strings."""
    out = b""
    for s in strings:
        raw = s.encode("utf-8")
        out += bytes([len(raw)]) + raw
    return out


class TestParseTxtRdata:
    def test_key_value_pairs(self):
        txt = mdns.parse_txt_rdata(_txt_rdata("md=Chromecast Ultra", "id=abc123"))
        assert txt["md"] == "Chromecast Ultra"
        assert txt["id"] == "abc123"

    def test_keys_are_lowercased_values_are_not(self):
        # RFC 6763 makes keys case-insensitive; the value is what we display.
        txt = mdns.parse_txt_rdata(_txt_rdata("usb_MDL=OfficeJet Pro 8020"))
        assert txt["usb_mdl"] == "OfficeJet Pro 8020"

    def test_valueless_key(self):
        assert mdns.parse_txt_rdata(_txt_rdata("flag")) == {"flag": ""}

    def test_empty_value_is_kept(self):
        assert mdns.parse_txt_rdata(_txt_rdata("md=")) == {"md": ""}

    def test_first_occurrence_wins(self):
        txt = mdns.parse_txt_rdata(_txt_rdata("md=First", "md=Second"))
        assert txt["md"] == "First"

    def test_empty_and_zero_byte(self):
        assert mdns.parse_txt_rdata(b"") == {}
        assert mdns.parse_txt_rdata(b"\x00") == {}

    def test_truncated_length_does_not_raise(self):
        # Length byte claims 40 bytes, only 3 follow — must stop, not throw.
        assert mdns.parse_txt_rdata(b"\x28abc") == {}

    def test_hostile_bytes_do_not_raise(self):
        import random
        rng = random.Random(6040)
        for _ in range(200):
            blob = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 64)))
            assert isinstance(mdns.parse_txt_rdata(blob), dict)

    def test_non_utf8_does_not_raise(self):
        assert isinstance(mdns.parse_txt_rdata(b"\x04\xff\xfe\xfd\xfc"), dict)


class TestModelFromTxt:
    def test_prefers_printer_model_over_generic(self):
        # usb_MDL is the most specific key, so it wins over md=.
        assert mdns._model_from_txt({"md": "Generic", "usb_mdl": "LaserJet"}) == "LaserJet"

    def test_joins_make_and_model(self):
        got = mdns._model_from_txt({"usb_mfg": "HP", "usb_mdl": "OfficeJet Pro 8020"})
        assert got == "HP OfficeJet Pro 8020"

    def test_does_not_stutter_when_model_repeats_make(self):
        got = mdns._model_from_txt({"usb_mfg": "Brother", "usb_mdl": "Brother HL-L2350DW"})
        assert got == "Brother HL-L2350DW"

    def test_cast_model(self):
        assert mdns._model_from_txt({"md": "Chromecast Ultra"}) == "Chromecast Ultra"

    def test_apple_device_info_model(self):
        assert mdns._model_from_txt({"model": "MacBookPro18,3"}) == "MacBookPro18,3"

    def test_empty_when_no_model_key(self):
        assert mdns._model_from_txt({"id": "abc", "vers": "1"}) == ""

    def test_blank_value_is_not_a_model(self):
        assert mdns._model_from_txt({"md": "   "}) == ""


class TestParseResponseModels:
    def test_txt_record_yields_model(self):
        rdata = _txt_rdata("md=Chromecast Ultra", "id=xyz")
        pkt = _packet(_rr("Living Room._googlecast._tcp.local", mdns._TYPE_TXT, rdata), 1)
        out = mdns.parse_mdns_response(pkt)
        assert out["models"] == ["Chromecast Ultra"]
        # The service type still comes off the owner name as it always did.
        assert "_googlecast" in out["services"]

    def test_printer_txt_joins_make_and_model(self):
        rdata = _txt_rdata("usb_MFG=HP", "usb_MDL=OfficeJet Pro 8020", "ty=HP OfficeJet")
        pkt = _packet(_rr("HP._ipp._tcp.local", mdns._TYPE_TXT, rdata), 1)
        out = mdns.parse_mdns_response(pkt)
        assert out["models"] == ["HP OfficeJet Pro 8020"]

    def test_txt_without_model_key_adds_nothing(self):
        rdata = _txt_rdata("id=abc", "vers=1.1")
        pkt = _packet(_rr("thing._ipp._tcp.local", mdns._TYPE_TXT, rdata), 1)
        out = mdns.parse_mdns_response(pkt)
        assert out["models"] == []

    def test_txt_does_not_contribute_a_name(self):
        # The TXT owner is a service instance; its label is the PTR/SRV's job.
        # A model must never leak into the name list — it renders as a name.
        rdata = _txt_rdata("md=Chromecast Ultra")
        pkt = _packet(_rr("Living Room._googlecast._tcp.local", mdns._TYPE_TXT, rdata), 1)
        out = mdns.parse_mdns_response(pkt)
        assert out["names"] == []

    def test_model_deduplicated_across_records(self):
        rdata = _txt_rdata("md=Nest Hub")
        body = (
            _rr("a._googlecast._tcp.local", mdns._TYPE_TXT, rdata)
            + _rr("b._googlecast._tcp.local", mdns._TYPE_TXT, rdata)
        )
        out = mdns.parse_mdns_response(_packet(body, 2))
        assert out["models"] == ["Nest Hub"]

    def test_txt_in_additional_section_is_read(self):
        # Responders commonly answer a PTR query with the TXT in `additional`;
        # the walk counts an+ns+ar, so this must be picked up.
        ptr = _rr("_googlecast._tcp.local", mdns._TYPE_PTR,
                  _encode_name("Living Room._googlecast._tcp.local"))
        txt = _rr("Living Room._googlecast._tcp.local", mdns._TYPE_TXT,
                  _txt_rdata("md=Chromecast Ultra"))
        # ancount=1, nscount=0, arcount=1
        header = struct.pack(">HHHHHH", 0, 0x8400, 0, 1, 0, 1)
        out = mdns.parse_mdns_response(header + ptr + txt)
        assert out["models"] == ["Chromecast Ultra"]
        assert "Living Room" in out["names"]

    def test_malformed_txt_does_not_stop_later_records(self):
        # A lying length inside TXT rdata must not derail the record walk —
        # rdlength still bounds where the next RR starts.
        bad = _rr("x._ipp._tcp.local", mdns._TYPE_TXT, b"\x28abc")
        good = _rr("host.local", mdns._TYPE_A, bytes([10, 0, 0, 5]))
        out = mdns.parse_mdns_response(_packet(bad + good, 2))
        assert "host" in out["names"]


# ---------------------------------------------------------------------------
# discover_mdns — network side-effect, must fail soft
# ---------------------------------------------------------------------------

class TestDiscoverFailsSoft:
    def test_returns_list(self, monkeypatch):
        # Force socket creation to blow up → discover_mdns must return [] cleanly.
        import socket as _socket

        def _boom(*a, **k):
            raise OSError("no multicast in test env")

        monkeypatch.setattr(_socket, "socket", _boom)
        assert mdns.discover_mdns(timeout=0.1) == []
