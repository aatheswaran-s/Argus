"""Tests for the S6 6.3 protocol probes — pure wire-format builders/parsers.

Everything here runs offline. The networked ``probe_*`` functions are not
exercised against a real service; what is exercised is the part that would be
wrong in a way tests can catch — the bytes we put on the wire, and the decoding
of bytes an untrusted host puts back.

The hostile-input rule this module protects: **no parser may raise.** These
functions decode attacker-controlled bytes during a discovery sweep, and an
exception in one of them would take down the scan of every other host on the
segment, not just the host that sent the malformed response. ``TestNeverRaises``
at the bottom feeds every one of them truncations, random bytes and crafted
length fields.
"""
import random
import struct

import pytest

from backend.core import probes


# ---------------------------------------------------------------------------
# Captured / constructed wire samples
# ---------------------------------------------------------------------------

def _ipp_response(pairs, chunked=False, status=b"\x00\x00"):
    """Build an IPP Get-Printer-Attributes response carrying *pairs*."""
    body = b"\x01\x01" + status + b"\x00\x00\x00\x01"
    body += b"\x04"                                   # printer-attributes-tag
    for name, value in pairs:
        n = name.encode()
        v = value.encode()
        body += (b"\x41" + struct.pack(">H", len(n)) + n
                 + struct.pack(">H", len(v)) + v)
    body += b"\x03"                                   # end-of-attributes
    if chunked:
        head = (b"HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\n"
                b"Transfer-Encoding: chunked\r\n\r\n")
        return (head + f"{len(body):x}".encode() + b"\r\n" + body
                + b"\r\n0\r\n\r\n")
    head = (b"HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\n"
            + f"Content-Length: {len(body)}\r\n\r\n".encode())
    return head + body


def _ntlm_challenge(major=10, minor=0, build=19045, computer="WS-01",
                    domain="CORP", with_version=True, dns_computer=""):
    """Build an NTLMSSP CHALLENGE (type 2) token."""
    target_info = b""
    for av_id, value in ((1, computer), (2, domain), (3, dns_computer)):
        if not value:
            continue
        v = value.encode("utf-16-le")
        target_info += struct.pack("<HH", av_id, len(v)) + v
    target_info += struct.pack("<HH", 0, 0)           # MsvAvEOL

    fixed_len = 56
    flags = 0x00800000                                # TARGET_INFO
    if with_version:
        flags |= 0x02000000                           # NEGOTIATE_VERSION

    msg = b"NTLMSSP\x00" + struct.pack("<I", 2)
    msg += struct.pack("<HHI", 0, 0, fixed_len)       # TargetName fields
    msg += struct.pack("<I", flags)
    msg += b"\x11" * 8                                # ServerChallenge
    msg += b"\x00" * 8                                # Reserved
    msg += struct.pack("<HHI", len(target_info), len(target_info), fixed_len)
    msg += bytes([major, minor]) + struct.pack("<H", build) + b"\x00\x00\x00\x0f"
    msg += target_info
    return msg


def _smb2_negotiate_response(dialect=0x0302):
    # SMB2 header is exactly 64 bytes: magic(4) + StructureSize(2) + 58 more.
    header = (probes.SMB2_MAGIC + struct.pack("<H", 64) + b"\x00" * 58)
    assert len(header) == 64
    body = (struct.pack("<H", 65) + struct.pack("<H", 1)
            + struct.pack("<H", dialect) + b"\x00" * 100)
    return b"\x00\x00\x01\x00" + header + body


def _x224_response(selected=probes.PROTOCOL_TLS, neg_type=0x02):
    neg = struct.pack("<BBHI", neg_type, 0x00, 8, selected)
    x224 = struct.pack("!B", 6 + len(neg)) + b"\xd0" + b"\x00\x00" \
        + b"\x12\x34" + b"\x00" + neg
    return struct.pack("!BBH", 3, 0, 4 + len(x224)) + x224


# ---------------------------------------------------------------------------
# HTTP helpers — status + the redirect we follow
# ---------------------------------------------------------------------------

class TestHttpHelpers:
    def test_status_parsed(self):
        assert probes.http_status("HTTP/1.1 302 Found\r\n\r\n") == 302
        assert probes.http_status("HTTP/1.0 200 OK\r\n") == 200

    def test_status_of_non_http_is_zero(self):
        assert probes.http_status("SSH-2.0-OpenSSH_9.6") == 0
        assert probes.http_status("") == 0

    def test_relative_redirect_followed(self):
        raw = "HTTP/1.1 302 Found\r\nLocation: /main.html\r\n\r\n"
        assert probes.redirect_target(raw) == "/main.html"

    def test_absolute_redirect_keeps_path(self):
        """The measured case: the user's router sends an absolute Location."""
        raw = ("HTTP/1.1 302 Found\r\n"
               "Location: http://192.168.0.1/main.html\r\n\r\n")
        assert probes.redirect_target(raw) == "/main.html"

    def test_redirect_to_root_is_not_followed(self):
        raw = "HTTP/1.1 302 Found\r\nLocation: /\r\n\r\n"
        assert probes.redirect_target(raw) == ""

    def test_non_redirect_status_ignored(self):
        raw = "HTTP/1.1 200 OK\r\nLocation: /elsewhere\r\n\r\n"
        assert probes.redirect_target(raw) == ""

    def test_missing_location_ignored(self):
        assert probes.redirect_target("HTTP/1.1 302 Found\r\n\r\n") == ""

    def test_crlf_in_location_rejected(self):
        """A Location with embedded CRLF would let the target dictate our request."""
        raw = "HTTP/1.1 302 Found\r\nLocation: /a\tb\r\n\r\n"
        assert probes.redirect_target(raw) == ""

    def test_absurdly_long_location_rejected(self):
        raw = f"HTTP/1.1 302 Found\r\nLocation: /{'a' * 900}\r\n\r\n"
        assert probes.redirect_target(raw) == ""

    def test_path_is_always_absolute(self):
        raw = "HTTP/1.1 301 Moved\r\nLocation: login.asp\r\n\r\n"
        assert probes.redirect_target(raw) == "/login.asp"


# ---------------------------------------------------------------------------
# IPP (631)
# ---------------------------------------------------------------------------

class TestIpp:
    def test_request_is_get_printer_attributes(self):
        req = probes.build_ipp_request("10.0.0.5:631")
        body = req.split(b"\r\n\r\n", 1)[1]
        assert body[:2] == b"\x01\x01"          # IPP 1.1
        assert body[2:4] == b"\x00\x0b"         # Get-Printer-Attributes
        assert body.endswith(b"\x03")           # end-of-attributes

    def test_request_content_length_matches_body(self):
        """Printers reject a request whose declared length is wrong."""
        req = probes.build_ipp_request("10.0.0.5:631")
        head, body = req.split(b"\r\n\r\n", 1)
        declared = int([ln.split(b":")[1] for ln in head.split(b"\r\n")
                        if ln.lower().startswith(b"content-length")][0])
        assert declared == len(body)

    def test_mandatory_attribute_order(self):
        """RFC 8011 fixes charset then language then printer-uri; printers care."""
        body = probes.build_ipp_request("10.0.0.5:631").split(b"\r\n\r\n", 1)[1]
        assert body.index(b"attributes-charset") \
            < body.index(b"attributes-natural-language") \
            < body.index(b"printer-uri")

    def test_make_and_model_extracted(self):
        data = _ipp_response([("printer-make-and-model", "HP LaserJet M401dn"),
                              ("printer-location", "2nd floor")])
        facts = probes.parse_ipp_response(data)
        assert facts["printer_model"] == "HP LaserJet M401dn"
        assert facts["printer_location"] == "2nd floor"

    def test_chunked_response_dechunked(self):
        """Printers commonly answer chunked — the parser must see past it."""
        data = _ipp_response([("printer-make-and-model", "Brother HL-L2350DW")],
                             chunked=True)
        assert probes.parse_ipp_response(data)["printer_model"] == "Brother HL-L2350DW"

    def test_unwanted_attributes_ignored(self):
        data = _ipp_response([("printer-uri-supported", "ipp://x/"),
                              ("printer-make-and-model", "Epson WF-3720")])
        facts = probes.parse_ipp_response(data)
        assert facts == {"printer_model": "Epson WF-3720"}

    def test_truncated_response_yields_nothing(self):
        data = _ipp_response([("printer-make-and-model", "HP LaserJet")])[:30]
        assert probes.parse_ipp_response(data) == {}

    def test_empty_response(self):
        assert probes.parse_ipp_response(b"") == {}

    def test_value_longer_than_buffer_does_not_overrun(self):
        """A length field larger than the data left is the classic overrun."""
        body = (b"\x01\x01\x00\x00\x00\x00\x00\x01\x04"
                + b"\x41" + struct.pack(">H", 22) + b"printer-make-and-model"
                + struct.pack(">H", 9999) + b"short")
        assert probes.parse_ipp_response(body) == {}

    def test_fact_is_length_capped(self):
        data = _ipp_response([("printer-make-and-model", "X" * 5000)])
        assert len(probes.parse_ipp_response(data)["printer_model"]) <= 120


# ---------------------------------------------------------------------------
# JetDirect / PJL (9100)
# ---------------------------------------------------------------------------

class TestPjl:
    def test_echoed_command_form(self):
        raw = b'@PJL INFO ID\r\n"HP LaserJet M401dn"\r\n\x0c'
        assert probes.parse_pjl_id(raw) == {"printer_model": "HP LaserJet M401dn"}

    def test_bare_model_form(self):
        raw = b'"Brother HL-5450DN"\r\n'
        assert probes.parse_pjl_id(raw) == {"printer_model": "Brother HL-5450DN"}

    def test_unquoted_model(self):
        raw = b"@PJL INFO ID\r\nKONICA MINOLTA bizhub C258\r\n"
        assert probes.parse_pjl_id(raw)["printer_model"] == "KONICA MINOLTA bizhub C258"

    def test_pjl_error_reply_is_not_a_model(self):
        assert probes.parse_pjl_id(b"@PJL\r\n") == {}

    def test_empty(self):
        assert probes.parse_pjl_id(b"") == {}

    def test_probe_payload_brackets_the_query(self):
        """UEL before and after, or the printer waits for more of a 'job'."""
        assert probes.PJL_INFO_ID.startswith(b"\x1b%-12345X")
        assert probes.PJL_INFO_ID.endswith(b"\x1b%-12345X\r\n")
        assert b"@PJL INFO ID" in probes.PJL_INFO_ID


# ---------------------------------------------------------------------------
# Telnet (23)
# ---------------------------------------------------------------------------

class TestTelnet:
    def test_do_is_refused_with_wont(self):
        data = bytes([probes.IAC, probes.DO, 0x18])
        assert probes.telnet_refuse(data) == bytes([probes.IAC, probes.WONT, 0x18])

    def test_will_is_refused_with_dont(self):
        data = bytes([probes.IAC, probes.WILL, 0x03])
        assert probes.telnet_refuse(data) == bytes([probes.IAC, probes.DONT, 0x03])

    def test_multiple_options_all_refused(self):
        data = bytes([probes.IAC, probes.DO, 0x18, probes.IAC, probes.WILL, 0x03])
        assert probes.telnet_refuse(data) == bytes(
            [probes.IAC, probes.WONT, 0x18, probes.IAC, probes.DONT, 0x03])

    def test_subnegotiation_block_skipped(self):
        data = (bytes([probes.IAC, probes.SB, 0x18, 0x00])
                + b"junk" + bytes([probes.IAC, probes.SE,
                                   probes.IAC, probes.DO, 0x01]))
        assert probes.telnet_refuse(data) == bytes([probes.IAC, probes.WONT, 0x01])

    def test_truncated_negotiation_does_not_hang(self):
        assert probes.telnet_refuse(bytes([probes.IAC, probes.DO])) == b""
        assert probes.telnet_refuse(bytes([probes.IAC])) == b""

    def test_strip_leaves_banner_text(self):
        data = bytes([probes.IAC, probes.DO, 0x18]) + b"BusyBox v1.29 login: "
        assert "BusyBox v1.29" in probes.strip_telnet(data)
        assert "\xff" not in probes.strip_telnet(data)

    def test_escaped_iac_becomes_literal(self):
        data = bytes([probes.IAC, probes.IAC]) + b"ok"
        assert probes.strip_telnet(data).endswith("ok")

    def test_banner_prefers_product_line_over_prompt(self):
        data = b"\r\nDD-WRT v3.0 std\r\n\r\nlogin: "
        assert probes.parse_telnet_banner(data) == {"telnet_banner": "DD-WRT v3.0 std"}

    def test_bare_login_prompt_is_not_a_banner(self):
        assert probes.parse_telnet_banner(b"login: ") == {}

    def test_empty(self):
        assert probes.parse_telnet_banner(b"") == {}


# ---------------------------------------------------------------------------
# RTSP (554)
# ---------------------------------------------------------------------------

class TestRtsp:
    def test_options_request_shape(self):
        req = probes.build_rtsp_options("10.0.0.9", 554)
        assert req.startswith(b"OPTIONS rtsp://10.0.0.9:554/ RTSP/1.0\r\n")
        assert b"CSeq: 1\r\n" in req
        assert req.endswith(b"\r\n\r\n")

    def test_server_header_extracted(self):
        raw = (b"RTSP/1.0 200 OK\r\nCSeq: 1\r\n"
               b"Server: Hipcam RealServer/V1.0\r\n"
               b"Public: OPTIONS, DESCRIBE\r\n\r\n")
        assert probes.parse_rtsp_response(raw) == {
            "rtsp_server": "Hipcam RealServer/V1.0"}

    def test_non_rtsp_response_rejected(self):
        """An HTTP server on 554 must not be reported as an RTSP device."""
        raw = b"HTTP/1.1 400 Bad Request\r\nServer: nginx\r\n\r\n"
        assert probes.parse_rtsp_response(raw) == {}

    def test_rtsp_without_server_header(self):
        assert probes.parse_rtsp_response(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n") == {}


# ---------------------------------------------------------------------------
# SMB2 (445) + NTLM
# ---------------------------------------------------------------------------

class TestSmb2:
    def test_negotiate_netbios_length_matches_payload(self):
        req = probes.build_smb2_negotiate()
        declared = int.from_bytes(req[1:4], "big")
        assert declared == len(req) - 4

    def test_negotiate_header_shape(self):
        req = probes.build_smb2_negotiate()[4:]
        assert req[:4] == probes.SMB2_MAGIC
        assert struct.unpack_from("<H", req, 4)[0] == 64      # header size
        assert struct.unpack_from("<H", req, 12)[0] == 0      # NEGOTIATE

    def test_negotiate_offers_no_311(self):
        """3.1.1 needs negotiate contexts we deliberately do not build."""
        assert 0x0311 not in probes._OFFERED_DIALECTS
        body = probes.build_smb2_negotiate()[4 + 64:]
        assert struct.unpack_from("<H", body, 2)[0] == len(probes._OFFERED_DIALECTS)

    def test_dialect_parsed(self):
        assert probes.parse_smb2_negotiate_response(
            _smb2_negotiate_response(0x0302)) == {"smb_dialect": "SMB 3.0.2"}
        assert probes.parse_smb2_negotiate_response(
            _smb2_negotiate_response(0x0210)) == {"smb_dialect": "SMB 2.1"}

    def test_unknown_dialect_reported_as_nothing(self):
        assert probes.parse_smb2_negotiate_response(
            _smb2_negotiate_response(0xABCD)) == {}

    def test_non_smb_response(self):
        assert probes.parse_smb2_negotiate_response(b"HTTP/1.1 200 OK") == {}

    def test_session_setup_security_buffer_offset(self):
        """A wrong offset makes Windows reject the request outright."""
        token = probes.build_ntlm_negotiate()
        req = probes.build_smb2_session_setup(token)[4:]
        body = req[64:]
        offset = struct.unpack_from("<H", body, 12)[0]
        length = struct.unpack_from("<H", body, 14)[0]
        assert length == len(token)
        assert req[offset:offset + length] == token

    def test_ntlm_negotiate_is_anonymous(self):
        """No domain, no workstation, no credentials — only a request to be told."""
        tok = probes.build_ntlm_negotiate()
        assert tok.startswith(b"NTLMSSP\x00")
        assert struct.unpack_from("<I", tok, 8)[0] == 1
        assert struct.unpack_from("<HHI", tok, 16) == (0, 0, 32)   # DomainName
        assert struct.unpack_from("<HHI", tok, 24) == (0, 0, 32)   # Workstation

    def test_ntlm_negotiate_requests_target_info_and_version(self):
        """Without these flags the server omits the two facts worth having."""
        flags = struct.unpack_from("<I", probes.build_ntlm_negotiate(), 12)[0]
        assert flags & 0x00800000        # TARGET_INFO
        assert flags & 0x02000000        # VERSION
        assert flags & 0x00000004        # REQUEST_TARGET

    def test_challenge_yields_os_and_names(self):
        facts = probes.parse_ntlm_challenge(_ntlm_challenge())
        assert facts["smb_computer"] == "WS-01"
        assert facts["smb_domain"] == "CORP"
        assert facts["smb_os"] == "Windows 10/Server 2016-2019 (build 19045)"

    def test_challenge_found_inside_an_smb_frame(self):
        """Real captures wrap the token in SPNEGO inside a SESSION_SETUP reply."""
        wrapped = b"\x00\x00\x02\x00" + b"\xfeSMB" + b"\x00" * 80 \
            + b"\x60\x82\x01\x00\x06\x06\x2b" + _ntlm_challenge(computer="DC1")
        assert probes.parse_ntlm_challenge(wrapped)["smb_computer"] == "DC1"

    def test_dns_computer_name_used_when_netbios_absent(self):
        msg = _ntlm_challenge(computer="", domain="", dns_computer="host.corp.local")
        assert probes.parse_ntlm_challenge(msg)["smb_computer"] == "host.corp.local"

    def test_no_version_flag_means_no_os_claim(self):
        """Without NEGOTIATE_VERSION those 8 bytes are padding, not an OS."""
        facts = probes.parse_ntlm_challenge(_ntlm_challenge(with_version=False))
        assert "smb_os" not in facts
        assert facts["smb_computer"] == "WS-01"

    def test_truncated_challenge(self):
        assert probes.parse_ntlm_challenge(_ntlm_challenge()[:20]) == {}

    def test_target_info_offset_past_end_is_ignored(self):
        msg = bytearray(_ntlm_challenge())
        struct.pack_into("<I", msg, 44, 99999)
        assert "smb_computer" not in probes.parse_ntlm_challenge(bytes(msg))

    def test_no_challenge_in_data(self):
        assert probes.parse_ntlm_challenge(b"nothing to see here") == {}


class TestWindowsVersionLabel:
    @pytest.mark.parametrize("triple,expected", [
        ((10, 0, 19045), "Windows 10/Server 2016-2019 (build 19045)"),
        ((10, 0, 22631), "Windows 11/Server 2022+ (build 22631)"),
        ((6, 3, 9600),   "Windows 8.1/Server 2012 R2 (build 9600)"),
        ((6, 1, 7601),   "Windows 7/Server 2008 R2 (build 7601)"),
        ((5, 1, 2600),   "Windows XP (build 2600)"),
    ])
    def test_known_versions(self, triple, expected):
        assert probes.windows_version_label(*triple) == expected

    def test_build_22000_is_the_windows_11_boundary(self):
        assert "Windows 11" in probes.windows_version_label(10, 0, 22000)
        assert "Windows 10" in probes.windows_version_label(10, 0, 21999)

    def test_unknown_version_is_not_invented(self):
        assert probes.windows_version_label(99, 7, 0) == "Windows 99.7"

    def test_label_never_claims_a_sku(self):
        """NTLM reports the kernel; client vs server is not knowable here."""
        for build in (19045, 22631, 9600):
            assert "/" in probes.windows_version_label(10, 0, build) or \
                   "/" in probes.windows_version_label(6, 3, build)


# ---------------------------------------------------------------------------
# RDP (3389)
# ---------------------------------------------------------------------------

class TestRdp:
    def test_connection_request_tpkt_length(self):
        req = probes.build_x224_connection_request()
        assert req[0] == 3                                    # TPKT version
        assert struct.unpack_from("!H", req, 2)[0] == len(req)

    def test_connection_request_asks_for_tls(self):
        req = probes.build_x224_connection_request()
        assert req[5] == 0xE0                                 # CR TPDU
        neg = req[11:]
        assert neg[0] == 0x01                                 # RDP_NEG_REQ
        assert struct.unpack_from("<I", neg, 4)[0] & probes.PROTOCOL_TLS

    def test_tls_selection_parsed(self):
        assert probes.parse_x224_response(_x224_response()) == probes.PROTOCOL_TLS

    def test_negotiation_failure_rejected(self):
        assert probes.parse_x224_response(_x224_response(neg_type=0x03)) == -1

    def test_garbage_rejected(self):
        assert probes.parse_x224_response(b"\x00" * 20) == -1
        assert probes.parse_x224_response(b"") == -1

    def test_short_response_rejected(self):
        assert probes.parse_x224_response(b"\x03\x00\x00\x0b") == -1


# ---------------------------------------------------------------------------
# Dispatch table
# ---------------------------------------------------------------------------

class TestProbeTable:
    def test_ports_match_the_table(self):
        assert probes.PROBE_PORTS == {p for p, _, _ in probes.PROBES}

    def test_ranked_by_identity_yield(self):
        """The cap in grab_service_info spends this order — printers/SMB lead."""
        order = [p for p, _, _ in probes.PROBES]
        assert order.index(631) < order.index(23)
        assert order.index(445) < order.index(554)

    def test_every_entry_is_callable(self):
        for port, kind, fn in probes.PROBES:
            assert isinstance(port, int) and kind and callable(fn)


# ---------------------------------------------------------------------------
# Hostile input — the rule the whole module rests on
# ---------------------------------------------------------------------------

_PURE_PARSERS = (
    probes.parse_ipp_response,
    probes.parse_pjl_id,
    probes.parse_telnet_banner,
    probes.telnet_refuse,
    probes.strip_telnet,
    probes.parse_rtsp_response,
    probes.parse_smb2_negotiate_response,
    probes.parse_ntlm_challenge,
    probes.parse_x224_response,
)


class TestNeverRaises:
    @pytest.mark.parametrize("parser", _PURE_PARSERS,
                             ids=[p.__name__ for p in _PURE_PARSERS])
    def test_random_bytes(self, parser):
        rng = random.Random(6303)
        for _ in range(200):
            blob = bytes(rng.randrange(256)
                         for _ in range(rng.randrange(0, 300)))
            parser(blob)          # must not raise

    @pytest.mark.parametrize("parser", _PURE_PARSERS,
                             ids=[p.__name__ for p in _PURE_PARSERS])
    def test_empty_and_edge_inputs(self, parser):
        for blob in (b"", b"\x00", b"\xff" * 8, b"\xff\xfa" * 40,
                     b"A" * 10000, bytes(range(256))):
            parser(blob)

    @pytest.mark.parametrize("parser", _PURE_PARSERS,
                             ids=[p.__name__ for p in _PURE_PARSERS])
    def test_truncations_of_valid_samples(self, parser):
        samples = (
            _ipp_response([("printer-make-and-model", "HP LaserJet")]),
            _ntlm_challenge(),
            _smb2_negotiate_response(),
            _x224_response(),
            b'@PJL INFO ID\r\n"HP LaserJet"\r\n',
            b"RTSP/1.0 200 OK\r\nServer: cam/1.0\r\n\r\n",
        )
        for sample in samples:
            for cut in range(0, len(sample), 3):
                parser(sample[:cut])

    def test_pathological_length_fields(self):
        """Crafted lengths are the attack these parsers actually face."""
        for value in (0, 1, 0xFFFF):
            body = (b"\x01\x01\x00\x00\x00\x00\x00\x01\x04\x41"
                    + struct.pack(">H", value) + b"name"
                    + struct.pack(">H", value) + b"value")
            probes.parse_ipp_response(body)

        msg = bytearray(_ntlm_challenge())
        for offset, value in ((40, 0xFFFF), (44, 0xFFFFFFFF), (40, 0)):
            crafted = bytearray(msg)
            if offset == 44:
                struct.pack_into("<I", crafted, offset, value)
            else:
                struct.pack_into("<H", crafted, offset, value)
            probes.parse_ntlm_challenge(bytes(crafted))

    def test_av_pair_zero_length_does_not_spin(self):
        """A zero-length AV pair must terminate the walk, not loop forever."""
        target_info = struct.pack("<HH", 1, 0) * 50 + struct.pack("<HH", 0, 0)
        msg = (b"NTLMSSP\x00" + struct.pack("<I", 2)
               + struct.pack("<HHI", 0, 0, 56) + struct.pack("<I", 0x00800000)
               + b"\x11" * 8 + b"\x00" * 8
               + struct.pack("<HHI", len(target_info), len(target_info), 56)
               + b"\x00" * 8 + target_info)
        probes.parse_ntlm_challenge(msg)


class TestFactHygiene:
    def test_control_characters_stripped(self):
        raw = b'@PJL INFO ID\r\n"HP\x00\x07 Laser\x1bJet"\r\n'
        model = probes.parse_pjl_id(raw)["printer_model"]
        assert not any(ord(c) < 0x20 for c in model)

    def test_every_fact_is_capped(self):
        data = _ipp_response([("printer-make-and-model", "M" * 9000),
                              ("printer-info", "I" * 9000)])
        for value in probes.parse_ipp_response(data).values():
            assert len(value) <= 120

    def test_utf16_names_decoded(self):
        facts = probes.parse_ntlm_challenge(_ntlm_challenge(computer="SÉRVEUR"))
        assert facts["smb_computer"] == "SÉRVEUR"
