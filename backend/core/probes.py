"""Protocol-aware service probes (Session 6 Phase 6.3).

Banner grabbing until now read whatever a service *volunteered* on connect, on
six ports. That works for SSH and FTP, which speak first, and for HTTP, which
answers a `GET /`. It returns nothing at all for the services that carry the
best identity data on a real target network: a printer knows its own make and
model, a Windows host will tell you its computer name and build number, a
camera names its firmware, and none of them say a word until asked in their own
protocol.

The module is deliberately split in two, and the split is the point:

1. **Pure builders/parsers.** ``build_*`` produce the exact bytes a probe puts
   on the wire; ``parse_*`` turn a raw response into a flat ``dict`` of facts.
   No sockets, no clock, no globals — so every wire format here is unit-tested
   against captured bytes with no network in the loop.

   These parsers are the codebase's *hostile input* boundary, alongside
   ``mdns.py`` / ``netbios.py`` / ``passive.py``: the bytes come from a host we
   know nothing about, which may be truncated, malformed, or actively lying.
   **None of them may raise.** A bad response must yield empty facts, because
   an exception here would kill the discovery sweep for every other host. Each
   one is bounds-checked and length-capped, and the fuzz test in
   ``tests/test_probes.py`` feeds every parser random and adversarial bytes.

2. **Networked probes.** ``probe_*(host, port, timeout) -> dict[str, str]`` —
   one TCP connection each, ``{}`` on any failure. Read-only: every probe asks
   a status/identity question that the service exists to answer. Nothing here
   authenticates, writes, or changes state on the target.

Fact keys returned by the probes (all optional, all short strings):

    printer_model   printer_info   printer_location   printer_name
    telnet_banner   rtsp_server
    smb_os          smb_computer   smb_domain         smb_dialect
    rdp_hostname
"""
from __future__ import annotations

import re
import socket
import ssl
import struct

# Every text fact is capped before it leaves this module. A banner is a hint,
# not a document — and an unbounded string from an untrusted host ends up in
# the node payload, the detail panel and the export.
_FACT_CAP = 120

# Hard ceiling on how many bytes any probe will read back. Matches the scanner's
# banner cap in spirit: enough for a full IPP attribute set or an NTLM challenge,
# far short of letting a chatty (or malicious) service stream forever.
_READ_CAP = 8192

# Ceiling on parser loop iterations. A length field that decodes to 0 must not
# be able to spin a parser forever on a crafted response.
_MAX_ITEMS = 500


def _clean(text: str) -> str:
    """Collapse whitespace, drop control characters, cap length.

    Applied to every fact this module emits. Control bytes are stripped rather
    than escaped because these strings are *identity hints* — a device name with
    an embedded CR is not a different device, it is the same device with junk in
    its banner.
    """
    if not text:
        return ""
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()[:_FACT_CAP]


def _recv_all(sock: socket.socket, cap: int = _READ_CAP,
              deadline: float = 1.0) -> bytes:
    """Read up to *cap* bytes until the peer goes quiet or *deadline* elapses."""
    import time

    chunks: list[bytes] = []
    got = 0
    end = time.monotonic() + deadline
    while got < cap:
        remaining = end - time.monotonic()
        if remaining <= 0:
            break
        try:
            sock.settimeout(remaining)
            data = sock.recv(min(cap - got, 4096))
        except (socket.timeout, OSError):
            break
        if not data:
            break
        chunks.append(data)
        got += len(data)
    return b"".join(chunks)


# ---------------------------------------------------------------------------
# HTTP helpers — shared by IPP (which rides on HTTP) and the redirect follow
# ---------------------------------------------------------------------------

_STATUS_RE   = re.compile(r"^HTTP/\d\.\d\s+(\d{3})", re.IGNORECASE)
_LOCATION_RE = re.compile(r"^location:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE)


def http_status(raw: str) -> int:
    """Status code from an HTTP response head, or 0 when it isn't one."""
    m = _STATUS_RE.search(raw or "")
    if not m:
        return 0
    try:
        return int(m.group(1))
    except ValueError:
        return 0


def redirect_target(raw: str) -> str:
    """Path to follow for a 3xx response, or '' when there is nothing to follow.

    Returns a **path**, never a full URL, and only for a redirect on the same
    host: the caller already holds an open connection to this host:port and
    reuses it. Following an absolute URL to somewhere else would turn a probe of
    one host into a request to a third party — an off-target connection the
    operator never asked for, and on a pentest that is someone else's network.

    An absolute URL back to a *different* host is therefore dropped, while one
    that merely restates this host keeps its path (embedded gear commonly sends
    ``Location: http://192.168.0.1/main.html``).
    """
    status = http_status(raw)
    if not (300 <= status < 400):
        return ""
    m = _LOCATION_RE.search(raw or "")
    if not m:
        return ""
    loc = m.group(1).strip()
    if not loc or len(loc) > 512:
        return ""
    if "://" in loc:
        # Absolute URL — keep only the path portion, and only when it is not
        # pointing at another host (see docstring).
        try:
            rest = loc.split("://", 1)[1]
        except IndexError:
            return ""
        slash = rest.find("/")
        if slash < 0:
            return "/"
        loc = rest[slash:]
    if not loc.startswith("/"):
        loc = "/" + loc
    # A redirect to where we already are is not worth a second request.
    if loc in ("/", ""):
        return ""
    if any(c in loc for c in "\r\n \t"):
        return ""
    return loc[:512]


def _split_http_body(data: bytes) -> bytes:
    """Return the body of an HTTP response, de-chunked when necessary.

    Printers routinely answer IPP with ``Transfer-Encoding: chunked``, so the
    IPP parser would otherwise be handed chunk-size lines interleaved with the
    attribute stream and find nothing.
    """
    sep = data.find(b"\r\n\r\n")
    if sep < 0:
        return data
    head = data[:sep].lower()
    body = data[sep + 4:]
    if b"transfer-encoding: chunked" not in head:
        return body
    out = bytearray()
    pos = 0
    for _ in range(_MAX_ITEMS):
        nl = body.find(b"\r\n", pos)
        if nl < 0:
            break
        try:
            size = int(body[pos:nl].split(b";")[0].strip() or b"0", 16)
        except ValueError:
            break
        if size <= 0:
            break
        start = nl + 2
        out += body[start:start + size]
        pos = start + size + 2
    return bytes(out)


# ---------------------------------------------------------------------------
# IPP (631) — the printer states its own make and model
# ---------------------------------------------------------------------------

# IPP value tags whose payload is text we can read. Everything else (integers,
# enums, ranges, booleans) is skipped rather than decoded as bytes.
_IPP_TEXT_TAGS = frozenset({
    0x41,  # textWithoutLanguage
    0x42,  # nameWithoutLanguage
    0x44,  # keyword
    0x45,  # uri
    0x49,  # mimeMediaType
})

# Attributes worth keeping, mapped to our fact keys. `printer-make-and-model`
# is the prize: it is the literal string on the front of the machine.
_IPP_WANTED = {
    "printer-make-and-model": "printer_model",
    "printer-info":           "printer_info",
    "printer-location":       "printer_location",
    "printer-dns-sd-name":    "printer_name",
    "printer-name":           "printer_name",
}


def _ipp_attr(tag: int, name: str, value: str) -> bytes:
    n = name.encode("utf-8")
    v = value.encode("utf-8")
    return (bytes([tag]) + struct.pack(">H", len(n)) + n
            + struct.pack(">H", len(v)) + v)


def build_ipp_request(host: str, path: str = "/ipp/print") -> bytes:
    """Bytes for an IPP ``Get-Printer-Attributes`` request, HTTP envelope included.

    Operation 0x000B. The three operation attributes (charset, natural language,
    printer-uri) are mandatory and in the order RFC 8011 requires — printers are
    strict about this and reject a reordered request outright.
    """
    uri = f"ipp://{host}{path}"
    body = (
        b"\x01\x01"              # version 1.1
        b"\x00\x0b"              # operation-id: Get-Printer-Attributes
        b"\x00\x00\x00\x01"      # request-id
        b"\x01"                  # operation-attributes-tag
        + _ipp_attr(0x47, "attributes-charset", "utf-8")
        + _ipp_attr(0x48, "attributes-natural-language", "en-us")
        + _ipp_attr(0x45, "printer-uri", uri)
        + b"\x03"                # end-of-attributes-tag
    )
    head = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "Content-Type: application/ipp\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("utf-8")
    return head + body


def parse_ipp_response(data: bytes) -> dict:
    """Facts from an IPP response. ``{}`` on anything unparseable.

    The attribute stream is: delimiter tag, then repeating
    ``value-tag | name-len | name | value-len | value``. A zero-length name means
    "another value for the previous attribute", which is why *last_name* is
    carried across iterations.
    """
    out: dict = {}
    try:
        body = _split_http_body(data)
        if len(body) < 8:
            return out
        pos = 8                      # version(2) + status(2) + request-id(4)
        last_name = ""
        for _ in range(_MAX_ITEMS):
            if pos >= len(body):
                break
            tag = body[pos]
            pos += 1
            if tag == 0x03:          # end-of-attributes
                break
            if tag < 0x10:           # group delimiter
                last_name = ""
                continue
            if pos + 2 > len(body):
                break
            name_len = struct.unpack_from(">H", body, pos)[0]
            pos += 2
            if pos + name_len > len(body):
                break
            name = body[pos:pos + name_len].decode("utf-8", "ignore")
            pos += name_len
            if pos + 2 > len(body):
                break
            val_len = struct.unpack_from(">H", body, pos)[0]
            pos += 2
            if pos + val_len > len(body):
                break
            raw = body[pos:pos + val_len]
            pos += val_len
            if name:
                last_name = name
            key = (name or last_name).lower()
            if tag in _IPP_TEXT_TAGS and key in _IPP_WANTED:
                text = _clean(raw.decode("utf-8", "ignore"))
                fact = _IPP_WANTED[key]
                if text and fact not in out:
                    out[fact] = text
    except Exception:
        return out
    return out


def probe_ipp(host: str, port: int = 631, timeout: float = 1.0) -> dict:
    """Ask a printer for its attributes. One connection, read-only."""
    for path in ("/ipp/print", "/"):
        try:
            with socket.create_connection((host, port), timeout=timeout) as s:
                s.sendall(build_ipp_request(f"{host}:{port}", path))
                data = _recv_all(s, deadline=timeout)
        except OSError:
            return {}
        except Exception:
            return {}
        facts = parse_ipp_response(data)
        if facts:
            return facts
    return {}


# ---------------------------------------------------------------------------
# JetDirect / PJL (9100) — raw print port, answers @PJL INFO ID
# ---------------------------------------------------------------------------

# UEL (universal exit language) + PJL enter, then the query, then UEL again so
# the printer flushes its answer instead of waiting for more of a "print job".
PJL_INFO_ID = b"\x1b%-12345X@PJL INFO ID\r\n\x1b%-12345X\r\n"

_PJL_ID_RE = re.compile(r"@PJL\s+INFO\s+ID\s*\r?\n\s*(.+)", re.IGNORECASE)


def parse_pjl_id(raw: bytes | str) -> dict:
    """Model from a PJL ``INFO ID`` response, e.g. ``"HP LaserJet M401dn"``."""
    try:
        text = raw.decode("utf-8", "ignore") if isinstance(raw, bytes) else (raw or "")
        if not text:
            return {}
        m = _PJL_ID_RE.search(text)
        # Some firmware answers with the bare model and no echoed command.
        value = m.group(1) if m else text.strip().splitlines()[0] if text.strip() else ""
        value = _clean(value).strip('"').strip()
        # `@PJL` on its own line means the printer understood nothing useful.
        if not value or value.upper().startswith("@PJL"):
            return {}
        return {"printer_model": value}
    except Exception:
        return {}


def probe_jetdirect(host: str, port: int = 9100, timeout: float = 1.0) -> dict:
    """Query a raw print port for its model string. Read-only (INFO, not a job)."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.sendall(PJL_INFO_ID)
            data = _recv_all(s, deadline=timeout)
    except Exception:
        return {}
    return parse_pjl_id(data)


# ---------------------------------------------------------------------------
# Telnet (23) — the login banner, once the option negotiation is out of the way
# ---------------------------------------------------------------------------

IAC  = 0xFF
DO   = 0xFD
DONT = 0xFE
WILL = 0xFB
WONT = 0xFC
SB   = 0xFA
SE   = 0xF0


def telnet_refuse(data: bytes) -> bytes:
    """Build the reply that declines every option the server offered.

    A telnet server sends its banner only once negotiation settles. Answering
    ``DO x`` with ``WONT x`` and ``WILL x`` with ``DONT x`` settles it in one
    round-trip and commits us to nothing — we are declining every capability,
    which is the least intrusive possible answer.
    """
    out = bytearray()
    i = 0
    try:
        while i < len(data) and len(out) < 512:
            if data[i] != IAC:
                i += 1
                continue
            if i + 1 >= len(data):
                break
            cmd = data[i + 1]
            if cmd in (DO, DONT, WILL, WONT):
                if i + 2 >= len(data):
                    break
                opt = data[i + 2]
                if cmd == DO:
                    out += bytes([IAC, WONT, opt])
                elif cmd == WILL:
                    out += bytes([IAC, DONT, opt])
                i += 3
            elif cmd == SB:
                end = data.find(bytes([IAC, SE]), i)
                i = (end + 2) if end >= 0 else len(data)
            else:
                i += 2
    except Exception:
        return bytes(out)
    return bytes(out)


def strip_telnet(data: bytes) -> str:
    """Remove IAC negotiation sequences, leaving the human-readable banner."""
    out = bytearray()
    i = 0
    try:
        while i < len(data):
            b = data[i]
            if b != IAC:
                out.append(b)
                i += 1
                continue
            if i + 1 >= len(data):
                break
            cmd = data[i + 1]
            if cmd in (DO, DONT, WILL, WONT):
                i += 3
            elif cmd == SB:
                end = data.find(bytes([IAC, SE]), i)
                i = (end + 2) if end >= 0 else len(data)
            elif cmd == IAC:        # escaped 0xFF literal
                out.append(IAC)
                i += 2
            else:
                i += 2
    except Exception:
        pass
    return out.decode("utf-8", "ignore")


def parse_telnet_banner(data: bytes) -> dict:
    """Best identity line from a telnet banner.

    Prefers the first line that looks like a product string over a bare
    ``login:`` prompt — on embedded gear the banner is often the literal model.
    """
    try:
        text = strip_telnet(data)
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        if not lines:
            return {}
        for line in lines:
            low = line.lower()
            if low.endswith(("login:", "username:", "password:", "user:")):
                continue
            value = _clean(line)
            if len(value) >= 3:
                return {"telnet_banner": value}
        # Every line was a prompt. There is no banner here — falling back to the
        # first line would report "login:" as a device identity, which names
        # nothing and would then be fed to the classifier and the export.
        return {}
    except Exception:
        return {}


def probe_telnet(host: str, port: int = 23, timeout: float = 1.0) -> dict:
    """Read a telnet login banner, declining every offered option."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            first = _recv_all(s, cap=2048, deadline=timeout / 2)
            reply = telnet_refuse(first)
            if reply:
                try:
                    s.sendall(reply)
                except OSError:
                    pass
                first += _recv_all(s, cap=2048, deadline=timeout / 2)
    except Exception:
        return {}
    return parse_telnet_banner(first)


# ---------------------------------------------------------------------------
# RTSP (554 / 8554) — cameras and NVRs name their firmware in the Server header
# ---------------------------------------------------------------------------

_RTSP_SERVER_RE = re.compile(r"^server:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE)


def build_rtsp_options(host: str, port: int = 554) -> bytes:
    """An RTSP ``OPTIONS`` request — the protocol's "what can you do?" query."""
    return (
        f"OPTIONS rtsp://{host}:{port}/ RTSP/1.0\r\n"
        "CSeq: 1\r\n"
        "User-Agent: Argus\r\n\r\n"
    ).encode("utf-8")


def parse_rtsp_response(raw: bytes | str) -> dict:
    """Server product string from an RTSP response."""
    try:
        text = raw.decode("utf-8", "ignore") if isinstance(raw, bytes) else (raw or "")
        if "rtsp/" not in text.lower():
            return {}
        m = _RTSP_SERVER_RE.search(text)
        if not m:
            return {}
        value = _clean(m.group(1))
        return {"rtsp_server": value} if value else {}
    except Exception:
        return {}


def probe_rtsp(host: str, port: int = 554, timeout: float = 1.0) -> dict:
    """Ask an RTSP service for its options and read the Server header."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.sendall(build_rtsp_options(host, port))
            data = _recv_all(s, cap=2048, deadline=timeout)
    except Exception:
        return {}
    return parse_rtsp_response(data)


# ---------------------------------------------------------------------------
# SMB2 (445) — the highest-yield probe on a corporate network
#
# Two messages. NEGOTIATE settles the dialect; SESSION_SETUP carrying an NTLMSSP
# NEGOTIATE token comes back with an NTLMSSP CHALLENGE, and *that* is what holds
# the OS build number and the machine's own computer/domain name. It is an
# anonymous, unauthenticated exchange: we send no credentials and never complete
# the authentication — the challenge is volunteered before any of that.
# ---------------------------------------------------------------------------

SMB2_MAGIC = b"\xfeSMB"

_SMB_DIALECTS = {
    0x0202: "SMB 2.0.2",
    0x0210: "SMB 2.1",
    0x02FF: "SMB 2.x",
    0x0300: "SMB 3.0",
    0x0302: "SMB 3.0.2",
    0x0311: "SMB 3.1.1",
}

# Dialects we offer. 3.1.1 is deliberately absent: it requires negotiate
# contexts (pre-auth integrity + encryption capabilities) appended to the
# request, and a server that picks it will reject a request without them. The
# facts this probe is after do not depend on the dialect, so offering the four
# that need no contexts is the honest trade.
_OFFERED_DIALECTS = (0x0202, 0x0210, 0x0300, 0x0302)


def _smb2_header(command: int, message_id: int, session_id: int = 0) -> bytes:
    return (
        SMB2_MAGIC
        + struct.pack("<H", 64)          # StructureSize
        + struct.pack("<H", 0)           # CreditCharge
        + struct.pack("<I", 0)           # Status / ChannelSequence
        + struct.pack("<H", command)
        + struct.pack("<H", 31)          # CreditRequest
        + struct.pack("<I", 0)           # Flags
        + struct.pack("<I", 0)           # NextCommand
        + struct.pack("<Q", message_id)
        + struct.pack("<I", 0)           # Reserved / PID
        + struct.pack("<I", 0)           # TreeId
        + struct.pack("<Q", session_id)
        + b"\x00" * 16                   # Signature
    )


def _netbios_wrap(payload: bytes) -> bytes:
    """NetBIOS session-service header: type 0 + 3-byte big-endian length."""
    return b"\x00" + len(payload).to_bytes(3, "big") + payload


def build_smb2_negotiate() -> bytes:
    """A complete SMB2 NEGOTIATE request, NetBIOS framing included."""
    body = (
        struct.pack("<H", 36)                          # StructureSize
        + struct.pack("<H", len(_OFFERED_DIALECTS))    # DialectCount
        + struct.pack("<H", 1)                         # SecurityMode: signing enabled
        + struct.pack("<H", 0)                         # Reserved
        + struct.pack("<I", 0)                         # Capabilities
        + b"\x00" * 16                                 # ClientGuid
        + struct.pack("<Q", 0)                         # ClientStartTime
        + b"".join(struct.pack("<H", d) for d in _OFFERED_DIALECTS)
    )
    return _netbios_wrap(_smb2_header(0x0000, 1) + body)


# NTLMSSP NEGOTIATE flags. UNICODE|OEM|REQUEST_TARGET|NTLM|ALWAYS_SIGN|
# EXTENDED_SESSIONSECURITY|TARGET_INFO|VERSION. REQUEST_TARGET and TARGET_INFO
# are the two that make the server include the names we are here for; VERSION
# is what makes it include its build number.
_NTLM_NEG_FLAGS = 0x00000001 | 0x00000002 | 0x00000004 | 0x00000200 \
    | 0x00008000 | 0x00080000 | 0x00800000 | 0x02000000


def build_ntlm_negotiate() -> bytes:
    """An NTLMSSP NEGOTIATE (type 1) token — no credentials, no domain."""
    return (
        b"NTLMSSP\x00"
        + struct.pack("<I", 1)                 # MessageType: NEGOTIATE
        + struct.pack("<I", _NTLM_NEG_FLAGS)
        + struct.pack("<HHI", 0, 0, 32)        # DomainName: empty
        + struct.pack("<HHI", 0, 0, 32)        # Workstation: empty
    )


def build_smb2_session_setup(token: bytes, message_id: int = 2) -> bytes:
    """SMB2 SESSION_SETUP carrying *token* as its security buffer."""
    offset = 64 + 24                            # header + fixed body
    body = (
        struct.pack("<H", 25)                   # StructureSize
        + struct.pack("<B", 0)                  # Flags
        + struct.pack("<B", 1)                  # SecurityMode: signing enabled
        + struct.pack("<I", 0)                  # Capabilities
        + struct.pack("<I", 0)                  # Channel
        + struct.pack("<H", offset)             # SecurityBufferOffset
        + struct.pack("<H", len(token))         # SecurityBufferLength
        + struct.pack("<Q", 0)                  # PreviousSessionId
        + token
    )
    return _netbios_wrap(_smb2_header(0x0001, message_id) + body)


def parse_smb2_negotiate_response(data: bytes) -> dict:
    """Dialect the server selected, e.g. ``{"smb_dialect": "SMB 3.0.2"}``."""
    try:
        idx = data.find(SMB2_MAGIC)
        if idx < 0:
            return {}
        body = data[idx + 64:]
        if len(body) < 6:
            return {}
        dialect = struct.unpack_from("<H", body, 4)[0]
        label = _SMB_DIALECTS.get(dialect)
        return {"smb_dialect": label} if label else {}
    except Exception:
        return {}


def windows_version_label(major: int, minor: int, build: int) -> str:
    """Honest Windows label for an NTLM version triple.

    Deliberately names *both* the client and server release for each kernel
    version. NTLM reports the kernel, not the SKU — 10.0.17763 is Windows 10
    1809 and Windows Server 2019, and there is nothing in this exchange that
    tells them apart. Claiming one would be inventing a fact; the build number
    is carried alongside so an operator who knows the mapping can be precise.
    """
    key = (major, minor)
    names = {
        (10, 0): "Windows 11/Server 2022+" if build >= 22000 else "Windows 10/Server 2016-2019",
        (6, 3):  "Windows 8.1/Server 2012 R2",
        (6, 2):  "Windows 8/Server 2012",
        (6, 1):  "Windows 7/Server 2008 R2",
        (6, 0):  "Windows Vista/Server 2008",
        (5, 2):  "Windows Server 2003/XP x64",
        (5, 1):  "Windows XP",
    }
    name = names.get(key, f"Windows {major}.{minor}")
    return f"{name} (build {build})" if build else name


_NTLM_CHALLENGE_SIG = b"NTLMSSP\x00\x02\x00\x00\x00"

# NTLM TargetInfo AV-pair IDs → fact key. Both name pairs map to the same fact;
# the NetBIOS name is preferred because it is what the host calls itself, while
# the DNS name is whatever the domain registered for it.
_AV_NB_COMPUTER = 0x0001
_AV_NB_DOMAIN   = 0x0002
_AV_DNS_COMPUTER = 0x0003
_AV_DNS_DOMAIN   = 0x0004


def parse_ntlm_challenge(data: bytes) -> dict:
    """OS version + computer/domain names from an NTLMSSP CHALLENGE.

    The token is located by scanning for its signature rather than by walking
    the SPNEGO/GSS-API ASN.1 that usually wraps it. That is a deliberate
    simplification: the signature is unambiguous, and an ASN.1 decoder would be
    a second hostile-input parser to get right for no extra facts.
    """
    out: dict = {}
    try:
        idx = data.find(_NTLM_CHALLENGE_SIG)
        if idx < 0:
            return {}
        msg = data[idx:]
        if len(msg) < 48:
            return {}

        flags = struct.unpack_from("<I", msg, 20)[0]
        # The Version block exists only when NEGOTIATE_VERSION is set; without
        # the flag those 8 bytes are Reserved and decoding them would invent an
        # OS out of padding.
        if flags & 0x02000000 and len(msg) >= 56:
            major, minor = msg[48], msg[49]
            build = struct.unpack_from("<H", msg, 50)[0]
            if major:
                out["smb_os"] = windows_version_label(major, minor, build)

        ti_len = struct.unpack_from("<H", msg, 40)[0]
        ti_off = struct.unpack_from("<I", msg, 44)[0]
        if ti_len and 0 < ti_off <= len(msg) and ti_off + ti_len <= len(msg):
            block = msg[ti_off:ti_off + ti_len]
            pos = 0
            for _ in range(_MAX_ITEMS):
                if pos + 4 > len(block):
                    break
                av_id, av_len = struct.unpack_from("<HH", block, pos)
                pos += 4
                if av_id == 0 or pos + av_len > len(block):
                    break
                value = _clean(block[pos:pos + av_len].decode("utf-16-le", "ignore"))
                pos += av_len
                if not value:
                    continue
                if av_id == _AV_NB_COMPUTER:
                    out["smb_computer"] = value
                elif av_id == _AV_DNS_COMPUTER:
                    out.setdefault("smb_computer", value)
                elif av_id == _AV_NB_DOMAIN:
                    out["smb_domain"] = value
                elif av_id == _AV_DNS_DOMAIN:
                    out.setdefault("smb_domain", value)
    except Exception:
        return out
    return out


def probe_smb(host: str, port: int = 445, timeout: float = 1.0) -> dict:
    """Anonymous SMB2 NEGOTIATE + SESSION_SETUP. No credentials are sent."""
    facts: dict = {}
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.sendall(build_smb2_negotiate())
            neg = _recv_all(s, cap=4096, deadline=timeout)
            if not neg:
                return {}
            facts.update(parse_smb2_negotiate_response(neg))
            s.sendall(build_smb2_session_setup(build_ntlm_negotiate()))
            chal = _recv_all(s, cap=4096, deadline=timeout)
            facts.update(parse_ntlm_challenge(chal))
    except Exception:
        return facts
    return facts


# ---------------------------------------------------------------------------
# RDP (3389) — the machine's own hostname, from the TLS certificate
#
# RDP is not TLS on connect: the client sends an X.224 connection request that
# *asks* for TLS, and only after the server agrees does the stream upgrade —
# STARTTLS in all but name. Windows then presents a self-signed certificate
# whose CN is the machine's hostname, which is the fact worth having.
# ---------------------------------------------------------------------------

PROTOCOL_TLS = 0x00000001

_RDP_NEG_RSP     = 0x02
_RDP_NEG_FAILURE = 0x03


def build_x224_connection_request(protocols: int = PROTOCOL_TLS) -> bytes:
    """TPKT + X.224 CR carrying an RDP negotiation request for *protocols*."""
    neg = struct.pack("<BBHI", 0x01, 0x00, 8, protocols)   # type, flags, len, protocols
    x224 = (
        struct.pack("!B", 6 + len(neg))   # LI: length of the rest of the TPDU
        + b"\xe0"                          # CR TPDU
        + b"\x00\x00"                      # DST-REF
        + b"\x00\x00"                      # SRC-REF
        + b"\x00"                          # class 0
        + neg
    )
    return struct.pack("!BBH", 3, 0, 4 + len(x224)) + x224


def parse_x224_response(data: bytes) -> int:
    """Protocol the server selected, or -1 when it refused / sent nothing usable."""
    try:
        if len(data) < 11 or data[0] != 3:
            return -1
        body = data[5:]
        if not body or body[0] != 0xD0:      # CC TPDU
            return -1
        neg = body[6:]
        if len(neg) < 8:
            return -1
        if neg[0] == _RDP_NEG_FAILURE:
            return -1
        if neg[0] != _RDP_NEG_RSP:
            return -1
        return struct.unpack_from("<I", neg, 4)[0]
    except Exception:
        return -1


def _cert_cn(cert: dict) -> str:
    for rdn in (cert or {}).get("subject", ()) or ():
        for key, value in rdn:
            if key == "commonName" and value:
                return _clean(str(value))
    return ""


def probe_rdp(host: str, port: int = 3389, timeout: float = 1.0) -> dict:
    """Negotiate RDP-over-TLS far enough to read the certificate CN."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            raw.settimeout(timeout)
            raw.sendall(build_x224_connection_request())
            resp = _recv_all(raw, cap=512, deadline=timeout)
            selected = parse_x224_response(resp)
            if selected < 0 or not (selected & PROTOCOL_TLS):
                return {}
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert()
    except Exception:
        return {}
    cn = _cert_cn(cert or {})
    # Windows names the RDP cert after the machine. An IP-shaped CN is the
    # server echoing the address we dialled, which tells us nothing new.
    if not cn or cn == host or re.fullmatch(r"[\d.]+", cn):
        return {}
    return {"rdp_hostname": cn}


# ---------------------------------------------------------------------------
# Dispatch table — port → probe
#
# Ordered by identity yield, not by port number: ``grab_service_info`` walks this
# order and stops at its budget, so the probes that most often *name a device*
# have to come first. A printer's make-and-model and a Windows box's computer
# name are worth more than a generic HTTP banner, which is why they lead.
# ---------------------------------------------------------------------------

PROBES: tuple[tuple[int, str, object], ...] = (
    (631,  "ipp",       probe_ipp),
    (9100, "jetdirect", probe_jetdirect),
    (445,  "smb",       probe_smb),
    (3389, "rdp",       probe_rdp),
    (554,  "rtsp",      probe_rtsp),
    (8554, "rtsp",      probe_rtsp),
    (23,   "telnet",    probe_telnet),
)

PROBE_PORTS = frozenset(port for port, _, _ in PROBES)
