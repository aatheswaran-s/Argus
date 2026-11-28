"""Service-banner parsing + device classification (Phase R2).

Two responsibilities, kept deliberately separate and side-effect-free so they
can be unit-tested offline without a network:

1. **Banner parsers** — turn a raw service banner (the bytes `scanner._grab_*`
   already read off the wire) into structured facts: HTTP `Server:` product,
   HTML `<title>`, SSH software string, FTP greeting product, TLS cert CN. These
   are pure `str -> ServiceInfo` functions.

2. **Classifier** — combine MAC-vendor + open ports + parsed banners + hostname
   into a device *type* plus an honest *confidence*. Thin or conflicting signals
   deliberately yield ``("unknown", "low"/"unknown")`` rather than a confident
   wrong guess (the R2 accuracy bar).

The one function that *does* touch the network — ``grab_tls_cn`` — is isolated
here so everything else stays pure; discovery calls it opt-in (one extra TLS
connect per HTTPS host, per the approved probe depth).
"""
from __future__ import annotations

import re
import socket
import ssl
from dataclasses import dataclass, field


# ---------------------------------------------------------------------------
# Structured banner facts
# ---------------------------------------------------------------------------

@dataclass
class ServiceInfo:
    """Parsed facts extracted from one or more service banners on a host."""
    http_server: str = ""    # HTTP `Server:` header value, e.g. "Apache/2.4.49"
    page_title: str = ""     # HTML <title> text, e.g. "webOS TV"
    ssh_software: str = ""   # SSH software string, e.g. "OpenSSH_9.6"
    ftp_product: str = ""    # FTP 220 greeting product, e.g. "vsFTPd 3.0.3"
    tls_cn: str = ""         # TLS certificate common name / subject
    # R5: deeper opt-in facts ------------------------------------------------
    http_powered_by: str = ""   # HTTP `X-Powered-By:` header, e.g. "PHP/8.1"
    http_tech: list = field(default_factory=list)   # detected web-tech, e.g. ["nginx", "php"]
    tls_issuer: str = ""     # TLS cert issuer org/CN, e.g. "Let's Encrypt"
    tls_sans: list = field(default_factory=list)    # subjectAltName DNS entries
    tls_self_signed: bool = False  # issuer == subject → self-signed (common on devices)
    mdns_name: str = ""      # Bonjour instance/host name, e.g. "Living Room"
    mdns_services: list = field(default_factory=list)  # mDNS service types, e.g. ["_airplay", "_ipp"]
    mdns_model: str = ""     # S6 6.4: model from a TXT record, e.g. "Chromecast Ultra"
    upnp_model: str = ""     # S6 6.4: manufacturer+modelName from description XML
    # S6 6.3: deeper HTTP + protocol-aware probe facts ------------------------
    http_realm: str = ""     # WWW-Authenticate realm, e.g. "TD-W8961N"
    http_location: str = ""  # Location: of a followed redirect, e.g. "/main.html"
    printer_model: str = ""  # IPP printer-make-and-model / PJL INFO ID
    printer_info: str = ""   # IPP printer-info (admin-set description)
    printer_name: str = ""   # IPP printer-name / dns-sd-name (queue name)
    printer_location: str = ""   # IPP printer-location, e.g. "2nd floor"
    telnet_banner: str = ""  # telnet login banner, IAC-stripped
    rtsp_server: str = ""    # RTSP Server header (cameras/NVRs)
    smb_os: str = ""         # OS + build from the NTLM challenge
    smb_computer: str = ""   # SMB/NTLM computer name — the host's own name
    smb_domain: str = ""     # SMB/NTLM domain or workgroup
    smb_dialect: str = ""    # negotiated SMB dialect, e.g. "SMB 3.0.2"
    rdp_hostname: str = ""   # CN of the RDP TLS certificate (machine hostname)
    # S6 6.6: what the device's own SNMP agent said about itself. Only ever
    # populated when the operator opted the SNMP tier in — every other field
    # here can appear on a default scan, these two cannot.
    snmp_descr: str = ""     # sysDescr.0, e.g. "HP ETHERNET MULTI-ENVIRONMENT,FW:2.4"
    snmp_name: str = ""      # sysName.0 — the name an administrator set
    product: str = ""        # signature-table match, e.g. "MikroTik RouterOS"
    tokens: list = field(default_factory=list)  # lowercased hint tokens for the classifier

    def add_token(self, text: str) -> None:
        text = (text or "").strip().lower()
        if text and text not in self.tokens:
            self.tokens.append(text)

    @property
    def model_hint(self) -> str:
        """A single human-readable model/product string, best available signal.

        Ordered by how *literal* the claim is, not by how it was obtained. A
        printer's ``printer-make-and-model`` is the device stating its model in
        a field defined to carry exactly that, so it outranks an HTTP title,
        which is a page heading that merely tends to contain one. The S6 6.3
        additions slot in around the existing order rather than replacing it —
        every pre-existing field keeps its former relative position, so a host
        that gains no new facts reports exactly the same hint it did before.

        S6 6.4 inserts ``mdns_model`` directly above ``mdns_name`` on the same
        principle: a TXT ``md=``/``usb_MDL=`` value is the device stating its
        model in a key defined to carry one, where the Bonjour instance name
        next to it is whatever the *owner* typed ("Living Room"). Placing it
        immediately above leaves every pre-existing pair in its former relative
        order, so no host that lacks a TXT model changes its hint. ``upnp_model``
        follows for the same reason — ``<modelName>`` is a field defined to hold
        a model — and both sit above ``http_server``, which is why the router
        that reported the generic header "Http Server" can now report the model
        it was stating in its description XML all along.

        ``smb_computer`` and ``rdp_hostname`` are deliberately **not** here.
        They are the machine's *name*, not its model, and this string is
        rendered under a "Model" label — a hostname there would be a wrong
        answer confidently displayed. They feed :attr:`name_hint` instead.

        S6 6.6 puts ``snmp_descr`` at the very top, above even the printer
        fields. `sysDescr` is the most literal claim in this whole list: an
        object every agent is required to implement, defined to hold "a textual
        description of the entity" including hardware and software version, and
        answered by the device's own management agent. Everything below it is
        either a narrower field (printers only) or a string that *tends* to
        contain a model. It also only ever has a value when the operator
        explicitly asked for it, so no default scan changes its hint by one
        character.
        """
        return (
            self.snmp_descr
            or self.printer_model
            or self.mdns_model
            or self.upnp_model
            or self.mdns_name
            or self.printer_name
            or self.page_title
            or self.http_realm
            or self.http_server
            or self.rtsp_server
            or self.telnet_banner
            or self.ssh_software
            or self.ftp_product
            or self.tls_cn
            or self.smb_os
        )

    @property
    def name_hint(self) -> str:
        """The machine's own name, when a probe got it to say one.

        Separate from :attr:`model_hint` because these answer different
        questions. Both are first-hand: the SMB/NTLM computer name is what a
        Windows host calls itself, and the RDP certificate CN is the same name
        signed into a cert. NetBIOS is preferred — it is the name the host
        answers to, where the RDP CN can be a stale FQDN from enrolment.

        S6 6.6: ``snmp_name`` leads. `sysName` is conventionally the device's
        FQDN, but in practice it is whatever an administrator typed into the
        management console — "sw-floor2-idf", "prn-accounts". On the managed
        gear where SNMP answers at all, that deliberate label beats a name
        derived from a certificate or a Windows domain join, and it is often
        the only name such a device has.
        """
        return self.snmp_name or self.smb_computer or self.rdp_hostname


# ---------------------------------------------------------------------------
# Banner parsers — pure str -> facts
# ---------------------------------------------------------------------------

_HTTP_SERVER_RE   = re.compile(r"^server:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE)
_TITLE_RE         = re.compile(r"<title[^>]*>\s*(.*?)\s*</title>", re.IGNORECASE | re.DOTALL)
_SSH_RE           = re.compile(r"^(SSH-\d+\.\d+-(.+?))\s*$", re.MULTILINE)
_FTP_RE           = re.compile(r"^220[- ]+(.+?)\s*$", re.MULTILINE)
_HTTP_POWERED_RE  = re.compile(r"^x-powered-by:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE)
# S6 6.3: the realm of a Basic/Digest challenge. On embedded gear this is very
# often the literal model — `WWW-Authenticate: Basic realm="TD-W8961N"` — which
# is a better identity than anything else that host will volunteer.
_WWW_AUTH_RE      = re.compile(
    r"^www-authenticate:\s*\w+\s+.*?realm\s*=\s*\"([^\"]{1,120})\"",
    re.IGNORECASE | re.MULTILINE,
)
# Fallback for firmware that omits the quotes (out of spec, but common).
_WWW_AUTH_BARE_RE = re.compile(
    r"^www-authenticate:\s*\w+\s+.*?realm\s*=\s*([^\s,\"]{1,120})",
    re.IGNORECASE | re.MULTILINE,
)
_LOCATION_RE      = re.compile(r"^location:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE)

# R5: web-tech fingerprints — substring in a header value → canonical tech tag.
# Deliberately conservative; a miss is fine (leaves http_tech empty), a false
# positive would poison the classifier, so only high-signal strings are listed.
_TECH_SIGNS = (
    ("nginx", "nginx"), ("apache", "apache"), ("lighttpd", "lighttpd"),
    ("microsoft-iis", "iis"), ("openresty", "nginx"), ("caddy", "caddy"),
    ("php", "php"), ("asp.net", "asp.net"), ("express", "express"),
    ("node.js", "node"), ("werkzeug", "flask"), ("gunicorn", "gunicorn"),
    ("tornado", "tornado"), ("jetty", "jetty"), ("tomcat", "tomcat"),
    ("boa", "embedded"), ("mini_httpd", "embedded"), ("goahead", "embedded"),
    ("lwip", "embedded"), ("routeros", "routeros"), ("mongoose", "embedded"),
)


def parse_http(raw: str, info: ServiceInfo | None = None) -> ServiceInfo:
    """Extract `Server:`/`X-Powered-By:` headers, `<title>`, and web-tech tags."""
    info = info or ServiceInfo()
    if not raw:
        return info
    # S6 6.3: fields are filled once and then left alone. One ServiceInfo now
    # collects several ports (80 *and* 7547 *and* 8080), merged in the prober's
    # rank order, so a plain assignment here would mean the *last* port parsed
    # wins — which quietly inverts that ranking. Measured on the user's router:
    # port 80 answers `Server: Http Server` and 7547 answers `Server: CWMP-Agent`,
    # and the TR-069 agent was overwriting the web UI purely by parsing later.
    # Tokens are still added for every value, so nothing observed is discarded.
    m = _HTTP_SERVER_RE.search(raw)
    server = m.group(1).strip() if m else ""
    if server:
        if not info.http_server:
            info.http_server = server
        info.add_token(server)
    p = _HTTP_POWERED_RE.search(raw)
    powered = p.group(1).strip() if p else ""
    if powered:
        if not info.http_powered_by:
            info.http_powered_by = powered
        info.add_token(powered)
    # R5: derive canonical web-tech tags from the Server + X-Powered-By values.
    # Built from both this response's values and any kept earlier, so a tech tag
    # is not lost just because an earlier port already claimed the field.
    header_blob = f"{server} {powered} {info.http_server} {info.http_powered_by}".lower()
    for needle, tag in _TECH_SIGNS:
        if needle in header_blob and tag not in info.http_tech:
            info.http_tech.append(tag)
            info.add_token(tag)
    t = _TITLE_RE.search(raw)
    if t:
        # collapse whitespace in the title
        title = re.sub(r"\s+", " ", t.group(1)).strip()
        # strip common HTML entities the crude way; titles are just hints
        title = title.replace("&amp;", "&").replace("&#39;", "'")
        if title:
            if not info.page_title:
                info.page_title = title[:120]
            info.add_token(title[:120])
    # S6 6.3: authentication realm. Only recorded when it says something — a
    # realm of "index" or "Restricted" is boilerplate that would push a real
    # `Server:` value out of `model_hint` while naming nothing.
    if not info.http_realm:
        a = _WWW_AUTH_RE.search(raw) or _WWW_AUTH_BARE_RE.search(raw)
        if a:
            realm = re.sub(r"\s+", " ", a.group(1)).strip()
            if realm and realm.lower() not in _GENERIC_REALMS:
                info.http_realm = realm[:120]
                info.add_token(info.http_realm)
    # S6 6.3: the redirect target itself. `Location: /cgi-bin/luci` names the
    # firmware even when the redirect is never followed.
    if not info.http_location:
        loc = _LOCATION_RE.search(raw)
        if loc:
            value = loc.group(1).strip()
            if value and len(value) <= 512:
                info.http_location = value[:120]
                info.add_token(info.http_location)
    return info


# Realms that identify nothing. Matched lowercased and exactly, so a realm that
# merely *contains* one of these words (e.g. "Tenda Router Login") is kept.
_GENERIC_REALMS = frozenset({
    "index", "restricted", "protected", "secure", "login", "admin",
    "authentication required", "please log in", "web server", "server",
    "default", "realm", "user", "users", "private", "password",
})


def parse_ssh(raw: str, info: ServiceInfo | None = None) -> ServiceInfo:
    """Extract the SSH software string, e.g. 'OpenSSH_9.6p1'."""
    info = info or ServiceInfo()
    if not raw:
        return info
    m = _SSH_RE.search(raw)
    if m:
        # group(2) is the software portion after the SSH-2.0- prefix
        software = m.group(2).strip()
        info.ssh_software = software
        info.add_token(software)
    return info


def parse_ftp(raw: str, info: ServiceInfo | None = None) -> ServiceInfo:
    """Extract the product from an FTP 220 greeting, e.g. '(vsFTPd 3.0.3)'."""
    info = info or ServiceInfo()
    if not raw:
        return info
    m = _FTP_RE.search(raw)
    if m:
        product = m.group(1).strip().strip("()")
        info.ftp_product = product
        info.add_token(product)
    return info


def parse_banner(raw: str, port: int, service: str = "",
                 info: ServiceInfo | None = None) -> ServiceInfo:
    """Dispatch a raw banner to the right parser based on port/service.

    Safe to call for any port — unrecognised banners are simply added as a
    generic token so the classifier can still see them.
    """
    info = info or ServiceInfo()
    if not raw:
        return info
    svc = (service or "").lower()
    if svc in ("http", "https") or port in HTTP_PORTS:
        parse_http(raw, info)
    elif svc == "ssh" or port == 22:
        parse_ssh(raw, info)
    elif svc == "ftp" or port == 21:
        parse_ftp(raw, info)
    elif port in (554, 8554) and raw.lower().startswith("rtsp/"):
        # S6 6.3: an RTSP greeting reaching the generic path (the CLI --recon
        # case, where the bytes were already grabbed by the scanner).
        from backend.core.probes import parse_rtsp_response
        facts = parse_rtsp_response(raw)
        if facts.get("rtsp_server"):
            info.rtsp_server = facts["rtsp_server"]
            info.add_token(info.rtsp_server)
    elif port == 23:
        from backend.core.probes import parse_telnet_banner
        facts = parse_telnet_banner(raw.encode("utf-8", "ignore"))
        if facts.get("telnet_banner"):
            info.telnet_banner = facts["telnet_banner"]
            info.add_token(info.telnet_banner)
    else:
        # Unknown service: keep the first line as a token, nothing more.
        first = raw.strip().splitlines()[0] if raw.strip() else ""
        info.add_token(first[:80])
    match_product(info)
    return info


# S6 6.3: ports treated as HTTP when dispatching a banner. Kept as a named set
# because the widened probe list and this dispatch have to agree — a port the
# prober speaks HTTP to but the parser treats as "unknown" would collect the
# whole response head as one opaque token.
HTTP_PORTS = frozenset({80, 443, 8080, 8443, 8008, 8888, 8000, 8081, 8181,
                        5000, 5500, 7547, 49152, 49000})


# ---------------------------------------------------------------------------
# Product signatures (S6 6.3) — banner text → a named product
#
# The point is to turn a string an operator has to recognise ("lighttpd/1.4.35"
# on 7547) into one they do not have to ("ISP CPE / TR-069"). Deliberately
# conservative, same bar as `_TECH_SIGNS`: a miss costs nothing, a false
# positive poisons both the displayed product and the classifier. Each entry is
# (needle, product label, device type or "" for no type opinion).
# ---------------------------------------------------------------------------

_PRODUCT_SIGNS: tuple[tuple[str, str, str], ...] = (
    # Network gear / firmware
    ("routeros",        "MikroTik RouterOS",        "router"),
    ("mikrotik",        "MikroTik",                 "router"),
    ("openwrt",         "OpenWrt",                  "router"),
    ("luci",            "OpenWrt (LuCI)",           "router"),
    ("dd-wrt",          "DD-WRT",                   "router"),
    ("pfsense",         "pfSense",                  "router"),
    ("edgeos",          "Ubiquiti EdgeOS",          "router"),
    ("unifi",           "Ubiquiti UniFi",           "router"),
    ("dnsmasq",         "dnsmasq",                  ""),
    ("miniupnpd",       "MiniUPnPd",                "router"),
    ("fritz!box",       "AVM FRITZ!Box",            "router"),
    ("mini_httpd",      "embedded web server",      ""),
    ("goahead-webs",    "GoAhead (embedded)",       ""),
    ("boa/",            "Boa (embedded)",           ""),
    # Cameras / NVR
    ("hikvision",       "Hikvision",                "iot"),
    ("dvrdvs",          "Hikvision DVR",            "iot"),
    ("dahua",           "Dahua",                    "iot"),
    ("axis communications", "Axis",                 "iot"),
    ("reolink",         "Reolink",                  "iot"),
    ("live555",         "Live555 media server",     "iot"),
    ("gstreamer",       "GStreamer RTSP",           "iot"),
    # Printers — specific models before the generic print-server strings, since
    # `match_product` takes the first hit.
    ("laserjet",        "HP LaserJet",              "printer"),
    ("officejet",       "HP OfficeJet",             "printer"),
    ("deskjet",         "HP DeskJet",               "printer"),
    ("jetdirect",       "HP JetDirect",             "printer"),
    ("cups/",           "CUPS print server",        "printer"),
    ("brother",         "Brother",                  "printer"),
    ("kyocera",         "Kyocera",                  "printer"),
    ("epson",           "Epson",                    "printer"),
    # NAS / servers / hypervisors
    ("synology",        "Synology DSM",             "server"),
    ("qnap",            "QNAP QTS",                 "server"),
    ("truenas",         "TrueNAS",                  "server"),
    ("proxmox",         "Proxmox VE",               "server"),
    ("esxi",            "VMware ESXi",              "server"),
    ("vmware",          "VMware",                   "server"),
    # Media / IoT platforms
    ("plex media server", "Plex Media Server",      "server"),
    ("home assistant",  "Home Assistant",           "iot"),
    ("homeassistant",   "Home Assistant",           "iot"),
    ("shelly",          "Shelly",                   "iot"),
    ("tasmota",         "Tasmota",                  "iot"),
    ("esp8266",         "ESP8266",                  "iot"),
    ("esp32",           "ESP32",                    "iot"),
    ("webos",           "LG webOS",                 "tv"),
    ("roku",            "Roku",                     "tv"),
)


def match_product(info: ServiceInfo | None) -> str:
    """Set and return ``info.product`` from a signature match, or ''.

    Reads only fields the host itself produced. The first match in
    ``_PRODUCT_SIGNS`` wins, so specific entries are listed above generic ones
    (``laserjet`` before ``jetdirect``, ``esxi`` before ``vmware``).
    """
    if info is None or info.product:
        return info.product if info else ""
    blob = " ".join(filter(None, (
        info.http_server, info.http_powered_by, info.page_title, info.http_realm,
        info.http_location, info.printer_model, info.printer_info,
        info.printer_name, info.telnet_banner, info.rtsp_server, info.ssh_software,
        info.ftp_product, info.tls_cn, info.tls_issuer, info.mdns_name,
    ))).lower()
    if not blob:
        return ""
    for needle, label, _dtype in _PRODUCT_SIGNS:
        if needle in blob:
            info.product = label
            info.add_token(label)
            return label
    return ""


def product_device_type(info: ServiceInfo | None) -> str:
    """Device type implied by the matched product signature, or ''."""
    if info is None or not info.product:
        return ""
    for _needle, label, dtype in _PRODUCT_SIGNS:
        if label == info.product:
            return dtype
    return ""


# ---------------------------------------------------------------------------
# Probe-fact merge (S6 6.3)
# ---------------------------------------------------------------------------

# Fact key → ServiceInfo attribute. The probes in `probes.py` return flat dicts
# of strings deliberately: they are wire-format readers and know nothing about
# this dataclass, which is what keeps them unit-testable against captured bytes.
_FACT_FIELDS = (
    ("printer_model",    "printer_model"),
    ("printer_info",     "printer_info"),
    ("printer_location", "printer_location"),
    ("printer_name",     "printer_name"),
    ("telnet_banner",    "telnet_banner"),
    ("rtsp_server",      "rtsp_server"),
    ("smb_os",           "smb_os"),
    ("smb_computer",     "smb_computer"),
    ("smb_domain",       "smb_domain"),
    ("smb_dialect",      "smb_dialect"),
    ("rdp_hostname",     "rdp_hostname"),
)


def merge_probe_facts(info: ServiceInfo, facts: dict | None) -> ServiceInfo:
    """Fold a probe's flat fact dict into *info*, first writer wins.

    First-writer-wins rather than last: the probe order in ``probes.PROBES`` is
    ranked by identity yield, so an earlier probe's answer is the better one and
    must not be overwritten by a later, vaguer one.
    """
    if not facts:
        return info
    for key, attr in _FACT_FIELDS:
        value = (facts.get(key) or "").strip()
        if not value:
            continue
        if not getattr(info, attr, ""):
            setattr(info, attr, value)
        info.add_token(value)
    match_product(info)
    return info


# ---------------------------------------------------------------------------
# TLS certificate CN — the one networked parser (opt-in, one connect)
# ---------------------------------------------------------------------------

@dataclass
class TlsInfo:
    """Structured facts read from a host's TLS certificate (R5)."""
    cn: str = ""              # subject commonName (or first SAN as fallback)
    issuer: str = ""          # issuer organizationName / commonName
    sans: list = field(default_factory=list)  # subjectAltName DNS entries
    self_signed: bool = False # subject == issuer (typical of device certs)


def _cert_field(rdn_seq, key: str) -> str:
    """Pull the first value for *key* out of a cert subject/issuer RDN sequence."""
    for rdn in rdn_seq or ():
        for k, value in rdn:
            if k == key and value:
                return str(value)
    return ""


def grab_tls_info(host: str, port: int = 443, timeout: float = 1.0) -> TlsInfo:
    """Open one TLS connection and return structured certificate facts (R5).

    Returns an empty ``TlsInfo`` on any failure. This is a network side-effect;
    discovery calls it opt-in for HTTPS hosts, reusing the single connect that
    R2 already spent — no extra connections versus the old CN-only probe.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
    except Exception:
        return TlsInfo()
    if not cert:
        return TlsInfo()

    subject = cert.get("subject", ())      # type: ignore[union-attr]
    issuer  = cert.get("issuer", ())       # type: ignore[union-attr]
    cn = _cert_field(subject, "commonName")
    sans = [str(v) for typ, v in cert.get("subjectAltName", ())  # type: ignore[union-attr]
            if typ == "DNS" and v]
    if not cn and sans:
        cn = sans[0]
    issuer_name = (_cert_field(issuer, "organizationName")
                   or _cert_field(issuer, "commonName"))
    subject_name = (_cert_field(subject, "organizationName")
                    or _cert_field(subject, "commonName"))
    # Self-signed heuristic: issuer matches subject. Common on routers, NAS,
    # cameras — itself a useful device signal.
    self_signed = bool(issuer_name) and issuer_name == subject_name
    return TlsInfo(cn=cn, issuer=issuer_name, sans=sans, self_signed=self_signed)


def grab_tls_cn(host: str, port: int = 443, timeout: float = 1.0) -> str:
    """Back-compat CN-only wrapper over :func:`grab_tls_info`.

    Kept so existing callers/tests that only want the common name are unchanged.
    Returns '' on any failure.
    """
    return grab_tls_info(host, port, timeout).cn


# ---------------------------------------------------------------------------
# Classifier
# ---------------------------------------------------------------------------

# Device types this classifier can emit (kept in sync with the R3 icon set).
DEVICE_TYPES = (
    "router", "printer", "tv", "mobile", "laptop", "desktop",
    "server", "iot", "unknown",
)

# Vendor substrings → strong device-type signal. Lowercased match against the
# MAC-vendor brand from the OUI database.
_ROUTER_VENDORS = (
    "cisco", "huawei", "tp-link", "tplink", "netgear", "d-link", "dlink",
    "asustek", "ubiquiti", "mikrotik", "zyxel", "arris", "technicolor",
    "aruba", "juniper", "fortinet", "ruckus",
)
_TV_VENDORS = ("lg electronics", "vizio", "roku", "amazon technologies",
               "sony interactive", "sony visual")
_PRINTER_VENDORS = ("hewlett packard", "hp inc", "canon", "epson", "brother",
                    "lexmark", "kyocera", "xerox", "ricoh")
_MOBILE_VENDORS = (
    "samsung", "xiaomi", "oneplus", "oppo", "vivo", "realme", "motorola",
    "nothing tech", "tecno", "infinix", "wiko", "guangdong oppo",
)
_IOT_VENDORS = ("espressif", "sonoff", "tuya", "shelly", "nest", "ring",
                "wyze", "tp-link technologies smart", "philips lighting",
                "signify", "raspberry pi", "particle", "wiz")
_PC_VENDORS = ("dell", "lenovo", "asustek", "gigabyte", "micro-star", "msi",
               "intel corporate", "hewlett packard enterprise", "framework")


def _hostname_tokens(hostname: str, custom_name: str) -> str:
    return f"{hostname or ''} {custom_name or ''}".lower()


def classify(
    ports: list,
    vendor: str = "",
    info: ServiceInfo | None = None,
    hostname: str = "",
    custom_name: str = "",
    is_gateway: bool = False,
    ttl: int = 0,
    mac_randomized: bool = False,
) -> tuple[str, str]:
    """Classify a device → (device_type, confidence).

    confidence ∈ {"high", "medium", "low", "unknown"}. High requires two or more
    agreeing strong signals; a lone weak signal is "low"; nothing usable is
    ("unknown", "unknown").

    *mac_randomized* (S2 C) is a genuine but weak signal: MAC randomization is
    a *personal-device* behaviour. Phones and laptops do it by default; routers,
    printers, cameras, NAS boxes and servers do not — infrastructure needs a
    stable address to be found at. It is weighted 1 and only reaches the ballot
    when nothing else has voted, so it can tip a total blank toward "mobile"
    but can never override a real signal.
    """
    p = set(ports or [])
    v = (vendor or "").lower()
    names = _hostname_tokens(hostname, custom_name)
    tokens = " ".join(info.tokens).lower() if info else ""
    blob = f"{names} {tokens}"

    # Each signal appends (device_type, weight):
    #   3 = purpose  — says what the box is *for*: a gateway, a hypervisor, a
    #                  database engine, an advertised print or media service, a
    #                  vendor who only makes one kind of device
    #   2 = strong   — a live OS stack, or a name the owner chose
    #   1 = weak     — a hint that must never beat a strong signal on its own
    #
    # S2 D: the 3-tier exists because purpose and OS are different questions and
    # were previously scored as the same one. A print server is a printer even
    # though it runs Windows; a router is a router even though it answers SMB.
    # Whenever both are known, purpose is the answer the user wants.
    votes: dict[str, int] = {}

    def vote(dtype: str, weight: int) -> None:
        votes[dtype] = votes.get(dtype, 0) + weight

    # ── Router ───────────────────────────────────────────────────────────
    # S2 D: routing the segment is a *purpose* (weight 3). It is observed, not
    # inferred — we reached the rest of the network through this host — so it
    # must not deadlock against the SMB stack a consumer router happens to run.
    if is_gateway:
        vote("router", 3)
    if any(k in v for k in _ROUTER_VENDORS):
        vote("router", 3)
    if 6633 in p or 6653 in p:            # OpenFlow — infra gear
        vote("router", 1)
    if any(k in blob for k in ("router", "gateway", "openwrt", "dd-wrt", "fritz")):
        vote("router", 2)
    # S6 6.6: managed switches and access points. These words essentially only
    # reach `blob` from an SNMP `sysDescr` — a switch has no HTTP banner worth
    # reading and announces nothing on mDNS, which is exactly why it sat as
    # "unknown" before this tier existed and why it is the tier's best yield.
    #
    # They vote `router` because that is the nearest type the model has: there is
    # no `switch` device type, and inventing one is a taxonomy change beyond this
    # phase. "Network infrastructure" is the honest reading of the icon either
    # way, and it is a far better answer than `unknown` for a box the device
    # itself just described. Weight 2 (a name-class signal), so an observed
    # gateway or a router vendor still outranks it.
    #
    # A bare "switch" is deliberately **not** in this list, though it was while
    # this was being written: it classified a *Nintendo Switch* as network
    # infrastructure. The word is far too generic to carry a device type on its
    # own ("KVM switch", "switch mode power supply"), so every entry here is a
    # product family or an OS string that cannot plausibly mean anything else.
    # `sysDescr` from real switch gear always contains one of them.
    if any(k in blob for k in ("catalyst", "procurve", "aruba", "junos",
                               "access point", "wireless ap", "airos",
                               "mikrotik", "routeros", "ubiquiti", "unifi",
                               "edgeswitch", "powerconnect", "netgear gs")):
        vote("router", 2)

    # ── Printer ──────────────────────────────────────────────────────────
    # S2 D: a listening print port is purpose (weight 3) — a print server is a
    # printer to the user even when it is a Windows box sharing a queue.
    if 9100 in p or 631 in p or 515 in p:
        vote("printer", 3)
    if any(k in v for k in _PRINTER_VENDORS) and (9100 in p or 631 in p or 80 in p):
        vote("printer", 3)
    if any(k in blob for k in ("printer", "officejet", "laserjet", "envy", "pixma")):
        vote("printer", 2)

    # ── TV / media ───────────────────────────────────────────────────────
    # S2 D: these vendors make one kind of device — purpose, not just brand.
    if any(k in v for k in _TV_VENDORS):
        vote("tv", 3)
    if any(k in blob for k in ("webos", "tizen", "roku", "chromecast",
                               "appletv", "apple tv", "bravia", "shield",
                               "firetv", "fire tv")):
        vote("tv", 2)

    # ── Mobile ───────────────────────────────────────────────────────────
    # S2 D: these two ports exist only on a phone/tablet — purpose, weight 3.
    if 62078 in p:                        # iPhone iTunes-sync
        vote("mobile", 3)
    if 5555 in p:                         # Android Debug Bridge
        vote("mobile", 3)
    if any(k in v for k in _MOBILE_VENDORS):
        vote("mobile", 1)
    if any(k in blob for k in ("iphone", "ipad", "android", "galaxy",
                               "pixel", "-phone", "redmi")):
        vote("mobile", 2)

    # ── IoT ──────────────────────────────────────────────────────────────
    if any(k in v for k in _IOT_VENDORS):
        vote("iot", 2)
    if any(k in blob for k in ("esp32", "esp8266", "sonoff", "shelly",
                               "smartthings", "hue", "nest", "camera", "cam-")):
        vote("iot", 1)

    # ── mDNS / Bonjour service types (R5) ────────────────────────────────
    # Advertised service types are high-signal about function: a host that
    # answers _ipp is a printer, _airplay/_googlecast is a media device, etc.
    #
    # S2 D: promoted to purpose (weight 3). This is the device *stating its own
    # function* unprompted, which is the best evidence in the whole classifier —
    # it outranks a guess made from which OS ports happen to be open.
    services = " ".join(info.mdns_services).lower() if info else ""
    if any(s in services for s in ("_ipp", "_printer", "_pdl-datastream", "_scanner")):
        vote("printer", 3)
    if any(s in services for s in ("_airplay", "_raop", "_googlecast", "_spotify-connect")):
        vote("tv", 3)
    if "_companion-link" in services and not any(
            s in services for s in ("_airplay", "_raop")):
        vote("mobile", 1)   # Apple continuity, absent media services → handheld
    if any(s in services for s in ("_homekit", "_hap", "_hue", "_axis-video", "_nvstream")):
        vote("iot", 2)
    # S2 D: file-sharing services are *not* a server signal on their own. Every
    # Windows desktop with a shared folder advertises `_smb`, and every Mac with
    # Time Machine advertises `_adisk` — the previous weight-1 "server" vote here
    # was the first half of the monitor→server misclassification. It only means
    # "server" when nothing says personal machine, so it is deferred to the
    # windows_sig block below, which suppresses it outright.
    file_sharing = any(
        s in services for s in ("_smb", "_afpovertcp", "_nfs", "_adisk", "_time-machine")
    )

    # ── Protocol-probe facts (S6 6.3) ────────────────────────────────────
    # These outrank everything else that guesses, because none of them are
    # guesses: the device answered in its own protocol, in a field defined to
    # carry exactly this. A host that returned `printer-make-and-model` over IPP
    # *is* a printer — there is no second reading of that fact.
    if info and info.printer_model:
        vote("printer", 3)
    # An RTSP server is a camera, NVR or streamer. "iot" is the honest bucket:
    # the classifier has no camera type, and inventing one here would be a
    # rendering change this phase does not own.
    if info and info.rtsp_server:
        vote("iot", 3)
    # A product signature that names a device class votes at purpose strength —
    # "MikroTik RouterOS" is not a hint about a router, it is a router saying so.
    if info:
        signed_type = product_device_type(info)
        if signed_type:
            vote(signed_type, 3)

    # ── Windows / personal-machine signals (S2 D) ────────────────────────
    # Computed before the server block so the weak server heuristics can stand
    # down in its presence. RDP, or the SMB/RPC pair, or NetBIOS session service
    # is Windows talking — and a Windows box is overwhelmingly a person's
    # machine, not a server. Servers exist, but they announce themselves with
    # signals the strong rules below already catch (ESXi, a database engine, a
    # `-srv` name), so requiring one of those before overriding is the honest
    # ordering.
    #
    # S6 6.3: a Windows version read out of an NTLM challenge counts too, and is
    # strictly better evidence than the port pattern — the host named its own
    # kernel version rather than being inferred from which ports it left open.
    # It matters for the host with 445 open and neither 135 nor 139, which the
    # port test alone reads as not-Windows.
    windows_sig = (
        3389 in p or (135 in p and 445 in p) or 139 in p
        or bool(info and info.smb_os)
    )

    # ── Server ───────────────────────────────────────────────────────────
    # S2 D: weight 3, not 2. These are *purpose* signals — a hypervisor or a
    # database engine says what the box is *for*, which outranks the OS stack it
    # happens to run. Windows Server with SQL Server on it is a server, and now
    # that windows_sig votes 2 (below), a weight-2 rule here would deadlock at
    # 2-vs-2 and return "unknown" — strictly worse than the bug being fixed.
    if 902 in p:                          # VMware ESXi
        vote("server", 3)
    if p & {1433, 3306, 5432}:            # database engines
        vote("server", 3)
    # S2 D: SSH + a web port is the second half of the monitor→server bug. It is
    # a real signal on a bare Linux host, but on Windows it describes a developer
    # laptop (OpenSSH is a Windows optional feature, and any local dev server
    # opens 80/8080) — so it must not vote against a Windows machine.
    if 22 in p and (80 in p or 443 in p or 8080 in p) and not windows_sig:
        vote("server", 1)
    # S2 D: likewise deferred from the mDNS block — a shared folder on a desktop
    # is not a NAS.
    if file_sharing and not windows_sig:
        vote("server", 1)
    if any(k in blob for k in ("ubuntu", "debian", "centos", "esxi",
                               "proxmox", "-srv", "server")):
        vote("server", 1)
    # R5: a self-signed cert + an admin HTTPS port, with no stronger identity,
    # weakly leans "infrastructure/appliance" (router/NAS web UI). Weight 1 so
    # it only tips genuinely ambiguous hosts, never overrides a real signal.
    if info and info.tls_self_signed and (443 in p or 8443 in p) and not votes:
        vote("iot", 1)

    # ── Desktop / laptop (Windows/macOS personal machine) ────────────────
    # (windows_sig computed above the server block — see S2 D note there.)
    if windows_sig:
        # Laptop vs desktop is genuinely hard remotely; lean on vendor/name.
        if any(k in blob for k in ("laptop", "macbook", "notebook", "thinkpad",
                                   "xps", "surface")):
            vote("laptop", 2)
        elif any(k in blob for k in ("desktop", "-pc", "workstation", "imac")):
            vote("desktop", 2)
        else:
            # S2 D: was weight 1, which lost to any two stacked weak votes. A
            # live Windows RPC/RDP stack is a *strong* statement about what the
            # host is — as strong as the vendor and mDNS rules above — so it is
            # weighted to match. It still loses to ESXi or a database engine,
            # which is correct: those describe a server that happens to be
            # Windows, and they are weight 2 alongside a real contest.
            vote("desktop", 2)
    if "apple" in v:
        # Apple + SSH/AFP → Mac; otherwise likely an iOS device
        if 22 in p or 548 in p or 5900 in p:
            vote("laptop", 1)
        else:
            vote("mobile", 1)
    if any(k in v for k in _PC_VENDORS) and windows_sig:
        vote("laptop", 1)

    # ── Randomized MAC (S2 C) ────────────────────────────────────────────
    # Only consulted when every other signal came up empty — which is exactly
    # the situation this phase exists for: the silent host that answers no
    # probe and resolves to no vendor. Randomization is a personal-device
    # default (Android 10+/iOS 14+), and infrastructure does not do it, so
    # "mobile" is the honest lean. Weight 1 → confidence "low", never "high":
    # the result reads as a hint, not a claim.
    if mac_randomized and not votes:
        vote("mobile", 1)

    if not votes:
        # No usable signal at all.
        return "unknown", "unknown"

    # Winner = highest total weight; ties broken by DEVICE_TYPES order (stable).
    best_type = max(
        votes,
        key=lambda d: (votes[d], -DEVICE_TYPES.index(d) if d in DEVICE_TYPES else 0),
    )
    best_weight = votes[best_type]

    # Confidence from the winning weight and whether anything contradicts it.
    #
    # S2 D: `contenders` used to require weight >= 2, so a weight-1 vote for a
    # different type was treated as no disagreement at all — a host that scored
    # server 2 / desktop 1 was reported "server, high" while the evidence was
    # actually split. Any losing vote is a disagreement, so all of them count.
    # `strong_contenders` is kept separately because the tie rule below is about
    # two *strong* signals deadlocking, which is a different question.
    contenders = [d for d, w in votes.items() if d != best_type]
    strong_contenders = [d for d, w in votes.items() if w >= 2 and d != best_type]
    if best_weight >= 4 or (best_weight >= 2 and not contenders):
        confidence = "high"
    elif best_weight >= 2:
        confidence = "medium"          # a strong signal, but something competes
    else:
        confidence = "low"             # only weak signals

    # If two different strong signals tie, we're not sure enough → unknown.
    if best_weight >= 2 and best_weight in [votes[d] for d in strong_contenders]:
        return "unknown", "low"

    return best_type, confidence
