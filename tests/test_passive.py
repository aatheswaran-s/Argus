"""Tests for the passive discovery sensor (Session 2 Phase A).

Every test here is offline. No multicast group is joined and no socket is put on
the wire: the wire-format decoders are fed hand-built packets, and the listener
loop is driven through a fake socket. Two properties get explicit tests because
the whole design rests on them:

* **The sensor never transmits.** Checked twice — statically (no send call
  exists in the module) and dynamically (a fake socket that fails the test if
  anything tries to send).
* **It degrades to empty.** A blocked or unavailable socket must leave discovery
  working exactly as before, with the reason reported rather than swallowed.
"""
import socket
import struct
import threading
import time

import pytest

from backend.core import netbios, passive


# ---------------------------------------------------------------------------
# Packet builders
# ---------------------------------------------------------------------------

def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.split("."):
        if not label:
            continue
        out += bytes([len(label)]) + label.encode("ascii")
    return out + b"\x00"


def _rr(name: str, rtype: int, rdata: bytes) -> bytes:
    return _encode_name(name) + struct.pack(">HHIH", rtype, 1, 120, len(rdata)) + rdata


def _dns_packet(flags: int, answers: bytes = b"", ancount: int = 0,
                question: bytes = b"", qdcount: int = 0) -> bytes:
    return struct.pack(">HHHHHH", 0, flags, qdcount, ancount, 0, 0) + question + answers


def _mdns_a_response(hostname: str, ip: str) -> bytes:
    return _dns_packet(0x8400, _rr(hostname, 1, socket.inet_aton(ip)), 1)


def _encode_nbns_name(name: str, suffix: int) -> bytes:
    """RFC 1001 first-level encoding: 15 space-padded chars + a suffix byte."""
    raw = name.ljust(15)[:15].encode("ascii") + bytes([suffix])
    out = bytearray()
    for byte in raw:
        out.append(ord("A") + (byte >> 4))
        out.append(ord("A") + (byte & 0x0F))
    return bytes([32]) + bytes(out) + b"\x00"


def _nbns_packet(name: str, opcode: int, is_response: bool,
                 suffix: int = 0x00, ancount: int = 0) -> bytes:
    flags = (opcode & 0x0F) << 11
    if is_response:
        flags |= 0x8000
    question = _encode_nbns_name(name, suffix) + struct.pack(">HH", 0x0020, 0x0001)
    return struct.pack(">HHHHHH", 0x1234, flags, 1, ancount, 0, 0) + question


# ---------------------------------------------------------------------------
# SSDP parsing
# ---------------------------------------------------------------------------

def test_ssdp_notify_yields_category_and_product():
    pkt = (
        b"NOTIFY * HTTP/1.1\r\n"
        b"HOST: 239.255.255.250:1900\r\n"
        b"NT: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
        b"NTS: ssdp:alive\r\n"
        b"USN: uuid:abcd::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
        b"SERVER: Linux/2.6 UPnP/1.0 Tenda/1.0\r\n"
        b"LOCATION: http://192.168.0.1:1900/rootDesc.xml\r\n\r\n"
    )
    out = passive.parse_ssdp(pkt)
    assert out["kind"] == "notify"
    assert out["services"] == ["upnp:InternetGatewayDevice"]
    assert out["model_hint"] == "Linux/2.6 UPnP/1.0 Tenda/1.0"
    assert out["location"] == "http://192.168.0.1:1900/rootDesc.xml"


def test_ssdp_msearch_records_no_service():
    """A search says what the sender WANTS, never what it is."""
    pkt = (
        b"M-SEARCH * HTTP/1.1\r\n"
        b"HOST: 239.255.255.250:1900\r\n"
        b'MAN: "ssdp:discover"\r\n'
        b"ST: urn:schemas-upnp-org:device:MediaRenderer:1\r\n\r\n"
    )
    out = passive.parse_ssdp(pkt)
    assert out["kind"] == "msearch"
    assert out["services"] == []


def test_ssdp_rootdevice_and_byebye():
    alive = passive.parse_ssdp(
        b"NOTIFY * HTTP/1.1\r\nNT: upnp:rootdevice\r\nNTS: ssdp:alive\r\n\r\n"
    )
    assert alive["services"] == ["upnp:rootdevice"]

    bye = passive.parse_ssdp(
        b"NOTIFY * HTTP/1.1\r\nNT: upnp:rootdevice\r\nNTS: ssdp:byebye\r\n\r\n"
    )
    assert bye["kind"] == "byebye"
    assert bye["services"] == ["upnp:rootdevice"]


def test_ssdp_http_response_is_informative():
    out = passive.parse_ssdp(
        b"HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nSERVER: webOS/4.0\r\n\r\n"
    )
    assert out["kind"] == "response"
    assert out["services"] == ["upnp:rootdevice"]
    assert out["model_hint"] == "webOS/4.0"


@pytest.mark.parametrize("junk", [b"", b"\x00\x01\x02", b"GARBAGE\r\n\r\n", b"\xff" * 40])
def test_ssdp_never_raises_on_junk(junk):
    out = passive.parse_ssdp(junk)
    assert out["kind"] == ""
    assert out["services"] == []


def test_ssdp_uuid_is_not_a_category():
    assert passive._ssdp_service("uuid:1234-5678") == ""


def test_ssdp_blank_server_header_is_not_a_model_hint():
    """Observed on the real test network: the Tenda router sends 'Server:  1.0 '."""
    pkt = (
        b"NOTIFY * HTTP/1.1\r\n"
        b"Location:http://192.168.0.1:5500/rootDesc.xml\r\n"
        b"Server:  1.0 \r\n"
        b"NT:upnp:rootdevice\r\n"
        b"NTS:ssdp:alive\r\n\r\n"
    )
    out = passive.parse_ssdp(pkt)
    assert out["services"] == ["upnp:rootdevice"]   # the useful part survives
    assert out["model_hint"] == ""                  # "1.0" is not a product


def test_starting_state_is_not_reported_as_stopped():
    """A status read in the moment between start() and bind must not mislead."""
    sensor = passive.PassiveSensor()
    # Stub the thread launch so start() marks state without opening sockets.
    import threading as _t
    real_thread = _t.Thread

    class _NoopThread(real_thread):
        def start(self):        # never actually run the listen loop
            pass

    original = passive.threading.Thread
    passive.threading.Thread = _NoopThread
    try:
        sensor.start()
    finally:
        passive.threading.Thread = original

    states = {p: i["state"] for p, i in sensor.status()["protocols"].items()}
    assert set(states.values()) == {"starting"}


# ---------------------------------------------------------------------------
# LLMNR parsing — the query/response distinction
# ---------------------------------------------------------------------------

def test_llmnr_response_names_the_sender():
    pkt = _dns_packet(0x8000, _rr("LAPTOP-01", 1, socket.inet_aton("192.168.0.9")), 1)
    assert passive.is_dns_response(pkt) is True
    assert passive.parse_llmnr(pkt)["names"] == ["LAPTOP-01"]


def test_llmnr_query_names_nobody():
    """A host asking for a name must never be labelled with it."""
    pkt = _dns_packet(0x0000, question=_encode_name("PRINTER") + struct.pack(">HH", 1, 1),
                      qdcount=1)
    assert passive.is_dns_response(pkt) is False
    assert passive.parse_llmnr(pkt)["names"] == []


def test_llmnr_carries_no_service_types():
    pkt = _dns_packet(0x8000, _rr("_ipp._tcp.local", 12, _encode_name("x._ipp._tcp.local")), 1)
    assert passive.parse_llmnr(pkt)["services"] == []


@pytest.mark.parametrize("junk", [b"", b"\x00", b"\xff\xff\xff"])
def test_is_dns_response_never_raises(junk):
    assert passive.is_dns_response(junk) is False


# ---------------------------------------------------------------------------
# NBNS passive decoding
# ---------------------------------------------------------------------------

def test_decode_netbios_name_roundtrip():
    encoded = _encode_nbns_name("WORKSTATION", 0x20)[1:33]
    name, suffix = netbios.decode_netbios_name(encoded)
    assert name == "WORKSTATION"
    assert suffix == 0x20


@pytest.mark.parametrize("bad", [b"", b"AB", b"Z" * 32, b"\x00" * 32])
def test_decode_netbios_name_rejects_garbage(bad):
    name, _suffix = netbios.decode_netbios_name(bad)
    assert name == ""


def test_nbns_registration_claims_the_name():
    info = netbios.parse_nbns_broadcast(_nbns_packet("DESKTOP-7F", opcode=5, is_response=False))
    assert info.name == "DESKTOP-7F"
    assert info.claims_own_name is True
    assert info.opcode == 5


def test_nbns_refresh_claims_the_name():
    info = netbios.parse_nbns_broadcast(_nbns_packet("NAS-BOX", opcode=8, is_response=False))
    assert info.claims_own_name is True


def test_nbns_query_does_not_claim():
    """Windows queries for WPAD/ISATAP constantly — those are not device names."""
    info = netbios.parse_nbns_broadcast(_nbns_packet("WPAD", opcode=0, is_response=False))
    assert info.name == "WPAD"
    assert info.claims_own_name is False


def test_nbns_positive_query_response_claims():
    info = netbios.parse_nbns_broadcast(
        _nbns_packet("FILESERVER", opcode=0, is_response=True, ancount=1)
    )
    assert info.claims_own_name is True


def test_nbns_registration_response_does_not_claim():
    """That reply is a WINS server answering for someone else."""
    info = netbios.parse_nbns_broadcast(_nbns_packet("DESKTOP-7F", opcode=5, is_response=True))
    assert info.claims_own_name is False


@pytest.mark.parametrize("junk", [b"", b"\x00" * 8, b"\xff" * 60])
def test_nbns_broadcast_never_raises(junk):
    info = netbios.parse_nbns_broadcast(junk)
    assert info.name == ""
    assert info.claims_own_name is False


# ---------------------------------------------------------------------------
# Folding behaviour
# ---------------------------------------------------------------------------

def test_record_folds_and_deduplicates():
    sensor = passive.PassiveSensor()
    sensor._record("10.0.0.5", "mdns", names=["tv"], services=["_airplay"])
    sensor._record("10.0.0.5", "ssdp", names=["tv"], services=["upnp:MediaRenderer"],
                   model_hint="webOS/4.0")

    obs = sensor.observations()["10.0.0.5"]
    assert obs.names == ["tv"]                       # deduplicated
    assert obs.services == ["_airplay", "upnp:MediaRenderer"]
    assert obs.protocols == ["mdns", "ssdp"]
    assert obs.model_hints == ["webOS/4.0"]
    assert obs.sightings == 2
    assert obs.first_seen > 0 and obs.last_seen >= obs.first_seen
    assert obs.name == "tv"


def test_observations_returns_copies():
    """Callers mutate freely while listener threads keep writing."""
    sensor = passive.PassiveSensor()
    sensor._record("10.0.0.5", "mdns", names=["tv"])
    snapshot = sensor.observations()
    snapshot["10.0.0.5"].names.append("injected")
    assert sensor.observations()["10.0.0.5"].names == ["tv"]


def test_accumulators_are_capped():
    sensor = passive.PassiveSensor()
    for i in range(passive._MAX_NAMES + 20):
        sensor._record("10.0.0.5", "mdns", names=[f"name-{i}"], services=[f"_svc{i}"])
    obs = sensor.observations()["10.0.0.5"]
    assert len(obs.names) == passive._MAX_NAMES
    assert len(obs.services) == passive._MAX_SERVICES
    assert obs.sightings == passive._MAX_NAMES + 20   # counting is never capped


def test_host_table_is_capped(monkeypatch):
    monkeypatch.setattr(passive, "_MAX_HOSTS", 3)
    sensor = passive.PassiveSensor()
    for i in range(10):
        sensor._record(f"10.0.0.{i}", "mdns", names=["x"])
    assert len(sensor.observations()) == 3


def test_nbns_handler_ignores_a_query_name():
    sensor = passive.PassiveSensor()
    sensor._handle_nbns("10.0.0.7", _nbns_packet("WPAD", opcode=0, is_response=False))
    obs = sensor.observations()["10.0.0.7"]
    assert obs.names == []            # heard, but not named
    assert obs.protocols == ["nbns"]
    assert obs.sightings == 1


def test_nbns_handler_takes_a_registration_name():
    sensor = passive.PassiveSensor()
    sensor._handle_nbns("10.0.0.7", _nbns_packet("DESKTOP-7F", opcode=5, is_response=False))
    assert sensor.observations()["10.0.0.7"].names == ["DESKTOP-7F"]


def test_mdns_query_is_a_sighting_without_a_name():
    sensor = passive.PassiveSensor()
    sensor._handle_mdns("10.0.0.8", _dns_packet(0x0000, qdcount=0))
    obs = sensor.observations()["10.0.0.8"]
    assert obs.names == [] and obs.sightings == 1


def test_mdns_response_yields_name_and_services():
    sensor = passive.PassiveSensor()
    pkt = _dns_packet(
        0x8400,
        _rr("printer.local", 1, socket.inet_aton("10.0.0.9"))
        + _rr("_ipp._tcp.local", 12, _encode_name("Office._ipp._tcp.local")),
        2,
    )
    sensor._handle_mdns("10.0.0.9", pkt)
    obs = sensor.observations()["10.0.0.9"]
    assert "printer" in obs.names
    assert "_ipp" in obs.services


# ---------------------------------------------------------------------------
# The two load-bearing guarantees: never transmits, degrades to empty
# ---------------------------------------------------------------------------

class _FakeSocket:
    """A socket that hands over canned packets and fails the test if written to."""

    def __init__(self, packets):
        self.packets = list(packets)
        self.closed = False
        self.transmitted = False

    def recvfrom(self, _bufsize):
        if self.packets:
            return self.packets.pop(0)
        raise socket.timeout()

    def send(self, *_a, **_kw):
        self.transmitted = True
        raise AssertionError("passive sensor transmitted")

    sendto = send
    sendall = send

    def settimeout(self, *_a):
        pass

    def close(self):
        self.closed = True


def _run_listener(sensor, proto, handler, packets, timeout=3.0):
    """Drive one listener loop over canned packets, then stop it."""
    fake = _FakeSocket(packets)
    sensor._open = lambda *_a, **_kw: fake            # bypass real sockets entirely
    thread = threading.Thread(
        target=sensor._listen, args=(proto, 0, None, "", handler), daemon=True
    )
    thread.start()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and not sensor.observations():
        time.sleep(0.01)
    sensor._stop.set()
    thread.join(timeout=timeout)
    return fake


def test_listener_folds_a_packet_and_never_transmits():
    sensor = passive.PassiveSensor()
    packets = [(_mdns_a_response("living-room.local", "192.168.0.201"),
                ("192.168.0.201", 5353))]
    fake = _run_listener(sensor, "mdns", sensor._handle_mdns, packets)

    assert fake.transmitted is False
    assert fake.closed is True
    obs = sensor.observations()
    assert "192.168.0.201" in obs
    assert obs["192.168.0.201"].names == ["living-room"]
    assert sensor.status()["protocols"]["mdns"]["state"] == "listening"
    assert sensor.status()["protocols"]["mdns"]["packets"] == 1


def test_module_contains_no_transmit_call():
    """A static guarantee, so a future edit cannot quietly make it chatty."""
    from pathlib import Path
    source = Path(passive.__file__).read_text(encoding="utf-8")
    for forbidden in (".sendto(", ".sendall(", ".send("):
        assert forbidden not in source, f"passive.py must never call {forbidden}"


def test_blocked_socket_degrades_to_empty_with_a_reason():
    sensor = passive.PassiveSensor()
    sensor._open = lambda *_a, **_kw: (_ for _ in ()).throw(
        OSError("address already in use")
    )
    sensor._listen("nbns", 137, None, "", sensor._handle_nbns)   # must not raise

    assert sensor.observations() == {}
    entry = sensor.status()["protocols"]["nbns"]
    assert entry["state"] == "unavailable"
    assert "address already in use" in entry["reason"]
    assert "NetBIOS service" in entry["reason"]      # actionable, not just an errno


def test_malformed_packet_does_not_kill_the_listener():
    sensor = passive.PassiveSensor()
    packets = [
        (b"\xff\xff garbage", ("192.168.0.5", 5353)),
        (_mdns_a_response("phone.local", "192.168.0.6"), ("192.168.0.6", 5353)),
    ]
    _run_listener(sensor, "mdns", sensor._handle_mdns, packets)
    # The second packet still landed, so the first did not take the thread down.
    assert "192.168.0.6" in sensor.observations()


def test_module_level_helpers_never_raise():
    """Discovery calls these; they must degrade rather than propagate."""
    assert isinstance(passive.observations(), dict)
    status = passive.status()
    assert "protocols" in status and "running" in status
    passive.stop_sensor()          # never started — still a no-op, not an error


def test_unstarted_sensor_is_empty_and_not_running():
    sensor = passive.PassiveSensor()
    assert sensor.running is False
    assert sensor.observations() == {}
    assert all(p["state"] == "stopped" for p in sensor.status()["protocols"].values())


# ---------------------------------------------------------------------------
# Freshness — "heard at some point" is not "here now"
# ---------------------------------------------------------------------------

def test_is_fresh_window():
    now = 1_000_000.0
    obs = passive.Observation(ip="10.0.0.5", last_seen=now - 60)
    assert obs.is_fresh(now) is True

    stale = passive.Observation(ip="10.0.0.6", last_seen=now - passive.PRESENCE_WINDOW - 1)
    assert stale.is_fresh(now) is False

    never = passive.Observation(ip="10.0.0.7")
    assert never.is_fresh(now) is False


# ---------------------------------------------------------------------------
# Name provenance and string hygiene
# ---------------------------------------------------------------------------

def test_name_provenance_is_recorded():
    sensor = passive.PassiveSensor()
    sensor._record("10.0.0.5", "nbns", names=["DESKTOP-7F"])
    sensor._record("10.0.0.5", "mdns", names=["living-room"])
    obs = sensor.observations()["10.0.0.5"]
    assert obs.name_from("mdns") == "living-room"
    assert obs.name_from("nbns") == "DESKTOP-7F"
    assert obs.name_from("ssdp") == ""


def test_long_and_control_laden_names_are_cleaned():
    sensor = passive.PassiveSensor()
    sensor._record("10.0.0.5", "mdns",
                   names=["A" * 500], services=["_" + "b" * 500])
    obs = sensor.observations()["10.0.0.5"]
    assert len(obs.names[0]) == passive._MAX_NAME_LEN
    assert len(obs.services[0]) == passive._MAX_SERVICE_LEN

    sensor._record("10.0.0.6", "mdns", names=["bad\x00\x07name"])
    assert sensor.observations()["10.0.0.6"].names == ["badname"]


# ---------------------------------------------------------------------------
# IP → MAC: an IP is not an identity
# ---------------------------------------------------------------------------

def test_arp_refresh_stamps_the_mac(monkeypatch):
    sensor = passive.PassiveSensor()
    sensor._record("192.168.0.201", "mdns", names=["phone"])
    monkeypatch.setattr(
        "backend.core.network.read_arp_cache",
        lambda _subnet: [("192.168.0.201", "aa-bb-cc-dd-ee-ff")],
    )
    monkeypatch.setattr(
        "backend.core.network.get_local_subnet",
        lambda: ("192.168.0.10", "192.168.0.0/24"),
    )
    sensor._refresh_arp()

    obs = sensor.observations()["192.168.0.201"]
    assert obs.mac == "aa-bb-cc-dd-ee-ff"
    assert obs.mac_verified is True


def test_ip_changing_hands_discards_the_old_record(monkeypatch):
    """The phone that was .117 this morning must not name tonight's laptop."""
    sensor = passive.PassiveSensor()
    sensor._record("192.168.0.201", "mdns", names=["Redmi-Note"])
    monkeypatch.setattr(
        "backend.core.network.get_local_subnet",
        lambda: ("192.168.0.10", "192.168.0.0/24"),
    )
    monkeypatch.setattr(
        "backend.core.network.read_arp_cache",
        lambda _s: [("192.168.0.201", "aa-aa-aa-aa-aa-aa")],
    )
    sensor._refresh_arp()
    assert sensor.observations()["192.168.0.201"].names == ["Redmi-Note"]

    # DHCP hands .117 to a different machine.
    monkeypatch.setattr(
        "backend.core.network.read_arp_cache",
        lambda _s: [("192.168.0.201", "bb-bb-bb-bb-bb-bb")],
    )
    sensor._refresh_arp()
    assert "192.168.0.201" not in sensor.observations()


def test_unresolvable_mac_means_unknown_not_absent(monkeypatch):
    """The ARP cache only knows hosts we have talked to — silence is not death."""
    sensor = passive.PassiveSensor()
    sensor._record("192.168.0.201", "mdns", names=["phone"])
    monkeypatch.setattr(
        "backend.core.network.get_local_subnet",
        lambda: ("192.168.0.10", "192.168.0.0/24"),
    )
    monkeypatch.setattr(
        "backend.core.network.read_arp_cache",
        lambda _s: [("192.168.0.5", "cc-cc-cc-cc-cc-cc")],
    )
    sensor._refresh_arp()

    obs = sensor.observations()["192.168.0.201"]
    assert obs.names == ["phone"]           # kept
    assert obs.mac == "" and obs.mac_verified is False   # but flagged unverified


def test_record_starts_fresh_when_the_ip_changed_between_packets():
    sensor = passive.PassiveSensor()
    sensor._arp = {"10.0.0.5": "aa-aa-aa-aa-aa-aa"}
    sensor._record("10.0.0.5", "mdns", names=["old-device"])
    sensor._arp = {"10.0.0.5": "bb-bb-bb-bb-bb-bb"}
    sensor._record("10.0.0.5", "mdns", names=["new-device"])

    obs = sensor.observations()["10.0.0.5"]
    assert obs.names == ["new-device"]
    assert obs.mac == "bb-bb-bb-bb-bb-bb"
    assert obs.sightings == 1              # counter restarted with the record


def test_arp_resolution_never_transmits():
    """read_arp_cache must not be the pinging variant — that would break the
    sensor's one guarantee. Guards against a future 'tidy-up' merging them."""
    import ast
    import inspect
    from pathlib import Path

    from backend.core import network

    # Resolved from the function object, not from a hardcoded module: S7 Phase 1
    # moved this into backend/core/discovery/tiers/arp_table.py, and the
    # guarantee is about the code, not about which file currently holds it.
    src_file = Path(inspect.getsourcefile(network.read_arp_cache))
    tree = ast.parse(src_file.read_text(encoding="utf-8"))
    func = next(n for n in ast.walk(tree)
                if isinstance(n, ast.FunctionDef) and n.name == "read_arp_cache")
    # Drop the docstring before inspecting — it legitimately *mentions* ping to
    # explain why this variant does not do it.
    body = [n for n in func.body
            if not (isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)
                    and isinstance(n.value.value, str))]
    code = "\n".join(ast.unparse(n) for n in body)
    assert "ping" not in code, "read_arp_cache must never ping — it reads only"


# ---------------------------------------------------------------------------
# Wiring into discovery — the seam the sensor's own tests do not cover
# ---------------------------------------------------------------------------

def _obs(ip, age=0.0, **kw):
    now = time.time()
    o = passive.Observation(ip=ip, first_seen=now - age, last_seen=now - age, **kw)
    return o


def test_presence_filter_admits_only_fresh_in_scope_hosts():
    import ipaddress

    from backend.core.network import _passive_present

    net = ipaddress.IPv4Network("192.168.0.0/24")
    passive_map = {
        "192.168.0.11": _obs("192.168.0.11", age=30),                       # fresh
        "192.168.0.12": _obs("192.168.0.12",
                             age=passive.PRESENCE_WINDOW + 60),             # left hours ago
        "10.9.9.9":     _obs("10.9.9.9", age=5),                            # other segment
        "not-an-ip":    _obs("not-an-ip", age=5),                           # garbage
    }
    present = _passive_present(passive_map, net)
    assert set(present) == {"192.168.0.11"}


def test_passive_facts_reach_the_device_record(monkeypatch):
    """A host that answers nothing still gets its overheard name and services."""
    from backend.core import network as net

    monkeypatch.setattr(net, "_quick_scan", lambda ip: [])
    monkeypatch.setattr(net, "_get_hostname", lambda ip: "")
    monkeypatch.setattr(net, "_netbios_name", lambda ip: "")
    monkeypatch.setattr(net, "_upnp_name", lambda ip: "")

    rec = _obs("192.168.0.201", names=["living-room"], services=["_airplay"],
               protocols=["mdns"], sightings=7, mac="aa-bb-cc-dd-ee-ff")
    rec.name_sources = {"living-room": "mdns"}

    host = net._scan_and_fingerprint_host(
        "192.168.0.201", mac="aa-bb-cc-dd-ee-ff", is_gw=False, is_self=False,
        disc_method="passive", ttl=0, ms=0.0, passive_rec=rec,
    )

    assert host.custom_name == "living-room"     # the only name it ever gave up
    assert host.device_name == "living-room"
    assert host.mdns_name == "living-room"       # provenance says mDNS, so it fits
    assert "_airplay" in host.mdns_services
    assert host.passive_names == ["living-room"]
    assert host.passive_protocols == ["mdns"]
    assert host.sightings == 7
    assert host.discovery_method == "passive"


def test_nbns_name_is_not_reported_as_a_bonjour_name(monkeypatch):
    from backend.core import network as net

    monkeypatch.setattr(net, "_quick_scan", lambda ip: [])
    monkeypatch.setattr(net, "_get_hostname", lambda ip: "")
    monkeypatch.setattr(net, "_netbios_name", lambda ip: "")
    monkeypatch.setattr(net, "_upnp_name", lambda ip: "")

    rec = _obs("192.168.0.20", names=["DESKTOP-7F"], protocols=["nbns", "mdns"])
    rec.name_sources = {"DESKTOP-7F": "nbns"}

    host = net._scan_and_fingerprint_host(
        "192.168.0.20", mac="", is_gw=False, is_self=False,
        disc_method="passive", ttl=0, ms=0.0, passive_rec=rec,
    )
    assert host.custom_name == "DESKTOP-7F"      # still used as a name
    assert host.mdns_name == ""                  # but not as a Bonjour one


def test_no_passive_record_leaves_the_host_untouched(monkeypatch):
    from backend.core import network as net

    monkeypatch.setattr(net, "_quick_scan", lambda ip: [])
    monkeypatch.setattr(net, "_get_hostname", lambda ip: "")
    monkeypatch.setattr(net, "_netbios_name", lambda ip: "")
    monkeypatch.setattr(net, "_upnp_name", lambda ip: "")

    host = net._scan_and_fingerprint_host(
        "192.168.0.30", mac="", is_gw=False, is_self=False,
        disc_method="ping", ttl=64, ms=1.0,
    )
    assert host.passive_names == [] and host.sightings == 0
    assert host.first_seen == 0.0 and host.last_seen == 0.0
