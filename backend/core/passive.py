"""Passive discovery sensor — listen for what devices announce, never ask (S2 A).

**Why this module exists.** Measured on a real network, credential-less *active*
probing fails completely against modern phones: twelve TCP ports, reverse DNS,
NetBIOS, unicast mDNS, LLMNR and SSDP all returned nothing for four silent
hosts. The same hosts announced themselves *unprompted* on multicast within
thirty seconds. A device that refuses every question still talks when it thinks
nobody asked — so discovery has to be a **sensor that accumulates over time**,
not a burst of questions.

That is the whole design. This module opens receive-only sockets on the four
local announcement protocols and folds everything it overhears into a per-source
record: names, advertised service types, which protocols the host was heard on,
first/last seen, and a sighting count.

Protocols listened to:

===========  ==========================  =======================================
Protocol     Endpoint                    What overhearing it tells you
===========  ==========================  =======================================
mDNS         224.0.0.251:5353            Friendly name + service types (Apple,
                                         Cast, printers, most smart-home kit)
SSDP/UPnP    239.255.255.250:1900        Device category + ``SERVER:`` product
                                         string (routers, TVs, media servers)
LLMNR        224.0.0.252:5355            Windows hostname, from responses
NBNS         broadcast :137              Windows computer name, from name
                                         registrations/refreshes
===========  ==========================  =======================================

**"Never transmits" — precisely what that means.** This sensor contains no
``send``/``sendto`` call: it never emits a query, probe, or packet of its own, so
it is invisible at the application layer and adds nothing to the network it is
observing. One honest caveat, stated rather than glossed: joining a multicast
group makes the *operating system kernel* emit an IGMP membership report. That
is the OS subscribing to a group, not Argus interrogating a device — but it is
not literally zero packets, and claiming otherwise would be overclaiming.

**Failure is normal and must be survivable.** Multicast is blocked on plenty of
networks (guest Wi-Fi, VM NAT, corporate segments), and UDP/137 is usually held
by Windows' own NetBIOS service. Every listener therefore fails *independently*
and *silently* into an "unavailable" state carrying the reason — the sensor
degrades to an empty result set and never raises into discovery. Use
:meth:`PassiveSensor.status` to show which techniques are genuinely working
instead of silently producing thin results.

Design mirrors :mod:`backend.core.mdns` and :mod:`backend.core.netbios`: the
wire-format decoders here are **pure** ``bytes -> facts`` functions, fully
offline-testable and never raising on malformed input. mDNS and LLMNR reuse
:func:`backend.core.mdns.parse_mdns_response` outright — both are DNS wire
format, and that parser is already side-effect-free and tested. Stdlib only.
"""
from __future__ import annotations

import socket
import struct
import threading
import time
from dataclasses import dataclass, field, replace

from backend.core.mdns import parse_mdns_response
from backend.core.netbios import parse_nbns_broadcast

# Link-local announcement endpoints. NBNS has no group: it is IPv4 broadcast, so
# a socket bound to the port receives it without joining anything.
_MDNS_GROUP, _MDNS_PORT = "224.0.0.251", 5353
_SSDP_GROUP, _SSDP_PORT = "239.255.255.250", 1900
_LLMNR_GROUP, _LLMNR_PORT = "224.0.0.252", 5355
_NBNS_PORT = 137

# Bounds. A passive listener consumes whatever the network sends it, including
# whatever a hostile host chooses to send — so every accumulator is capped. An
# attacker spraying spoofed announcements can waste these slots but cannot grow
# our memory without limit.
_MAX_HOSTS = 4096
_MAX_NAMES = 16
_MAX_SERVICES = 24
_MAX_HINTS = 4
_MAX_DATAGRAM = 9000
# Individual strings are capped too, not just how many of them there are. A DNS
# name may legally span ~128 labels of 63 bytes, so an odd or hostile host can
# otherwise plant multi-kilobyte "names" that flow into the device record, the
# API payload and the UI.
_MAX_NAME_LEN = 64
_MAX_SERVICE_LEN = 48

# How long an announcement counts as evidence that a device is here *now*.
#
# This is the difference between the two questions Argus answers. The sensor
# accumulates for the whole app lifetime, which is what makes names and history
# good — but a scan reports what is on the network *at this moment*, and a phone
# that announced itself at 10am and left at 11am must not appear on a 3pm map.
# Ten minutes is deliberately generous against the protocols' own lifetimes
# (SSDP announcements on the test network carry `Cache-Control: max-age=60`;
# mDNS address records typically 120s) because missing a device that is present
# is worse than briefly listing one that just left.
PRESENCE_WINDOW = 600.0

# S3 P2 — the *second* tier of presence, and a different question.
#
# PRESENCE_WINDOW above answers "is this device still on the network?" and must
# stay generous for the reason given above. But the map also wants to show, much
# sooner, that a device has gone *quiet* — the user asked for that to be visible
# within 30-45s.
#
# Those cannot be the same number. Shortening PRESENCE_WINDOW to 45s would drop
# genuinely-present devices between their own announcements (a device silent for
# 60s is normal, not absent). So the two questions are kept separate:
#
#   * `is_fresh()`  (600s) — does this device EXIST on the map? Removal.
#   * `is_quiet()`   (40s) — is it talking right now? Dimming, never removal.
#
# A quiet device stays on the map, fully identified, and simply reads as quiet.
# That is the honest rendering: silence is not proof of absence, and a passive
# sensor can only ever observe silence.
QUIET_WINDOW = 40.0

# How often to re-read the OS ARP cache to map observed IPs onto MAC addresses.
_ARP_REFRESH = 60.0

# How long a blocking recv waits before re-checking the stop flag. Sets the
# worst-case shutdown delay; 1s keeps that imperceptible without spinning.
_RECV_TIMEOUT = 1.0


@dataclass
class Observation:
    """Everything overheard from one source IP, folded together over time.

    Timestamps are wall-clock ``time.time()`` (not monotonic) because they are
    meant to outlive the process — Session 2 Phase B persists them, and
    "appeared at 3am, gone by 4am" is a security finding a single scan cannot
    produce.
    """
    ip: str
    names: list = field(default_factory=list)       # every distinct name heard
    services: list = field(default_factory=list)    # e.g. "_airplay", "upnp:MediaRenderer"
    protocols: list = field(default_factory=list)   # "mdns" | "ssdp" | "llmnr" | "nbns"
    model_hints: list = field(default_factory=list)  # SSDP SERVER product strings
    first_seen: float = 0.0
    last_seen: float = 0.0
    sightings: int = 0                              # packets overheard from this IP
    # Which MAC held this IP while it was being overheard. Multicast carries no
    # MAC, so this is resolved from the OS ARP cache rather than the packet —
    # see PassiveSensor._refresh_arp for why it matters.
    mac: str = ""
    mac_verified: bool = False      # False = the ARP cache could not resolve it
    # name -> the protocol that first reported it. Provenance, so a name heard
    # on NBNS is never reported as a Bonjour name (and so a later phase can
    # weight "it answered when asked" above "something claimed this").
    name_sources: dict = field(default_factory=dict)

    @property
    def name(self) -> str:
        """Best single display name, or '' if the host announced none."""
        return self.names[0] if self.names else ""

    def name_from(self, proto: str) -> str:
        """The first name heard specifically on *proto*, or ''."""
        for name in self.names:
            if self.name_sources.get(name) == proto:
                return name
        return ""

    def is_fresh(self, now: float | None = None,
                 window: float = PRESENCE_WINDOW) -> bool:
        """True when this host announced itself recently enough to count as here.

        Pure and side-effect-free so the presence rule can be tested without a
        network — the whole point of separating "heard at some time" from
        "present now".
        """
        if not self.last_seen:
            return False
        now = time.time() if now is None else now
        return (now - self.last_seen) <= window

    def is_quiet(self, now: float | None = None,
                 window: float = QUIET_WINDOW) -> bool:
        """True when nothing has been overheard from this host recently.

        The dimming tier — see QUIET_WINDOW. Deliberately independent of
        ``is_fresh``: a host can be present (still on the map) *and* quiet (not
        currently announcing), which is the normal state for most devices most
        of the time. Same purity as ``is_fresh`` so the rule is testable
        without a network.

        A host that has never been heard at all is not "quiet" — it was never
        talking. It reports False, leaving active-probe hosts (which the passive
        sensor never hears) undimmed rather than dimming the entire map.
        """
        if not self.last_seen:
            return False
        now = time.time() if now is None else now
        return (now - self.last_seen) > window


# ---------------------------------------------------------------------------
# Wire-format decoding — pure, offline-testable, never raises
# ---------------------------------------------------------------------------

def is_dns_response(data: bytes) -> bool:
    """True when a DNS-format packet has the QR (response) bit set.

    Matters because a *query* and a *response* say completely different things
    about the sender. An LLMNR response from 192.168.0.9 for the name ``LAPTOP``
    means the sender **is** LAPTOP. A query for that name means the sender is
    *looking for* someone else — attaching that name to the asker would invent a
    device that does not exist.
    """
    if not data or len(data) < 4:
        return False
    try:
        (flags,) = struct.unpack(">H", data[2:4])
    except struct.error:
        return False
    return bool(flags & 0x8000)


def parse_llmnr(data: bytes) -> dict:
    """Parse an LLMNR packet into ``{"names": [...], "services": []}``.

    LLMNR (RFC 4795) is plain DNS wire format on a different port, so this reuses
    :func:`~backend.core.mdns.parse_mdns_response` rather than writing a second
    DNS decoder. Only responses yield names, per :func:`is_dns_response`.
    """
    if not is_dns_response(data):
        return {"names": [], "services": []}
    parsed = parse_mdns_response(data)
    # LLMNR carries no DNS-SD service structure; ignore anything that looked
    # like one so an odd packet cannot inject fake service types.
    return {"names": list(parsed.get("names") or []), "services": []}


def _ssdp_service(value: str) -> str:
    """Normalise an SSDP ``NT:``/``ST:`` value into a short service token.

    ``urn:schemas-upnp-org:device:InternetGatewayDevice:1`` → ``upnp:InternetGatewayDevice``
    ``upnp:rootdevice``                                     → ``upnp:rootdevice``

    Everything is prefixed ``upnp:`` so these can never collide with mDNS's
    ``_service`` tokens when both land in the same list.
    """
    value = (value or "").strip()
    if not value:
        return ""
    if value.startswith("upnp:"):
        return value
    if value.startswith("urn:"):
        parts = value.split(":")
        # urn:domain:device|service:TYPE:VERSION — the type is second from last.
        if len(parts) >= 5:
            return f"upnp:{parts[-2]}"
        return f"upnp:{parts[-1]}"
    if value.startswith("uuid:"):
        return ""          # an instance id, not a category
    return f"upnp:{value}"


def parse_ssdp(data: bytes) -> dict:
    """Parse an SSDP datagram into ``{"kind", "services", "model_hint", "usn"}``.

    SSDP is HTTP-shaped text over UDP. Three kinds arrive:

    * ``NOTIFY``   — an unsolicited announcement. The useful one: the device is
      volunteering its category and product string.
    * ``M-SEARCH`` — a *search* from some host. Proves the sender exists and
      speaks UPnP; says nothing about what it is, so no service is recorded.
    * ``HTTP/1.1 200 OK`` — a reply to somebody else's search, and just as
      informative as a NOTIFY.

    ``model_hint`` is the ``SERVER:`` header (e.g. ``Linux/2.6 UPnP/1.0
    Tenda/1.0``) — a product string, deliberately not treated as a friendly
    name. ``LOCATION:`` is captured only as a URL and never fetched: fetching it
    would be a transmission, which is exactly what this sensor must not do.
    """
    result = {"kind": "", "services": [], "model_hint": "", "usn": "", "location": ""}
    if not data:
        return result
    try:
        text = data.decode("utf-8", "replace")
    except Exception:
        return result

    lines = text.replace("\r\n", "\n").split("\n")
    if not lines:
        return result

    start = lines[0].strip().upper()
    if start.startswith("NOTIFY"):
        result["kind"] = "notify"
    elif start.startswith("M-SEARCH"):
        result["kind"] = "msearch"
    elif start.startswith("HTTP/"):
        result["kind"] = "response"
    else:
        return result

    nts = ""
    for line in lines[1:]:
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().upper()
        value = value.strip()
        if key == "SERVER":
            # Plenty of firmware sends a blank one — the Tenda router on the
            # test network sends literally "Server:  1.0 ". A hint with no
            # letters in it is not a product string, and surfacing "1.0" as a
            # device model would be a confident wrong answer.
            if any(ch.isalpha() for ch in value):
                result["model_hint"] = value[:120]
        elif key == "USN":
            result["usn"] = value[:200]
        elif key == "LOCATION":
            result["location"] = value[:200]
        elif key == "NTS":
            nts = value.strip().lower()
        elif key in ("NT", "ST"):
            # A search's ST is what the sender *wants*, not what it is.
            if result["kind"] != "msearch":
                svc = _ssdp_service(value)
                if svc and svc not in result["services"]:
                    result["services"].append(svc)

    # ssdp:byebye is a device leaving. Its category is still true (it is telling
    # us what is going away), so services stand; the caller just sees a sighting.
    if nts == "ssdp:byebye":
        result["kind"] = "byebye"
    return result


# ---------------------------------------------------------------------------
# The sensor
# ---------------------------------------------------------------------------

def _local_ipv4() -> str:
    """This machine's primary IPv4, or '' — used to pick a multicast interface.

    Joining on ``INADDR_ANY`` lets the OS choose one interface by routing table,
    which on a multi-homed machine (VPN, VM adapters, Wi-Fi + Ethernet) is often
    the wrong one. Joining explicitly on the primary address as well means the
    interface that actually carries the LAN is covered either way.

    This is load-bearing, not defensive padding: measured on the development
    machine, a join on the correct interface received mDNS normally while an
    ``INADDR_ANY``-only join received **zero** mDNS packets over the same
    window — SSDP survived it, link-local mDNS did not.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))     # no packets sent — UDP connect() is local
        return sock.getsockname()[0]
    except OSError:
        return ""
    finally:
        try:
            sock.close()
        except OSError:
            pass


class PassiveSensor:
    """Receive-only multicast/broadcast listener, one thread per protocol.

    Lifetime is the application's: :meth:`start` once at server startup,
    :meth:`stop` at shutdown. :meth:`observations` returns a snapshot that is
    safe to read while the threads keep writing.
    """

    def __init__(self) -> None:
        self._obs: dict[str, Observation] = {}
        self._arp: dict[str, str] = {}      # ip -> mac, from the OS ARP cache
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._status: dict[str, dict] = {
            proto: {"state": "stopped", "reason": "not started", "packets": 0}
            for proto in ("mdns", "ssdp", "llmnr", "nbns")
        }
        self._started = False
        self._started_at = 0.0

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> None:
        """Begin listening. Idempotent, and never raises — a sensor that cannot
        start is a degraded feature, not a failed application."""
        with self._lock:
            if self._started:
                return
            self._started = True
            self._started_at = time.time()
            self._stop.clear()
            # Mark everything "starting" up front. Threads reach their own bind
            # a few milliseconds later, and a status read in that window used to
            # report a stale "stopped / not started" for a listener that was
            # about to come up — a misleading answer to an honest question.
            for proto in self._status:
                self._status[proto] = {
                    "state": "starting", "reason": "", "packets": 0,
                }

        iface_ip = _local_ipv4()
        listeners = (
            ("mdns", _MDNS_PORT, _MDNS_GROUP, self._handle_mdns),
            ("ssdp", _SSDP_PORT, _SSDP_GROUP, self._handle_ssdp),
            ("llmnr", _LLMNR_PORT, _LLMNR_GROUP, self._handle_llmnr),
            ("nbns", _NBNS_PORT, None, self._handle_nbns),
        )
        for proto, port, group, handler in listeners:
            thread = threading.Thread(
                target=self._listen,
                args=(proto, port, group, iface_ip, handler),
                name=f"argus-passive-{proto}",
                daemon=True,
            )
            thread.start()
            self._threads.append(thread)

        # Resolve IP → MAC alongside the listeners. Multicast carries no MAC, so
        # without this every observation is keyed on an address the router
        # reassigns at will (see _refresh_arp).
        self._refresh_arp()
        arp_thread = threading.Thread(
            target=self._arp_loop, name="argus-passive-arp", daemon=True
        )
        arp_thread.start()
        self._threads.append(arp_thread)

    def stop(self, timeout: float = 2.0) -> None:
        """Signal the listeners to exit and wait briefly. Never raises."""
        self._stop.set()
        for thread in self._threads:
            try:
                thread.join(timeout=timeout)
            except RuntimeError:
                pass
        self._threads = []
        with self._lock:
            self._started = False
            for proto in self._status:
                if self._status[proto]["state"] == "listening":
                    self._status[proto] = {
                        **self._status[proto],
                        "state": "stopped",
                        "reason": "sensor stopped",
                    }

    @property
    def running(self) -> bool:
        return self._started and not self._stop.is_set()

    # -- readers -----------------------------------------------------------

    def observations(self) -> dict:
        """Snapshot of every host overheard so far, keyed by source IP.

        Returns copies, so a caller can read and mutate freely while the
        listener threads keep folding in new packets.
        """
        with self._lock:
            return {
                ip: replace(
                    obs,
                    names=list(obs.names),
                    services=list(obs.services),
                    protocols=list(obs.protocols),
                    model_hints=list(obs.model_hints),
                    name_sources=dict(obs.name_sources),
                )
                for ip, obs in self._obs.items()
            }

    def changed_since(self, since: float) -> dict:
        """Observations whose record moved on after wall-clock *since* (S2 G).

        Monitor Mode asks the sensor the same question every few seconds, and
        the answer it needs is "what is different", not "everything you have
        ever heard". Re-scanning and re-serialising all 4096 slots every tick to
        discover that nothing changed is the difference between a loop that can
        run for hours and one that cannot.

        The comparison is on ``last_seen`` — the moment a packet was folded in —
        so this returns any host heard from since the caller last looked,
        including one it already knew about whose *name* has only now resolved.
        That second case is the whole demo moment: a `?` becoming a real device.

        ``since <= 0`` means "everything", which is what a first tick wants.
        Returns copies, exactly like :meth:`observations`.
        """
        with self._lock:
            return {
                ip: replace(
                    obs,
                    names=list(obs.names),
                    services=list(obs.services),
                    protocols=list(obs.protocols),
                    model_hints=list(obs.model_hints),
                    name_sources=dict(obs.name_sources),
                )
                for ip, obs in self._obs.items()
                if since <= 0 or obs.last_seen > since
            }

    def status(self) -> dict:
        """Per-protocol health, for honest reporting in the UI.

        Each entry is ``{"state", "reason", "packets"}`` where state is
        ``listening`` | ``unavailable`` | ``stopped``. A blocked protocol is
        reported with the OS reason rather than quietly contributing nothing.
        """
        with self._lock:
            snapshot = {proto: dict(info) for proto, info in self._status.items()}
        return {
            "running": self.running,
            "started_at": self._started_at,
            "uptime": (time.time() - self._started_at) if self._started_at else 0.0,
            "hosts_seen": len(self._obs),
            "protocols": snapshot,
        }

    # -- socket plumbing ---------------------------------------------------

    def _open(self, port: int, group: str | None, iface_ip: str) -> socket.socket:
        """Bind a receive-only UDP socket, joining *group* when given.

        ``SO_REUSEADDR`` (plus ``SO_REUSEPORT`` where the platform has it) is
        what lets us share these ports with the OS's own responders — Windows'
        mDNS stack, Bonjour, or avahi already hold 5353, and without address
        reuse the bind would simply fail on any machine that has them.
        """
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                except OSError:
                    pass       # declared but unsupported on some kernels
            sock.bind(("", port))
            if group:
                joined = False
                # Join on the explicit LAN interface first, then on the default
                # one. Either succeeding is enough to start receiving.
                for iface in ([iface_ip] if iface_ip else []) + ["0.0.0.0"]:
                    try:
                        mreq = struct.pack(
                            "4s4s",
                            socket.inet_aton(group),
                            socket.inet_aton(iface),
                        )
                        sock.setsockopt(
                            socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq
                        )
                        joined = True
                    except OSError:
                        continue
                if not joined:
                    raise OSError(f"could not join multicast group {group}")
            sock.settimeout(_RECV_TIMEOUT)
            return sock
        except OSError:
            try:
                sock.close()
            except OSError:
                pass
            raise

    def _listen(self, proto: str, port: int, group: str | None,
                iface_ip: str, handler) -> None:
        """Receive loop for one protocol. Swallows everything; never raises."""
        try:
            sock = self._open(port, group, iface_ip)
        except OSError as exc:
            self._mark(proto, "unavailable", self._reason(proto, exc))
            return
        except Exception as exc:                       # pragma: no cover
            self._mark(proto, "unavailable", str(exc) or "socket error")
            return

        self._mark(proto, "listening", "")
        try:
            while not self._stop.is_set():
                try:
                    data, addr = sock.recvfrom(_MAX_DATAGRAM)
                except socket.timeout:
                    continue
                except OSError as exc:
                    self._mark(proto, "unavailable", str(exc) or "socket closed")
                    return
                src_ip = addr[0] if addr else ""
                if not src_ip:
                    continue
                try:
                    handler(src_ip, data)
                except Exception:
                    # One malformed packet must never kill a listener that has
                    # been accumulating for hours.
                    continue
                self._count(proto)
        finally:
            try:
                sock.close()
            except OSError:
                pass

    @staticmethod
    def _reason(proto: str, exc: OSError) -> str:
        """Turn a bind/join failure into something a user can act on."""
        text = str(exc) or exc.__class__.__name__
        if proto == "nbns":
            return (
                "UDP/137 is held by the OS NetBIOS service (normal on Windows) "
                f"— {text}"
            )
        return f"multicast unavailable — {text}"

    def _mark(self, proto: str, state: str, reason: str) -> None:
        with self._lock:
            packets = self._status.get(proto, {}).get("packets", 0)
            self._status[proto] = {
                "state": state, "reason": reason, "packets": packets,
            }

    def _count(self, proto: str) -> None:
        with self._lock:
            info = self._status.get(proto)
            if info is not None:
                info["packets"] = info.get("packets", 0) + 1

    # -- folding -----------------------------------------------------------

    @staticmethod
    def _clean(value: str, limit: int) -> str:
        """Trim a network-supplied string to something safe to store and show.

        Drops control characters (a name is text, not an escape sequence) and
        caps the length, because everything here arrives from a stranger on the
        segment who is under no obligation to be reasonable.
        """
        value = (value or "").strip()
        if not value:
            return ""
        value = "".join(ch for ch in value if ch.isprintable())
        return value.strip()[:limit]

    def _record(self, ip: str, proto: str, names=(), services=(),
                model_hint: str = "") -> None:
        """Fold one packet's facts into the record for *ip*. Caps everything."""
        now = time.time()
        with self._lock:
            mac = self._arp.get(ip, "")
            obs = self._obs.get(ip)
            if obs is not None and mac and obs.mac and obs.mac != mac:
                # The IP changed hands between packets. Nothing already recorded
                # belongs to whoever holds it now, so none of it is kept.
                obs = None
            if obs is None:
                if len(self._obs) >= _MAX_HOSTS:
                    return
                obs = Observation(ip=ip, first_seen=now,
                                  mac=mac, mac_verified=bool(mac))
                self._obs[ip] = obs
            elif mac and not obs.mac:
                obs.mac, obs.mac_verified = mac, True
            obs.last_seen = now
            obs.sightings += 1
            if proto and proto not in obs.protocols:
                obs.protocols.append(proto)
            for name in names:
                name = self._clean(name, _MAX_NAME_LEN)
                if name and name not in obs.names and len(obs.names) < _MAX_NAMES:
                    obs.names.append(name)
                    obs.name_sources[name] = proto
            for svc in services:
                svc = self._clean(svc, _MAX_SERVICE_LEN)
                if svc and svc not in obs.services and len(obs.services) < _MAX_SERVICES:
                    obs.services.append(svc)
            hint = self._clean(model_hint, 120)
            if hint and hint not in obs.model_hints and len(obs.model_hints) < _MAX_HINTS:
                obs.model_hints.append(hint)

    # -- IP → MAC resolution ----------------------------------------------

    def _arp_loop(self) -> None:
        """Re-read the ARP cache periodically until stopped. Never raises."""
        while not self._stop.is_set():
            if self._stop.wait(_ARP_REFRESH):
                return
            self._refresh_arp()

    def _refresh_arp(self) -> None:
        """Map observed IPs onto MAC addresses, and retire IPs that changed hands.

        **Why this exists.** Multicast announcements carry no MAC address, so
        everything the sensor hears is keyed on a source IP — and an IP is not
        an identity. DHCP reissues addresses: the phone that held
        ``192.168.0.201`` this morning may be a laptop tonight, and without this
        the laptop would inherit the phone's name.

        So each observation records which MAC held its IP at the time. When the
        ARP cache shows a different MAC for that IP, the entire record is
        **deleted** rather than merged: nothing overheard from the previous
        occupant describes the current one, and a stale name is worse than none.

        Reads only — :func:`~backend.core.network.read_arp_cache` parses the
        cache the OS already keeps and sends nothing, which is what keeps the
        sensor's never-transmits guarantee intact. A device this machine has not
        exchanged traffic with simply will not be in that cache, so an
        unresolved MAC means *unknown*, never *absent*: those observations are
        kept and flagged ``mac_verified=False`` rather than discarded.
        """
        try:
            from backend.core.network import read_arp_cache, get_local_subnet
            _local_ip, subnet = get_local_subnet()
            table = {ip: mac for ip, mac in read_arp_cache(subnet) if mac}
        except Exception:
            return
        if not table:
            return

        with self._lock:
            self._arp = table
            for ip, obs in list(self._obs.items()):
                mac = table.get(ip, "")
                if not mac:
                    continue                      # unknown, not gone
                if obs.mac and obs.mac != mac:
                    del self._obs[ip]             # IP changed hands
                    continue
                if not obs.mac:
                    obs.mac, obs.mac_verified = mac, True

    # -- per-protocol handlers --------------------------------------------

    def _handle_mdns(self, ip: str, data: bytes) -> None:
        parsed = parse_mdns_response(data)
        # Queries carry no announcement, but hearing one still proves the host
        # is live and speaks mDNS — worth a sighting, not a name.
        if not is_dns_response(data):
            self._record(ip, "mdns")
            return
        self._record(ip, "mdns", parsed["names"], parsed["services"])

    def _handle_llmnr(self, ip: str, data: bytes) -> None:
        parsed = parse_llmnr(data)
        self._record(ip, "llmnr", parsed["names"])

    def _handle_ssdp(self, ip: str, data: bytes) -> None:
        parsed = parse_ssdp(data)
        if not parsed["kind"]:
            return
        self._record(
            ip, "ssdp",
            services=parsed["services"],
            model_hint=parsed["model_hint"],
        )

    def _handle_nbns(self, ip: str, data: bytes) -> None:
        info = parse_nbns_broadcast(data)
        # Only a host registering/refreshing/answering for a name is claiming it.
        # A query for "WPAD" or "ISATAP" must never become the asker's name.
        names = [info.name] if (info.claims_own_name and info.name) else []
        self._record(ip, "nbns", names)


# ---------------------------------------------------------------------------
# Process-wide singleton — the sensor's lifetime is the application's
# ---------------------------------------------------------------------------

_sensor: PassiveSensor | None = None
_sensor_lock = threading.Lock()


def get_sensor() -> PassiveSensor:
    """The process-wide sensor, created on first use (not started)."""
    global _sensor
    with _sensor_lock:
        if _sensor is None:
            _sensor = PassiveSensor()
        return _sensor


def start_sensor() -> PassiveSensor:
    """Start the process-wide sensor. Idempotent; never raises."""
    sensor = get_sensor()
    try:
        sensor.start()
    except Exception:
        pass
    return sensor


def stop_sensor(timeout: float = 2.0) -> None:
    """Stop the process-wide sensor if it was started. Never raises."""
    global _sensor
    with _sensor_lock:
        sensor = _sensor
    if sensor is None:
        return
    try:
        sensor.stop(timeout=timeout)
    except Exception:
        pass


def observations() -> dict:
    """Snapshot of accumulated observations, or ``{}`` if never started."""
    try:
        return get_sensor().observations()
    except Exception:
        return {}


def changed_since(since: float) -> dict:
    """Observations heard from since *since*, or ``{}`` if never started."""
    try:
        return get_sensor().changed_since(since)
    except Exception:
        return {}


def status() -> dict:
    """Sensor health for the UI. Never raises."""
    try:
        return get_sensor().status()
    except Exception:
        return {"running": False, "protocols": {}, "hosts_seen": 0}
