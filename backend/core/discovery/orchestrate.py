"""Runs the tiers, merges them, drives enrichment.

Deliberately thin: this module decides *ordering and merging*, and delegates
every technique. The one rule that shapes how it is written — every call into a
tier or enrichment step goes through its **module** (``ping._probe_host``, not a
``from … import _probe_host`` binding). A ``from``-import copies the function
object at import time, and the re-export shim in ``core/network.py`` rebinds
attributes on the defining modules; going through the module means a patched
attribute is read at call time, which is what keeps the existing test suite
pointed at the code that actually runs.
"""
from __future__ import annotations

import concurrent.futures
import ipaddress
import socket
from typing import Callable

from backend.core import identity as _identity
from backend.core import ipv6 as _ipv6
from backend.core import scanner
from backend.core import selfhost as _selfhost
from backend.core.discovery import netinfo
from backend.core.discovery.model import DiscoveredHost
from backend.core.discovery.enrich import name as enrich_name
from backend.core.discovery.enrich import os as enrich_os
from backend.core.discovery.enrich import portscan
from backend.core.discovery.enrich import upnp
from backend.core.discovery.tiers import arp_scapy, arp_table, ipv6_nd, passive, ping
from backend.core.oui import lookup_vendor as _oui_vendor


def _scan_and_fingerprint_host(
    ip: str,
    mac: str,
    is_gw: bool,
    is_self: bool,
    disc_method: str,
    ttl: int,
    ms: float,
    mdns_rec=None,
    passive_rec=None,
    snmp_rec=None,
) -> DiscoveredHost:
    """Port-scan + fingerprint a single alive host into a DiscoveredHost.

    Shared by the local sweep (``discover_network``) and the remote-target path
    (``scan_remote_target``) so both produce identical identity/classification.
    For remote hosts ``mac``/``vendor`` are empty — a remote host's MAC is not
    obtainable across a router (routing reality, not a gap to fill).
    """
    # S5 P2: the local machine never appears in its own ARP cache — you do not
    # ARP your own address — so it reaches here with an empty MAC and therefore
    # no vendor, on every scan. That is the wrong source rather than a failed
    # lookup: the OS knows its own hardware address for a fact, so ask it, the
    # same way `_selfhost.local_device_type()` already asks for the chassis.
    # Ordered before the vendor lookup so `is_self` resolves a brand like any
    # other host. Returns "" when unsure, leaving the empty MAC untouched.
    if is_self and not mac:
        mac = _selfhost.local_mac(ip)

    vendor = _mod()._oui_vendor(mac)

    # S2 C: read the MAC's own flag bits before trusting the empty vendor above.
    # A locally administered address has no IEEE registration behind it, so the
    # lookup *cannot* succeed — that is a finding about the device (modern
    # privacy-hardened OS), not a gap in our data, and it must be labelled as
    # one rather than left blank. See core/identity.py.
    mac_id = _identity.mac_identity(mac)

    # Run port scan, hostname, NetBIOS in parallel per host
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
        ports_fut    = ex.submit(portscan._quick_scan, ip)
        hostname_fut = ex.submit(enrich_name._get_hostname, ip)
        netbios_fut  = ex.submit(enrich_name._netbios_name, ip)
        open_ports = ports_fut.result()
        hostname   = hostname_fut.result()
        netbios    = netbios_fut.result()

    # R2: parse service banners into a structured fingerprint (product,
    # HTTP title, SSH string, TLS cert CN). Opt-in TLS fetch per the
    # approved probe depth. Only worth doing when a probeable port is open.
    #
    # S6 6.3: the gate widened with the probe set. It used to name the same six
    # ports the prober hardcoded, so a printer with only 9100 open, or a Windows
    # host showing only 445, was skipped before the new protocol probes could
    # ask it anything. It is derived from the prober's own port lists now, which
    # is what stops the two from drifting apart again.
    svc_info = None
    if any(p in open_ports for p in scanner.PROBEABLE_PORTS):
        try:
            svc_info = scanner.grab_service_info(ip, open_ports, timeout=1.0, tls=True)
        except Exception:
            svc_info = None

    # R5: fold this host's mDNS/Bonjour facts (from the segment-wide burst) into
    # the fingerprint so the classifier sees advertised service types + name.
    if mdns_rec is not None and (
        mdns_rec.services or mdns_rec.name or getattr(mdns_rec, "model", "")
    ):
        if svc_info is None:
            from backend.core.fingerprint import ServiceInfo
            svc_info = ServiceInfo()
        svc_info.mdns_name = mdns_rec.name
        svc_info.mdns_services = list(mdns_rec.services)
        for svc in mdns_rec.services:
            svc_info.add_token(svc)
        if mdns_rec.name:
            svc_info.add_token(mdns_rec.name)
        # S6 6.4: the model the device advertised in a TXT record. It rides in
        # on the same burst — no extra packet — and names devices whose only
        # other identity is an owner-typed room name.
        model = getattr(mdns_rec, "model", "")
        if model:
            svc_info.mdns_model = model
            svc_info.add_token(model)

    # S2 A: fold in whatever the passive sensor overheard from this IP. This is
    # the payload of the whole passive design — a phone that refuses every probe
    # above may still have announced its name and services on multicast minutes
    # ago, and those facts are already sitting in the sensor.
    if passive_rec is not None and (passive_rec.services or passive_rec.names):
        if svc_info is None:
            from backend.core.fingerprint import ServiceInfo
            svc_info = ServiceInfo()
        # mDNS-style tokens (`_ipp`) merge with the active burst's list; SSDP's
        # `upnp:` tokens stay out of it, since that field means Bonjour.
        for svc in passive_rec.services:
            if svc.startswith("_") and svc not in svc_info.mdns_services:
                svc_info.mdns_services.append(svc)
            svc_info.add_token(svc)
        for name in passive_rec.names:
            svc_info.add_token(name)
        # Only a name actually heard *on mDNS* may fill the Bonjour field — a
        # host seen on both NBNS and mDNS must not have its NetBIOS name
        # reported as a Bonjour one.
        if not svc_info.mdns_name:
            svc_info.mdns_name = passive_rec.name_from("mdns")

    # S6 6.6: what the device's own management agent said, when the operator
    # opted the SNMP tier in. `snmp_rec` is None on every default scan, so this
    # block does not execute and nothing about a normal sweep changes.
    #
    # This is the strongest identification in the function when it is present:
    # every other source here is a device leaking its identity through a service
    # banner or an announcement, where `sysDescr` is an object defined to state
    # what the device is, answered by the part of it whose job is being asked.
    if snmp_rec is not None and (snmp_rec.sys_descr or snmp_rec.sys_name):
        if svc_info is None:
            from backend.core.fingerprint import ServiceInfo
            svc_info = ServiceInfo()
        svc_info.snmp_descr = snmp_rec.sys_descr
        svc_info.snmp_name = snmp_rec.sys_name
        # Both become classifier tokens, which is what turns a bare IP with one
        # odd port open into a typed device: measured while building this phase,
        # a `sysDescr` alone moves a printer from "unknown" to `printer` and a
        # Catalyst/ProCurve/UniFi from "unknown" to `router`, both at high
        # confidence. See `test_snmp.py` for the exact strings — the classifier's
        # infrastructure keywords were widened in 6.6 to make that hold.
        svc_info.add_token(snmp_rec.sys_descr)
        svc_info.add_token(snmp_rec.sys_name)

    # custom_name = a name the device or its owner chose (NetBIOS computer
    # name, else UPnP friendlyName). This is distinct from the brand
    # (vendor, from MAC) and from the raw DNS hostname.
    custom_name = netbios or ""
    # S6 6.4: one fetch, both facts. The description XML was already being
    # pulled in full just to read <friendlyName>; the manufacturer/modelName
    # beside it were parsed past and dropped. The gate now also fires on 5500,
    # the measured location of the user's router's description document, which
    # the old endpoint list never asked for.
    #
    # The port gate is unchanged in spirit but must still pay for itself: the
    # fetch happens only when UPnP could actually add something — no name yet,
    # or no model yet. A host that NetBIOS already named *and* that a banner
    # already modelled makes no request at all, exactly as before.
    upnp_desc: dict = {}
    _has_model = svc_info is not None and bool(svc_info.model_hint)
    if (not custom_name or not _has_model) and (
        is_gw or any(p in open_ports for p in (80, 8080, 5500, 49000))
    ):
        upnp_desc = upnp.fetch_upnp_description(ip)
    if not custom_name:
        custom_name = upnp_desc.get('friendlyName', '')
    # R5: a Bonjour friendly name is also an owner/device-chosen name — use it
    # when NetBIOS/UPnP gave us nothing.
    if not custom_name and svc_info is not None and svc_info.mdns_name:
        custom_name = svc_info.mdns_name
    # S2 A: a name overheard on LLMNR or NBNS is owner-chosen too, and is often
    # the only name a host that answers nothing will ever give up.
    if not custom_name and passive_rec is not None and passive_rec.name:
        custom_name = passive_rec.name
    # S6 6.3: the SMB/NTLM computer name (or the RDP certificate CN) is the same
    # class of fact as the NetBIOS name above — the machine's own name, from the
    # machine. It sits last because the sources before it are cheaper or more
    # specific, but it reaches hosts none of them do: a Windows box with 445 open
    # and the NetBIOS name service switched off answers nothing until asked in
    # SMB, and then it answers with its hostname.
    if not custom_name and svc_info is not None and svc_info.name_hint:
        custom_name = svc_info.name_hint

    # S6 6.4: fold the description XML's model/brand into the fingerprint. This
    # runs after the naming chain so it cannot disturb it — `friendlyName` is a
    # name and stays above, `modelName` is a model and goes here.
    _upnp_model_str = upnp._upnp_model(upnp_desc)
    if _upnp_model_str or upnp_desc.get('manufacturer'):
        if svc_info is None:
            from backend.core.fingerprint import ServiceInfo
            svc_info = ServiceInfo()
        if _upnp_model_str:
            svc_info.upnp_model = _upnp_model_str
            svc_info.add_token(_upnp_model_str)
        # The manufacturer is a brand claim from the device itself. It is a
        # token for the classifier, never a vendor override: `vendor` means the
        # IEEE OUI registration, and a device may claim anything here.
        if upnp_desc.get('manufacturer'):
            svc_info.add_token(upnp_desc['manufacturer'])

    dtype, _os0, risk, confidence = portscan._fingerprint(
        open_ports, is_gw, vendor,
        info=svc_info, hostname=hostname, custom_name=custom_name, ttl=ttl,
        mac_randomized=mac_id.randomized,
    )

    # S2 D: this machine is the one host we do not have to guess about. The
    # classifier above sees the local box exactly as it sees a stranger — open
    # ports and a MAC prefix — which is how a developer's own laptop, with SSH
    # and a dev server running, gets drawn on the map as a "server". The OS
    # knows the real chassis type, so ask it and hard-pin the answer.
    #
    # Confidence becomes "high" because this is a first-hand fact, not an
    # inference. When the probe cannot answer (VMs report chassis "Other", some
    # OEMs never populate the field) it returns empty and we keep the
    # classifier's verdict untouched — a wrong pin at "high" would be worse than
    # the guess it replaced. `is_gateway` still wins: a machine routing the
    # segment is a router regardless of the box it ships in.
    type_source = type_evidence = ""
    if is_self and not is_gw:
        me = _selfhost.local_device_type()
        if me.known:
            dtype = me.device_type
            confidence = "high"
            type_source, type_evidence = me.source, me.detail

    os_hint, os_source = enrich_os._detect_os(open_ports, ttl, vendor, info=svc_info,
                                              device_type=dtype)

    # S3 Phase 3 (job 7): OS detection is *inference* for every host except this
    # one. For this machine we can simply ask the OS what it is, so report the
    # real answer and mark it as asked-and-answered — the same honesty the
    # `type_source` row already gives the device type.
    if is_self:
        me_os = _selfhost.local_os_name()
        if me_os:
            os_hint, os_source = me_os, enrich_os.OS_SOURCE_SELF

    # model_hint = model/product string parsed from banners, mDNS TXT and the
    # UPnP description XML (R2; the latter two wired up in S6 6.4 — before that
    # this comment claimed UPnP but only banners ever reached here).
    model_hint = svc_info.model_hint if svc_info else ""

    # device_name = computed best label for display:
    #   custom_name (owner/device-set) > short hostname > vendor brand
    #
    # The vendor fallback only fires once a device type is known. An
    # OUI-registered org name (e.g. "Cloud Network Technology", a Wi-Fi
    # module maker, not a laptop brand) reads as a device *category* when
    # it's the only text on an otherwise-unclassified node. `vendor` is
    # still sent to the UI as its own field either way — this only decides
    # what stands in for the missing name on the map.
    device_name = custom_name
    if not device_name and hostname:
        device_name = hostname.split('.')[0]
    if not device_name and vendor and dtype != "unknown":
        device_name = vendor
    # S2 C: no name and no brand, because the MAC is self-generated. Say that,
    # rather than falling through to a bare IP that reads as a scan failure.
    if not device_name and mac_id.randomized:
        device_name = "Private device"
    if not device_name and vendor:
        device_name = "Unknown device"

    # S2 C: the TTL we observed also carries an OS class and a hop count. Kept
    # as structured fields (not folded into os_hint) so the UI can show the
    # evidence — "TTL 63 → initial 64, 1 hop" — instead of a bare assertion.
    ttl_info = _identity.ttl_class(ttl)

    return DiscoveredHost(
        ip=ip, hostname=hostname, mac=mac, vendor=vendor,
        model_hint=model_hint,
        custom_name=custom_name,
        latency_ms=ms, open_ports=open_ports,
        device_type=dtype, os_hint=os_hint,
        risk_level=risk, confidence=confidence, is_gateway=is_gw,
        is_self=is_self, discovery_method=disc_method,
        device_name=device_name,
        # R5: deeper recon facts (empty when the probes found nothing).
        http_tech=list(svc_info.http_tech) if svc_info else [],
        tls_issuer=svc_info.tls_issuer if svc_info else "",
        tls_self_signed=svc_info.tls_self_signed if svc_info else False,
        mdns_name=svc_info.mdns_name if svc_info else "",
        mdns_services=list(svc_info.mdns_services) if svc_info else [],
        # S6 6.6: empty unless the operator opted in *and* an agent answered.
        snmp_descr=svc_info.snmp_descr if svc_info else "",
        snmp_name=svc_info.snmp_name if svc_info else "",
        # S2 A: passive provenance — what was overheard, when, and how often.
        passive_names=list(passive_rec.names) if passive_rec else [],
        passive_protocols=list(passive_rec.protocols) if passive_rec else [],
        first_seen=passive_rec.first_seen if passive_rec else 0.0,
        last_seen=passive_rec.last_seen if passive_rec else 0.0,
        sightings=passive_rec.sightings if passive_rec else 0,
        # S2 C: identity from the MAC's flag bits + the observed TTL.
        mac_randomized=mac_id.randomized,
        mac_kind=mac_id.kind,
        identity_note=mac_id.label,
        # S2 D: provenance for the is_self hard-pin (empty on every other host).
        type_source=type_source,
        type_evidence=type_evidence,
        ttl_initial=ttl_info.initial,
        ttl_hops=ttl_info.hops,
        # S3 Phase 3: evidence tier behind os_hint (see OS_SOURCE_* constants).
        os_source=os_source,
    )


def _mod():
    """This module, for attribute-resolved calls to its own re-exported names.

    ``_oui_vendor`` is patched by tests on ``core.network``; the shim mirrors
    the write here, so reading it through the module (rather than the local
    import binding) is what makes the patch take effect.
    """
    import sys
    return sys.modules[__name__]


def is_local_target(target: str) -> bool:
    """True when *target* lives on this machine's local L2 segment.

    Local targets (same subnet) support ARP/MAC + hub-and-spoke discovery;
    anything else is remote — reachable-only, no MAC (Meaning-A). A CIDR that
    overlaps the local subnet counts as local; a bare hostname is resolved
    first. Never raises — an unparseable/unresolvable target is treated as
    remote so the caller falls through to the reachability-gated remote path.
    """
    _, local_subnet = netinfo.get_local_subnet()
    try:
        local_net = ipaddress.IPv4Network(local_subnet, strict=False)
    except ValueError:
        return False

    t = (target or "").strip()
    # CIDR range → local if it overlaps the local network at all.
    if "/" in t:
        try:
            return ipaddress.IPv4Network(t, strict=False).overlaps(local_net)
        except ValueError:
            return False
    # Single IP or hostname → resolve to an address, then test membership.
    try:
        addr = ipaddress.ip_address(t)
    except ValueError:
        try:
            addr = ipaddress.ip_address(socket.gethostbyname(t))
        except (socket.gaierror, ValueError, OSError):
            return False
    return addr in local_net


def scan_remote_target(
    target: str,
    on_progress: Callable | None = None,
) -> tuple[list[DiscoveredHost], list[str]]:
    """Scan a remote (off-segment) IP / hostname / CIDR range honestly.

    Reachability-gated: every candidate is probed first; only hosts that reply
    are scanned + fingerprinted, and they carry **no MAC/vendor** (not
    obtainable across a router). Returns ``(hosts, unreachable_ips)`` — an empty
    ``hosts`` list with a populated ``unreachable`` list means "no route / no
    reply", which the API surfaces instead of inventing a node. Never draws
    device-to-device structure: remote hosts are standalone by design.
    """
    t = (target or "").strip()

    # Expand the target into concrete IPs to probe.
    candidates: list[str] = []
    if "/" in t:
        try:
            net = ipaddress.IPv4Network(t, strict=False)
        except ValueError:
            return [], []
        # /32 (or single-host net) → that one address; otherwise usable hosts.
        candidates = [str(net.network_address)] if net.num_addresses == 1 \
            else [str(ip) for ip in net.hosts()]
    else:
        try:
            candidates = [str(ipaddress.ip_address(t))]
        except ValueError:
            try:
                candidates = [socket.gethostbyname(t)]
            except (socket.gaierror, OSError):
                return [], []

    total = len(candidates)

    # ── Reachability pre-check (concurrent) ──────────────────────────────
    alive: dict[str, tuple[float, int]] = {}   # ip → (latency_ms, ttl)
    unreachable: list[str] = []

    def _probe(ip: str, idx: int) -> None:
        ok, ping_ms, method, ttl = ping._probe_host(ip)
        if on_progress:
            on_progress("ping", idx, total, ip, ok)
        if ok:
            alive[ip] = (ping_ms, ttl)

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(150, total or 1)) as ex:
        futs = {ex.submit(_probe, ip, i): ip for i, ip in enumerate(candidates)}
        for fut in concurrent.futures.as_completed(futs):
            fut.result()

    unreachable = [ip for ip in candidates if ip not in alive]

    # ── Scan + fingerprint the reachable ones (no MAC, no gateway) ───────
    hosts: list[DiscoveredHost] = []
    alive_items = list(alive.items())
    for idx, (ip, (ms, ttl)) in enumerate(alive_items):
        if on_progress:
            on_progress("scan", idx, len(alive_items), ip, True)
        host = _mod()._scan_and_fingerprint_host(
            ip, mac="", is_gw=False, is_self=False,
            disc_method="ping", ttl=ttl, ms=ms,
        )
        hosts.append(host)

    return hosts, unreachable


def discover_network(
    subnet: str | None = None,
    on_progress: Callable | None = None,
    should_stop: Callable[[], bool] | None = None,
    snmp: bool = False,
) -> tuple[list[DiscoveredHost], str, tuple[str, bool]]:
    """Discover all hosts on the subnet using all available methods.

    S6 6.6: ``snmp`` opts the UDP/161 tier in. It defaults to False and every
    existing caller therefore behaves exactly as before — the flag is the whole
    consent mechanism, so it is a parameter with a safe default rather than
    anything read from the environment.

    Returns (hosts, discovery_mode, gateway) where discovery_mode is one of:
      'arp_scapy'  — full ARP scan (admin + Scapy)
      'arp_table'  — OS ARP cache + ping sweep
      'ping'       — ICMP + TCP only

    ``gateway`` is the ``(ip, detected)`` pair from `get_default_gateway` that
    this sweep classified against. S5 P4: it is **returned rather than left to
    the caller to work out again**, because the caller (`_build_local_map`) was
    calling `get_default_gateway` itself while this function assumed the `.1`
    address — so on any network whose gateway is not `.1` the map marked one
    host as the gateway and the classifier gave the router hint to another.
    One detection, one answer, used by both.

    ``should_stop`` is an optional predicate polled between units of work. It
    makes a scan **interruptible**: Monitor Mode calls this in a loop, and
    without a cancel hook a Stop pressed mid-scan waited out the whole sweep
    (measured 37–47s on a real /24). Returning True abandons the scan and
    returns whatever was found so far — a partial result is correct here,
    because the caller is stopping and will discard it anyway.

    Cancellation is cooperative and checked at the two places that actually
    take time: between sweep completions and between per-host fingerprints.
    Nothing is killed mid-probe, so no socket is left half-open.
    """
    def _stop() -> bool:
        # A predicate that raises must not take the scan down with it — treat a
        # broken canceller as "keep going", the same failure direction as
        # having passed none at all.
        if should_stop is None:
            return False
        try:
            return bool(should_stop())
        except Exception:
            return False
    local_ip, auto_subnet = netinfo.get_local_subnet()
    if subnet is None:
        subnet = auto_subnet

    network    = ipaddress.IPv4Network(subnet, strict=False)
    all_hosts  = list(network.hosts())
    # The real default route, read from the OS routing table — not `all_hosts[0]`,
    # which was the `.1` assumption this classifier used to run on. It also
    # cannot raise on a subnet with no usable hosts (a /31 or /32), which
    # indexing `all_hosts` could.
    gateway_ip, gw_detected = netinfo.get_default_gateway(subnet)
    all_ips    = [str(ip) for ip in all_hosts]
    total      = len(all_ips)

    # alive_map: ip → (latency_ms, mac, method, ttl)
    alive_map: dict[str, tuple[float, str, str, int]] = {}
    mode = netinfo.get_discovery_mode()

    # ── Tier 1: Scapy ARP ────────────────────────────────────────────────
    if mode == "arp_scapy":
        if on_progress:
            on_progress("arp", 0, total, "starting ARP scan…", True)
        arp_results = arp_scapy._arp_scan_scapy(subnet)
        for ip, mac, ms in arp_results:
            alive_map[ip] = (ms, mac, "arp_scapy", 0)
        if on_progress:
            on_progress("arp", total, total, f"ARP found {len(arp_results)} hosts", True)

    # ── Tier 2: ARP table (always run, catches extra devices) ────────────
    if on_progress:
        on_progress("arp_table", 0, total, "reading ARP cache…", True)
    arp_entries = arp_table._arp_table_read(subnet)
    for ip, mac in arp_entries:
        if ip not in alive_map:
            alive_map[ip] = (0.0, mac, "arp_table", 0)
    if on_progress:
        on_progress("arp_table", total, total,
                    f"ARP table found {len(arp_entries)} entries", True)

    # ── Tier 3: Concurrent ICMP + TCP sweep ──────────────────────────────
    def _probe_and_report(ip: str, idx: int) -> None:
        alive, ms, method, ttl = ping._probe_host(ip)
        if on_progress:
            on_progress("ping", idx, total, ip, alive or ip in alive_map)
        if alive and ip not in alive_map:
            alive_map[ip] = (ms, "", method, ttl)
        elif ip in alive_map:
            old_ms, mac, old_method, old_ttl = alive_map[ip]
            new_ms  = ms  if old_ms  == 0.0 else old_ms
            new_ttl = ttl if old_ttl == 0   else old_ttl
            alive_map[ip] = (new_ms, mac, old_method, new_ttl)

    done_count = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=150) as ex:
        futs = {ex.submit(_probe_and_report, ip, i): ip
                for i, ip in enumerate(all_ips)}
        for fut in concurrent.futures.as_completed(futs):
            done_count += 1
            fut.result()
            # Cancel between completions, not mid-probe: queued work is dropped
            # and the ~150 already in flight are left to finish their own
            # sub-second timeout. `cancel()` is a no-op on a running future, so
            # this shortens the sweep without orphaning a socket.
            if _stop():
                for pending in futs:
                    pending.cancel()
                break

    # ── Phase 2: port scan + fingerprint all alive hosts ─────────────────
    # R5: one mDNS/Bonjour multicast burst for the whole segment (not per host)
    # — collects friendly names + advertised service types the port scan can't
    # see. Local segment only (mDNS doesn't route); best-effort, never fatal.
    mdns_map = passive._mdns_by_ip()

    # S2 A: everything the passive sensor has overheard since the app started.
    # This is the tier that finds what active probing cannot: a phone that
    # refuses ICMP, every TCP port, reverse DNS, NetBIOS and unicast mDNS still
    # announced itself on multicast, and the sensor was listening when it did.
    # An IP heard announcing itself is *proof* of presence — stronger evidence
    # than a ping reply — so it joins the alive set even though nothing here
    # ever probed it successfully.
    # Only *recent* announcements count as presence — see _passive_present.
    passive_map = passive._passive_by_ip()
    for ip, obs in passive._passive_present(passive_map, network).items():
        if ip in alive_map:
            continue
        # The sensor resolves IP → MAC from the ARP cache, so a host found only
        # by listening can still carry a real MAC (and therefore a vendor).
        alive_map[ip] = (0.0, obs.mac, "passive", 0)

    # ── Tier 5: IPv6 neighbour discovery (S6 P6.5) ───────────────────────
    # The one tier that reaches a host IPv4 has lost. Measured on the author's
    # network: the multicast ping surfaced a laptop whose ARP entry had already
    # aged out, so IPv4 reported it as gone while it sat on the same segment.
    #
    # Joined by MAC, because that is the identity that survives the address
    # family change — the same NIC answers ARP as 192.168.0.24 and ND as
    # fe80::…, and only the MAC says they are one device. Two outcomes:
    #   * MAC already known over IPv4 → annotate that host, no new row.
    #   * MAC new (or IPv6-only)      → its own row, presence + MAC only.
    # A neighbour whose address is a privacy address carries no MAC to merge on
    # and is dropped rather than guessed at: an unmergeable row would show up as
    # a phantom extra device every sweep, which is the failure this tier must
    # not have.
    ipv6_by_mac: dict[str, str] = {}
    ipv6_only: list = []
    if not _stop():
        if on_progress:
            on_progress("ipv6", 0, total, "probing IPv6 neighbours…", True)
        # Compare on hex digits alone. The two tiers learn the same MAC in
        # different spellings — Windows' ARP cache yields "cc-2d-21-a1-b2-c3"
        # and the neighbour cache "cc:2d:21:a1:b2:c3" — so a plain lowercase
        # comparison never matches, and every dual-stack host is reported
        # twice: once per address family, as two unrelated devices.
        known_macs = {ipv6_nd._mac_key(m) for _, m, _, _ in alive_map.values() if m}
        known_macs.discard("")
        for nb in _ipv6.discover_ipv6(should_stop):
            if not nb.mac:
                continue
            mac_l = ipv6_nd._mac_key(nb.mac)
            # Keep the first address seen for a MAC. A host can hold several
            # IPv6 addresses; the neighbour cache lists the link-local one
            # first, and that is the address that identifies the interface.
            if mac_l not in ipv6_by_mac:
                ipv6_by_mac[mac_l] = nb.ip
            if mac_l not in known_macs:
                ipv6_only.append(nb)
        if on_progress:
            on_progress("ipv6", total, total,
                        f"IPv6 found {len(ipv6_by_mac)} neighbours", True)

    # ── Tier 6: SNMP (S6 P6.6) — opt-in, and off unless it is asked for ──
    # Runs against the *alive set*, not the subnet. Every other tier above has
    # already established who is actually here, so querying the full address
    # range would mean sending UDP to a few hundred addresses that nothing
    # answered — a timeout each, and a much noisier footprint, for no host this
    # tier could enrich.
    #
    # Placed before the scan loop so each host arrives at
    # `_scan_and_fingerprint_host` with its answer already in hand, and the
    # classifier sees `sysDescr` alongside the ports rather than after them.
    snmp_map: dict = {}
    if snmp and not _stop():
        if on_progress:
            on_progress("snmp", 0, total, "querying SNMP agents…", True)
        try:
            from backend.core import snmp as _snmp
            snmp_map = _snmp.query_hosts(list(alive_map.keys()),
                                         should_stop=_stop)
        except Exception:
            # Consistent with every other enrichment tier: a failure here costs
            # the extra facts, never the scan.
            snmp_map = {}
        if on_progress:
            on_progress("snmp", total, total,
                        f"SNMP answered by {len(snmp_map)} hosts", True)

    results: list[DiscoveredHost] = []
    alive_items = list(alive_map.items())
    for idx, (ip, (ms, mac, disc_method, ttl)) in enumerate(alive_items):
        # The dominant cost in a scan: each host here does TCP connects, banner
        # reads and possibly a TLS handshake. Checked per host so Stop lands
        # within one host's scan rather than the whole remaining list.
        if _stop():
            break
        if on_progress:
            on_progress("scan", idx, len(alive_items), ip, True)

        is_gw   = (ip == gateway_ip)
        is_self = (ip == local_ip)
        host = _mod()._scan_and_fingerprint_host(
            ip, mac, is_gw, is_self, disc_method, ttl, ms,
            mdns_rec=mdns_map.get(ip),
            passive_rec=passive_map.get(ip),
            snmp_rec=snmp_map.get(ip),
        )
        # Same NIC, other address family — an extra fact on a host already
        # fully classified by the IPv4 path. Nothing else about it changes.
        if mac:
            host.ipv6 = ipv6_by_mac.get(ipv6_nd._mac_key(mac), "")
        results.append(host)

    # IPv6-only hosts: found by neighbour discovery, absent from every IPv4
    # tier. Reported as presence + MAC and nothing more — no ports, no OS, no
    # inferred type. They were never port-scanned, so claiming otherwise would
    # be inventing evidence; `_ipv6_host` builds only what ND actually proved.
    for nb in ipv6_only:
        if _stop():
            break
        results.append(ipv6_nd._ipv6_host(nb))

    # Determine overall mode label for the UI
    if mode == "arp_scapy":
        ui_mode = "arp_scapy"
    elif arp_entries:
        ui_mode = "arp_table"
    else:
        ui_mode = "ping"

    return results, ui_mode, (gateway_ip, gw_detected)
