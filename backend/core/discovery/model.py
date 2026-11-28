"""The one record every tier and enrichment step produces or annotates."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class DiscoveredHost:
    ip: str
    hostname: str = ""              # raw reverse-DNS name, e.g. "tv.lan"
    mac: str = ""
    vendor: str = ""               # manufacturer from MAC OUI, e.g. "LG" (brand)
    model_hint: str = ""           # model/product from banners/UPnP, e.g. "webOS TV" (R2)
    custom_name: str = ""          # name the device/owner set (NetBIOS / UPnP friendlyName)
    latency_ms: float = 0.0
    open_ports: list = field(default_factory=list)
    device_type: str = "host"
    os_hint: str = ""
    risk_level: str = "none"
    confidence: str = "unknown"     # classification confidence: high|medium|low|unknown (R2)
    is_gateway: bool = False
    is_self: bool = False
    discovery_method: str = "ping"  # "arp_scapy" | "arp_table" | "ping" | "tcp" | "ipv6_nd"
    # S6 P6.5: the host's IPv6 address, when the neighbour-discovery tier saw
    # one. On a host also found over IPv4 this is an extra fact about a known
    # device; on an IPv6-only host it *is* `ip`, and the row exists only because
    # this tier found it.
    ipv6: str = ""
    device_name: str = ""           # computed best display name (custom_name > hostname > vendor)
    # R5: deeper opt-in recon facts (empty unless the probe found something).
    http_tech: list = field(default_factory=list)   # web-tech tags, e.g. ["nginx", "php"]
    tls_issuer: str = ""            # TLS cert issuer org/CN
    tls_self_signed: bool = False   # cert is self-signed (device/appliance signal)
    mdns_name: str = ""             # Bonjour friendly/host name (local segment only)
    mdns_services: list = field(default_factory=list)  # mDNS service types, e.g. ["_ipp"]
    # S6 P6.6: the device's own SNMP answers. Non-empty *only* on a scan the
    # operator opted into — SNMP is active querying and never runs by default,
    # so an empty pair here means "not asked" far more often than "no agent".
    # The UI must not present the absence as evidence of anything.
    snmp_descr: str = ""            # sysDescr.0 — make/model/firmware, first-hand
    snmp_name: str = ""             # sysName.0 — administrator-set device name
    # S2 A: facts the passive sensor overheard rather than asked for. Populated
    # only when the listener has actually observed this IP announcing itself.
    passive_names: list = field(default_factory=list)      # names heard on the wire
    passive_protocols: list = field(default_factory=list)  # ["mdns", "ssdp", …]
    first_seen: float = 0.0         # unix ts, first time this host was overheard
    last_seen: float = 0.0          # unix ts, most recent packet from it
    sightings: int = 0              # announcements overheard (0 = never heard)
    # S2 C: identity facts read from the MAC's own flag bits and the observed
    # TTL — available even for hosts that answer no probe and resolve to no
    # vendor. `mac_randomized` is the headline: when True, an empty `vendor` is
    # the *correct* answer (nothing is registered behind the address), not a
    # lookup failure, and the UI must say so instead of showing a blank.
    mac_randomized: bool = False    # MAC is locally administered (self-generated)
    mac_kind: str = "unknown"       # "global" | "local" | "multicast" | "unknown"
    identity_note: str = ""         # honest label, e.g. the "Private device …" line
    ttl_initial: int = 0            # inferred initial TTL (64/128/255), 0 = unknown
    ttl_hops: int = 0               # router hops implied by initial - observed
    # S2 D: for `is_self` only — how the local machine's type was established.
    # "" on every other host, because no other host can be asked directly.
    type_source: str = ""           # "chassis" | "hw.model" | "" (classifier)
    type_evidence: str = ""         # raw value read, e.g. "chassis 10"
    # S3 Phase 3 (job 7): which evidence tier produced `os_hint` — one of the
    # `OS_SOURCE_*` constants, "" when no signal named an OS. Everything except
    # `self` is inference; the UI marks it as such rather than presenting a TTL
    # guess with the same weight as a host that named its own OS in a banner.
    os_source: str = ""
