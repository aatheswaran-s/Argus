"""Synthetic network generator — fake devices for testing the graph at scale.

**This never runs during a real scan.** It exists because the graph work in
Session 2 Phase E (semantic zoom, clustering, jitter-free layout) makes promises
about 100+ device networks, and the only network available to develop against
has about seven devices on it. Without this, "the map handles 500 nodes" would
be an untested claim — exactly the kind of thing PREREQUISITE forbids asserting.

So: this invents plausible devices and hands back real `DiscoveredHost` objects,
which the network discovery API serialises through the *same* `_host_node` path
a genuine scan uses. The browser cannot tell the difference, which is the point
— what you see rendering at 500 nodes is the real renderer under real load, not
a mock.

Design constraints that matter:

- **Deterministic.** Seeded RNG, so `generate(200, seed=1)` is byte-identical
  every call. A layout bug that only appears at one particular arrangement of
  nodes stays reproducible instead of vanishing on reload.
- **Plausible, not uniform.** A network of 500 identical laptops would make
  clustering look great and prove nothing. The type mix, risk skew and
  randomized-MAC rate below are modelled on what the Session 2 investigation
  actually measured on a live network, so the fake data stresses the same code
  paths the real data does.
- **Never fabricates certainty.** Synthetic hosts carry the same honest
  `confidence` distribution as real ones — including `unknown` — because a
  generator that only emits high-confidence devices would hide every rendering
  bug in the low-confidence path.
"""
from __future__ import annotations

import random

from backend.core.network import DiscoveredHost

# Device mix, as weights. Modelled on a corporate segment rather than the
# author's bedroom: phones dominate a home network, but Argus's actual target
# environment is chattier and more varied, and the graph has to survive that.
_TYPE_WEIGHTS = [
    ("desktop", 26),
    ("laptop",  22),
    ("mobile",  18),
    ("iot",     10),
    ("server",   8),
    ("printer",  5),
    ("tv",       4),
    ("unknown",  7),
]

# Risk skew. Most hosts are clean; a minority carry real findings. A uniform
# distribution would make the risk-coloured glyphs read as noise and would not
# match what a scan of a maintained network looks like.
_RISK_WEIGHTS = [("none", 62), ("low", 20), ("medium", 12), ("high", 6)]

# Confidence skew, per the R2 classifier's real behaviour: thin or conflicting
# signals must yield `unknown` rather than a confident wrong guess, so a healthy
# share of unknowns here is correct, not a defect in the generator.
_CONF_WEIGHTS = [("high", 40), ("medium", 30), ("low", 18), ("unknown", 12)]

# Ports that plausibly belong to each type. Used so a "server" looks like a
# server in the detail panel — the port list drives edge weight in the graph,
# so uniform port counts would flatten a visual signal the phase is testing.
_PORTS_BY_TYPE = {
    "desktop": [135, 139, 445, 3389],
    "laptop":  [135, 139, 445],
    "mobile":  [],
    "iot":     [80, 1900],
    "server":  [22, 80, 443, 3306, 8080],
    "printer": [80, 515, 631, 9100],
    "tv":      [80, 1900, 8008, 8009],
    "unknown": [],
}

# Vendors that map to a real OUI-style brand. Devices with a randomized MAC get
# no vendor at all — that is the Phase C finding, and the graph must render it.
_VENDORS = [
    "Dell Inc.", "Hewlett Packard", "Lenovo", "ASUSTek", "Intel Corporate",
    "AzureWave", "Cisco Systems", "Ubiquiti", "TP-Link", "Raspberry Pi",
    "Brother Industries", "Samsung Electronics", "LG Electronics",
]

_OS_BY_TYPE = {
    "desktop": "Windows",
    "laptop":  "Windows",
    "mobile":  "Linux (Android)",
    "iot":     "Linux (embedded)",
    "server":  "Linux",
    "printer": "Embedded",
    "tv":      "Linux (embedded)",
    "unknown": "",
}


def _weighted(rng: random.Random, weights: list[tuple[str, int]]) -> str:
    """Pick one label from (label, weight) pairs."""
    total = sum(w for _, w in weights)
    roll = rng.randrange(total)
    upto = 0
    for label, weight in weights:
        upto += weight
        if roll < upto:
            return label
    return weights[-1][0]


def _fake_mac(rng: random.Random, randomized: bool) -> str:
    """Build a MAC whose *flag bits* are honest.

    Phase C reads bit 1 of octet 0 (0x02, the U/L bit) to decide whether an
    address is self-generated. If this generator ignored that bit, every
    synthetic "private device" would still resolve to a vendor and the
    concealment rendering would never be exercised. So the bit is set or
    cleared deliberately, and the multicast bit (0x01) is always cleared —
    a group address is not a device identity.
    """
    first = rng.randrange(256)
    first &= ~0x01                      # never multicast
    first = (first | 0x02) if randomized else (first & ~0x02)
    rest = [rng.randrange(256) for _ in range(5)]
    return "-".join(f"{b:02x}" for b in [first] + rest)


def _segment_plan(count: int) -> list[int]:
    """Decide how many hosts live in each /24, as a list of segment sizes.

    Packing 254 hosts into a /24 before opening the next one is what a naive
    `divmod` does, and it produces two enormous near-identical clusters at 500
    nodes — which makes semantic zoom look useless, because collapsing 500
    devices into 2 identical blobs conveys nothing.

    Real segmented networks are not uniformly dense: a VLAN might hold 8
    printers or 90 desktops. So segments are *uneven*, sized around a target of
    ~28 hosts, which gives a 500-node network roughly 18 clusters of visibly
    differing size — enough for the grouped view to actually say something.
    """
    if count < 1:
        return []
    # Deliberately not seeded from the caller's RNG: the plan must be identical
    # for a given count regardless of seed, so cluster *structure* stays
    # comparable when only the device mix changes.
    rng = random.Random(count * 7919)
    sizes: list[int] = []
    remaining = count
    while remaining > 0:
        size = min(remaining, max(4, int(rng.gauss(28, 14))))
        sizes.append(size)
        remaining -= size
    return sizes


def generate(count: int, seed: int = 1, base: str = "10.99") -> list[DiscoveredHost]:
    """Return `count` synthetic hosts, deterministic for a given `seed`.

    The first host is always the gateway, so the graph has the anchor its
    concentric/tree layouts expect. Addresses are laid out across several /24s
    under `base` (10.99.0.x, 10.99.1.x, …), unevenly sized — see
    `_segment_plan`. Semantic zoom groups on the /24, so this is what gives the
    grouped view more than one meaningful thing to draw.
    """
    if count < 1:
        return []

    rng = random.Random(seed)
    hosts: list[DiscoveredHost] = []

    # Flatten the segment plan into a per-host (segment, offset) address list.
    addresses: list[tuple[int, int]] = []
    for seg, size in enumerate(_segment_plan(count)):
        for offset in range(size):
            addresses.append((seg, offset))

    for i in range(count):
        segment, offset = addresses[i]
        ip = f"{base}.{segment}.{offset + 1}"

        if i == 0:
            # The gateway. Pinned to a router with a real vendor and high
            # confidence, because a gateway that reads "unknown" would make
            # every layout root off a question mark.
            hosts.append(DiscoveredHost(
                ip=ip, hostname="gateway.local", mac=_fake_mac(rng, False),
                vendor="Ubiquiti", device_type="router", os_hint="Linux (embedded)",
                risk_level="none", confidence="high", is_gateway=True,
                open_ports=[53, 80, 443], latency_ms=round(rng.uniform(0.4, 2.0), 1),
                discovery_method="arp_table", device_name="Gateway",
                mac_kind="global", ttl_initial=64, ttl_hops=1,
            ))
            continue

        dtype = _weighted(rng, _TYPE_WEIGHTS)
        risk  = _weighted(rng, _RISK_WEIGHTS)
        conf  = _weighted(rng, _CONF_WEIGHTS)

        # Randomized MACs cluster on personal devices — phones and laptops
        # default to it, infrastructure does not. Matching that here keeps the
        # Phase C "concealed printer" trap testable: if the generator randomized
        # uniformly, a bug that mislabels concealed infrastructure would hide.
        randomized = (
            rng.random() < (0.85 if dtype == "mobile" else
                            0.35 if dtype == "laptop" else 0.05)
        )
        mac = _fake_mac(rng, randomized)

        # A randomized MAC is registered to nobody, so there is genuinely no
        # vendor to show. Leaving this blank is the correct answer, not a gap.
        vendor = "" if randomized else rng.choice(_VENDORS)

        pool = _PORTS_BY_TYPE.get(dtype, [])
        ports = sorted(rng.sample(pool, rng.randint(0, len(pool)))) if pool else []

        # Higher-risk hosts plausibly expose more; keep the correlation so edge
        # weight (driven by port count) and risk colour agree on the map.
        if risk in ("medium", "high") and pool:
            ports = sorted(set(ports) | {rng.choice(pool)})

        hostname = "" if randomized and rng.random() < 0.6 else f"host-{i:03d}.local"

        hosts.append(DiscoveredHost(
            ip=ip,
            hostname=hostname,
            mac=mac,
            vendor=vendor,
            device_type=dtype,
            os_hint=_OS_BY_TYPE.get(dtype, ""),
            risk_level=risk,
            confidence=conf,
            open_ports=ports,
            latency_ms=round(rng.uniform(0.5, 45.0), 1),
            discovery_method=rng.choice(["arp_table", "ping", "tcp", "passive"]),
            device_name=hostname.split(".")[0] if hostname else "",
            mac_randomized=randomized,
            mac_kind="local" if randomized else "global",
            identity_note=(
                "Private device · randomized MAC — concealing manufacturer"
                if randomized else ""
            ),
            ttl_initial=rng.choice([64, 128, 255]),
            ttl_hops=rng.randint(1, 3),
        ))

    return hosts


def build_payload(count: int, seed: int = 1) -> dict:
    """Build a full `done`-event payload: nodes, edges and stats.

    Mirrors the shape `start_discovery` emits so the frontend renders synthetic
    data through exactly the same path as a real scan. Kept here rather than in
    the API module so it is unit-testable without standing up FastAPI.
    """
    # Imported here, not at module scope: backend.api.network_discovery imports
    # this module for the dev route, so a top-level import would be circular.
    from backend.api.network_discovery import _host_node

    hosts = generate(count, seed=seed)
    gateway_ip = hosts[0].ip if hosts else ""

    nodes = []
    for h in hosts:
        node = _host_node(h)
        node["is_gateway"]       = h.is_gateway
        node["gateway_detected"] = True
        node["synthetic"]        = True   # so the UI can label the map honestly
        nodes.append(node)

    edges = [
        {"source": h.ip, "target": gateway_ip}
        for h in hosts if h.ip != gateway_ip and gateway_ip
    ]

    stats = {
        "total":      len(hosts),
        "risky":      sum(1 for h in hosts if h.risk_level in ("medium", "high")),
        "ports":      sum(len(h.open_ports) for h in hosts),
        "subnet":     "10.99.0.0/16 (synthetic)",
        "mode":       "synthetic",
        "scan_scope": "local",
        "synthetic":  True,
        "message": (
            f"SYNTHETIC DATA — {len(hosts)} invented devices for graph testing. "
            "Nothing here was discovered on a real network."
        ),
    }
    return {"nodes": nodes, "edges": edges, "stats": stats}
