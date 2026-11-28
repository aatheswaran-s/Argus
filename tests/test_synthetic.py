"""Tests for the synthetic network generator (S2 Phase E).

The generator exists so the graph's scale claims are testable. That only holds
if the generator itself is trustworthy, so these tests check the properties the
graph work actually depends on: determinism (a layout bug must reproduce), a
realistic mix (uniform data would hide bugs), correct MAC flag bits (the Phase C
concealment path must be exercised), and a payload shaped exactly like a real
scan's (otherwise the renderer is not under real load).
"""
from __future__ import annotations

from collections import Counter

import pytest

from backend.core.identity import mac_identity
from backend.core.synthetic import build_payload, generate


# ---------------------------------------------------------------------------
# Basic shape
# ---------------------------------------------------------------------------

def test_generates_requested_count():
    assert len(generate(50)) == 50
    assert len(generate(200)) == 200
    assert len(generate(500)) == 500


def test_zero_and_negative_yield_empty():
    assert generate(0) == []
    assert generate(-5) == []


def test_single_host_is_the_gateway():
    hosts = generate(1)
    assert len(hosts) == 1
    assert hosts[0].is_gateway is True


def test_first_host_is_always_the_gateway():
    """Layouts root on the gateway; without one the map has no anchor."""
    for size in (1, 10, 200):
        hosts = generate(size)
        assert hosts[0].is_gateway is True
        assert hosts[0].device_type == "router"
        # Exactly one gateway, or edges would point at several hubs.
        assert sum(h.is_gateway for h in hosts) == 1


def test_gateway_is_confidently_identified():
    """A gateway rendering as 'unknown' would root every layout on a '?'."""
    gw = generate(100)[0]
    assert gw.confidence == "high"
    assert gw.vendor
    assert gw.device_name


# ---------------------------------------------------------------------------
# Determinism — a layout bug must reproduce
# ---------------------------------------------------------------------------

def test_same_seed_is_identical():
    a = generate(120, seed=42)
    b = generate(120, seed=42)
    assert [h.ip for h in a] == [h.ip for h in b]
    assert [h.mac for h in a] == [h.mac for h in b]
    assert [h.device_type for h in a] == [h.device_type for h in b]
    assert [h.risk_level for h in a] == [h.risk_level for h in b]
    assert [h.open_ports for h in a] == [h.open_ports for h in b]


def test_different_seeds_differ():
    a = generate(120, seed=1)
    b = generate(120, seed=2)
    assert [h.device_type for h in a] != [h.device_type for h in b]


def test_payload_is_deterministic():
    assert build_payload(80, seed=9) == build_payload(80, seed=9)


# ---------------------------------------------------------------------------
# Addressing
# ---------------------------------------------------------------------------

def test_ips_are_unique():
    hosts = generate(500)
    assert len({h.ip for h in hosts}) == 500


def test_ips_are_valid_dotted_quads():
    import ipaddress
    for h in generate(300):
        ipaddress.IPv4Address(h.ip)   # raises if malformed


def test_host_octet_never_zero_or_broadcast():
    """.0 and .255 are not assignable host addresses."""
    for h in generate(600):
        last = int(h.ip.split(".")[-1])
        assert 1 <= last <= 254


def test_spans_multiple_subnets_for_clustering():
    """Semantic zoom groups by /24 — one group would not exercise it."""
    hosts = generate(500)
    subnets = {".".join(h.ip.split(".")[:3]) for h in hosts}
    assert len(subnets) >= 2


def test_large_network_yields_many_clusters():
    """Regression: packing 254 hosts per /24 before opening the next one gave
    500 nodes just *two* near-identical clusters, which makes the grouped view
    convey nothing. Segments are now uneven and ~28 hosts on average."""
    subnets = Counter(".".join(h.ip.split(".")[:3]) for h in generate(500))
    assert len(subnets) >= 10, f"only {len(subnets)} clusters — grouping is useless"


def test_segment_sizes_vary():
    """Uniform segments make every cluster the same size, so the size channel
    carries no information."""
    sizes = list(Counter(".".join(h.ip.split(".")[:3])
                         for h in generate(500)).values())
    assert len(set(sizes)) > 3, "segment sizes are too uniform to be useful"


def test_no_segment_exceeds_a_24():
    """A /24 holds 254 usable addresses; more would collide."""
    for count in Counter(".".join(h.ip.split(".")[:3])
                         for h in generate(600)).values():
        assert count <= 254


def test_cluster_structure_is_stable_across_seeds():
    """Segment sizing is seeded on the count, not the caller's seed, so cluster
    *structure* stays comparable when only the device mix changes."""
    a = Counter(".".join(h.ip.split(".")[:3]) for h in generate(300, seed=1))
    b = Counter(".".join(h.ip.split(".")[:3]) for h in generate(300, seed=99))
    assert a == b


def test_respects_custom_base():
    for h in generate(20, base="172.16"):
        assert h.ip.startswith("172.16.")


# ---------------------------------------------------------------------------
# MAC flag bits — must agree with the real Phase C reader
# ---------------------------------------------------------------------------

def test_mac_randomized_flag_matches_identity_reader():
    """The generator's claim and core/identity's reading must never disagree.

    If they did, synthetic 'private devices' would still resolve to a vendor and
    the concealment rendering would go untested.
    """
    for h in generate(400, seed=3):
        ident = mac_identity(h.mac)
        assert ident.randomized == h.mac_randomized, h.mac
        assert ident.kind == h.mac_kind, h.mac


def test_no_synthetic_mac_is_multicast():
    """A group address is not a device identity (the Phase C trap)."""
    for h in generate(400, seed=5):
        assert mac_identity(h.mac).multicast is False


def test_randomized_hosts_have_no_vendor():
    """Nothing is registered behind a self-generated address."""
    for h in generate(400):
        if h.mac_randomized:
            assert h.vendor == ""
            assert h.identity_note


def test_non_randomized_hosts_have_a_vendor():
    for h in generate(400):
        if not h.mac_randomized:
            assert h.vendor != ""


def test_macs_are_well_formed():
    for h in generate(200):
        parts = h.mac.split("-")
        assert len(parts) == 6
        assert all(len(p) == 2 and int(p, 16) >= 0 for p in parts)


# ---------------------------------------------------------------------------
# Realistic mix — uniform data would hide rendering bugs
# ---------------------------------------------------------------------------

def test_type_mix_is_varied():
    types = Counter(h.device_type for h in generate(500))
    # Every canonical type the renderer has a glyph for should appear, or the
    # glyph for a missing type never gets drawn under load.
    for expected in ("desktop", "laptop", "mobile", "iot", "server",
                     "printer", "tv", "unknown", "router"):
        assert types[expected] > 0, f"{expected} never generated"


def test_all_risk_levels_present():
    """Risk drives glyph colour and edge colour — all four must render."""
    risks = Counter(h.risk_level for h in generate(500))
    for level in ("none", "low", "medium", "high"):
        assert risks[level] > 0


def test_all_confidence_levels_present():
    """Including 'unknown' — a generator emitting only confident hosts would
    hide every bug in the low-confidence rendering path."""
    confs = Counter(h.confidence for h in generate(500))
    for level in ("high", "medium", "low", "unknown"):
        assert confs[level] > 0


def test_most_hosts_are_clean():
    """A map where everything is red carries no signal."""
    hosts = generate(500)
    clean = sum(1 for h in hosts if h.risk_level == "none")
    assert clean > len(hosts) * 0.4


def test_mobiles_randomize_more_than_infrastructure():
    """Matches the measured reality; keeps the 'concealed printer' trap live."""
    hosts = generate(600, seed=11)
    mobile = [h for h in hosts if h.device_type == "mobile"]
    infra  = [h for h in hosts if h.device_type in ("printer", "server", "iot")]
    mob_rate   = sum(h.mac_randomized for h in mobile) / max(len(mobile), 1)
    infra_rate = sum(h.mac_randomized for h in infra) / max(len(infra), 1)
    assert mob_rate > infra_rate


def test_ports_are_plausible_for_type():
    """Port lists drive edge weight, so they must not be arbitrary."""
    allowed = {
        "desktop": {135, 139, 445, 3389},
        "server":  {22, 80, 443, 3306, 8080},
        "printer": {80, 515, 631, 9100},
    }
    for h in generate(500):
        if h.device_type in allowed:
            assert set(h.open_ports) <= allowed[h.device_type]


def test_mobiles_expose_no_ports():
    """The Phase A finding: modern phones answer nothing."""
    for h in generate(400):
        if h.device_type == "mobile":
            assert h.open_ports == []


# ---------------------------------------------------------------------------
# Payload shape — must match what a real scan emits
# ---------------------------------------------------------------------------

def test_payload_has_scan_shaped_keys():
    p = build_payload(50)
    assert set(p) == {"nodes", "edges", "stats"}


def test_payload_nodes_carry_every_real_field():
    """The frontend reads these; a missing key renders as undefined."""
    node = build_payload(50)["nodes"][5]
    for key in ("id", "ip", "label", "hostname", "mac", "vendor", "device_type",
                "confidence", "risk_level", "open_ports", "latency_ms",
                "is_gateway", "os_hint", "discovery_method", "mac_randomized",
                "mac_kind", "identity_note", "ttl_initial", "ttl_hops"):
        assert key in node, f"missing {key}"


def test_every_node_is_flagged_synthetic():
    """The UI must be able to label the map honestly."""
    for node in build_payload(60)["nodes"]:
        assert node["synthetic"] is True


def test_stats_are_flagged_and_honest():
    stats = build_payload(200)["stats"]
    assert stats["synthetic"] is True
    assert stats["total"] == 200
    assert "SYNTHETIC" in stats["message"]
    assert "synthetic" in stats["subnet"]


def test_stats_totals_match_the_nodes():
    p = build_payload(300)
    nodes = p["nodes"]
    assert p["stats"]["total"] == len(nodes)
    assert p["stats"]["ports"] == sum(len(n["open_ports"]) for n in nodes)
    assert p["stats"]["risky"] == sum(
        1 for n in nodes if n["risk_level"] in ("medium", "high"))


def test_edges_point_at_the_gateway():
    """Same honest claim the real scan makes: default route, not wiring."""
    p = build_payload(150)
    gw = next(n["id"] for n in p["nodes"] if n["is_gateway"])
    assert len(p["edges"]) == len(p["nodes"]) - 1
    for e in p["edges"]:
        assert e["target"] == gw
        assert e["source"] != gw


def test_edge_endpoints_all_exist():
    """A dangling edge is silently dropped by the renderer — catch it here."""
    p = build_payload(200)
    ids = {n["id"] for n in p["nodes"]}
    for e in p["edges"]:
        assert e["source"] in ids
        assert e["target"] in ids


def test_empty_payload_is_safe():
    p = build_payload(0)
    assert p["nodes"] == []
    assert p["edges"] == []
    assert p["stats"]["total"] == 0


@pytest.mark.parametrize("size", [50, 200, 500])
def test_documented_demo_sizes_all_build(size):
    """The three sizes the phase promises must actually work."""
    p = build_payload(size)
    assert len(p["nodes"]) == size
    assert len(p["edges"]) == size - 1
