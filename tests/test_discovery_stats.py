"""Session 3 Phase 7 (job 6): the discovery sidebar's stats must be checkable.

The report that produced this: a scan of five hosts showed "6 open ports" with
no obvious device to attribute them to, and it was unclear whether that was a
real aggregate or a stale count surviving from a previous scan.

Root cause, found here rather than assumed: **the count was correct** — a real
sum over the hosts — but two things made it unverifiable from the sidebar.

  1. `stats["total"]` was `len(hosts)`, while the map draws `nodes`, which also
     contains the *inferred gateway* appended when the real gateway does not
     answer the scan. So the sidebar said five devices while six were on
     screen, and a Total that disagrees with the visible map makes every other
     number in the block look suspect.
  2. Nothing attributed the port total to any device. With three of five hosts
     showing zero ports, "6" reads as arriving from nowhere.

These tests pin both halves, and the boundary that keeps the fix honest: the
inferred gateway counts toward Total (it is a device on the map) but must NOT
count toward `risky` or `by_method`, because it was never probed — inventing a
finding for it would be the opposite of the fix.
"""
from unittest.mock import patch

import pytest

from backend.api.network_discovery import _build_local_map
from backend.core.network import DiscoveredHost


def host(ip, ports=(), **kw):
    return DiscoveredHost(ip=ip, open_ports=list(ports), **kw)


# The user's scenario: five hosts, three of them with open ports totalling 6,
# and a gateway that did not answer.
HOSTS = [
    host("192.168.0.10", (80, 443)),
    host("192.168.0.11", (22,)),
    host("192.168.0.12", (139, 445, 3389)),
    host("192.168.0.13"),
    host("192.168.0.14"),
]


def build(hosts=None, gateway="192.168.0.1", detected=True):
    # S5 P4: the gateway is now handed to `_build_local_map` by
    # `discover_network` — the one that classified against it — instead of
    # being detected a second time inside the builder. So it is passed here
    # rather than patched.
    with patch("backend.api.network_discovery.record_sighting"):
        return _build_local_map(HOSTS if hosts is None else hosts,
                                "192.168.0.0/24", "arp_table",
                                (gateway, detected))


# ── Total must describe the map ──────────────────────────────────────────

def test_total_counts_the_inferred_gateway_node():
    """The bug: six nodes drawn, five reported."""
    payload = build()
    assert len(payload["nodes"]) == 6, "inferred gateway should be on the map"
    assert payload["stats"]["total"] == 6


def test_total_matches_node_count_when_the_gateway_answered():
    """No inferred node is added, so nothing changes on the ordinary path."""
    payload = build(gateway="192.168.0.10")
    assert len(payload["nodes"]) == 5
    assert payload["stats"]["total"] == 5


def test_total_matches_node_count_with_no_gateway_at_all():
    payload = build(gateway="", detected=False)
    assert payload["stats"]["total"] == len(payload["nodes"]) == 5


def test_inferred_gateway_is_not_counted_as_a_discovery_or_a_risk():
    """The boundary that keeps the fix from overclaiming.

    It is drawn, so it counts as a device. It was never probed, so it has no
    discovery method and no assessed risk — counting it in either would state
    a finding Argus does not have.
    """
    payload = build()
    stats = payload["stats"]
    assert sum(stats["by_method"].values()) == 5
    assert stats["risky"] == 0
    gw = [n for n in payload["nodes"] if n.get("gateway_inferred")]
    assert len(gw) == 1
    assert gw[0]["open_ports"] == []


# ── The port total must be attributable ──────────────────────────────────

def test_ports_aggregate_is_the_real_sum():
    """The reported number was never wrong — this pins that it stays right."""
    assert build()["stats"]["ports"] == 6


def test_ports_by_host_accounts_for_every_counted_port():
    stats = build()["stats"]
    assert sum(e["count"] for e in stats["ports_by_host"]) == stats["ports"]


def test_ports_by_host_names_the_devices():
    by_host = build()["stats"]["ports_by_host"]
    assert [e["ip"] for e in by_host] == [
        "192.168.0.12", "192.168.0.10", "192.168.0.11"]
    assert [e["count"] for e in by_host] == [3, 2, 1]


def test_ports_by_host_omits_devices_with_no_open_ports():
    """A row of zeros is noise; the aggregate already says nothing was found."""
    by_host = build()["stats"]["ports_by_host"]
    listed = {e["ip"] for e in by_host}
    assert "192.168.0.13" not in listed
    assert "192.168.0.14" not in listed


def test_ports_by_host_is_sorted_by_count_then_ip():
    """Sorted server-side so the sidebar's top-N slice is the top contributors."""
    hosts = [host("192.168.0.20", (80,)), host("192.168.0.5", (22,)),
             host("192.168.0.30", (80, 443, 22))]
    by_host = build(hosts)["stats"]["ports_by_host"]
    assert [(e["ip"], e["count"]) for e in by_host] == [
        ("192.168.0.30", 3), ("192.168.0.5", 1), ("192.168.0.20", 1)]


def test_ports_by_host_is_empty_when_nothing_is_open():
    hosts = [host("192.168.0.10"), host("192.168.0.11")]
    stats = build(hosts)["stats"]
    assert stats["ports"] == 0
    assert stats["ports_by_host"] == []


@pytest.mark.parametrize("gateway", ["192.168.0.1", "192.168.0.10", ""])
def test_attribution_holds_whichever_gateway_case_applies(gateway):
    """The two fixes are independent: attribution must not depend on the
    gateway path, which is what `total` was wrong about."""
    stats = build(gateway=gateway)["stats"]
    assert sum(e["count"] for e in stats["ports_by_host"]) == stats["ports"] == 6
