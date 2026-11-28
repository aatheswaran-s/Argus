"""Tests for S6 6.4 — harvest what's already fetched.

The phase adds **no new network traffic**. Two sources of identity that Argus
was already paying for were being parsed past and dropped:

* mDNS TXT records, arriving in the same burst responses ``discover_mdns``
  already collects (the ``_TYPE_TXT`` constant existed but was never read).
* The UPnP description XML, which ``_upnp_name`` downloaded in full and then
  threw away everything but ``<friendlyName>``.

``test_mdns.py`` owns the TXT wire format. This file covers what Argus *does*
with both harvests: how they merge into a ``ServiceInfo``, where they rank in
``model_hint``, and — the constraint that matters — that the widened UPnP
endpoint list does not turn into extra requests on hosts that never needed
them. ``TestUpnpFetchCost`` pins that by **counting requests**, not by reading
output, the same way 6.3 pinned its probe budget.
"""
import pytest

from backend.core import mdns, network
from backend.core.fingerprint import ServiceInfo


# ---------------------------------------------------------------------------
# UPnP description XML — pure parsing
# ---------------------------------------------------------------------------

# A realistic root description, shaped like the one the user's router serves.
_ROUTER_XML = """<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <specVersion><major>1</major><minor>0</minor></specVersion>
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <friendlyName>Tenda Web Master</friendlyName>
    <manufacturer>Tenda</manufacturer>
    <modelName>AC10</modelName>
    <modelNumber>Model Number</modelNumber>
    <serialNumber>00000000</serialNumber>
    <deviceList>
      <device>
        <friendlyName>WANDevice</friendlyName>
        <modelName>WAN Device</modelName>
      </device>
    </deviceList>
  </device>
</root>"""


class TestParseUpnpDescription:
    def test_reads_identity_fields(self):
        desc = network.parse_upnp_description(_ROUTER_XML)
        assert desc["friendlyName"] == "Tenda Web Master"
        assert desc["manufacturer"] == "Tenda"
        assert desc["modelName"] == "AC10"

    def test_root_device_wins_over_embedded_children(self):
        """A root description embeds child <device> entries; the root is the box."""
        desc = network.parse_upnp_description(_ROUTER_XML)
        assert desc["friendlyName"] != "WANDevice"
        assert desc["modelName"] != "WAN Device"

    def test_placeholder_fields_are_dropped(self):
        """Firmware ships the SDK's sample text; reporting it would invent a fact."""
        desc = network.parse_upnp_description(_ROUTER_XML)
        assert "modelNumber" not in desc          # was the literal "Model Number"

    @pytest.mark.parametrize("junk", [
        "Model Name", "unknown", "N/A", "  default  ", "<ModelName>",
        "Insert Model Name Here", "TBD", "generic upnp device",
    ])
    def test_placeholder_variants(self, junk):
        xml = f"<root><device><modelName>{junk}</modelName></device></root>"
        assert network.parse_upnp_description(xml) == {}

    def test_real_model_containing_a_placeholder_word_survives(self):
        """The match is on the whole value, not a substring — 'Model 5' is real."""
        xml = "<root><device><modelName>Archer Model 5</modelName></device></root>"
        assert network.parse_upnp_description(xml)["modelName"] == "Archer Model 5"

    def test_entities_are_unescaped(self):
        xml = "<root><device><friendlyName>Bob&amp;Alice&#39;s TV</friendlyName></device></root>"
        assert network.parse_upnp_description(xml)["friendlyName"] == "Bob&Alice's TV"

    def test_whitespace_and_newlines_collapsed(self):
        xml = "<root><device><modelName>\n   AC10\n   Pro  </modelName></device></root>"
        assert network.parse_upnp_description(xml)["modelName"] == "AC10 Pro"

    def test_attributes_on_tag_are_tolerated(self):
        xml = '<root><device><modelName xml:lang="en">AC10</modelName></device></root>'
        assert network.parse_upnp_description(xml)["modelName"] == "AC10"

    def test_value_is_length_capped(self):
        xml = "<root><device><modelName>" + "A" * 500 + "</modelName></device></root>"
        assert len(network.parse_upnp_description(xml)["modelName"]) <= 120

    def test_empty_and_garbage_never_raise(self):
        assert network.parse_upnp_description("") == {}
        assert network.parse_upnp_description("not xml at all") == {}
        assert network.parse_upnp_description("<root><device>") == {}

    def test_hostile_input_never_raises(self):
        import random
        rng = random.Random(6041)
        alphabet = "<>/&;#\"' abcMODELName\x00\xff"
        for _ in range(200):
            blob = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 200)))
            assert isinstance(network.parse_upnp_description(blob), dict)

    def test_billion_laughs_is_not_expanded(self):
        """A regex read, not an XML tree parse — entity bombs are inert text."""
        bomb = (
            '<!DOCTYPE root [<!ENTITY a "AAAAAAAAAA">'
            '<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">'
            '<!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]>'
            '<root><device><modelName>&c;</modelName></device></root>'
        )
        desc = network.parse_upnp_description(bomb)
        # Whatever it returns, it must be bounded and must not have expanded.
        assert len(desc.get("modelName", "")) <= 120


class TestUpnpModel:
    def test_manufacturer_is_prepended(self):
        assert network._upnp_model({"manufacturer": "Tenda", "modelName": "AC10"}) == "Tenda AC10"

    def test_no_stutter_when_model_repeats_make(self):
        got = network._upnp_model({"manufacturer": "Tenda", "modelName": "Tenda AC10"})
        assert got == "Tenda AC10"

    def test_description_is_the_last_resort(self):
        got = network._upnp_model({"modelDescription": "Wireless Router"})
        assert got == "Wireless Router"

    def test_model_name_beats_description(self):
        got = network._upnp_model({"modelName": "AC10", "modelDescription": "Wireless Router"})
        assert got == "AC10"

    def test_manufacturer_alone_is_not_a_model(self):
        """A brand is not a model; claiming otherwise would render 'Model: Tenda'."""
        assert network._upnp_model({"manufacturer": "Tenda"}) == ""

    def test_empty(self):
        assert network._upnp_model({}) == ""


class TestUpnpNameUnchanged:
    """The pre-existing entry point keeps its exact contract."""

    def test_returns_friendly_name(self, monkeypatch):
        monkeypatch.setattr(network, "fetch_upnp_description",
                            lambda ip: {"friendlyName": "Tenda Web Master"})
        assert network._upnp_name("10.0.0.1") == "Tenda Web Master"

    def test_returns_empty_string_when_nothing_found(self, monkeypatch):
        monkeypatch.setattr(network, "fetch_upnp_description", lambda ip: {})
        assert network._upnp_name("10.0.0.1") == ""

    def test_model_only_description_yields_no_name(self, monkeypatch):
        """friendlyName absent → '' , never a fallback to the model."""
        monkeypatch.setattr(network, "fetch_upnp_description",
                            lambda ip: {"modelName": "AC10"})
        assert network._upnp_name("10.0.0.1") == ""


# ---------------------------------------------------------------------------
# The fetch: port 5500 is reachable, and the widened list costs nothing extra
# ---------------------------------------------------------------------------

class _FakeResponse:
    def __init__(self, body: bytes):
        self._body = body

    def read(self, n: int = -1) -> bytes:
        return self._body[:n] if n and n > 0 else self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@pytest.fixture
def urlopen_recorder(monkeypatch):
    """Record every URL fetch_upnp_description asks for; serve a chosen map."""
    import urllib.request

    calls: list[str] = []
    served: dict[str, str] = {}

    def _fake_urlopen(req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        calls.append(url)
        for key, body in served.items():
            if key in url:
                return _FakeResponse(body.encode("utf-8"))
        raise OSError("connection refused")

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)
    return calls, served


class TestFetchUpnpDescription:
    def test_port_5500_is_tried(self, urlopen_recorder):
        """The measured location of the user's router's description document."""
        calls, _served = urlopen_recorder
        network.fetch_upnp_description("192.168.0.1")
        assert any(":5500/" in url for url in calls)

    def test_serves_description_from_5500(self, urlopen_recorder):
        _calls, served = urlopen_recorder
        served[":5500/rootDesc.xml"] = _ROUTER_XML
        desc = network.fetch_upnp_description("192.168.0.1")
        assert desc["modelName"] == "AC10"

    def test_stops_at_first_endpoint_that_parses(self, urlopen_recorder):
        calls, served = urlopen_recorder
        served[":49000/rootDesc.xml"] = _ROUTER_XML
        network.fetch_upnp_description("192.168.0.1")
        assert len(calls) == 1, "must not keep fetching after a hit"

    def test_legacy_endpoints_keep_their_order(self, urlopen_recorder):
        """5500 is appended, so no device changes which endpoint answers it."""
        calls, _served = urlopen_recorder
        network.fetch_upnp_description("192.168.0.1")
        legacy = [u for u in calls if ":5500/" not in u]
        assert legacy[0].endswith(":49000/rootDesc.xml")
        assert ":5500/" not in calls[0]

    def test_all_endpoints_failing_returns_empty(self, urlopen_recorder):
        _calls, _served = urlopen_recorder
        assert network.fetch_upnp_description("192.168.0.1") == {}

    def test_unparseable_body_falls_through_to_next(self, urlopen_recorder):
        calls, served = urlopen_recorder
        served[":49000/"] = "<html>not a description</html>"
        served[":5500/rootDesc.xml"] = _ROUTER_XML
        desc = network.fetch_upnp_description("192.168.0.1")
        assert desc["modelName"] == "AC10"
        assert len(calls) > 1

    def test_never_raises_on_a_hostile_body(self, urlopen_recorder):
        _calls, served = urlopen_recorder
        served[":49000/"] = "\x00\xff<modelName>" * 500
        assert isinstance(network.fetch_upnp_description("192.168.0.1"), dict)


@pytest.fixture
def offline_host(monkeypatch):
    """Stub every network call the device builder makes.

    Returns a ``build(...)`` helper plus the list recording UPnP fetches. The
    banner probe must be stubbed too — leaving it real makes these tests hit
    whatever is actually at the test IP, which silently turns a fetch-count
    assertion into a test of the tester's own LAN.
    """
    from backend.core import scanner

    calls: list[str] = []

    def build(*, open_ports=(), is_gw=False, netbios="", banner=None,
              upnp=None, mdns_rec=None, vendor="Acme", ip="10.0.0.5"):
        monkeypatch.setattr(network, "_quick_scan", lambda _ip: list(open_ports))
        monkeypatch.setattr(network, "_get_hostname", lambda _ip: "")
        monkeypatch.setattr(network, "_netbios_name", lambda _ip: netbios)
        monkeypatch.setattr(network, "_oui_vendor", lambda _mac: vendor)
        monkeypatch.setattr(scanner, "grab_service_info",
                            lambda *a, **k: banner)

        def _fake_fetch(_ip):
            calls.append(_ip)
            return dict(upnp or {})

        monkeypatch.setattr(network, "fetch_upnp_description", _fake_fetch)
        return network._scan_and_fingerprint_host(
            ip, "aa:bb:cc:dd:ee:ff", is_gw, False, "ping", 64, 1.0,
            mdns_rec=mdns_rec,
        )

    return build, calls


class TestUpnpFetchCost:
    """The phase promises zero extra traffic. This is where that is enforced."""

    def test_host_with_name_and_model_makes_no_request(self, offline_host):
        """NetBIOS named it and a banner modelled it — UPnP can add nothing."""
        build, calls = offline_host
        build(open_ports=[80], netbios="OFFICE-NAS",
              banner=ServiceInfo(http_server="lighttpd/1.4", page_title="MyNAS"))
        assert calls == [], "fetched UPnP despite already having name and model"

    def test_host_with_a_name_but_no_model_is_still_asked(self, offline_host):
        """The fetch pays for itself whenever either fact is still missing."""
        build, calls = offline_host
        build(open_ports=[80], netbios="OFFICE-NAS", banner=None)
        assert calls == ["10.0.0.5"]

    def test_host_with_no_upnp_ports_makes_no_request(self, offline_host):
        build, calls = offline_host
        build(open_ports=[22])
        assert calls == []

    def test_host_open_on_5500_is_now_asked(self, offline_host):
        """The gate widened with the endpoint list — 5500 alone must qualify."""
        build, calls = offline_host
        build(open_ports=[5500])
        assert calls == ["10.0.0.5"]

    def test_fetch_happens_at_most_once_per_host(self, offline_host):
        build, calls = offline_host
        build(open_ports=[80, 8080, 5500, 49000], is_gw=True)
        assert len(calls) == 1


# ---------------------------------------------------------------------------
# Where the harvested facts land
# ---------------------------------------------------------------------------

class TestModelHintRanking:
    def test_mdns_model_outranks_the_owner_typed_name(self):
        """'Living Room' is what the owner typed; 'Chromecast Ultra' is the model."""
        info = ServiceInfo(mdns_name="Living Room", mdns_model="Chromecast Ultra")
        assert info.model_hint == "Chromecast Ultra"

    def test_upnp_model_outranks_a_generic_http_header(self):
        """The measured 6.3 result: the router reported the useless 'Http Server'."""
        info = ServiceInfo(http_server="Http Server", upnp_model="Tenda AC10")
        assert info.model_hint == "Tenda AC10"

    def test_printer_model_still_wins(self):
        info = ServiceInfo(printer_model="HP LaserJet", mdns_model="Generic",
                           upnp_model="Other")
        assert info.model_hint == "HP LaserJet"

    def test_mdns_model_outranks_upnp_model(self):
        info = ServiceInfo(mdns_model="Chromecast Ultra", upnp_model="Generic UPnP")
        assert info.model_hint == "Chromecast Ultra"

    def test_no_harvest_leaves_the_hint_untouched(self):
        """A host that gains no new fact must report exactly what it did before."""
        info = ServiceInfo(page_title="webOS TV", http_server="nginx")
        assert info.model_hint == "webOS TV"

    def test_harvested_models_are_not_names(self):
        """model_hint and name_hint stay separate — a model under 'Name' is wrong."""
        info = ServiceInfo(mdns_model="Chromecast Ultra", upnp_model="Tenda AC10")
        assert info.name_hint == ""


class TestMdnsModelReachesTheDevice:
    def test_txt_model_becomes_the_model_hint(self, offline_host):
        build, _calls = offline_host
        rec = mdns.MdnsRecord(ip="10.0.0.5", name="Living Room",
                              services=["_googlecast"], model="Chromecast Ultra")
        host = build(open_ports=[8008], vendor="Google", mdns_rec=rec)
        assert host.model_hint == "Chromecast Ultra"
        # The friendly name still names it; the model did not displace the name.
        assert host.custom_name == "Living Room"

    def test_model_only_record_still_folds_in(self, offline_host):
        """A TXT-only responder (no name, no services) must not be skipped."""
        build, _calls = offline_host
        rec = mdns.MdnsRecord(ip="10.0.0.5", model="Nest Hub")
        host = build(open_ports=[8008], vendor="Google", mdns_rec=rec)
        assert host.model_hint == "Nest Hub"


class TestUpnpModelReachesTheDevice:
    def test_description_model_becomes_the_model_hint(self, offline_host):
        build, _calls = offline_host
        host = build(open_ports=[80], is_gw=True, vendor="Tenda",
                     upnp=network.parse_upnp_description(_ROUTER_XML))
        assert host.model_hint == "Tenda AC10"
        assert host.custom_name == "Tenda Web Master"

    def test_generic_http_banner_is_beaten_by_the_real_model(self, offline_host):
        """The measured 6.3 outcome, end to end: 'Http Server' → 'Tenda AC10'."""
        build, _calls = offline_host
        host = build(open_ports=[80], is_gw=True, vendor="Tenda",
                     banner=ServiceInfo(http_server="Http Server"),
                     upnp=network.parse_upnp_description(_ROUTER_XML))
        assert host.model_hint == "Tenda AC10"

    def test_manufacturer_never_overrides_the_oui_vendor(self, offline_host):
        """`vendor` means the IEEE registration; a device may claim anything."""
        build, _calls = offline_host
        host = build(open_ports=[80], is_gw=True, vendor="Realtek",
                     upnp={"manufacturer": "Totally Not Realtek"})
        assert host.vendor == "Realtek"

    def test_netbios_name_still_wins_over_friendly_name(self, offline_host):
        """Naming order is unchanged; only the model is new."""
        build, _calls = offline_host
        host = build(open_ports=[80], is_gw=True, netbios="OFFICE-NAS",
                     upnp=network.parse_upnp_description(_ROUTER_XML))
        assert host.custom_name == "OFFICE-NAS"
        assert host.model_hint == "Tenda AC10"
