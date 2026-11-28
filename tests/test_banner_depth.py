"""Tests for S6 6.3 banner depth — the parts above the wire format.

``test_probes.py`` covers the bytes. This covers what Argus does with them:
HTTP realm/redirect extraction, the product signature table, how probe facts
merge into a ``ServiceInfo``, what the classifier does with them, and the budget
that keeps the widened probe set from stalling a sweep.

The hard constraint of the phase lives at the bottom: **the non-recon CLI scan
path must not change.** Not "should be similar" — the same single connection,
the same banner bytes, the same ``PortResult``. ``TestCliPathUnchanged`` pins it
by counting connections, not by eyeballing output.
"""
import time

import pytest

from backend.core import fingerprint, probes, scanner
from backend.core.fingerprint import ServiceInfo


# ---------------------------------------------------------------------------
# HTTP depth — realm, Location, and the followed redirect
# ---------------------------------------------------------------------------

class TestHttpRealm:
    def test_quoted_realm_captured(self):
        raw = ('HTTP/1.1 401 Unauthorized\r\n'
               'WWW-Authenticate: Basic realm="TD-W8961N"\r\n\r\n')
        assert fingerprint.parse_http(raw).http_realm == "TD-W8961N"

    def test_unquoted_realm_captured(self):
        """Out of spec, but common on embedded firmware."""
        raw = ("HTTP/1.1 401 Unauthorized\r\n"
               "WWW-Authenticate: Basic realm=RT-AC68U\r\n\r\n")
        assert fingerprint.parse_http(raw).http_realm == "RT-AC68U"

    def test_digest_realm_captured(self):
        raw = ('HTTP/1.1 401 Unauthorized\r\n'
               'WWW-Authenticate: Digest qop="auth", realm="DCS-8000LH", '
               'nonce="abc"\r\n\r\n')
        assert fingerprint.parse_http(raw).http_realm == "DCS-8000LH"

    @pytest.mark.parametrize("realm", ["index", "Restricted", "LOGIN", "Secure"])
    def test_boilerplate_realms_rejected(self, realm):
        """A generic realm names nothing and would displace a real Server value."""
        raw = (f'HTTP/1.1 401 Unauthorized\r\n'
               f'WWW-Authenticate: Basic realm="{realm}"\r\n'
               f'Server: lighttpd/1.4.35\r\n\r\n')
        info = fingerprint.parse_http(raw)
        assert info.http_realm == ""
        assert info.model_hint == "lighttpd/1.4.35"

    def test_realm_containing_a_generic_word_is_kept(self):
        raw = ('HTTP/1.1 401 Unauthorized\r\n'
               'WWW-Authenticate: Basic realm="Tenda Router Login"\r\n\r\n')
        assert fingerprint.parse_http(raw).http_realm == "Tenda Router Login"

    def test_realm_beats_a_generic_server_header_in_model_hint(self):
        raw = ('HTTP/1.1 401 Unauthorized\r\n'
               'Server: Http Server\r\n'
               'WWW-Authenticate: Basic realm="Archer C6"\r\n\r\n')
        assert fingerprint.parse_http(raw).model_hint == "Archer C6"


class TestHttpLocation:
    def test_location_recorded(self):
        raw = "HTTP/1.1 302 Found\r\nLocation: /cgi-bin/luci\r\n\r\n"
        info = fingerprint.parse_http(raw)
        assert info.http_location == "/cgi-bin/luci"

    def test_location_feeds_the_product_signature(self):
        """`/cgi-bin/luci` names OpenWrt even if the redirect is never followed.

        Goes through ``parse_banner`` rather than ``parse_http`` because the
        signature match runs in the dispatcher — that is the entry point both
        the discovery prober and the CLI recon path actually call.
        """
        raw = "HTTP/1.1 302 Found\r\nLocation: /cgi-bin/luci\r\n\r\n"
        info = fingerprint.parse_banner(raw, 80, "http")
        assert info.http_location == "/cgi-bin/luci"
        assert info.product == "OpenWrt (LuCI)"

    def test_redirect_then_page_yields_a_title(self):
        """The measured failure this phase fixes: 302 with no body, so no title.

        The prober concatenates both responses; the headers come from the 302
        and the title from the followed page.
        """
        first = ("HTTP/1.1 302 Found\r\nServer: Http Server\r\n"
                 "Location: /main.html\r\n\r\n")
        followed = ("HTTP/1.1 200 OK\r\n\r\n"
                    "<html><head><title>Tenda | Login</title></head></html>")
        info = ServiceInfo()
        fingerprint.parse_banner(first + "\r\n\r\n" + followed, 80, "http", info)
        assert info.http_server == "Http Server"
        assert info.page_title == "Tenda | Login"
        assert info.model_hint == "Tenda | Login"

    def test_first_response_headers_win(self):
        """parse_http fills each field once, so the 302's headers are not lost."""
        first = "HTTP/1.1 302 Found\r\nServer: RomPager/4.07\r\n\r\n"
        followed = "HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n<title>Admin</title>"
        info = ServiceInfo()
        fingerprint.parse_banner(first + "\r\n\r\n" + followed, 80, "http", info)
        assert info.http_server == "RomPager/4.07"

    def test_earlier_port_wins_across_separate_parses(self):
        """Measured on the user's router: 80 says `Http Server`, 7547 says
        `CWMP-Agent`. Ports are merged in rank order, so 80's answer has to
        survive 7547 being parsed into the same ServiceInfo afterwards."""
        info = ServiceInfo()
        fingerprint.parse_banner(
            "HTTP/1.1 302 Redirect\r\nServer: Http Server\r\n\r\n", 80, "http", info)
        fingerprint.parse_banner(
            "HTTP/1.1 404 Not Found\r\nServer: CWMP-Agent\r\n\r\n", 7547, "http", info)
        assert info.http_server == "Http Server"
        # Nothing observed is thrown away — the later value is still a token.
        assert "cwmp-agent" in info.tokens

    def test_later_port_fills_a_field_the_earlier_one_left_empty(self):
        info = ServiceInfo()
        fingerprint.parse_banner(
            "HTTP/1.1 302 Redirect\r\nServer: Http Server\r\n\r\n", 80, "http", info)
        fingerprint.parse_banner(
            "HTTP/1.1 200 OK\r\n\r\n<title>Admin Console</title>", 8080, "http", info)
        assert info.http_server == "Http Server"
        assert info.page_title == "Admin Console"


# ---------------------------------------------------------------------------
# Product signatures
# ---------------------------------------------------------------------------

class TestProductSignatures:
    @pytest.mark.parametrize("server,product", [
        ("MikroTik RouterOS 6.48", "MikroTik RouterOS"),
        ("lighttpd/1.4.35 OpenWrt", "OpenWrt"),
        ("Hikvision-Webs", "Hikvision"),
        ("HP HTTP Server; HP LaserJet M401", "HP LaserJet"),
        ("CUPS/2.3", "CUPS print server"),
        ("Synology DiskStation", "Synology DSM"),
    ])
    def test_known_products(self, server, product):
        info = ServiceInfo(http_server=server)
        assert fingerprint.match_product(info) == product

    def test_first_match_wins_and_specific_comes_first(self):
        """`laserjet` is listed before `jetdirect`, so the model beats the family."""
        info = ServiceInfo(http_server="HP LaserJet with JetDirect")
        assert fingerprint.match_product(info) == "HP LaserJet"

    def test_esxi_beats_generic_vmware(self):
        info = ServiceInfo(page_title="VMware ESXi")
        assert fingerprint.match_product(info) == "VMware ESXi"

    def test_no_signal_no_product(self):
        assert fingerprint.match_product(ServiceInfo()) == ""
        assert fingerprint.match_product(ServiceInfo(http_server="nginx/1.25")) == ""

    def test_product_is_not_overwritten(self):
        info = ServiceInfo(product="Already Set", http_server="MikroTik")
        assert fingerprint.match_product(info) == "Already Set"

    def test_device_type_lookup(self):
        info = ServiceInfo(http_server="MikroTik RouterOS")
        fingerprint.match_product(info)
        assert fingerprint.product_device_type(info) == "router"

    def test_product_without_a_type_opinion(self):
        info = ServiceInfo(http_server="dnsmasq/2.80")
        fingerprint.match_product(info)
        assert info.product == "dnsmasq"
        assert fingerprint.product_device_type(info) == ""

    def test_none_is_safe(self):
        assert fingerprint.match_product(None) == ""
        assert fingerprint.product_device_type(None) == ""


# ---------------------------------------------------------------------------
# Probe-fact merge
# ---------------------------------------------------------------------------

class TestMergeProbeFacts:
    def test_facts_land_on_their_fields(self):
        info = ServiceInfo()
        fingerprint.merge_probe_facts(info, {
            "printer_model": "HP LaserJet M401dn",
            "smb_computer": "WS-01",
            "smb_os": "Windows 10/Server 2016-2019 (build 19045)",
        })
        assert info.printer_model == "HP LaserJet M401dn"
        assert info.smb_computer == "WS-01"
        assert info.smb_os.startswith("Windows 10")

    def test_first_writer_wins(self):
        """Probe order is ranked by yield, so an earlier answer is the better one."""
        info = ServiceInfo()
        fingerprint.merge_probe_facts(info, {"printer_model": "From IPP"})
        fingerprint.merge_probe_facts(info, {"printer_model": "From JetDirect"})
        assert info.printer_model == "From IPP"

    def test_every_fact_becomes_a_classifier_token(self):
        info = ServiceInfo()
        fingerprint.merge_probe_facts(info, {"rtsp_server": "Hipcam RealServer"})
        assert "hipcam realserver" in info.tokens

    def test_empty_facts_are_a_no_op(self):
        info = ServiceInfo()
        fingerprint.merge_probe_facts(info, {})
        fingerprint.merge_probe_facts(info, None)
        assert info.tokens == [] and info.model_hint == ""

    def test_blank_values_do_not_overwrite(self):
        info = ServiceInfo(printer_model="Real")
        fingerprint.merge_probe_facts(info, {"printer_model": "   "})
        assert info.printer_model == "Real"

    def test_merge_runs_the_signature_table(self):
        info = ServiceInfo()
        fingerprint.merge_probe_facts(info, {"telnet_banner": "DD-WRT v3.0 std"})
        assert info.product == "DD-WRT"


# ---------------------------------------------------------------------------
# model_hint / name_hint — the honesty split
# ---------------------------------------------------------------------------

class TestHints:
    def test_printer_model_outranks_everything(self):
        info = ServiceInfo(printer_model="HP LaserJet M401dn",
                           mdns_name="Office Printer", page_title="Web Admin")
        assert info.model_hint == "HP LaserJet M401dn"

    def test_computer_name_is_not_a_model(self):
        """A hostname rendered under a "Model" label is a wrong answer shown
        confidently — smb_computer must never reach model_hint."""
        info = ServiceInfo(smb_computer="WS-01", rdp_hostname="ws-01.corp.local")
        assert info.model_hint == ""
        assert info.name_hint == "WS-01"

    def test_netbios_name_preferred_over_rdp_cert(self):
        info = ServiceInfo(smb_computer="WS-01", rdp_hostname="stale.corp.local")
        assert info.name_hint == "WS-01"

    def test_rdp_cert_used_when_smb_silent(self):
        assert ServiceInfo(rdp_hostname="WS-02").name_hint == "WS-02"

    def test_smb_os_is_the_last_resort_model_hint(self):
        info = ServiceInfo(smb_os="Windows 10/Server 2016-2019 (build 19045)")
        assert info.model_hint == info.smb_os

    def test_existing_precedence_is_unchanged(self):
        """A host with only pre-6.3 facts must report exactly what it used to."""
        info = ServiceInfo(mdns_name="Living Room", page_title="webOS TV",
                           http_server="nginx", ssh_software="OpenSSH_9.6",
                           ftp_product="vsFTPd", tls_cn="device.local")
        assert info.model_hint == "Living Room"
        assert ServiceInfo(page_title="webOS TV", http_server="nginx").model_hint \
            == "webOS TV"
        assert ServiceInfo(http_server="nginx", ssh_software="OpenSSH_9.6").model_hint \
            == "nginx"
        assert ServiceInfo(ssh_software="OpenSSH_9.6", tls_cn="x").model_hint \
            == "OpenSSH_9.6"


# ---------------------------------------------------------------------------
# Classifier — what the new first-hand facts are worth
# ---------------------------------------------------------------------------

class TestClassifierWithProbeFacts:
    def test_ipp_model_makes_a_printer(self):
        info = ServiceInfo(printer_model="HP LaserJet M401dn")
        dtype, conf = fingerprint.classify([9100], info=info)
        assert dtype == "printer" and conf == "high"

    def test_rtsp_server_makes_a_camera_class_device(self):
        info = ServiceInfo(rtsp_server="Hipcam RealServer/V1.0")
        dtype, _ = fingerprint.classify([554], info=info)
        assert dtype == "iot"

    def test_product_signature_votes_its_type(self):
        info = ServiceInfo(http_server="MikroTik RouterOS 6.48")
        fingerprint.match_product(info)
        dtype, _ = fingerprint.classify([80], info=info)
        assert dtype == "router"

    def test_ntlm_os_counts_as_a_windows_signal(self):
        """445 alone (no 135, no 139) used to read as not-Windows."""
        info = ServiceInfo(smb_os="Windows 10/Server 2016-2019 (build 19045)")
        dtype, _ = fingerprint.classify([445], info=info)
        assert dtype in ("desktop", "laptop")

    def test_ntlm_os_does_not_beat_a_purpose_signal(self):
        """A print server running Windows is still a printer."""
        info = ServiceInfo(smb_os="Windows 10/Server 2016-2019 (build 19045)",
                           printer_model="HP LaserJet M401dn")
        dtype, _ = fingerprint.classify([445, 9100], info=info)
        assert dtype == "printer"

    def test_no_probe_facts_changes_nothing(self):
        """Hosts that yield no new facts must classify exactly as before."""
        assert fingerprint.classify([135, 445]) == fingerprint.classify(
            [135, 445], info=ServiceInfo())


# ---------------------------------------------------------------------------
# grab_service_info — plan, cap, determinism, budget
# ---------------------------------------------------------------------------

def _stub_probes(monkeypatch, table):
    monkeypatch.setattr(probes, "PROBES", tuple(table))


class TestProbePlan:
    def test_no_open_ports_probes_nothing(self, monkeypatch):
        called = []
        monkeypatch.setattr(scanner, "_banner_probe",
                            lambda *a: called.append(a) or (0, "", ""))
        info = scanner.grab_service_info("10.0.0.1", [], tls=False)
        assert info.model_hint == "" and called == []

    def test_closed_to_us_ports_are_not_probed(self, monkeypatch):
        """Only ports the scan already found open are probed."""
        seen = []
        monkeypatch.setattr(scanner, "_banner_probe",
                            lambda t, p, to: seen.append(p) or (p, "http", ""))
        _stub_probes(monkeypatch, [])
        scanner.grab_service_info("10.0.0.1", [80], tls=False)
        assert seen == [80]

    def test_protocol_probes_run_before_banners(self, monkeypatch):
        order = []

        def _probe(host, port, timeout):
            order.append(("probe", port))
            return {}

        _stub_probes(monkeypatch, [(631, "ipp", _probe)])
        monkeypatch.setattr(
            scanner, "_banner_probe",
            lambda t, p, to: order.append(("banner", p)) or (p, "http", ""))
        scanner.grab_service_info("10.0.0.1", [80, 631], tls=False)
        assert order[0] == ("probe", 631)

    def test_probe_count_is_capped(self, monkeypatch):
        seen = []
        monkeypatch.setattr(
            scanner, "_banner_probe",
            lambda t, p, to: seen.append(p) or (p, "http", ""))
        _stub_probes(monkeypatch, [])
        many = list(scanner._BANNER_PORTS)
        scanner.grab_service_info("10.0.0.1", many, tls=False)
        assert len(seen) == scanner._PROBE_CAP

    def test_cap_keeps_the_highest_ranked_ports(self, monkeypatch):
        seen = []
        monkeypatch.setattr(
            scanner, "_banner_probe",
            lambda t, p, to: seen.append(p) or (p, "http", ""))
        _stub_probes(monkeypatch, [])
        scanner.grab_service_info("10.0.0.1", list(scanner._BANNER_PORTS), tls=False)
        assert 80 in seen and 443 in seen

    def test_merge_follows_rank_not_completion_order(self, monkeypatch):
        """A slow high-rank probe must still win over a fast low-rank one."""
        def _slow(host, port, timeout):
            time.sleep(0.15)
            return {"printer_model": "From IPP"}

        def _fast(host, port, timeout):
            return {"printer_model": "From JetDirect"}

        _stub_probes(monkeypatch, [(631, "ipp", _slow), (9100, "pjl", _fast)])
        monkeypatch.setattr(scanner, "_banner_probe", lambda t, p, to: (p, "", ""))
        info = scanner.grab_service_info("10.0.0.1", [631, 9100], tls=False)
        assert info.printer_model == "From IPP"

    def test_a_raising_probe_costs_only_its_own_fact(self, monkeypatch):
        def _boom(host, port, timeout):
            raise RuntimeError("hostile response")

        _stub_probes(monkeypatch, [
            (631, "ipp", _boom),
            (9100, "pjl", lambda h, p, t: {"printer_model": "Brother HL-2270DW"}),
        ])
        monkeypatch.setattr(scanner, "_banner_probe", lambda t, p, to: (p, "", ""))
        info = scanner.grab_service_info("10.0.0.1", [631, 9100], tls=False)
        assert info.printer_model == "Brother HL-2270DW"

    def test_budget_bounds_the_wall_clock(self, monkeypatch):
        """A tarpit port must not hold the sweep for cap x timeout."""
        monkeypatch.setattr(scanner, "_PROBE_BUDGET", 0.4)

        def _tarpit(host, port, timeout):
            time.sleep(30)
            return {}

        _stub_probes(monkeypatch, [(631, "ipp", _tarpit)])
        monkeypatch.setattr(scanner, "_banner_probe",
                            lambda t, p, to: (p, "http", ""))
        started = time.monotonic()
        scanner.grab_service_info("10.0.0.1", [631, 80], tls=False)
        assert time.monotonic() - started < 5.0

    def test_partial_result_is_still_returned(self, monkeypatch):
        monkeypatch.setattr(scanner, "_PROBE_BUDGET", 0.4)

        def _tarpit(host, port, timeout):
            time.sleep(30)
            return {"printer_model": "never arrives"}

        _stub_probes(monkeypatch, [
            (631, "ipp", _tarpit),
            (9100, "pjl", lambda h, p, t: {"printer_info": "Front desk"}),
        ])
        monkeypatch.setattr(scanner, "_banner_probe", lambda t, p, to: (p, "", ""))
        info = scanner.grab_service_info("10.0.0.1", [631, 9100], tls=False)
        assert info.printer_info == "Front desk"
        assert info.printer_model == ""


class TestProbeablePorts:
    def test_covers_both_probe_families(self):
        assert probes.PROBE_PORTS <= scanner.PROBEABLE_PORTS
        assert set(scanner._BANNER_PORTS) <= scanner.PROBEABLE_PORTS

    def test_discovery_gate_does_not_drift(self):
        """The old gate was a hand-copied six-port list that went stale.

        A printer showing only 9100, or a Windows host showing only 445, has to
        pass the gate or the probes that name it never run.
        """
        assert 9100 in scanner.PROBEABLE_PORTS
        assert 445 in scanner.PROBEABLE_PORTS
        assert 631 in scanner.PROBEABLE_PORTS

    def test_http_dispatch_agrees_with_the_banner_list(self):
        """Every HTTP-ish banner port must parse as HTTP, not as an opaque token."""
        for port in (80, 443, 8080, 8443, 8000, 8888, 7547, 5500, 8008, 8181, 5000):
            assert port in fingerprint.HTTP_PORTS


# ---------------------------------------------------------------------------
# The hard constraint — the non-recon CLI path is untouched
# ---------------------------------------------------------------------------

class _FakeSocket:
    """A socket that always connects and is never actually read from."""
    opened = 0

    def __init__(self, *args, **kwargs):
        type(self).opened += 1

    def settimeout(self, _t):
        pass

    def connect_ex(self, _addr):
        return 0

    def close(self):
        pass


_REDIRECT_BANNER = ("HTTP/1.1 302 Found\r\nServer: Http Server\r\n"
                    "Location: /main.html\r\n\r\n")


@pytest.fixture
def fake_net(monkeypatch):
    """Fake sockets + a fixed banner, and a count of follow-up HTTP requests."""
    _FakeSocket.opened = 0
    follows = []
    monkeypatch.setattr(scanner.socket, "socket", _FakeSocket)
    monkeypatch.setattr(scanner, "_grab_banner",
                        lambda target, sock, port, service: _REDIRECT_BANNER)
    monkeypatch.setattr(
        scanner, "_http_get",
        lambda target, port, path, timeout: follows.append(path)
        or "HTTP/1.1 200 OK\r\n\r\n<title>Tenda | Login</title>")
    return follows


class TestCliPathUnchanged:
    def test_plain_scan_makes_exactly_one_connection(self, fake_net):
        """One port, one connect. The redirect follow must not fire here."""
        scanner._scan_port("10.0.0.1", 80, 0.2, recon=False)
        assert _FakeSocket.opened == 1
        assert fake_net == []

    def test_plain_scan_attaches_no_service_info(self, fake_net):
        result = scanner._scan_port("10.0.0.1", 80, 0.2, recon=False)
        assert result.service_info is None

    def test_plain_scan_banner_is_passed_through_verbatim(self, fake_net):
        result = scanner._scan_port("10.0.0.1", 80, 0.2, recon=False)
        assert result.banner == _REDIRECT_BANNER
        assert result.port == 80 and result.state == "open"

    def test_recon_scan_follows_the_redirect(self, fake_net):
        result = scanner._scan_port("10.0.0.1", 80, 0.2, recon=True)
        assert fake_net == ["/main.html"]
        assert result.service_info.page_title == "Tenda | Login"

    def test_recon_chain_is_bounded(self, fake_net, monkeypatch):
        """A redirect chain must not become an unbounded crawl.

        The real router this was measured on chains twice, so two hops is the
        limit — a host that keeps redirecting gets cut off there rather than
        being followed until it stops.
        """
        hops = []

        def _endless(target, port, path, timeout):
            hops.append(path)
            return f"HTTP/1.1 302 Found\r\nLocation: /hop{len(hops)}.html\r\n\r\n"

        monkeypatch.setattr(scanner, "_http_get", _endless)
        scanner._scan_port("10.0.0.1", 80, 0.2, recon=True)
        assert len(hops) == scanner._MAX_REDIRECT_HOPS

    def test_recon_stops_as_soon_as_a_title_is_found(self, fake_net, monkeypatch):
        """The second hop is only spent when the first bought nothing."""
        hops = []

        def _titled(target, port, path, timeout):
            hops.append(path)
            return "HTTP/1.1 200 OK\r\n\r\n<title>Tenda | Login</title>"

        monkeypatch.setattr(scanner, "_http_get", _titled)
        result = scanner._scan_port("10.0.0.1", 80, 0.2, recon=True)
        assert hops == ["/main.html"]
        assert result.service_info.page_title == "Tenda | Login"

    def test_self_referential_redirect_terminates(self, fake_net, monkeypatch):
        """A host can send a redirect to itself deliberately; it must not spin."""
        hops = []

        def _loop(target, port, path, timeout):
            hops.append(path)
            return "HTTP/1.1 302 Found\r\nLocation: /main.html\r\n\r\n"

        monkeypatch.setattr(scanner, "_http_get", _loop)
        scanner._scan_port("10.0.0.1", 80, 0.2, recon=True)
        assert hops == ["/main.html"]

    def test_recon_does_not_follow_on_a_non_http_port(self, monkeypatch, fake_net):
        """The gate is on the port, not on the banner looking HTTP-ish.

        A non-HTTP service whose banner happens to contain a `Location:` line
        must not cause a GET — that would send an HTTP request into a protocol
        that is not HTTP, against a port the operator scanned for other reasons.
        """
        scanner._scan_port("10.0.0.1", 445, 0.2, recon=True)
        assert fake_net == []

    def test_recon_does_not_follow_when_a_title_was_already_read(
            self, monkeypatch, fake_net):
        """The follow buys a title. With one in hand it is a wasted connection."""
        monkeypatch.setattr(
            scanner, "_grab_banner",
            lambda target, sock, port, service: (
                "HTTP/1.1 302 Found\r\nLocation: /main.html\r\n\r\n"
                "<title>Already Known</title>"))
        result = scanner._scan_port("10.0.0.1", 80, 0.2, recon=True)
        assert fake_net == []
        assert result.service_info.page_title == "Already Known"

    def test_recon_does_not_run_protocol_probes(self, monkeypatch, fake_net):
        """--recon gets the parsers, not the extra per-port connections."""
        called = []
        monkeypatch.setattr(probes, "PROBES", (
            (445, "smb", lambda h, p, t: called.append(p) or {}),
        ))
        scanner._scan_port("10.0.0.1", 445, 0.2, recon=True)
        assert called == []

    def test_recon_output_lines_are_empty_without_recon(self):
        from backend.cli.output import _recon_port_lines
        from backend.core.models import PortResult
        assert _recon_port_lines(PortResult(port=80, banner="x")) == []

    def test_recon_output_renders_the_new_facts(self):
        from backend.cli.output import _recon_port_lines, _service_info_dict
        from backend.core.models import PortResult
        info = ServiceInfo(printer_model="HP LaserJet M401dn",
                           smb_computer="WS-01", http_realm="Archer C6")
        lines = _recon_port_lines(PortResult(port=631, service_info=info))
        assert "  Printer: HP LaserJet M401dn" in lines
        assert "  SMB computer: WS-01" in lines
        assert "  Auth realm: Archer C6" in lines
        assert _service_info_dict(info)["printer_model"] == "HP LaserJet M401dn"

    def test_json_stays_sparse_for_a_bannerless_port(self):
        from backend.cli.output import _service_info_dict
        assert _service_info_dict(ServiceInfo()) == {}

    def test_pre_63_json_shape_is_unchanged(self):
        """A host with only old facts must serialise exactly as it did before.

        Built through ``parse_http`` so the dict is what a real pre-6.3 HTTP
        banner produced, derived fields included — not a hand-assembled object
        that could agree with a broken serialiser.
        """
        from backend.cli.output import _service_info_dict
        info = fingerprint.parse_http(
            "HTTP/1.1 200 OK\r\nServer: nginx/1.25.0\r\n\r\n<title>Admin</title>")
        assert _service_info_dict(info) == {
            "http_server": "nginx/1.25.0",
            "http_tech": ["nginx"],
            "page_title": "Admin",
        }
