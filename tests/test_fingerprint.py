"""Tests for backend.core.fingerprint (Phase R2 banner parsing + classifier).

All tests are pure/offline — no network. The one networked function
(grab_tls_cn) is not exercised here.
"""
from backend.core import fingerprint as fp


# ---------------------------------------------------------------------------
# Banner parsers
# ---------------------------------------------------------------------------

class TestParseHttp:
    def test_server_header(self):
        raw = "HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n\r\n"
        info = fp.parse_http(raw)
        assert info.http_server == "Apache/2.4.49 (Unix)"

    def test_title(self):
        raw = "HTTP/1.1 200 OK\r\n\r\n<html><head><title>  webOS  TV  </title></head>"
        info = fp.parse_http(raw)
        assert info.page_title == "webOS TV"

    def test_server_and_title_together(self):
        raw = ("HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n"
               "<title>Router Admin</title>")
        info = fp.parse_http(raw)
        assert info.http_server == "nginx"
        assert info.page_title == "Router Admin"
        assert info.model_hint == "Router Admin"   # title preferred

    def test_empty(self):
        info = fp.parse_http("")
        assert info.http_server == "" and info.page_title == ""


class TestParseHttpTech:
    """R5: X-Powered-By + web-tech tag detection."""

    def test_powered_by(self):
        raw = "HTTP/1.1 200 OK\r\nServer: nginx\r\nX-Powered-By: PHP/8.1\r\n\r\n"
        info = fp.parse_http(raw)
        assert info.http_powered_by == "PHP/8.1"

    def test_tech_tags_from_server_and_powered_by(self):
        raw = "HTTP/1.1 200 OK\r\nServer: nginx/1.24\r\nX-Powered-By: PHP/8.1\r\n\r\n"
        info = fp.parse_http(raw)
        assert "nginx" in info.http_tech
        assert "php" in info.http_tech

    def test_embedded_server_tag(self):
        raw = "HTTP/1.1 200 OK\r\nServer: Boa/0.94.14rc21\r\n\r\n"
        info = fp.parse_http(raw)
        assert "embedded" in info.http_tech

    def test_no_tech_when_unknown_server(self):
        raw = "HTTP/1.1 200 OK\r\nServer: SomeUnlistedThing/1.0\r\n\r\n"
        info = fp.parse_http(raw)
        assert info.http_tech == []


class TestSelfSignedTls:
    """R5: TlsInfo.self_signed heuristic surfaces as a weak infra signal."""

    def test_self_signed_flag_feeds_classifier(self):
        info = fp.ServiceInfo(tls_self_signed=True)
        # No other signal at all → self-signed on an HTTPS admin port nudges IoT.
        dtype, conf = fp.classify(ports=[8443], vendor="", info=info)
        assert dtype == "iot"
        assert conf == "low"

    def test_self_signed_never_overrides_real_signal(self):
        info = fp.ServiceInfo(tls_self_signed=True)
        dtype, _ = fp.classify(ports=[443, 9100], vendor="HP Inc", info=info)
        assert dtype == "printer"   # printer signal wins; self-signed ignored


class TestMdnsClassifierVotes:
    """R5: mDNS service types classify function honestly."""

    def test_ipp_is_printer(self):
        info = fp.ServiceInfo(mdns_services=["_ipp", "_printer"])
        dtype, _ = fp.classify(ports=[631], vendor="", info=info)
        assert dtype == "printer"

    def test_airplay_is_tv(self):
        info = fp.ServiceInfo(mdns_services=["_airplay", "_raop"])
        dtype, _ = fp.classify(ports=[7000], vendor="", info=info)
        assert dtype == "tv"

    def test_googlecast_is_tv(self):
        info = fp.ServiceInfo(mdns_services=["_googlecast"])
        dtype, _ = fp.classify(ports=[8009], vendor="", info=info)
        assert dtype == "tv"

    def test_homekit_is_iot(self):
        info = fp.ServiceInfo(mdns_services=["_hap"])
        dtype, _ = fp.classify(ports=[], vendor="", info=info)
        assert dtype == "iot"

    def test_companion_link_alone_is_mobile(self):
        info = fp.ServiceInfo(mdns_services=["_companion-link"])
        dtype, _ = fp.classify(ports=[], vendor="", info=info)
        assert dtype == "mobile"

    def test_mdns_name_is_model_hint(self):
        info = fp.ServiceInfo(mdns_name="Living Room")
        assert info.model_hint == "Living Room"


class TestParseSsh:
    def test_openssh(self):
        info = fp.parse_ssh("SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n")
        assert "OpenSSH_9.6p1" in info.ssh_software

    def test_non_ssh(self):
        info = fp.parse_ssh("not an ssh banner")
        assert info.ssh_software == ""


class TestParseFtp:
    def test_vsftpd(self):
        info = fp.parse_ftp("220 (vsFTPd 3.0.3)\r\n")
        assert "vsFTPd 3.0.3" in info.ftp_product

    def test_greeting_dash(self):
        info = fp.parse_ftp("220-FileZilla Server\r\n")
        assert "FileZilla" in info.ftp_product


class TestParseBannerDispatch:
    def test_http_port(self):
        info = fp.parse_banner("Server: lighttpd\r\n", 80, "http")
        assert info.http_server == "lighttpd"

    def test_ssh_port(self):
        info = fp.parse_banner("SSH-2.0-dropbear_2022.83", 22, "ssh")
        assert "dropbear" in info.ssh_software

    def test_unknown_port_keeps_token(self):
        info = fp.parse_banner("weird service hello", 4444, "unknown")
        assert info.tokens  # first line captured as a token


# ---------------------------------------------------------------------------
# Classifier
# ---------------------------------------------------------------------------

class TestClassify:
    def test_gateway_is_router_high(self):
        dtype, conf = fp.classify(ports=[80, 443], vendor="TP-Link",
                                  is_gateway=True)
        assert dtype == "router"
        assert conf == "high"          # gateway + router vendor = 2 strong signals

    def test_printer_by_port(self):
        dtype, conf = fp.classify(ports=[9100, 631], vendor="Canon")
        assert dtype == "printer"
        assert conf in ("high", "medium")

    def test_tv_by_vendor_and_banner(self):
        info = fp.parse_http("<title>webOS TV</title>")
        dtype, conf = fp.classify(ports=[80, 443], vendor="LG Electronics",
                                  info=info)
        assert dtype == "tv"
        assert conf == "high"

    def test_iphone_by_port(self):
        dtype, conf = fp.classify(ports=[62078], vendor="Apple")
        assert dtype == "mobile"

    def test_android_adb(self):
        dtype, _ = fp.classify(ports=[5555], vendor="Samsung")
        assert dtype == "mobile"

    def test_windows_desktop(self):
        dtype, _ = fp.classify(ports=[135, 445, 3389], vendor="Dell")
        assert dtype in ("desktop", "laptop")

    def test_laptop_by_name(self):
        dtype, _ = fp.classify(ports=[135, 445], vendor="Lenovo",
                               custom_name="Johns-ThinkPad")
        assert dtype == "laptop"

    def test_server_by_db_port(self):
        dtype, conf = fp.classify(ports=[22, 3306], vendor="")
        assert dtype == "server"

    def test_esxi_server(self):
        dtype, _ = fp.classify(ports=[443, 902], vendor="")
        assert dtype == "server"

    def test_unknown_when_no_signal(self):
        dtype, conf = fp.classify(ports=[], vendor="")
        assert dtype == "unknown"
        assert conf == "unknown"

    def test_thin_signal_is_low(self):
        # A lone weak vendor hint should not produce a confident guess.
        dtype, conf = fp.classify(ports=[], vendor="Xiaomi")
        assert dtype == "mobile"
        assert conf == "low"

    def test_confidence_is_labeled(self):
        for ports, vendor in ([9100], "HP Inc"), ([80], ""), ([62078], "Apple"):
            _, conf = fp.classify(ports=ports, vendor=vendor)
            assert conf in ("high", "medium", "low", "unknown")
