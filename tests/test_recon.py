"""Tests for S2 recon depth — HTTP/TLS fingerprint + reverse-DNS in the main scan.

All offline: banner parsing is exercised directly through ``_recon_service_info``
with the network probe bypassed, and the output/serialisation guards are pure.
The invariant these tests protect is that recon is *additive* — a plain scan
(recon off) produces the exact same PortResult/output as before S2.
"""
from backend.core import scanner as core_scanner
from backend.core.models import PortResult, ScanMeta, ScanResult
from backend.core.fingerprint import ServiceInfo
from backend.cli.output import (
    _recon_port_lines,
    _recon_header_line,
    _service_info_dict,
    print_scan_json,
    print_scan_results,
    save_scan_txt,
)


def _meta(target="10.0.0.5", hostname=""):
    from datetime import datetime
    return ScanMeta(target=target, start_port=1, end_port=1024,
                    start_time=datetime(2026, 7, 19, 12, 0, 0),
                    total_ports=1024, open_count=1, hostname=hostname)


# ---------------------------------------------------------------------------
# Model defaults — recon must be opt-in and cost nothing by default
# ---------------------------------------------------------------------------

class TestModelDefaults:
    def test_port_result_service_info_defaults_none(self):
        assert PortResult(port=80).service_info is None

    def test_scan_meta_hostname_defaults_empty(self):
        assert _meta().hostname == ""


# ---------------------------------------------------------------------------
# _recon_service_info — parses the already-grabbed banner (no network here)
# ---------------------------------------------------------------------------

class TestReconServiceInfo:
    def test_http_banner_parsed(self):
        raw = "HTTP/1.1 200 OK\r\nServer: nginx/1.25.0\r\n\r\n<title>Admin</title>"
        info = core_scanner._recon_service_info("10.0.0.5", 80, "http", raw, 0.2)
        assert info is not None
        assert info.http_server == "nginx/1.25.0"
        assert info.page_title == "Admin"

    def test_ssh_banner_parsed(self):
        info = core_scanner._recon_service_info(
            "10.0.0.5", 22, "ssh", "SSH-2.0-OpenSSH_9.6p1", 0.2)
        assert info is not None
        assert info.ssh_software == "OpenSSH_9.6p1"

    def test_empty_banner_non_tls_returns_none(self):
        # No banner and not a TLS port -> nothing learned -> None (stays sparse).
        assert core_scanner._recon_service_info("10.0.0.5", 22, "ssh", "", 0.2) is None

    def test_tls_port_probes_cert(self, monkeypatch):
        # 443 with no banner still triggers exactly one grab_tls_info call.
        from backend.core import fingerprint
        calls = {}

        def fake_tls(host, port, timeout):
            calls["hit"] = (host, port)
            return fingerprint.TlsInfo(cn="router.local", issuer="Self",
                                       sans=["router.local"], self_signed=True)

        monkeypatch.setattr(fingerprint, "grab_tls_info", fake_tls)
        info = core_scanner._recon_service_info("10.0.0.5", 443, "https", "", 0.2)
        assert calls["hit"] == ("10.0.0.5", 443)
        assert info.tls_cn == "router.local"
        assert info.tls_self_signed is True


# ---------------------------------------------------------------------------
# reverse_dns — bounded and failure-safe
# ---------------------------------------------------------------------------

class TestReverseDns:
    def test_returns_empty_on_failure(self, monkeypatch):
        import socket
        monkeypatch.setattr(socket, "gethostbyaddr",
                            lambda *_: (_ for _ in ()).throw(OSError()))
        assert core_scanner.reverse_dns("10.255.255.254", 0.1) == ""

    def test_restores_default_timeout(self, monkeypatch):
        import socket
        socket.setdefaulttimeout(None)
        monkeypatch.setattr(socket, "gethostbyaddr", lambda *_: ("host.local", [], []))
        assert core_scanner.reverse_dns("10.0.0.5", 0.5) == "host.local"
        assert socket.getdefaulttimeout() is None  # restored


# ---------------------------------------------------------------------------
# Output guards — additive, off by default
# ---------------------------------------------------------------------------

class TestOutputGuards:
    def test_no_recon_lines_without_service_info(self):
        assert _recon_port_lines(PortResult(port=80)) == []

    def test_no_header_without_hostname(self):
        assert _recon_header_line(_meta()) == ""

    def test_recon_lines_rendered(self):
        info = ServiceInfo(http_server="Apache", page_title="Home",
                           tls_cn="host", tls_self_signed=True)
        lines = _recon_port_lines(PortResult(port=443, service_info=info))
        assert "  Server: Apache" in lines
        assert "  Title: Home" in lines
        assert "  TLS CN: host" in lines
        assert "  TLS: self-signed certificate" in lines

    def test_service_info_dict_sparse(self):
        # Only non-empty fields serialise.
        d = _service_info_dict(ServiceInfo(http_server="nginx"))
        assert d == {"http_server": "nginx"}

    def test_console_plain_scan_unchanged(self, capsys):
        # A plain PortResult (no service_info) must print no extra recon lines.
        pr = PortResult(port=80, service="http", banner="")
        print_scan_results(ScanResult(meta=_meta(), ports=[pr]))
        out = capsys.readouterr().out
        assert "Hostname (PTR)" not in out
        assert "Server:" not in out
        assert "TLS CN" not in out

    def test_console_recon_scan_shows_hostname(self, capsys):
        info = ServiceInfo(http_server="nginx")
        pr = PortResult(port=80, service="http", banner="", service_info=info)
        print_scan_results(ScanResult(meta=_meta(hostname="db-01.corp"), ports=[pr]))
        out = capsys.readouterr().out
        assert "Hostname (PTR): db-01.corp" in out
        assert "  Server: nginx" in out

    def test_json_includes_recon_when_present(self, capsys):
        info = ServiceInfo(http_server="nginx", tls_cn="host.local")
        pr = PortResult(port=443, service="https", banner="", service_info=info)
        print_scan_json(ScanResult(meta=_meta(hostname="host.local"), ports=[pr]))
        out = capsys.readouterr().out
        assert '"hostname": "host.local"' in out
        assert '"http_server": "nginx"' in out

    def test_json_omits_recon_when_absent(self, capsys):
        pr = PortResult(port=80, service="http", banner="")
        print_scan_json(ScanResult(meta=_meta(), ports=[pr]))
        out = capsys.readouterr().out
        assert "service_info" not in out
        assert "hostname" not in out
