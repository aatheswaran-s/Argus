"""Console rendering and .txt file persistence for scan results.

Produces byte-for-byte identical output to v1 print_results() and the
records/*.txt format, so existing users see no change.
"""
from __future__ import annotations

import json
from pathlib import Path

from backend.config.settings import Settings
from backend.core.models import ScanResult


# ---------------------------------------------------------------------------
# JSON output (machine-readable / pipe-friendly)
# ---------------------------------------------------------------------------

def _service_info_dict(info) -> dict:
    """Serialise a recon ServiceInfo to a compact JSON-friendly dict (S2).

    Only non-empty fields are emitted so a bannerless port stays sparse.
    """
    out: dict = {}
    if info.http_server:
        out["http_server"] = info.http_server
    if info.http_powered_by:
        out["http_powered_by"] = info.http_powered_by
    if info.http_tech:
        out["http_tech"] = info.http_tech
    if info.page_title:
        out["page_title"] = info.page_title
    if info.ssh_software:
        out["ssh_software"] = info.ssh_software
    if info.ftp_product:
        out["ftp_product"] = info.ftp_product
    if info.tls_cn:
        out["tls_cn"] = info.tls_cn
    if info.tls_issuer:
        out["tls_issuer"] = info.tls_issuer
    if info.tls_sans:
        out["tls_sans"] = info.tls_sans
    if info.tls_self_signed:
        out["tls_self_signed"] = True
    # S6 6.3 — deeper facts. Same sparse rule: a port that yielded none of these
    # emits none of these, so a plain HTTP banner serialises exactly as before.
    for attr, key in (
        ("http_realm",       "http_realm"),
        ("http_location",    "http_location"),
        ("printer_model",    "printer_model"),
        ("printer_info",     "printer_info"),
        ("printer_location", "printer_location"),
        ("printer_name",     "printer_name"),
        ("telnet_banner",    "telnet_banner"),
        ("rtsp_server",      "rtsp_server"),
        ("smb_os",           "smb_os"),
        ("smb_computer",     "smb_computer"),
        ("smb_domain",       "smb_domain"),
        ("smb_dialect",      "smb_dialect"),
        ("rdp_hostname",     "rdp_hostname"),
        ("product",          "product"),
    ):
        value = getattr(info, attr, "")
        if value:
            out[key] = value
    return out


def print_scan_json(result: ScanResult) -> None:
    """Dump ScanResult to stdout as JSON. Only output — no progress noise."""
    meta = result.meta
    data = {
        "target": meta.target,
        "start_time": meta.start_time.isoformat(),
        "duration_seconds": round(meta.duration, 3),
        "ports_scanned": meta.total_ports,
        "open_count": meta.open_count,
        "open_ports": [
            {
                "port": p.port,
                "protocol": p.protocol,
                "state": p.state,
                "service": p.service,
                "banner": p.banner if p.banner not in ("", "No banner retrieved") else None,
                "vulnerabilities": [
                    {
                        "name": v.name,
                        "cve": v.cve,
                        "description": v.description,
                        "confirmed": v.confirmed,
                    }
                    for v in p.vulnerabilities
                ],
                **(
                    {"service_info": _service_info_dict(p.service_info)}
                    if p.service_info and _service_info_dict(p.service_info)
                    else {}
                ),
            }
            for p in result.open_ports
        ],
    }
    # S2 recon: surface the target's reverse-DNS when it was resolved.
    if meta.hostname:
        data["hostname"] = meta.hostname
    print(json.dumps(data, indent=2))


# ---------------------------------------------------------------------------
# Recon rendering (S2) — additive; only produces lines when recon ran.
#
# These helpers return "" (or []) for a plain scan, so the console/.txt output
# stays byte-for-byte identical to v1 whenever --recon is off.
# ---------------------------------------------------------------------------

def _recon_port_lines(pr) -> list[str]:
    """Extra indented recon lines for one open port. Empty when no recon data."""
    info = pr.service_info
    if info is None:
        return []
    lines: list[str] = []
    if info.http_server:
        lines.append(f"  Server: {info.http_server}")
    if info.http_powered_by:
        lines.append(f"  X-Powered-By: {info.http_powered_by}")
    if info.page_title:
        lines.append(f"  Title: {info.page_title}")
    if info.ssh_software:
        lines.append(f"  SSH: {info.ssh_software}")
    if info.ftp_product:
        lines.append(f"  FTP: {info.ftp_product}")
    if info.tls_cn:
        lines.append(f"  TLS CN: {info.tls_cn}")
    if info.tls_issuer:
        lines.append(f"  TLS Issuer: {info.tls_issuer}")
    if info.tls_sans:
        lines.append(f"  TLS SANs: {', '.join(info.tls_sans[:6])}")
    if info.tls_self_signed:
        lines.append("  TLS: self-signed certificate")
    # S6 6.3 — deeper facts, in the same "one indented line per fact, only when
    # observed" shape the block above established. Ordered most-identifying
    # first so the useful line is not buried under protocol trivia.
    for attr, label in (
        ("product",          "Product"),
        ("printer_model",    "Printer"),
        ("printer_name",     "Print queue"),
        ("printer_info",     "Printer info"),
        ("printer_location", "Printer location"),
        ("smb_computer",     "SMB computer"),
        ("smb_domain",       "SMB domain"),
        ("smb_os",           "SMB OS"),
        ("smb_dialect",      "SMB dialect"),
        ("rdp_hostname",     "RDP host"),
        ("rtsp_server",      "RTSP"),
        ("telnet_banner",    "Telnet"),
        ("http_realm",       "Auth realm"),
        ("http_location",    "Redirect"),
    ):
        value = getattr(info, attr, "")
        if value:
            lines.append(f"  {label}: {value}")
    return lines


def _recon_header_line(meta) -> str:
    """A reverse-DNS header line when recon resolved a PTR; else ''."""
    return f"Hostname (PTR): {meta.hostname}" if meta.hostname else ""


# ---------------------------------------------------------------------------
# Console output (identical format to v1)
# ---------------------------------------------------------------------------

def print_scan_results(result: ScanResult) -> None:
    """Print a ScanResult to stdout in the same format as v1."""
    meta = result.meta
    print("\n" + "=" * 60)
    print(f"SCAN RESULTS FOR {meta.target}")
    print("=" * 60)
    hostname_line = _recon_header_line(meta)
    if hostname_line:
        print(hostname_line)
    print(f"Scan completed in {meta.duration:.2f} seconds")
    print(f"Open ports: {meta.open_count}/{meta.total_ports}")
    print("-" * 60)

    if not result.open_ports:
        print("No open ports found.")
    else:
        for pr in result.open_ports:
            print(f"PORT {pr.port}/tcp\tOPEN\t{pr.service}")
            if pr.banner and pr.banner != "No banner retrieved":
                truncated = pr.banner[:100] + ("..." if len(pr.banner) > 100 else "")
                print(f"  Banner: {truncated}")
            for line in _recon_port_lines(pr):
                print(line)
            if pr.vulnerabilities:
                print("  POTENTIAL VULNERABILITIES:")
                for vuln in pr.vulnerabilities:
                    print(f"    - {vuln.name} ({vuln.cve})")
            print()

    print("=" * 60)


# ---------------------------------------------------------------------------
# File persistence (identical format to v1 records/)
# ---------------------------------------------------------------------------

def save_scan_txt(result: ScanResult) -> Path:
    """Write scan results to ``Settings.RECORDS_DIR/<filename>.txt``.

    S7 #4: that is the OS user-data dir now (``%APPDATA%\\Argus\\records``,
    ``~/.local/share/argus/records``), not ``data/records/`` in the project
    tree. The returned path is printed to the user, so it stays the single
    source of truth for where a scan actually landed.
    """
    Settings.ensure_dirs()
    ts = result.meta.start_time.strftime("%Y%m%d_%H%M%S")
    filepath = Settings.RECORDS_DIR / f"scan_{result.meta.target}_{ts}.txt"

    meta = result.meta
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(f"SCAN RESULTS FOR {meta.target}\n")
        hostname_line = _recon_header_line(meta)
        if hostname_line:
            f.write(hostname_line + "\n")
        f.write(f"Scan date: {meta.start_time.strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Ports scanned: {meta.start_port}-{meta.end_port}\n")
        f.write(f"Scan duration: {meta.duration:.2f} seconds\n")
        f.write(f"Open ports: {meta.open_count}/{meta.total_ports}\n")
        f.write("-" * 60 + "\n\n")

        if not result.open_ports:
            f.write("No open ports found.\n")
        else:
            for pr in result.open_ports:
                f.write(f"PORT {pr.port}/tcp\tOPEN\t{pr.service}\n")
                if pr.banner and pr.banner != "No banner retrieved":
                    short = pr.banner[:100] + ("..." if len(pr.banner) > 100 else "")
                    f.write(f"  Banner: {short}\n")
                for line in _recon_port_lines(pr):
                    f.write(line + "\n")
                if pr.vulnerabilities:
                    f.write("  POTENTIAL VULNERABILITIES:\n")
                    for vuln in pr.vulnerabilities:
                        f.write(f"    - {vuln.name} ({vuln.cve})\n")
                f.write("\n")

    print(f"[*] Results saved to {filepath.absolute()}")
    return filepath
