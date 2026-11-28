"""S7 Phase 5 (#6): one export component, and a scan export that is the scan.

Both old export paths called Tabulator's `table.download()`, which serialises
whatever the table widget currently holds. That had three consequences this
module exists to prevent coming back:

  * Scan History exported the *list of scans* — target, port range, counts —
    and never a scan's results. The spec called that button useless; it is
    deleted, and export now lives per row.
  * Scan Detail's CSV contained only the columns its ports table renders, so
    **vulnerabilities were silently missing** from the exported file.
  * Neither could offer JSON or Markdown, because the widget only knew about
    on-screen columns.

Reading from the database instead means the file does not change with
pagination, sort or filter state — asserted here by exporting a scan directly
rather than through a rendered page.
"""
from datetime import datetime

import pytest
from fastapi.testclient import TestClient

from backend.core import scan_export
from backend.core.models import PortResult, ScanMeta, ScanResult, Vulnerability


def _scan_result(target="192.168.1.14", *, banner="", service="telnet"):
    vulns = [
        Vulnerability(name="Confirmed thing", cve="CVE-2024-0001",
                      description="A real one", confirmed=True),
        Vulnerability(name="Maybe thing", cve="CVE-2024-0002",
                      description="Inferred from the banner", confirmed=False),
    ]
    meta = ScanMeta(
        target=target, start_port=1, end_port=1024,
        start_time=datetime(2024, 5, 5, 9, 0, 0),
        duration=12.5, total_ports=1024, open_count=2,
    )
    return ScanResult(meta=meta, ports=[
        PortResult(port=23, service=service, banner=banner, vulnerabilities=vulns),
        PortResult(port=443, service="https"),
        # A closed port, which the export must leave out.
        PortResult(port=8080, state="closed", service="http-alt"),
    ])


@pytest.fixture
def saved_scan(tmp_db):
    from backend.database.db import get_scan, save_scan
    return get_scan(save_scan(_scan_result()))


@pytest.fixture
def client(tmp_db):
    from backend.app import create_app
    return TestClient(create_app())


# ── The content is the scan, not a table rendering ─────────────────────────

def test_csv_includes_vulnerabilities(saved_scan):
    """The gap in the old Scan Detail export: findings were not in the file."""
    csv_text = scan_export.build_csv(saved_scan)
    assert "CVE-2024-0001" in csv_text
    assert "CVE-2024-0002" in csv_text
    # Confirmed vs potential must survive the trip — they are different claims.
    assert "confirmed" in csv_text and "potential" in csv_text


def test_export_omits_closed_ports(saved_scan):
    """A full-range scan holds tens of thousands of closed rows."""
    csv_text = scan_export.build_csv(saved_scan)
    assert "8080" not in csv_text
    assert "23" in csv_text and "443" in csv_text


def test_json_counts_match_the_rows(saved_scan):
    import json
    doc = json.loads(scan_export.build_json(saved_scan))
    assert doc["summary"]["open_ports"] == len(doc["ports"]) == 2
    assert doc["summary"]["confirmed"] == 1
    assert doc["summary"]["potential"] == 1
    assert doc["summary"]["vulnerabilities"] == 2


def test_every_format_carries_the_confirmed_potential_caveat(saved_scan):
    """A file outlives the page that explained what 'potential' means."""
    for fmt in ("json", "md"):
        content, _mt, _fn = scan_export.build_export(saved_scan, fmt)
        assert "verify before acting" in content


def test_markdown_has_findings_section_with_descriptions(saved_scan):
    md = scan_export.build_markdown(saved_scan)
    assert "## Findings" in md
    assert "Inferred from the banner" in md   # the body CSV deliberately omits


# ── Safety ─────────────────────────────────────────────────────────────────

def test_csv_neutralises_formula_injection(tmp_db):
    """A banner is attacker-influenced: it comes off the wire from the host.

    Excel executes a cell beginning `=`, so a hostile banner must not become a
    live formula when someone opens the exported inventory.
    """
    from backend.database.db import get_scan, save_scan

    evil = '=cmd|\' /c calc\'!A1'
    scan = get_scan(save_scan(_scan_result(banner=evil)))
    csv_text = scan_export.build_csv(scan)

    assert "=cmd" not in csv_text.replace("'=cmd", "")   # never bare
    assert "'=cmd" in csv_text                            # quoted instead


def test_filename_cannot_break_the_content_disposition_header(tmp_db):
    """The target is operator-supplied text that lands in a header value."""
    from backend.database.db import get_scan, save_scan

    scan = get_scan(save_scan(_scan_result(target='evil"; drop\r\nX-Bad: 1')))
    name = scan_export.export_filename(scan, "csv")

    assert '"' not in name
    assert "\r" not in name and "\n" not in name
    assert name.endswith(".csv")


def test_filename_survives_a_target_with_no_usable_characters(tmp_db):
    """The scan id keeps the name unique when the target sanitises to nothing."""
    from backend.database.db import get_scan, save_scan

    scan = get_scan(save_scan(_scan_result(target="///")))
    name = scan_export.export_filename(scan, "json")
    assert name.startswith(f"argus-scan-{scan['id']}")
    assert name.endswith(".json")


# ── The endpoint ───────────────────────────────────────────────────────────

@pytest.mark.parametrize("fmt,ctype", [
    ("csv", "text/csv"),
    ("json", "application/json"),
    ("md", "text/markdown"),
])
def test_endpoint_serves_each_format(client, tmp_db, fmt, ctype):
    from backend.database.db import save_scan

    scan_id = save_scan(_scan_result())
    r = client.get(f"/scans/{scan_id}/export/{fmt}")

    assert r.status_code == 200
    assert ctype in r.headers["content-type"]
    assert "attachment" in r.headers["content-disposition"]
    # A cached copy would be a different scan than the one just requested.
    assert r.headers["cache-control"] == "no-store"


def test_endpoint_refuses_an_unknown_format(client, tmp_db):
    """Told no, rather than handed Markdown named .pdf.

    PDF is a real offering in the UI, but as a link to the printable report —
    not something this endpoint can build, so asking it for one is an error.
    """
    from backend.database.db import save_scan

    scan_id = save_scan(_scan_result())
    r = client.get(f"/scans/{scan_id}/export/pdf")
    assert r.status_code == 400
    assert "format must be one of" in r.json()["error"]


def test_endpoint_404s_for_a_missing_scan(client, tmp_db):
    assert client.get("/scans/999999/export/csv").status_code == 404


def test_build_export_raises_rather_than_defaulting(saved_scan):
    with pytest.raises(ValueError):
        scan_export.build_export(saved_scan, "pdf")


# ── The page-level Export button is gone ───────────────────────────────────

def test_scan_history_has_no_page_level_export(client, tmp_db):
    """It exported the scan LIST. Export belongs on the row."""
    body = client.get("/scans").text
    assert "exportCsv" not in body
    assert "exportJson" not in body
    # The shared component is what replaced it.
    assert "data-export-toggle" in body


def test_scan_detail_mounts_the_shared_component(client, tmp_db):
    from backend.database.db import save_scan

    scan_id = save_scan(_scan_result())
    body = client.get(f"/scans/{scan_id}").text

    assert "exportPortsCsv" not in body        # the old CSV-only button
    assert "export-menu" in body
    for fmt in ("csv", "json", "md"):
        assert f"/scans/{scan_id}/export/{fmt}" in body
