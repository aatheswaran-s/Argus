"""Tests for the recon export — pure builders + the API route (S6 Phase 6.2).

`tests/test_findings.py` proves findings are stored and served correctly. This
proves they *leave* correctly, which is a different claim with a different set
of ways to be wrong. Three properties are load-bearing and pinned here:

* **the join is by device identity, not by address** — the export must attach a
  note to the same device the panel filed it against, or a report names the
  wrong host;
* **the output is safe in the format it claims to be** — a `|` must not end a
  Markdown cell, a newline must not end a row, and a cell starting `=` must not
  be a live formula when the CSV is opened in a spreadsheet;
* **an unanswered probe prints nothing, not a dash** — the export inherits the
  honesty rule the detail panel follows, so a silent host produces a short true
  section rather than a wall of empty fields that reads as a broken scan.
"""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime

import pytest
from fastapi.testclient import TestClient

from backend.app import create_app
from backend.core.network import DiscoveredHost
from backend.core.recon_export import (
    CSV_COLUMNS, EXPORT_FORMATS, build_csv, build_export, build_json,
    build_markdown, export_filename,
)
from backend.database.db import _device_identity_key, add_finding, record_sighting

WHEN = datetime(2026, 8, 4, 14, 30, 0)


@pytest.fixture
def client():
    return TestClient(create_app())


def _device(**overrides) -> dict:
    """A node dict shaped exactly like the one `_host_node` serialises."""
    base = {
        "ip": "192.168.0.10", "hostname": "nas.lan", "mac": "aa:bb:cc:dd:ee:01",
        "vendor": "Synology", "model_hint": "DS220+", "custom_name": "",
        "device_name": "Synology NAS", "device_type": "nas",
        "confidence": "high", "risk_level": "medium", "open_ports": [80, 443, 5000],
        "latency_ms": 3.2, "os_hint": "Linux", "os_source": "banner",
        "discovery_method": "arp_scapy", "is_gateway": False, "is_self": False,
        "http_tech": ["nginx"], "tls_issuer": "Synology Inc.",
        "tls_self_signed": True, "mdns_name": "nas", "mdns_services": ["_smb"],
        "passive_names": [], "passive_protocols": ["mdns"],
        "mac_randomized": False, "mac_kind": "global", "identity_note": "",
        "ttl_initial": 64, "ttl_hops": 0, "first_seen": 1770000000.0,
        "last_seen": 1770000600.0, "sightings": 4, "tags": ["prod"],
        "findings": [],
    }
    base.update(overrides)
    return base


def _finding(**overrides) -> dict:
    base = {
        "id": 1, "title": "Default creds on admin panel", "severity": "critical",
        "body": "admin/admin works on :5000", "created_at": "2026-08-04T12:00:00",
        "updated_at": "2026-08-04T12:00:00",
    }
    base.update(overrides)
    return base


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------

class TestMarkdown:
    def test_header_states_target_devices_and_findings(self):
        md = build_markdown([_device(findings=[_finding()])],
                            {"subnet": "192.168.0.0/24"}, WHEN)
        assert md.startswith("# Argus recon — 192.168.0.0/24")
        assert "2026-08-04 14:30" in md
        assert "1 device · 1 finding" in md

    def test_singular_and_plural_agree_with_the_counts(self):
        md = build_markdown([_device(), _device(ip="192.168.0.11")], {}, WHEN)
        assert "2 devices · 0 findings" in md

    def test_port_caveat_names_the_real_fingerprint_set_size(self):
        from backend.core.network import FINGERPRINT_PORTS
        md = build_markdown([_device()], {}, WHEN)
        assert f"quick {len(FINGERPRINT_PORTS)}-port fingerprint check" in md

    def test_inventory_row_carries_the_device(self):
        md = build_markdown([_device(findings=[_finding()])], {}, WHEN)
        row = [ln for ln in md.splitlines() if ln.startswith("| 192.168.0.10 ")][0]
        assert "Synology NAS" in row
        assert "nas" in row
        assert "aa:bb:cc:dd:ee:01" in row
        assert "80/http" in row
        assert row.rstrip().endswith("| 1 |")        # findings count

    def test_an_unnamed_host_shows_a_dash_not_its_own_ip_twice(self):
        md = build_markdown([{"ip": "192.168.0.77", "open_ports": [], "findings": []}],
                            {}, WHEN)
        row = [ln for ln in md.splitlines() if ln.startswith("| 192.168.0.77 ")][0]
        assert row.split("|")[2].strip() == "—"

    def test_finding_timestamps_are_printed_for_a_reader(self):
        md = build_markdown([_device(findings=[_finding(
            created_at="2026-08-04T12:00:00", updated_at="2026-08-04T12:30:00")])], {}, WHEN)
        assert "_Recorded 2026-08-04 12:00, edited 2026-08-04 12:30_" in md

    def test_an_unedited_finding_says_nothing_about_edits(self):
        md = build_markdown([_device(findings=[_finding()])], {}, WHEN)
        assert "_Recorded 2026-08-04 12:00_" in md
        assert "edited" not in md

    def test_ports_carry_service_names(self):
        md = build_markdown([_device(open_ports=[22, 443])], {}, WHEN)
        assert "22/ssh" in md and "443/https" in md

    def test_devices_are_ordered_numerically_by_octet(self):
        md = build_markdown(
            [_device(ip="192.168.0.20"), _device(ip="192.168.0.9"),
             _device(ip="192.168.0.10")], {}, WHEN)
        order = [ln.split("|")[1].strip() for ln in md.splitlines()
                 if ln.startswith("| 192.168.")]
        assert order == ["192.168.0.9", "192.168.0.10", "192.168.0.20"]

    def test_findings_appear_under_their_own_device(self):
        md = build_markdown(
            [_device(ip="192.168.0.10", findings=[_finding(title="NAS issue")]),
             _device(ip="192.168.0.11", mac="aa:bb:cc:dd:ee:02",
                     device_name="Printer", findings=[_finding(id=2, title="Printer issue")])],
            {}, WHEN)
        nas_at = md.index("NAS issue")
        printer_head = md.index("### 192.168.0.11")
        assert nas_at < printer_head, "a finding leaked into the next device's section"

    def test_findings_are_worst_first(self):
        md = build_markdown([_device(findings=[
            _finding(id=1, title="Low one", severity="low"),
            _finding(id=2, title="Critical one", severity="critical"),
            _finding(id=3, title="Medium one", severity="medium"),
        ])], {}, WHEN)
        assert md.index("Critical one") < md.index("Medium one") < md.index("Low one")

    def test_severity_breakdown_only_lists_levels_that_occur(self):
        md = build_markdown([_device(findings=[
            _finding(id=1, severity="critical"), _finding(id=2, severity="critical"),
            _finding(id=3, severity="low"),
        ])], {}, WHEN)
        assert "| — critical | 2 |" in md
        assert "| — low | 1 |" in md
        assert "| — medium |" not in md

    def test_body_is_quoted_so_it_cannot_restructure_the_document(self):
        md = build_markdown([_device(findings=[
            _finding(body="# Not a heading\n---\nstill the body")
        ])], {}, WHEN)
        assert "> # Not a heading" in md
        assert "> ---" in md
        assert "\n# Not a heading" not in md
        assert "\n---\n" not in md

    def test_a_silent_host_prints_no_empty_rows(self):
        """The honesty rule: nothing observed means nothing printed."""
        md = build_markdown([{
            "ip": "192.168.0.77", "device_type": "host", "risk_level": "none",
            "open_ports": [], "findings": [],
        }], {}, WHEN)
        section = md.split("### 192.168.0.77")[1]
        assert "**Vendor" not in section
        assert "**Hostname" not in section
        assert "**OS" not in section
        assert "—" not in section.split("####")[0].replace("### ", "")

    def test_latency_zero_is_not_measured_not_zero_milliseconds(self):
        md = build_markdown([_device(latency_ms=0)], {}, WHEN)
        assert "0 ms" not in md

    def test_never_seen_timestamps_are_omitted_not_rendered_as_1970(self):
        md = build_markdown([_device(first_seen=0, last_seen=0)], {}, WHEN)
        assert "1970" not in md
        assert "**First seen" not in md

    def test_os_source_is_labelled_as_inference(self):
        md = build_markdown([_device(os_hint="Linux", os_source="ttl")], {}, WHEN)
        assert "Linux (inferred from ttl)" in md
        md_self = build_markdown([_device(os_hint="Windows 11", os_source="self")], {}, WHEN)
        assert "read from the OS directly" in md_self

    def test_randomized_mac_carries_its_note(self):
        md = build_markdown([_device(vendor="", mac_randomized=True,
                                     identity_note="Private device (randomized MAC)")], {}, WHEN)
        assert "Private device (randomized MAC)" in md

    def test_gateway_and_self_are_marked_in_the_heading(self):
        md = build_markdown([_device(is_gateway=True), _device(ip="192.168.0.11", is_self=True)],
                            {}, WHEN)
        assert "(gateway)" in md
        assert "(this device)" in md

    def test_synthetic_payload_says_so_loudly(self):
        md = build_markdown([_device()], {"synthetic": True, "subnet": "10.99.0.0/16"}, WHEN)
        assert "SYNTHETIC DATA — NOT A REAL NETWORK" in md
        # Before anything a reader could mistake for a result.
        assert md.index("SYNTHETIC") < md.index("## Summary")

    def test_real_scan_carries_no_synthetic_banner(self):
        assert "SYNTHETIC" not in build_markdown([_device()], {"subnet": "192.168.0.0/24"}, WHEN)

    def test_empty_device_list_is_a_valid_document(self):
        md = build_markdown([], {"subnet": "192.168.0.0/24"}, WHEN)
        assert "_No devices._" in md
        assert "## Device detail" not in md


class TestMarkdownEscaping:
    def test_pipe_in_a_name_cannot_end_a_table_cell(self):
        md = build_markdown([_device(device_name="Bad | Name")], {}, WHEN)
        row = [ln for ln in md.splitlines() if ln.startswith("| 192.168.0.10 ")][0]
        assert r"Bad \| Name" in row
        # 8 columns means 9 unescaped pipes and not one more.
        assert len([i for i, c in enumerate(row)
                    if c == "|" and (i == 0 or row[i - 1] != "\\")]) == 9

    def test_newline_in_a_title_cannot_start_a_new_block(self):
        md = build_markdown([_device(findings=[
            _finding(title="One\n##### [CRITICAL] Injected")
        ])], {}, WHEN)
        assert "##### [CRITICAL] One ##### [CRITICAL] Injected" in md
        # The injected text is inert *because it is not at the start of a line*
        # — one finding produced exactly one heading.
        assert sum(1 for ln in md.splitlines() if ln.startswith("#####")) == 1

    def test_html_in_free_text_is_neutralised(self):
        md = build_markdown([_device(findings=[
            _finding(title="<script>alert(1)</script>", body="<img src=x onerror=alert(2)>")
        ])], {}, WHEN)
        assert "<script>" not in md
        assert "<img" not in md
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in md
        assert "&lt;img src=x onerror=alert(2)&gt;" in md

    def test_backslash_cannot_escape_the_escape(self):
        """`a\\|b` must not become `a\\\\|b`, which would re-open the cell."""
        md = build_markdown([_device(device_name="a\\|b")], {}, WHEN)
        row = [ln for ln in md.splitlines() if ln.startswith("| 192.168.0.10 ")][0]
        assert r"a\\\|b" in row


# ---------------------------------------------------------------------------
# CSV
# ---------------------------------------------------------------------------

class TestCsv:
    def _rows(self, text: str) -> list[dict]:
        return list(csv.DictReader(io.StringIO(text)))

    def test_header_is_the_declared_column_list(self):
        rows = list(csv.reader(io.StringIO(build_csv([_device()]))))
        assert tuple(rows[0]) == CSV_COLUMNS

    def test_one_row_per_device(self):
        text = build_csv([_device(), _device(ip="192.168.0.11")])
        assert len(self._rows(text)) == 2

    def test_row_carries_the_device_facts(self):
        row = self._rows(build_csv([_device(findings=[_finding()])]))[0]
        assert row["ip"] == "192.168.0.10"
        assert row["name"] == "Synology NAS"
        assert row["vendor"] == "Synology"
        assert row["open_ports"] == "80/http; 443/https; 5000/upnp-http"
        assert row["tags"] == "prod"
        assert row["findings_count"] == "1"
        assert row["findings"] == "[critical] Default creds on admin panel"

    def test_finding_bodies_are_not_in_the_csv(self):
        text = build_csv([_device(findings=[_finding(body="a very long paragraph")])])
        assert "a very long paragraph" not in text

    def test_multiline_body_free_text_cannot_break_the_row_count(self):
        text = build_csv([_device(findings=[
            _finding(title="Line one\nLine two"),
        ])])
        assert len(self._rows(text)) == 1

    def test_never_seen_timestamps_are_blank(self):
        row = self._rows(build_csv([_device(first_seen=0, last_seen=0)]))[0]
        assert row["first_seen"] == ""
        assert row["last_seen"] == ""

    def test_rows_are_ip_ordered(self):
        text = build_csv([_device(ip="192.168.0.20"), _device(ip="192.168.0.9")])
        assert [r["ip"] for r in self._rows(text)] == ["192.168.0.9", "192.168.0.20"]


class TestCsvInjection:
    """A cell opening with `= + - @` is a live formula in Excel/Sheets/Calc."""

    @pytest.mark.parametrize("payload", [
        '=cmd|\'/c calc\'!A1',
        '+1+1',
        '-2+3',
        '@SUM(1+1)',
    ])
    def test_formula_triggers_are_defused(self, payload):
        text = build_csv([_device(device_name=payload)])
        row = list(csv.DictReader(io.StringIO(text)))[0]
        assert row["name"] == "'" + payload

    def test_finding_titles_are_defused_too(self):
        text = build_csv([_device(findings=[_finding(severity="info", title="x")])])
        row = list(csv.DictReader(io.StringIO(text)))[0]
        assert row["findings"] == "[info] x"      # '[' is not a trigger
        text2 = build_csv([_device(vendor="=HYPERLINK(\"http://x\")")])
        assert list(csv.DictReader(io.StringIO(text2)))[0]["vendor"].startswith("'=")

    def test_real_numbers_keep_their_sign(self):
        """`-` is a trigger and also a minus sign; a number must stay a number."""
        row = list(csv.DictReader(io.StringIO(build_csv([_device(latency_ms=-1)]))))[0]
        assert row["latency_ms"] == "-1"


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------

class TestJson:
    def test_envelope_identifies_the_document(self):
        doc = json.loads(build_json([_device()], {"subnet": "192.168.0.0/24"}, WHEN))
        assert doc["tool"] == "Argus"
        assert doc["kind"] == "network-discovery-recon"
        assert doc["schema_version"] == 1
        assert doc["generated_at"] == "2026-08-04T14:30:00"
        assert doc["target"] == "192.168.0.0/24"

    def test_summary_counts_match_the_devices(self):
        doc = json.loads(build_json(
            [_device(findings=[_finding()]), _device(ip="192.168.0.11", risk_level="high")],
            {}, WHEN))
        assert doc["summary"]["devices"] == 2
        assert doc["summary"]["findings"] == 1
        assert doc["summary"]["at_risk"] == 2

    def test_findings_are_nested_under_their_device_with_bodies(self):
        doc = json.loads(build_json([_device(findings=[_finding()])], {}, WHEN))
        f = doc["devices"][0]["findings"][0]
        assert f["title"] == "Default creds on admin panel"
        assert f["severity"] == "critical"
        assert f["body"] == "admin/admin works on :5000"

    def test_timestamps_stay_raw_for_a_parser(self):
        doc = json.loads(build_json([_device()], {}, WHEN))
        assert doc["devices"][0]["first_seen"] == 1770000000.0

    def test_unknown_client_keys_do_not_reach_the_export(self):
        """The schema is this module's decision, not the caller's."""
        doc = json.loads(build_json([_device(injected="surprise")], {}, WHEN))
        assert "injected" not in doc["devices"][0]

    def test_synthetic_flag_survives(self):
        doc = json.loads(build_json([_device()], {"synthetic": True}, WHEN))
        assert doc["synthetic"] is True


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

class TestBuildExport:
    @pytest.mark.parametrize("fmt,ext,media", [
        ("md", "md", "text/markdown"),
        ("csv", "csv", "text/csv"),
        ("json", "json", "application/json"),
    ])
    def test_each_format_returns_content_type_and_name(self, fmt, ext, media):
        content, media_type, filename = build_export([_device()], {}, fmt, WHEN)
        assert content
        assert media_type.startswith(media)
        assert filename == f"argus-recon-2026-08-04.{ext}"

    def test_unknown_format_raises_rather_than_defaulting(self):
        with pytest.raises(ValueError):
            build_export([_device()], {}, "pdf", WHEN)

    def test_every_declared_format_builds(self):
        for fmt in EXPORT_FORMATS:
            assert build_export([_device()], {}, fmt, WHEN)[0]

    def test_filename_carries_the_date(self):
        assert export_filename("md", WHEN) == "argus-recon-2026-08-04.md"


# ---------------------------------------------------------------------------
# API route
# ---------------------------------------------------------------------------

def _known_device(ip="192.168.0.10", mac="aa:bb:cc:dd:ee:01", **kw) -> str:
    """Record a sighting so findings can be attached, and return its key."""
    h = DiscoveredHost(ip=ip, mac=mac, vendor="Synology", device_type="nas", **kw)
    record_sighting(h)
    return _device_identity_key(mac, ip)


class TestExportRoute:
    def test_markdown_download_carries_a_filename(self, client, tmp_db):
        res = client.post("/api/network-discovery/export", json={
            "format": "md", "nodes": [_device()], "stats": {"subnet": "192.168.0.0/24"},
        })
        assert res.status_code == 200
        assert res.headers["content-type"].startswith("text/markdown")
        assert 'filename="argus-recon-' in res.headers["content-disposition"]
        assert res.text.startswith("# Argus recon — 192.168.0.0/24")

    def test_csv_and_json_download_too(self, client, tmp_db):
        csv_res = client.post("/api/network-discovery/export",
                              json={"format": "csv", "nodes": [_device()]})
        assert csv_res.status_code == 200
        assert csv_res.headers["content-type"].startswith("text/csv")
        json_res = client.post("/api/network-discovery/export",
                               json={"format": "json", "nodes": [_device()]})
        assert json_res.status_code == 200
        assert json.loads(json_res.text)["kind"] == "network-discovery-recon"

    def test_findings_are_read_from_the_database_not_the_request(self, client, tmp_db):
        """The browser holds a count, never the notes — the join happens here."""
        key = _known_device()
        add_finding(key, "Telnet open", "high", "no auth on 23")
        res = client.post("/api/network-discovery/export", json={
            "format": "md",
            # The client sends the node exactly as `_host_node` serialised it:
            # a count, and no bodies at all.
            "nodes": [_device(findings_count=1)],
        })
        assert "Telnet open" in res.text
        assert "no auth on 23" in res.text

    def test_a_note_follows_its_device_across_a_dhcp_move(self, client, tmp_db):
        """Keyed on the MAC, so the same host at a new IP still owns its note."""
        key = _known_device(ip="192.168.0.10", mac="aa:bb:cc:dd:ee:01")
        add_finding(key, "Weak TLS", "medium")
        res = client.post("/api/network-discovery/export", json={
            "format": "md",
            "nodes": [_device(ip="192.168.0.55", mac="aa:bb:cc:dd:ee:01")],
        })
        section = res.text.split("### 192.168.0.55")[1]
        assert "Weak TLS" in section

    def test_findings_do_not_leak_onto_another_device(self, client, tmp_db):
        key = _known_device(ip="192.168.0.10", mac="aa:bb:cc:dd:ee:01")
        add_finding(key, "NAS finding", "low")
        res = client.post("/api/network-discovery/export", json={
            "format": "json",
            "nodes": [_device(), _device(ip="192.168.0.11", mac="aa:bb:cc:dd:ee:02")],
        })
        devices = {d["ip"]: d for d in json.loads(res.text)["devices"]}
        assert [f["title"] for f in devices["192.168.0.10"]["findings"]] == ["NAS finding"]
        assert devices["192.168.0.11"]["findings"] == []

    def test_a_device_with_no_row_exports_without_findings(self, client, tmp_db):
        """The inferred-gateway node was never sighted — `[]` is the true answer."""
        res = client.post("/api/network-discovery/export", json={
            "format": "json",
            "nodes": [{"ip": "192.168.0.1", "mac": "", "device_type": "router",
                       "device_name": "Gateway", "is_gateway": True,
                       "open_ports": [], "tags": []}],
        })
        assert res.status_code == 200
        assert json.loads(res.text)["devices"][0]["findings"] == []

    def test_unknown_format_is_rejected(self, client, tmp_db):
        res = client.post("/api/network-discovery/export",
                          json={"format": "pdf", "nodes": [_device()]})
        assert res.status_code == 400
        assert "format must be one of" in res.json()["error"]

    def test_empty_node_list_is_rejected_rather_than_exported_blank(self, client, tmp_db):
        res = client.post("/api/network-discovery/export",
                          json={"format": "md", "nodes": []})
        assert res.status_code == 400
        assert "nothing to export" in res.json()["error"]

    def test_nodes_must_be_a_list(self, client, tmp_db):
        res = client.post("/api/network-discovery/export",
                          json={"format": "md", "nodes": {"ip": "1.2.3.4"}})
        assert res.status_code == 400

    def test_oversized_payload_is_refused(self, client, tmp_db):
        res = client.post("/api/network-discovery/export", json={
            "format": "json",
            "nodes": [{"ip": f"10.0.{i // 256}.{i % 256}"} for i in range(5001)],
        })
        assert res.status_code == 413

    def test_junk_entries_in_the_node_list_are_dropped(self, client, tmp_db):
        res = client.post("/api/network-discovery/export", json={
            "format": "json", "nodes": ["not-a-node", 42, _device()],
        })
        assert res.status_code == 200
        assert len(json.loads(res.text)["devices"]) == 1

    def test_missing_stats_still_exports(self, client, tmp_db):
        res = client.post("/api/network-discovery/export",
                          json={"format": "md", "nodes": [_device()]})
        assert res.status_code == 200

    def test_export_is_not_cached(self, client, tmp_db):
        res = client.post("/api/network-discovery/export",
                          json={"format": "md", "nodes": [_device()]})
        assert res.headers["cache-control"] == "no-store"
