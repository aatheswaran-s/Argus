"""Tests for the offline NVD/CISA-KEV feed matcher (backend.core.vuln_feed).

These are fully offline: a synthetic feed is written to a temp dir and the
matcher/loader are pointed at it. No network access.
"""
from __future__ import annotations

import json

import pytest

from backend.config.settings import Settings
from backend.core import vuln_feed
from backend.core.vuln import check_vulnerabilities


# ---------------------------------------------------------------------------
# Synthetic feed
# ---------------------------------------------------------------------------

_FEED = {
    "synced_at": "2026-01-01T00:00:00+00:00",
    "source": "test",
    "kev": ["CVE-2021-41773"],
    "products": {
        "apache:http_server": [
            {
                "cve": "CVE-2021-41773",
                "cvss": 7.5,
                "severity": "High",
                "description": "Path traversal in Apache HTTP Server 2.4.49.",
                # 2.4.0 <= v < 2.4.51
                "ranges": [{"start": "2.4.0", "start_incl": True,
                            "end": "2.4.51", "end_incl": False}],
            }
        ],
        "openbsd:openssh": [
            {
                "cve": "CVE-2018-15473",
                "cvss": 5.3,
                "severity": "Medium",
                "description": "OpenSSH username enumeration.",
                "ranges": [{"end": "7.7", "end_incl": True}],
            }
        ],
    },
}


@pytest.fixture()
def synced_feed(tmp_path, monkeypatch):
    d = tmp_path / "vuln_feed"
    d.mkdir()
    (d / "feed.json").write_text(json.dumps(_FEED), encoding="utf-8")
    monkeypatch.setattr(Settings, "VULN_FEED_DIR", d)
    vuln_feed.clear_cache()
    yield d
    vuln_feed.clear_cache()


# ---------------------------------------------------------------------------
# Version comparator
# ---------------------------------------------------------------------------

class TestVersionMatching:
    def test_coerce_messy_version(self):
        assert str(vuln_feed.coerce_version("7.2p2")) == "7.2"
        assert str(vuln_feed.coerce_version("2.4.49 (Unix)")) == "2.4.49"
        assert vuln_feed.coerce_version("") is None
        assert vuln_feed.coerce_version("notaversion") is None

    def test_extract_banner_version(self):
        spec = next(s for s in vuln_feed._PRODUCTS if s.key == "apache:http_server")
        assert vuln_feed.extract_banner_version("Apache/2.4.49 (Unix)", spec) == "2.4.49"

    def test_in_range_inclusive_exclusive(self):
        v = vuln_feed.coerce_version("2.4.49")
        r = {"start": "2.4.0", "start_incl": True, "end": "2.4.51", "end_incl": False}
        assert vuln_feed._version_in_range(v, r)
        # Patched version is out of range.
        assert not vuln_feed._version_in_range(vuln_feed.coerce_version("2.4.51"), r)

    def test_unbounded_range_is_not_a_match(self):
        # A wildcard cpeMatch with no bounds must NOT flag every version.
        assert not vuln_feed._version_in_range(vuln_feed.coerce_version("1.0"), {})


# ---------------------------------------------------------------------------
# Fuzzy matching against the feed
# ---------------------------------------------------------------------------

class TestFeedMatch:
    def test_fuzzy_range_match_without_substring(self, synced_feed):
        # Banner contains 2.4.49 which is NOT literally in the CVE range string.
        vulns = vuln_feed.match_banner("Apache/2.4.49 (Unix)")
        assert len(vulns) == 1
        v = vulns[0]
        assert v.cve == "CVE-2021-41773"
        assert v.cvss == 7.5
        assert v.severity == "High"
        assert v.kev is True
        assert v.confirmed is True  # KEV -> high confidence

    def test_patched_version_not_matched(self, synced_feed):
        assert vuln_feed.match_banner("Apache/2.4.62 (Unix)") == []

    def test_non_kev_has_no_flag(self, synced_feed):
        vulns = vuln_feed.match_banner("SSH-2.0-OpenSSH_7.4")
        assert len(vulns) == 1
        assert vulns[0].kev is False
        assert vulns[0].severity == "Medium"

    def test_check_vulnerabilities_uses_feed(self, synced_feed):
        # End-to-end via the public entry point: port flag + feed CVE.
        vulns = check_vulnerabilities("http", 80, "Apache/2.4.49 (Unix)")
        cves = {v.cve for v in vulns}
        assert "CVE-2021-41773" in cves
        assert any(v.kev for v in vulns)


# ---------------------------------------------------------------------------
# Offline fallback (no feed synced yet)
# ---------------------------------------------------------------------------

class TestNvdParsing:
    def test_parse_ranges_from_cpematch(self):
        configs = [{
            "nodes": [{
                "cpeMatch": [{
                    "vulnerable": True,
                    "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                    "versionStartIncluding": "2.4.0",
                    "versionEndExcluding": "2.4.51",
                }]
            }]
        }]
        ranges = vuln_feed._parse_ranges(configs, "cpe:2.3:a:apache:http_server")
        assert ranges == [{"start": "2.4.0", "start_incl": True,
                           "end": "2.4.51", "end_incl": False}]

    def test_parse_ranges_exact_version(self):
        configs = [{
            "nodes": [{
                "cpeMatch": [{
                    "vulnerable": True,
                    "criteria": "cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*",
                }]
            }]
        }]
        ranges = vuln_feed._parse_ranges(configs, "cpe:2.3:a:vsftpd_project:vsftpd")
        assert ranges == [{"exact": "2.3.4"}]

    def test_extract_cvss_prefers_v31(self):
        metrics = {
            "cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}],
            "cvssMetricV2": [{"cvssData": {"baseScore": 5.0}}],
        }
        assert vuln_feed._extract_cvss(metrics) == (9.8, "Critical")


class TestOfflineFallback:
    def test_no_feed_falls_back_to_stub(self, tmp_path, monkeypatch):
        monkeypatch.setattr(Settings, "VULN_FEED_DIR", tmp_path / "absent")
        vuln_feed.clear_cache()
        assert vuln_feed.load_feed() is None
        # Built-in stub still matches vsftpd 2.3.4 while offline.
        vulns = check_vulnerabilities("ftp", 21, "220 (vsFTPd 2.3.4)")
        assert any(v.cve == "CVE-2011-2523" for v in vulns)
        vuln_feed.clear_cache()
