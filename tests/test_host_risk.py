"""Host risk score — `risk.host_risk` / `risk.scan_risk`.

The score must be deterministic, explainable (the breakdown sums to the total),
weighted by CVSS, and driven by CISA KEV status.
"""
from backend.core.risk import KEV_POINTS, host_risk, scan_risk


def _sum(result):
    return sum(row["points"] for row in result["breakdown"])


def test_nothing_open_nothing_found_is_none():
    r = host_risk([], [])
    assert (r["score"], r["label"], r["css"]) == (0, "None", "success")
    assert r["breakdown"] == []


def test_breakdown_sums_to_the_score_when_uncapped():
    r = host_risk([22, 80], [{"cve": "CVE-2024-0001", "cvss": 7.5, "port": 22}])
    assert r["score"] == round(_sum(r))
    assert r["score"] == 15 + 2  # CVSS 7.5 x 2, plus two ordinary open ports


def test_higher_cvss_scores_higher():
    low = host_risk([443], [{"cve": "CVE-A", "cvss": 3.1}])
    high = host_risk([443], [{"cve": "CVE-B", "cvss": 9.8}])
    assert high["score"] > low["score"]


def test_kev_adds_points_and_floors_the_label_at_high():
    plain = host_risk([443], [{"cve": "CVE-X", "cvss": 4.0}])
    kev = host_risk([443], [{"cve": "CVE-X", "cvss": 4.0, "kev": True}])
    assert kev["score"] == plain["score"] + KEV_POINTS
    assert kev["kev_count"] == 1
    assert kev["label"] in ("High", "Critical")
    assert any("CISA KEV" in row["reason"] for row in kev["breakdown"])


def test_severity_is_used_when_cvss_is_missing():
    r = host_risk([], [{"name": "Old OpenSSH", "severity": "High"}])
    assert r["score"] == 14
    assert "severity high" in r["breakdown"][0]["reason"]


def test_unrated_findings_still_count():
    r = host_risk([], [{"name": "Telnet exposed"}])
    assert r["score"] > 0 and "unrated" in r["breakdown"][0]["reason"]


def test_dangerous_ports_outweigh_ordinary_ones():
    assert host_risk([23], [])["score"] > host_risk([8080], [])["score"]
    assert host_risk([445], [])["score"] > host_risk([8080], [])["score"]


def test_ordinary_ports_are_capped():
    r = host_risk(range(10000, 10050), [])
    assert r["score"] == 5


def test_score_is_capped_at_100():
    findings = [{"cve": f"CVE-{i}", "cvss": 10.0, "kev": True} for i in range(10)]
    r = host_risk([23, 3389], findings)
    assert r["score"] == 100 and r["label"] == "Critical"


def test_deterministic_regardless_of_input_order():
    f = [{"cve": "CVE-1", "cvss": 5.0}, {"cve": "CVE-2", "cvss": 9.0, "kev": True}]
    a = host_risk([80, 23, 445], f)
    b = host_risk([445, 80, 23], list(reversed(f)))
    assert a == b


def test_breakdown_is_largest_first():
    r = host_risk([80, 3389], [{"cve": "CVE-1", "cvss": 9.8}])
    points = [row["points"] for row in r["breakdown"]]
    assert points == sorted(points, reverse=True)


def test_bad_cvss_falls_back_instead_of_crashing():
    r = host_risk([], [{"cve": "CVE-1", "cvss": "n/a", "severity": "low"}])
    assert r["score"] == 3


def test_scan_risk_reads_a_stored_scan():
    scan = {"ports": [
        {"port": 22, "state": "open", "vulnerabilities": [
            {"cve": "CVE-2024-6387", "cvss": 8.1, "kev": True}]},
        {"port": 9999, "state": "closed", "vulnerabilities": []},
    ]}
    r = scan_risk(scan)
    assert r["kev_count"] == 1
    assert any("on port 22" in row["reason"] for row in r["breakdown"])
    assert not any("9999" in row["reason"] for row in r["breakdown"])
