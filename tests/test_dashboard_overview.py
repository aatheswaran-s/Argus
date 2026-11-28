"""S7 Phase 5 (#2): the dashboard ranks by risk and stays honest about it.

The old dashboard showed four equal stat cards over two Chart.js canvases, and
listed the five *most recent* scans. Both are behaviour these tests pin against
regression:

  1. **Recency buried risk.** A scan with nine findings sank below four clean
     scans run after it — on the one page whose job is "what should I look at
     next". The list now sorts by finding count, and these tests assert the
     worst scan leads even when it is the OLDEST row in the table.

  2. **The headline number needed a qualifier.** "37 findings" reads as fact,
     but most findings are *potential* — inferred from a service banner, not
     proven (docs 03 §C). The confirmed/potential split and the caveat text are
     asserted here so neither can be dropped as visual clutter later.

  3. **An unrecognised service is not a safe one.** The Exposure bars colour by
     service risk; anything unknown must stay neutral rather than inheriting a
     green "clean" reading.
"""
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from backend.core.models import PortResult, ScanMeta, ScanResult, Vulnerability
from backend.core.risk import service_risk


def _scan(target, *, findings=0, confirmed=0, service="http", when=None, port=80,
          severity="", name=None):
    """A saved scan carrying `findings` vulnerabilities, `confirmed` of them proven.

    `severity` and `name` were added for S8 P7: the dashboard now ranks and
    displays the findings themselves, so a test needs to be able to say which
    finding is worse and what it is called. Both default to the pre-P7
    behaviour (unrated, auto-numbered) so the existing callers are unchanged.
    """
    vulns = [
        Vulnerability(
            name=(name if name and findings == 1 else f"v{i}"),
            cve=f"CVE-2024-{1000 + i}",
            description="d",
            confirmed=i < confirmed,
            severity=severity,
        )
        for i in range(findings)
    ]
    meta = ScanMeta(
        target=target,
        start_port=1,
        end_port=100,
        start_time=when or datetime(2024, 1, 1, 12, 0, 0),
        duration=1.0,
        total_ports=100,
        open_count=1,
    )
    return ScanResult(meta=meta, ports=[PortResult(port=port, service=service, vulnerabilities=vulns)])


@pytest.fixture
def client(tmp_db):
    from backend.app import create_app
    return TestClient(create_app())


# ── Service risk classification ────────────────────────────────────────────

@pytest.mark.parametrize("service,expected", [
    ("telnet", "danger"),      # cleartext credentials
    ("ftp", "danger"),
    ("rdp", "danger"),         # remote administration
    ("mysql", "danger"),       # database engine exposed
    ("smb", "high"),
    ("snmp", "high"),
    ("ssh", "info"),           # normal, still worth seeing
    ("http", "info"),
])
def test_service_risk_tiers(service, expected):
    assert service_risk(service) == expected


def test_service_risk_is_case_insensitive():
    """Service names arrive from banner parsing with inconsistent case."""
    assert service_risk("MySQL") == service_risk("mysql") == "danger"
    assert service_risk("  Telnet  ") == "danger"


def test_unknown_service_is_neutral_not_safe():
    """An unrecognised service is not evidence of safety.

    Falling back to the 'info' tier would paint an unidentified service the
    same colour as a known-benign one, which is a claim the scanner cannot
    support. Neutral says "not classified" instead.
    """
    for unknown in ("wombat", "", "   ", None):
        assert service_risk(unknown) == "neutral"


# ── Risk ranking beats recency ─────────────────────────────────────────────

def test_worst_finding_leads_even_when_oldest(client, tmp_db):
    """The regression that motivated the S7 rebuild, re-pinned for S8 P7.

    The risky scan is deliberately the OLDEST row, with two lower-severity ones
    saved after it. Under the original chronological list it appeared last.

    S8 P7 changed WHAT is ranked — the panel lists findings rather than scans —
    but the property under test is the same one, and if anything it matters
    more now: severity, not recency, decides the order.
    """
    from backend.database.db import save_scan

    base = datetime(2024, 1, 1, 12, 0, 0)
    # Targets deliberately share no common prefix: "192.168.1.1" is a substring
    # of "192.168.1.14", so `.index()` would find the longer row when looking
    # for the shorter one and the ordering assertion would prove nothing.
    save_scan(_scan("192.168.1.14", findings=1, confirmed=1, service="telnet",
                    when=base, severity="Critical"))
    save_scan(_scan("172.16.0.7", findings=1, service="smb",
                    when=base + timedelta(days=1), severity="High"))
    save_scan(_scan("10.0.0.5", findings=1, service="ssh",
                    when=base + timedelta(days=2), severity="Low"))

    body = client.get("/").text
    # Scoped to the findings panel: the worst finding also appears in the alert
    # bar above it, so a whole-page search would find that instead and prove
    # nothing about the table's ordering.
    panel = body[body.index("Open findings"):body.index("Most exposed services")]

    worst = panel.index("192.168.1.14")
    middle = panel.index("172.16.0.7")
    least = panel.index("10.0.0.5")
    assert worst < middle < least


def test_alert_bar_names_the_worst_finding(client, tmp_db):
    """The page leads with a specific problem, not a count.

    "23 findings needing review" is a number; naming the host and the issue is
    an instruction. This is the S8 P7 change in one assertion.
    """
    from backend.database.db import save_scan

    save_scan(_scan("192.168.1.14", findings=1, confirmed=1, service="telnet",
                    severity="Critical", name="Telnet accepts plaintext auth"))

    body = client.get("/").text
    alert = body[body.index("alert-lead"):body.index("strip")]
    assert "192.168.1.14" in alert
    assert "Telnet accepts plaintext auth" in alert


def test_clean_project_shows_no_alert_bar(client, tmp_db):
    """A clean project gets NO banner, not a green one.

    Argus knows what it scanned, not what it missed, so an "all clear" bar
    would claim coverage it cannot support. The absence of the bar is the
    honest rendering — see the template's comment at `.alert-lead`.
    """
    from backend.database.db import save_scan

    save_scan(_scan("10.0.0.5", findings=0, service="ssh"))
    body = client.get("/").text
    assert "alert-lead" not in body
    # The page itself still renders — this is the clean state, not the empty one.
    assert "Most exposed services" in body


def test_clean_install_shows_onboarding_not_zeroes(client):
    """With nothing scanned there is nothing to rank."""
    body = client.get("/").text
    assert "Nothing scanned yet" in body
    assert "Open findings" not in body


# ── Honesty about what the headline number means ───────────────────────────

def test_findings_split_into_confirmed_and_potential(client, tmp_db):
    from backend.database.db import get_dashboard_stats, save_scan

    save_scan(_scan("10.0.0.9", findings=11, confirmed=4, service="telnet"))

    stats = get_dashboard_stats()
    assert stats["total_vulnerabilities"] == 11
    assert stats["confirmed_vulnerabilities"] == 4
    # Derived, never counted twice — the parts must always reconstruct the whole.
    assert stats["potential_vulnerabilities"] == 7
    assert stats["confirmed_vulnerabilities"] + stats["potential_vulnerabilities"] == \
        stats["total_vulnerabilities"]

    body = client.get("/").text
    assert "4 confirmed" in body
    assert "7 potential" in body


def test_potential_findings_carry_a_caveat(client, tmp_db):
    """A 'potential' finding is inferred from a banner and can be wrong.

    The dashboard is where the headline number is most likely to be read as
    fact, so the qualifier ships next to it.
    """
    from backend.database.db import save_scan

    save_scan(_scan("10.0.0.9", findings=3, confirmed=0))
    body = client.get("/").text
    assert "verify before acting" in body


def test_lead_severity_is_encoded_as_form(client, tmp_db):
    """The worst finding's severity reads as a pill, not only as a word.

    S7 P5 encoded this as the posture card's stripe colour; S8 P7 moved it onto
    the alert bar's severity pill, which is the same property on a different
    element — the state has to survive being seen peripherally.

    The `pill-sev-*` scale is shared with /findings and the host detail pane
    (see `severity_class`), so a finding cannot look Critical here and Medium
    one click away.
    """
    from backend.database.db import save_scan

    save_scan(_scan("10.0.0.1", findings=1, confirmed=False, severity="Medium"))
    assert "pill-sev-medium" in client.get("/").text

    # A Critical outranks it and takes over the lead.
    save_scan(_scan("10.0.0.2", findings=1, confirmed=1, severity="Critical"))
    body = client.get("/").text
    alert = body[body.index("alert-lead"):body.index("strip")]
    assert "pill-sev-critical" in alert


def test_unrated_finding_is_never_green(client, tmp_db):
    """A finding the feed could not rate is not evidence of low risk.

    Same rule `service_risk` follows for an unrecognised service, and the same
    reason: silence from the classifier is not a clean bill of health.
    """
    from backend.database.db import save_scan

    save_scan(_scan("10.0.0.1", findings=1, severity=""))
    body = client.get("/").text
    assert "pill-sev-unknown" in body
    assert "Unrated" in body


# ── Chart.js is gone ───────────────────────────────────────────────────────

def test_dashboard_renders_without_chartjs(client, tmp_db):
    """The two canvases became a ranked list; the vendored library went with them.

    Asserted at the page level because the point of the change was removing a
    205 KB dependency from an offline-first install, not merely hiding it.
    """
    from backend.database.db import save_scan

    save_scan(_scan("10.0.0.9", findings=1, service="telnet"))
    body = client.get("/").text

    assert "chartjs" not in body
    assert "svcChart" not in body and "riskChart" not in body
    assert "new Chart(" not in body


def test_vendored_chartjs_is_deleted():
    """The file itself must be gone, not just unreferenced."""
    from pathlib import Path

    vendor = Path(__file__).parent.parent / "frontend" / "static" / "vendor"
    assert not (vendor / "chartjs").exists()


def test_exposure_colours_by_risk_not_rank(client, tmp_db):
    """A rare telnet must outrank a common http in colour, if not in length."""
    from backend.database.db import save_scan

    save_scan(_scan("10.0.0.1", service="telnet", port=23))
    for i in range(4):
        save_scan(_scan(f"10.0.0.{10 + i}", service="http", port=80))

    body = client.get("/").text
    assert "svc-fill-danger" in body   # telnet
    assert "svc-fill-info" in body     # http
