"""Tests for the hosts page (S8 Phase 4).

The phase's spec calls the query "the real work", and that is what this file
mostly pins. Four things can each silently produce a page that looks right and
is wrong:

* **A host scanned N times must appear once.** The obvious SQL — `GROUP BY
  target` — cannot do it, because `scans.target` is encrypted with a fresh
  nonce per row (S7 1.5) and two scans of the same machine store different
  ciphertext. That query returns one bucket per *scan* and the page silently
  becomes a worse copy of /scans. `test_encrypted_and_plaintext_agree` runs the
  identical fixture through both storage modes and asserts the same answer,
  which is the only assertion that can actually catch it.
* **"Currently open" means the latest scan, not the union of all of them.** A
  port closed last week must stop being listed as open. A union is the easy
  mistake here and it never looks wrong on a host whose ports never change.
* **Project scoping.** Reads filter on `scope_project_id()`, so a host in
  another engagement must not appear, and — the case Phase 3 recorded — a
  cookie naming a deleted project must fall back to showing everything rather
  than emptying the page.
* **Deltas are computed against the previous scan**, and the first scan has no
  previous, so it reports nothing rather than "every port newly open".

Like `test_project_scoping.py`, these run against `tmp_db` with no accounts —
the auth gate opens when none exist, which is the path an install that never
created one takes.
"""
from __future__ import annotations

from datetime import datetime

import pytest
from fastapi.testclient import TestClient

from backend.api.hosts import sparkline_points
from backend.app import create_app
from backend.core.models import PortResult, ScanMeta, ScanResult, Vulnerability
from backend.database.db import (
    UNASSIGNED,
    create_project,
    get_host_detail,
    get_hosts,
    save_scan,
)


@pytest.fixture()
def client(tmp_db):
    return TestClient(create_app())


def _scan(target: str, ports=(), day: int = 5, project_id: int | None = None) -> int:
    """One saved scan of *target*.

    *ports* is a list of `(port, service, [vuln names])`. The vulnerabilities
    are real rows because every finding count on this page is reached through
    the ports→vulnerabilities join — a scan with no ports would leave the counts
    at zero whether the aggregation worked or not, and the test would pass on a
    broken one.
    """
    meta = ScanMeta(
        target=target, start_port=1, end_port=1000,
        start_time=datetime(2026, 8, day, 10, 0, 0),
        end_time=datetime(2026, 8, day, 10, 1, 0),
        duration=60.0, total_ports=1000, open_count=len(ports),
    )
    rows = [
        PortResult(
            port=port, service=service, banner="",
            vulnerabilities=[
                Vulnerability(name=n, cve="", description="", confirmed=True)
                for n in names
            ],
        )
        for port, service, names in ports
    ]
    return save_scan(ScanResult(meta=meta, ports=rows), project_id=project_id)


# ── Aggregation ─────────────────────────────────────────────────────────

def test_a_host_scanned_many_times_appears_once(tmp_db):
    """The phase's headline requirement, and the one encryption breaks in SQL."""
    for day in (5, 6, 7):
        _scan("10.0.0.1", [(22, "ssh", [])], day=day)

    hosts = get_hosts()
    assert [h["host"] for h in hosts] == ["10.0.0.1"]
    assert hosts[0]["scan_count"] == 3


def test_open_ports_come_from_the_latest_scan_not_the_union(tmp_db):
    """A port closed last week must stop being listed as open.

    The union is the easy mistake and never looks wrong on a stable host, so it
    is asserted directly: 23 was open on day 5 and closed by day 8.
    """
    _scan("10.0.0.1", [(22, "ssh", []), (23, "telnet", [])], day=5)
    _scan("10.0.0.1", [(22, "ssh", []), (80, "http", [])], day=8)

    host = get_hosts()[0]
    assert host["open_ports"] == [22, 80]
    assert host["port_count"] == 2


def test_finding_counts_describe_the_latest_scan(tmp_db):
    _scan("10.0.0.1", [(23, "telnet", ["Cleartext"])], day=5)
    _scan("10.0.0.1", [(80, "http", ["XSS", "Old"])], day=8)

    host = get_hosts()[0]
    assert host["finding_count"] == 2
    assert host["confirmed_count"] == 2
    # The trend spans all of it — it is the one figure that is not "latest".
    assert host["trend"] == [1, 2]


def test_hosts_are_ordered_by_most_recently_seen(tmp_db):
    _scan("10.0.0.1", [(22, "ssh", [])], day=5)
    _scan("10.0.0.2", [(22, "ssh", [])], day=9)
    _scan("10.0.0.3", [(22, "ssh", [])], day=7)

    assert [h["host"] for h in get_hosts()] == ["10.0.0.2", "10.0.0.3", "10.0.0.1"]


def test_first_and_last_seen_span_the_whole_history(tmp_db):
    _scan("10.0.0.1", [(22, "ssh", [])], day=5)
    _scan("10.0.0.1", [(22, "ssh", [])], day=9)

    host = get_hosts()[0]
    assert host["first_seen"].startswith("2026-08-05")
    assert host["last_seen"].startswith("2026-08-09")


# ── Project scoping ─────────────────────────────────────────────────────

def test_hosts_are_scoped_to_the_project(tmp_db):
    acme = create_project(name="Acme")
    other = create_project(name="Other")
    _scan("10.0.0.1", [(22, "ssh", [])], project_id=acme["id"])
    _scan("10.0.0.2", [(22, "ssh", [])], project_id=other["id"])

    assert [h["host"] for h in get_hosts(project=acme["id"])] == ["10.0.0.1"]
    assert [h["host"] for h in get_hosts(project=other["id"])] == ["10.0.0.2"]
    assert len(get_hosts()) == 2


def test_unassigned_and_all_projects_are_different_questions(tmp_db):
    """`None` filters nothing; `UNASSIGNED` is `IS NULL`. Conflating them either
    hides the scans that predate projects or shows them everywhere."""
    acme = create_project(name="Acme")
    _scan("10.0.0.1", [(22, "ssh", [])], project_id=acme["id"])
    _scan("10.0.0.9", [(22, "ssh", [])], project_id=None)

    assert [h["host"] for h in get_hosts(project=UNASSIGNED)] == ["10.0.0.9"]
    assert len(get_hosts()) == 2


def test_the_same_host_in_two_projects_is_counted_per_project(tmp_db):
    """One address scanned under two engagements is two rows' worth of history,
    and each project must see only its own — otherwise a client's report counts
    scans run against somebody else."""
    acme = create_project(name="Acme")
    other = create_project(name="Other")
    _scan("10.0.0.1", [(22, "ssh", [])], day=5, project_id=acme["id"])
    _scan("10.0.0.1", [(22, "ssh", []), (23, "telnet", [])], day=6,
          project_id=other["id"])

    assert get_hosts(project=acme["id"])[0]["scan_count"] == 1
    assert get_hosts(project=acme["id"])[0]["port_count"] == 1
    assert get_hosts(project=other["id"])[0]["port_count"] == 2
    # Unscoped, it is one host with all of its history.
    assert get_hosts()[0]["scan_count"] == 2


# ── Detail + history ────────────────────────────────────────────────────

def test_detail_reports_what_changed_against_the_previous_scan(tmp_db):
    _scan("10.0.0.1", [(22, "ssh", []), (23, "telnet", ["Cleartext"])], day=5)
    _scan("10.0.0.1", [(22, "ssh", []), (80, "http", ["XSS"])], day=8)

    detail = get_host_detail("10.0.0.1")
    newest, oldest = detail["history"]

    assert newest["ports_opened"] == [80]
    assert newest["ports_closed"] == [23]
    assert newest["findings_new"] == ["XSS"]
    assert newest["findings_gone"] == ["Cleartext"]

    # The first scan has nothing to compare against, and says so rather than
    # reporting every port as newly open.
    assert oldest["first"] is True
    assert "ports_opened" not in oldest


def test_findings_match_across_scans_by_name_not_row_id(tmp_db):
    """A rescan writes new vulnerability rows, so comparing ids would report
    every finding as new on every scan and the timeline would be noise."""
    _scan("10.0.0.1", [(80, "http", ["XSS"])], day=5)
    _scan("10.0.0.1", [(80, "http", ["XSS"])], day=8)

    newest = get_host_detail("10.0.0.1")["history"][0]
    assert newest["findings_new"] == []
    assert newest["findings_gone"] == []


def test_history_orders_by_when_the_scan_RAN_not_when_the_row_was_written(tmp_db):
    """Row id and scan time can disagree — a replayed or imported scan is
    written after scans that ran later than it. Ordering on insertion would
    then diff a host against the wrong predecessor and report changes that
    never happened, which is worse than reporting none.
    """
    _scan("10.0.0.1", [(80, "http", [])], day=9)     # written first, ran last
    _scan("10.0.0.1", [(22, "ssh", [])], day=5)
    _scan("10.0.0.1", [(22, "ssh", []), (443, "https", [])], day=7)

    detail = get_host_detail("10.0.0.1")
    assert [e["when"][:10] for e in detail["history"]] == [
        "2026-08-09", "2026-08-07", "2026-08-05",
    ]
    # The latest scan is the one that RAN latest, so its ports are the current
    # ones — and its delta is against Aug 07, not against whatever was inserted
    # before it.
    assert [p["port"] for p in detail["ports"]] == [80]
    assert detail["history"][0]["ports_closed"] == [22, 443]
    assert detail["history"][-1]["first"] is True


def test_detail_is_none_for_a_host_outside_the_scope(tmp_db):
    """A host that does not exist, one in another project, and one belonging to
    another operator are deliberately indistinguishable — telling them apart
    would confirm that a host exists for somebody."""
    acme = create_project(name="Acme")
    _scan("10.0.0.1", [(22, "ssh", [])], project_id=acme["id"])

    assert get_host_detail("10.0.0.1", project=acme["id"]) is not None
    assert get_host_detail("10.0.0.1", project=UNASSIGNED) is None
    assert get_host_detail("192.168.1.1") is None
    assert get_host_detail("") is None


# ── Sparkline ───────────────────────────────────────────────────────────

def test_a_single_scan_draws_no_sparkline(tmp_db):
    """One point is not a trend, and a flat line through it would claim a
    history that does not exist."""
    assert sparkline_points([3]) == ""
    assert sparkline_points([]) == ""


def test_sparkline_anchors_at_zero_so_height_means_count(tmp_db):
    """A flat non-zero series sits on the baseline, not the top. The y-axis is
    anchored at zero, so a flat line at the top would read as "at its worst"
    when what it means is "unchanged"."""
    flat = sparkline_points([2, 2, 2])
    ys = {point.split(",")[1] for point in flat.split(" ")}
    assert len(ys) == 1
    assert float(ys.pop()) == pytest.approx(16.0)  # SPARK_H - SPARK_PAD

    # An all-zero series has no scale; every point is on the baseline, which is
    # the honest picture of "nothing found, ever".
    zeros = sparkline_points([0, 0])
    assert {p.split(",")[1] for p in zeros.split(" ")} == {"16.0"}


def test_sparkline_rises_with_the_finding_count(tmp_db):
    points = [p.split(",") for p in sparkline_points([0, 5]).split(" ")]
    # SVG y grows downward, so more findings means a SMALLER y.
    assert float(points[1][1]) < float(points[0][1])


# ── The encryption constraint ───────────────────────────────────────────

def _fixture_hosts():
    """The same three-host fixture, saved through whatever storage is active."""
    _scan("10.0.0.1", [(22, "ssh", []), (23, "telnet", ["Cleartext"])], day=5)
    _scan("10.0.0.1", [(22, "ssh", []), (80, "http", ["XSS", "Old"])], day=8)
    _scan("10.0.0.2", [(443, "https", [])], day=6)
    _scan("10.0.0.3", [(22, "ssh", []), (3306, "mysql", ["Weak"])], day=7)


def _shape(hosts):
    """The answer, reduced to what must not depend on how rows are stored."""
    return [
        (h["host"], h["scan_count"], tuple(h["open_ports"]),
         h["finding_count"], tuple(h["trend"]))
        for h in hosts
    ]


def test_encrypted_and_plaintext_databases_agree(tmp_db, tmp_path, monkeypatch):
    """The load-bearing test of this phase.

    `scans.target`, `ports.service` and `vulnerabilities.name` are encrypted
    with a fresh nonce per row, so the same host stores different ciphertext on
    every scan. Any aggregation left in SQL — `GROUP BY target`,
    `COUNT(DISTINCT target)` — therefore counts *rows* rather than hosts, and
    the failure is invisible on a plaintext test database. That is not
    hypothetical: `hosts_with_vulns` on the dashboard has exactly this bug, and
    it is recorded in the Phase 3 notes as over-counting on encrypted installs.

    So the identical fixture is built twice, once under each storage mode, and
    the two answers must be the same object. Nothing weaker can catch it.
    """
    # Plaintext first, in the isolated tmp_db this test already has.
    _fixture_hosts()
    expected = _shape(get_hosts())
    expected_detail = get_host_detail("10.0.0.1")
    assert expected, "fixture built nothing — the comparison would be vacuous"

    # Then the same fixture again, in a fresh directory, with the vault
    # unlocked so every protected column is written as ciphertext.
    from backend.config import settings as settings_mod
    from backend.security import vault

    encrypted_dir = tmp_path / "encrypted"
    encrypted_dir.mkdir()
    monkeypatch.setattr(settings_mod.Settings, "DB_DIR", encrypted_dir)
    monkeypatch.setattr(settings_mod.Settings, "DB_PATH", encrypted_dir / "backend.db")
    monkeypatch.setattr(settings_mod.Settings, "_RUNTIME_DIR", encrypted_dir,
                        raising=False)

    vault.lock()
    try:
        vault.initialize("a-test-passphrase")
        _fixture_hosts()

        # Guard the guard: if the vault were not actually engaged, this test
        # would compare plaintext with plaintext and pass while proving
        # nothing. Assert the bytes on disk really are ciphertext.
        raw = (encrypted_dir / "backend.db").read_bytes()
        assert b"10.0.0.1" not in raw, "vault inactive — the comparison is vacuous"

        assert _shape(get_hosts()) == expected
        assert get_host_detail("10.0.0.1")["history"][0]["ports_closed"] == \
            expected_detail["history"][0]["ports_closed"]
    finally:
        vault.lock()


def test_dashboard_host_count_no_longer_over_counts(tmp_db):
    """`hosts_with_vulns` counted `DISTINCT s.target` in SQL, which counts rows
    once each target carries its own nonce. Phase 3 recorded the bug and left it
    for this phase.

    Asserted on a PLAINTEXT database as well, because the count must be right
    in both — and here it also pins the simpler property the SQL version got
    wrong regardless of encryption: two scans of one host are one host.
    """
    from backend.database.db import get_dashboard_stats

    _scan("10.0.0.1", [(23, "telnet", ["Cleartext"])], day=5)
    _scan("10.0.0.1", [(23, "telnet", ["Cleartext"])], day=8)
    _scan("10.0.0.2", [(80, "http", ["XSS"])], day=6)
    _scan("10.0.0.3", [(22, "ssh", [])], day=7)  # no findings — not counted

    assert get_dashboard_stats()["hosts_with_vulns"] == 2
    # And it agrees with the hosts page, which is the point of having one
    # aggregation shape: two surfaces that disagree about "how many hosts have
    # findings" are worse than either number alone.
    assert sum(1 for h in get_hosts() if h["finding_count"]) == 2


# ── Routes ──────────────────────────────────────────────────────────────

def test_hosts_page_lists_every_host_once(client):
    _scan("10.0.0.1", [(22, "ssh", [])], day=5)
    _scan("10.0.0.1", [(22, "ssh", [])], day=8)
    _scan("10.0.0.2", [(443, "https", [])], day=6)

    body = client.get("/hosts").text
    assert body.count('data-host="10.0.0.1"') == 1
    assert body.count('data-host="10.0.0.2"') == 1


def test_host_detail_route_renders(client):
    _scan("10.0.0.1", [(23, "telnet", ["Cleartext"])], day=5)

    response = client.get("/hosts/10.0.0.1")
    assert response.status_code == 200
    assert "telnet" in response.text
    # The honesty note about banner-inferred findings is not optional chrome.
    assert "can be wrong" in response.text


def test_unknown_host_404s(client):
    _scan("10.0.0.1", [(22, "ssh", [])])
    assert client.get("/hosts/203.0.113.9").status_code == 404


def test_page_is_scoped_by_the_project_cookie(client):
    acme = create_project(name="Acme")
    _scan("10.0.0.1", [(22, "ssh", [])], project_id=acme["id"])
    _scan("10.0.0.2", [(22, "ssh", [])], project_id=None)

    client.cookies.set("argus_project", str(acme["id"]))
    body = client.get("/hosts").text
    assert "10.0.0.1" in body
    assert 'data-host="10.0.0.2"' not in body

    # And the host it excludes is a 404 through the detail route too, not a
    # page that quietly ignores the scope.
    assert client.get("/hosts/10.0.0.2").status_code == 404


def test_a_stale_project_cookie_shows_everything_rather_than_nothing(client):
    """Phase 3's rule: reads filter on the *validated* id. A cookie surviving a
    deleted project would otherwise scope the page to an id no row carries, and
    an operator would see an empty table where their hosts are — which on screen
    is indistinguishable from data loss."""
    _scan("10.0.0.1", [(22, "ssh", [])])

    client.cookies.set("argus_project", "9999")
    assert "10.0.0.1" in client.get("/hosts").text
    assert client.get("/hosts/10.0.0.1").status_code == 200


def test_empty_project_says_which_project_is_empty(client):
    """"No hosts yet" on a filtered page is a claim about the database that is
    not true — the hosts may simply be in another engagement."""
    acme = create_project(name="Acme")
    _scan("10.0.0.1", [(22, "ssh", [])], project_id=None)

    client.cookies.set("argus_project", str(acme["id"]))
    assert "No hosts in Acme" in client.get("/hosts").text
