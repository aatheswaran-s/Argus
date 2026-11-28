"""Tests for the findings PAGE (S8 Phase 5).

Named `test_findings_page` rather than `test_findings` because that name is
taken, by S6 6.1's tests for a different thing entirely: `findings` the table is
the operator's own *written conclusions* about a discovered device, while this
phase's findings are *scanner observations* grouped across scans. Two unrelated
concepts wearing one word — worth knowing before reading either file.

The phase's whole premise is one property: **resolving a finding must survive a
rescan of the same host**. Everything else here exists to protect that, or to
protect the thing it was built on top of.

What can silently break and look fine:

* **A rescan resurrecting a resolved finding.** Today a vulnerability row
  belongs to one scan, so a rescan writes a new row. State stored on that row
  would mean "resolved in scan #541" and the next scan would reopen everything
  the operator just closed. State therefore hangs off the finding's *identity*
  (`finding_state`), and `test_resolve_survives_a_rescan` is the assertion the
  phase exists for.
* **The identity being wrong in either direction.** Too loose and two different
  problems merge into one row; too tight and every rescan makes a duplicate. A
  different host, a different port and a different name are each a different
  finding — and `None` port must not collide with port 0.
* **Cross-operator leakage.** `vulnerabilities` has no owner column (it
  inherits through `ports → scans`), so the identity has to carry the owner
  itself. Without it, one operator resolving a finding would resolve another
  operator's identical finding on the same address.
* **Encryption.** `scans.target` and `vulnerabilities.name` are encrypted with a
  fresh nonce per row, so grouping in SQL returns one bucket per row and the
  page becomes a worse copy of /scans. Same trap Phase 4 hit; same
  plaintext-vs-encrypted parity test to catch it.
* **History.** The reason state is a side table rather than an in-place UPDATE
  is that the newer scan must keep its own rows — otherwise the Hosts page
  timeline, which diffs per-scan finding sets, loses its deltas.

Like `test_hosts.py`, these run against `tmp_db` with no accounts: the auth gate
opens when none exist, which is the path an install that never created one takes.
"""
from __future__ import annotations

from datetime import datetime

import pytest
from fastapi.testclient import TestClient

from backend.api.findings import severity_class
from backend.app import create_app
from backend.core.models import PortResult, ScanMeta, ScanResult, Vulnerability
from backend.database.db import (
    UNASSIGNED,
    create_project,
    finding_identity,
    get_all_findings,
    get_finding_state,
    get_host_detail,
    set_finding_state,
    save_scan,
)


@pytest.fixture()
def client(tmp_db):
    return TestClient(create_app())


def _scan(target: str, ports=(), day: int = 5, project_id: int | None = None) -> int:
    """One saved scan of *target*.

    *ports* is `(port, service, [(name, severity, confirmed), ...])`. Severity is
    explicit because this page ranks by it, and a fixture that left it blank
    would exercise only the unrated path.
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
                Vulnerability(name=n, cve="", description="",
                              confirmed=confirmed, severity=severity)
                for n, severity, confirmed in names
            ],
        )
        for port, service, names in ports
    ]
    return save_scan(ScanResult(meta=meta, ports=rows), project_id=project_id)


def _telnet(day: int = 5, project_id: int | None = None) -> int:
    """The recurring fixture: one host, one finding, scanned on *day*."""
    return _scan(
        "10.0.0.1",
        [(23, "telnet", [("Cleartext credentials", "Critical", True)])],
        day=day, project_id=project_id,
    )


# ── The property the phase exists for ───────────────────────────────────

def test_resolve_survives_a_rescan(tmp_db):
    """THE test. Resolve, rescan the same host, and it must still be resolved.

    This is the failure the blocking question was about: with state on the
    vulnerability row, the rescan writes a fresh row with the default state and
    the operator's decision is silently discarded.
    """
    _telnet(day=5)
    finding = get_all_findings()[0]
    set_finding_state(finding["identity_key"], "resolved", host=finding["host"],
                      port=finding["port"], name=finding["name"])

    _telnet(day=6)  # the rescan

    after = get_all_findings()
    assert len(after) == 1, "the rescan duplicated the finding instead of matching it"
    assert after[0]["state"] == "resolved", "the rescan resurrected a resolved finding"
    assert after[0]["times_seen"] == 2


def test_rescan_does_not_duplicate_rows(tmp_db):
    """One finding seen eight times is one row, not eight.

    The page answers "what is wrong in this engagement"; eight identical rows
    answer it eight times over. `times_seen` carries the repetition instead.
    """
    for day in range(1, 9):
        _telnet(day=day)

    findings = get_all_findings()
    assert len(findings) == 1
    assert findings[0]["times_seen"] == 8
    assert findings[0]["first_seen"] < findings[0]["last_seen"]


def test_history_is_not_destroyed_by_matching(tmp_db):
    """The reason state is a side table and not an in-place UPDATE.

    Matching on identity must NOT collapse the per-scan rows: the Hosts page
    builds its timeline by diffing each scan's finding set against the previous
    one, so a rescan that overwrote the earlier row would leave the newer scan
    owning nothing to diff.
    """
    _telnet(day=5)
    _scan("10.0.0.1",
          [(23, "telnet", [("Cleartext credentials", "Critical", True)]),
           (21, "ftp", [("Anonymous FTP", "High", True)])],
          day=6)

    detail = get_host_detail("10.0.0.1")
    assert detail["scan_count"] == 2, "a scan lost its own rows"
    # Newest first; the second scan introduced one finding against the first.
    assert detail["history"][0]["findings_new"] == ["Anonymous FTP"]


# ── Identity ────────────────────────────────────────────────────────────

def test_identity_separates_different_findings(tmp_db):
    """Host, port and name each distinguish a finding. Merging any of them would
    let one resolution silently close a different problem."""
    base = finding_identity("10.0.0.1", 23, "Cleartext credentials")
    assert base != finding_identity("10.0.0.2", 23, "Cleartext credentials")
    assert base != finding_identity("10.0.0.1", 21, "Cleartext credentials")
    assert base != finding_identity("10.0.0.1", 23, "Anonymous FTP")
    assert base == finding_identity("10.0.0.1", 23, "Cleartext credentials")


def test_identity_distinguishes_no_port_from_port_zero(tmp_db):
    """A host-level finding (`None`) is not the finding on port 0.

    They would collide under any scheme that stringifies the port naively, and
    the collision would be invisible until something actually reported port 0.
    """
    assert finding_identity("10.0.0.1", None, "X") != \
        finding_identity("10.0.0.1", 0, "X")


def test_identity_is_owner_scoped(tmp_db):
    """`vulnerabilities` has no owner column — it inherits one through
    `ports → scans` — so the identity must carry the owner itself. Without this,
    two operators scanning the same router would share one identity and one
    resolving would resolve for both."""
    assert finding_identity("10.0.0.1", 23, "X", owner="alice") != \
        finding_identity("10.0.0.1", 23, "X", owner="bob")


# ── State transitions ───────────────────────────────────────────────────

def test_reopening_clears_resolved_at(tmp_db):
    """A reopened finding that kept its resolve timestamp would read as resolved
    and open at once — a field contradicting the state beside it."""
    _telnet()
    key = get_all_findings()[0]["identity_key"]

    set_finding_state(key, "resolved", note="patched")
    assert get_finding_state(key)["resolved_at"] is not None

    set_finding_state(key, "open")
    reopened = get_finding_state(key)
    assert reopened["state"] == "open"
    assert reopened["resolved_at"] is None


def test_resolving_twice_is_idempotent(tmp_db):
    """The unique index on (owner, identity_key) is what makes this an upsert
    rather than a second row, and a double-submitted form must not create one."""
    _telnet()
    key = get_all_findings()[0]["identity_key"]

    set_finding_state(key, "resolved")
    set_finding_state(key, "resolved")

    assert len(get_all_findings()) == 1
    assert get_all_findings()[0]["state"] == "resolved"


def test_unknown_state_is_refused(tmp_db):
    """An unrecognised state would land in the column where no filter on the
    page can reach it — the finding would vanish rather than error."""
    _telnet()
    key = get_all_findings()[0]["identity_key"]
    assert set_finding_state(key, "wontfix") is None
    assert get_finding_state(key) is None


def test_display_fields_are_not_blanked_by_a_later_update(tmp_db):
    """`host`/`name` are stored so a resolved finding can still name itself
    after its scan is deleted. An update that omits them must not erase them."""
    _telnet()
    f = get_all_findings()[0]
    set_finding_state(f["identity_key"], "resolved", host=f["host"],
                      port=f["port"], name=f["name"])

    set_finding_state(f["identity_key"], "open")  # no display fields supplied

    stored = get_finding_state(f["identity_key"])
    assert stored["host"] == "10.0.0.1"
    assert stored["name"] == "Cleartext credentials"
    assert stored["port"] == 23


def test_untouched_finding_reads_as_open(tmp_db):
    """No row in `finding_state` means open. The function must not invent a row
    that was never written, the same way a pre-projects scan reads Unassigned."""
    _telnet()
    assert get_finding_state(get_all_findings()[0]["identity_key"]) is None
    assert get_all_findings()[0]["state"] == "open"


# ── Staleness: surfaced, never auto-resolved ────────────────────────────

def test_finding_absent_from_latest_scan_is_stale_not_resolved(tmp_db):
    """Argus cannot tell "fixed" from "the host was down when we looked", so a
    finding the newest scan no longer reports is flagged for the operator to
    judge — never closed on their behalf."""
    _telnet(day=5)
    _scan("10.0.0.1", [(80, "http", [("Old Apache", "Medium", False)])], day=6)

    by_name = {f["name"]: f for f in get_all_findings()}
    assert by_name["Cleartext credentials"]["stale"] is True
    assert by_name["Cleartext credentials"]["state"] == "open", \
        "a finding was auto-resolved — Argus cannot know it was fixed"
    assert by_name["Old Apache"]["stale"] is False


# ── Ordering ────────────────────────────────────────────────────────────

def test_worst_first_and_resolved_sink(tmp_db):
    """Severity ranks by tier, not alphabetically — "Critical" sorts after
    "High" as a word, which is backwards for the one column this page is for.
    Resolved findings sink below open ones at every severity."""
    _scan("10.0.0.1", [
        (80, "http", [("Medium thing", "Medium", False)]),
        (23, "telnet", [("Critical thing", "Critical", True)]),
        (21, "ftp", [("High thing", "High", True)]),
    ], day=5)

    assert [f["name"] for f in get_all_findings()] == \
        ["Critical thing", "High thing", "Medium thing"]

    crit = get_all_findings()[0]
    set_finding_state(crit["identity_key"], "resolved")
    assert [f["name"] for f in get_all_findings()] == \
        ["High thing", "Medium thing", "Critical thing"]


def test_latest_observation_wins(tmp_db):
    """Severity and CVSS change as the feed updates, and the newest reading is
    the one to act on — so a re-rated finding must report its latest rating,
    not the one it was first seen with."""
    _scan("10.0.0.1", [(23, "telnet", [("Drifting", "Low", False)])], day=5)
    _scan("10.0.0.1", [(23, "telnet", [("Drifting", "Critical", True)])], day=6)

    finding = get_all_findings()[0]
    assert finding["severity"] == "Critical"
    assert finding["confirmed"] is True
    assert finding["times_seen"] == 2


def test_unrated_severity_is_never_green(tmp_db):
    """A finding the feed could not rate is not evidence of low risk. Same rule
    `service_risk` follows for an unrecognised service."""
    assert severity_class("") == "unknown"
    assert severity_class("None") == "unknown"
    assert severity_class("nonsense") == "unknown"
    assert severity_class("Critical") == "critical"


# ── Project scoping ─────────────────────────────────────────────────────

def test_findings_are_project_scoped(tmp_db):
    """Reads filter on the project, the same as every other page since Phase 3."""
    alpha = create_project("Alpha")["id"]
    beta = create_project("Beta")["id"]
    _scan("10.0.0.1", [(23, "telnet", [("A finding", "High", True)])],
          day=5, project_id=alpha)
    _scan("10.0.0.2", [(21, "ftp", [("B finding", "High", True)])],
          day=5, project_id=beta)

    assert [f["name"] for f in get_all_findings(project=alpha)] == ["A finding"]
    assert [f["name"] for f in get_all_findings(project=beta)] == ["B finding"]
    assert len(get_all_findings()) == 2, "unscoped must show both"


def test_unassigned_is_not_the_same_as_unscoped(tmp_db):
    """`UNASSIGNED` (IS NULL) and None (no filter) are different states and must
    not be conflated — the Phase 3 rule."""
    project = create_project("Alpha")["id"]
    _scan("10.0.0.1", [(23, "telnet", [("Scoped", "High", True)])],
          day=5, project_id=project)
    _scan("10.0.0.2", [(21, "ftp", [("Loose", "High", True)])], day=5)

    assert [f["name"] for f in get_all_findings(project=UNASSIGNED)] == ["Loose"]
    assert len(get_all_findings()) == 2


def test_staleness_is_judged_within_the_project(tmp_db):
    """"The latest scan" means the latest scan *in this project*. A scan of the
    same host filed under another engagement must not silence a finding here."""
    alpha = create_project("Alpha")["id"]
    beta = create_project("Beta")["id"]
    _telnet(day=5, project_id=alpha)
    # Same host, later, different project, finding absent.
    _scan("10.0.0.1", [(80, "http", [("Other", "Low", False)])],
          day=9, project_id=beta)

    scoped = get_all_findings(project=alpha)
    assert len(scoped) == 1
    assert scoped[0]["stale"] is False, \
        "another project's scan marked this finding stale"


# ── Filtering ───────────────────────────────────────────────────────────

def test_include_resolved_false_hides_them(tmp_db):
    _scan("10.0.0.1", [
        (23, "telnet", [("Keep", "High", True)]),
        (21, "ftp", [("Close", "High", True)]),
    ], day=5)
    close = next(f for f in get_all_findings() if f["name"] == "Close")
    set_finding_state(close["identity_key"], "resolved")

    assert [f["name"] for f in get_all_findings(include_resolved=False)] == ["Keep"]


# ── Routes ──────────────────────────────────────────────────────────────

def test_findings_page_renders(client):
    _telnet()
    response = client.get("/findings")
    assert response.status_code == 200
    assert "Cleartext credentials" in response.text
    assert "10.0.0.1" in response.text


def test_empty_state_does_not_claim_security(client):
    """"No findings" is not "you are secure" — the page must not upgrade the
    absence of a detection into a clean bill of health."""
    response = client.get("/findings")
    assert response.status_code == 200
    assert "not proof" in response.text


def test_potential_findings_carry_the_honesty_note(client):
    """Carried verbatim from the dashboard and host detail: an unconfirmed
    finding is a banner inference and the page has to say so."""
    _scan("10.0.0.1", [(80, "http", [("Guessed", "Medium", False)])], day=5)
    response = client.get("/findings")
    assert "inferred from service banners and can be wrong" in response.text


def test_resolve_through_the_route(client):
    _telnet()
    key = get_all_findings()[0]["identity_key"]

    response = client.post(f"/findings/{key}/state",
                           data={"state": "resolved", "note": "patched",
                                 "host": "10.0.0.1", "port": "23",
                                 "name": "Cleartext credentials"},
                           follow_redirects=False)
    assert response.status_code == 303
    assert get_all_findings()[0]["state"] == "resolved"
    assert get_finding_state(key)["note"] == "patched"


def test_route_refuses_an_offsite_redirect(client):
    """A form field that reaches `Location:` unchecked is an open redirect."""
    _telnet()
    key = get_all_findings()[0]["identity_key"]
    response = client.post(f"/findings/{key}/state",
                           data={"state": "resolved", "next": "//evil.example"},
                           follow_redirects=False)
    assert response.headers["location"] == "/findings"


def test_route_ignores_an_unknown_state(client):
    _telnet()
    key = get_all_findings()[0]["identity_key"]
    response = client.post(f"/findings/{key}/state", data={"state": "deleted"},
                           follow_redirects=False)
    assert response.status_code == 303
    assert get_all_findings()[0]["state"] == "open"


def test_unknown_identity_does_not_error(client):
    """Reporting "no such finding" for one key and success for another would
    confirm which identities exist."""
    response = client.post("/findings/deadbeef/state", data={"state": "resolved"},
                           follow_redirects=False)
    assert response.status_code == 303


# ── The encryption trap ─────────────────────────────────────────────────

def _fixture_findings() -> None:
    """The same fixture, built identically under both storage modes."""
    _scan("10.0.0.1", [
        (23, "telnet", [("Cleartext credentials", "Critical", True)]),
        (80, "http", [("Old Apache", "Medium", False)]),
    ], day=5)
    _scan("10.0.0.1", [
        (23, "telnet", [("Cleartext credentials", "Critical", True)]),
    ], day=6)
    _scan("10.0.0.2", [(21, "ftp", [("Anonymous FTP", "High", True)])], day=7)


def _shape(findings):
    """The parts that must agree, with the identity hash excluded — it is salted
    by owner and is not the thing under test here."""
    return [
        (f["host"], f["port"], f["name"], f["severity"], f["times_seen"],
         f["state"], f["stale"])
        for f in findings
    ]


def test_encrypted_and_plaintext_databases_agree(tmp_db, tmp_path, monkeypatch):
    """The load-bearing test, inherited from Phase 4.

    `scans.target` and `vulnerabilities.name` are encrypted with a fresh nonce
    per row, so the same finding stores different ciphertext on every scan. Any
    grouping left in SQL therefore buckets *rows* rather than findings, and the
    failure is completely invisible on a plaintext test database — which is how
    `hosts_with_vulns` shipped wrong. Building the identical fixture under both
    modes and demanding the same answer is the only assertion that catches it.
    """
    _fixture_findings()
    expected = _shape(get_all_findings())
    assert expected, "fixture built nothing — the comparison would be vacuous"
    assert len(expected) == 3, "three distinct findings across two hosts"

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
        _fixture_findings()

        # Guard the guard: without this the test could compare plaintext with
        # plaintext and pass while proving nothing.
        raw = (encrypted_dir / "backend.db").read_bytes()
        assert b"10.0.0.1" not in raw, "vault inactive — the comparison is vacuous"
        assert b"Cleartext credentials" not in raw

        assert _shape(get_all_findings()) == expected

        # And resolving still works when the identity's components are stored as
        # ciphertext — the case that forced the key to be a hash rather than a
        # composite lookup.
        encrypted_finding = get_all_findings()[0]
        set_finding_state(encrypted_finding["identity_key"], "resolved")
        _fixture_findings()  # rescan everything
        after = {f["name"]: f["state"] for f in get_all_findings()}
        assert after[encrypted_finding["name"]] == "resolved"
    finally:
        vault.lock()
