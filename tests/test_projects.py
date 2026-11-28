"""Tests for the projects data layer (S8 Phase 1).

A project is the engagement a scan belongs to. Three properties are load-bearing
and are pinned here rather than left to reviewers:

* the migration is **additive** — an existing database gains one column and one
  table, and every pre-S8 scan survives with `project_id IS NULL`, reading as
  "Unassigned" exactly as `owner = ''` carried pre-accounts rows;
* **deleting a project keeps its scans.** The column has no foreign key
  precisely so this decision lives in `delete_project` where it can be tested,
  rather than in an `ON DELETE` clause;
* projects are **owner-scoped**, and ids are sequential — so every read and
  write is checked against another operator's project, not just against a
  missing one.
"""
from __future__ import annotations

import sqlite3

import pytest

from backend.database.db import (
    PROJECT_STATUSES, _migrate_project_columns, create_project, delete_project,
    delete_scan, get_project, get_projects, get_projects_with_counts, get_scan,
    init_db, save_scan, update_project, _PROJECT_NAME_MAX,
)


# ---------------------------------------------------------------------------
# Migration
# ---------------------------------------------------------------------------

class TestMigration:
    def test_fresh_database_has_projects_and_project_id(self, tmp_db):
        init_db()
        con = sqlite3.connect(tmp_db / "test_backend.db")
        try:
            tables = {r[0] for r in con.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            assert "projects" in tables
            cols = {r[1] for r in con.execute("PRAGMA table_info(scans)")}
            assert "project_id" in cols
        finally:
            con.close()

    def test_upgraded_database_reaches_the_same_schema(self, tmp_db):
        """A pre-S8 database and a fresh one must end up identical.

        Built by hand from the pre-S8 `scans` DDL rather than by checking out
        the old schema file, so the test keeps meaning after `schema.sql` moves
        on.
        """
        path = tmp_db / "test_backend.db"
        con = sqlite3.connect(path)
        con.row_factory = sqlite3.Row
        try:
            con.execute(
                """CREATE TABLE scans (
                       id INTEGER PRIMARY KEY AUTOINCREMENT,
                       target TEXT NOT NULL, start_port INTEGER NOT NULL,
                       end_port INTEGER NOT NULL, start_time TEXT NOT NULL,
                       end_time TEXT, duration REAL, total_ports INTEGER,
                       open_count INTEGER, created_at TEXT,
                       owner TEXT NOT NULL DEFAULT '')"""
            )
            con.execute(
                "INSERT INTO scans (target, start_port, end_port, start_time) "
                "VALUES ('10.0.0.1', 1, 100, '2026-01-01T00:00:00')"
            )
            con.commit()
        finally:
            con.close()

        init_db()

        con = sqlite3.connect(path)
        try:
            cols = {r[1] for r in con.execute("PRAGMA table_info(scans)")}
            assert "project_id" in cols
            tables = {r[0] for r in con.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            assert "projects" in tables
            # The pre-existing row survived, unassigned.
            row = con.execute("SELECT target, project_id FROM scans").fetchone()
            assert row == ("10.0.0.1", None)
        finally:
            con.close()

    def test_existing_scans_survive_with_null_project(self, tmp_db, sample_scan):
        """The 541-scans case: history is readable and unassigned after upgrade."""
        scan_id = save_scan(sample_scan)
        init_db()          # re-run the migration over populated data
        scan = get_scan(scan_id)
        assert scan is not None
        assert scan["target"] == "127.0.0.1"
        assert scan["project_id"] is None

    def test_migration_is_idempotent(self, tmp_db):
        """Re-running must not raise — `init_db` runs on every single call."""
        init_db()
        for _ in range(3):
            init_db()
        assert get_projects() == []

    def test_guard_reads_its_own_target_column(self, tmp_db):
        """The migration must not depend on a sibling table's state.

        This is the shape of the 1.75 bug that crashed the first account
        creation: a two-table rebuild guarded on one table alone left the other
        behind. Running the migration against a database holding *only* `scans`
        proves the guard asks about `scans.project_id` and nothing else.
        """
        con = sqlite3.connect(":memory:")
        con.row_factory = sqlite3.Row
        try:
            con.execute("CREATE TABLE scans (id INTEGER PRIMARY KEY)")
            con.execute("CREATE TABLE projects (id INTEGER PRIMARY KEY, owner TEXT)")
            _migrate_project_columns(con)
            _migrate_project_columns(con)      # idempotent
            cols = {r["name"] for r in con.execute("PRAGMA table_info(scans)")}
            assert "project_id" in cols
        finally:
            con.close()


# ---------------------------------------------------------------------------
# CRUD
# ---------------------------------------------------------------------------

class TestCreateProject:
    def test_create_returns_the_project(self, tmp_db):
        p = create_project("Acme Q3", client="Acme Corp", notes="external only")
        assert p["name"] == "Acme Q3"
        assert p["client"] == "Acme Corp"
        assert p["notes"] == "external only"
        assert p["status"] == "active"
        assert p["id"] > 0

    def test_defaults_are_empty_not_none(self, tmp_db):
        p = create_project("Bare")
        assert p["client"] == ""
        assert p["colour"] == ""
        assert p["notes"] == ""

    def test_empty_name_is_refused(self, tmp_db):
        assert create_project("") is None
        assert create_project("   ") is None

    def test_name_is_trimmed_and_capped(self, tmp_db):
        p = create_project("  spaced  ")
        assert p["name"] == "spaced"
        long_name = create_project("x" * (_PROJECT_NAME_MAX + 50))
        assert len(long_name["name"]) == _PROJECT_NAME_MAX

    @pytest.mark.parametrize("status", PROJECT_STATUSES)
    def test_valid_statuses_are_kept(self, tmp_db, status):
        assert create_project("P", status=status)["status"] == status

    def test_unknown_status_falls_back_to_active(self, tmp_db):
        assert create_project("P", status="finished")["status"] == "active"
        assert create_project("Q", status="")["status"] == "active"

    def test_status_is_case_insensitive(self, tmp_db):
        assert create_project("P", status="PAUSED")["status"] == "paused"


class TestReadProjects:
    def test_get_project_by_id(self, tmp_db):
        made = create_project("Acme Q3")
        assert get_project(made["id"])["name"] == "Acme Q3"

    def test_missing_project_is_none(self, tmp_db):
        init_db()
        assert get_project(999) is None

    def test_get_projects_is_newest_first(self, tmp_db):
        a = create_project("First")
        b = create_project("Second")
        names = [p["name"] for p in get_projects()]
        assert names == ["Second", "First"]
        assert {p["id"] for p in get_projects()} == {a["id"], b["id"]}

    def test_no_projects_is_empty_list(self, tmp_db):
        init_db()
        assert get_projects() == []


class TestUpdateProject:
    def test_update_changes_only_what_is_passed(self, tmp_db):
        p = create_project("Acme Q3", client="Acme", notes="keep me")
        updated = update_project(p["id"], status="done")
        assert updated["status"] == "done"
        assert updated["notes"] == "keep me"       # not blanked
        assert updated["client"] == "Acme"
        assert updated["name"] == "Acme Q3"

    def test_update_can_change_every_field(self, tmp_db):
        p = create_project("Old")
        updated = update_project(p["id"], name="New", client="C",
                                 status="paused", colour="#123456", notes="n")
        assert updated["name"] == "New"
        assert updated["client"] == "C"
        assert updated["status"] == "paused"
        assert updated["colour"] == "#123456"
        assert updated["notes"] == "n"

    def test_blank_name_is_refused(self, tmp_db):
        p = create_project("Acme Q3")
        assert update_project(p["id"], name="  ") is None
        assert get_project(p["id"])["name"] == "Acme Q3"    # unchanged

    def test_missing_project_is_none(self, tmp_db):
        init_db()
        assert update_project(999, status="done") is None


class TestDeleteProject:
    def test_delete_removes_the_project(self, tmp_db):
        p = create_project("Acme Q3")
        assert delete_project(p["id"]) is True
        assert get_project(p["id"]) is None

    def test_delete_is_false_when_absent(self, tmp_db):
        init_db()
        assert delete_project(999) is False

    def test_deleting_a_project_keeps_its_scans(self, tmp_db, sample_scan):
        """The whole reason `project_id` carries no foreign key."""
        p = create_project("Acme Q3")
        scan_id = save_scan(sample_scan)
        _assign(scan_id, p["id"])
        assert get_scan(scan_id)["project_id"] == p["id"]

        assert delete_project(p["id"]) is True

        scan = get_scan(scan_id)
        assert scan is not None, "deleting a project must not delete its scans"
        assert scan["project_id"] is None, "orphaned scans read as Unassigned"
        assert scan["target"] == "127.0.0.1"


# ---------------------------------------------------------------------------
# Counts
# ---------------------------------------------------------------------------

def _assign(scan_id: int, project_id: int | None) -> None:
    """Put a scan in a project.

    Phase 1 is the data layer only — `save_scan` gains its `project_id`
    parameter in Phase 3 — so the tests set the column directly. Written
    through `_conn` so it works against an encrypted database too.
    """
    from backend.database.db import _conn, current_owner
    with _conn() as con:
        con.execute(
            "UPDATE scans SET project_id = ? WHERE id = ? AND owner = ?",
            (project_id, scan_id, current_owner()),
        )


class TestProjectCounts:
    def test_empty_project_reports_zeroes(self, tmp_db):
        create_project("Empty")
        (row,) = get_projects_with_counts()
        assert row["scan_count"] == 0
        assert row["finding_count"] == 0
        assert row["host_count"] == 0
        assert row["last_activity"] is None

    def test_counts_reflect_assigned_scans(self, tmp_db, sample_scan):
        p = create_project("Acme Q3")
        _assign(save_scan(sample_scan), p["id"])
        _assign(save_scan(sample_scan), p["id"])
        (row,) = get_projects_with_counts()
        assert row["scan_count"] == 2
        # sample_scan carries one vulnerability on one port, twice over.
        assert row["finding_count"] == 2
        # ...but both scans hit the same target, so it is one host.
        assert row["host_count"] == 1
        assert row["last_activity"] is not None

    def test_hosts_are_counted_distinctly_under_encryption(self, tmp_db,
                                                           sample_scan):
        """`target` is encrypted per-row, so COUNT(DISTINCT) in SQL would lie.

        Two scans of the same host must count as one host. If this ever counts
        2, the aggregation slipped back into SQL over ciphertext — the same
        failure `get_service_distribution` documents.
        """
        p = create_project("Acme Q3")
        _assign(save_scan(sample_scan), p["id"])
        _assign(save_scan(sample_scan), p["id"])
        (row,) = get_projects_with_counts()
        assert row["host_count"] == 1

    def test_unassigned_scans_are_not_counted(self, tmp_db, sample_scan):
        p = create_project("Acme Q3")
        save_scan(sample_scan)                     # left unassigned
        (row,) = get_projects_with_counts()
        assert row["scan_count"] == 0
        assert row["host_count"] == 0

    def test_counts_do_not_bleed_between_projects(self, tmp_db, sample_scan):
        a = create_project("A")
        b = create_project("B")
        _assign(save_scan(sample_scan), a["id"])
        counts = {p["name"]: p["scan_count"] for p in get_projects_with_counts()}
        assert counts == {"A": 1, "B": 0}
        assert b["id"] != a["id"]

    def test_deleted_scan_leaves_the_count_correct(self, tmp_db, sample_scan):
        p = create_project("Acme Q3")
        scan_id = save_scan(sample_scan)
        _assign(scan_id, p["id"])
        delete_scan(scan_id)
        (row,) = get_projects_with_counts()
        assert row["scan_count"] == 0


# ---------------------------------------------------------------------------
# Encryption and per-operator isolation
# ---------------------------------------------------------------------------

class TestEncryptionAtRest:
    """`name`, `client` and `notes` are recon-sensitive; `status` is not."""

    def test_sensitive_columns_are_declared_encrypted(self):
        from backend.security.fields import encrypted_columns_for
        assert encrypted_columns_for("projects") == {"name", "client", "notes"}

    def test_status_and_colour_stay_queryable(self):
        """They must NOT be encrypted — the page filters and sorts on them."""
        from backend.security.fields import encrypted_columns_for
        cols = encrypted_columns_for("projects")
        assert "status" not in cols
        assert "colour" not in cols
        assert "created_at" not in cols

    def test_client_name_is_ciphertext_on_disk(self, tmp_db, monkeypatch):
        """A stolen plaintext file must not answer "who is this operator's client".

        Field-level encryption (S7 1.5) is what protects an *open* database, so
        it is exercised here directly rather than through SQLCipher.
        """
        from backend.security import vault
        key = b"\x11" * 32
        monkeypatch.setattr(vault, "current_key", lambda: key)

        create_project("Acme Q3", client="Acme Corporation", notes="secret")

        con = sqlite3.connect(tmp_db / "test_backend.db")
        try:
            raw = con.execute(
                "SELECT name, client, notes, status FROM projects"
            ).fetchone()
        finally:
            con.close()
        assert "Acme" not in (raw[0] or "")
        assert "Acme Corporation" not in (raw[1] or "")
        assert "secret" not in (raw[2] or "")
        assert raw[3] == "active", "status must stay plaintext and queryable"

        # ...and it still reads back correctly through the layer.
        (p,) = get_projects()
        assert p["client"] == "Acme Corporation"


class TestOwnerScoping:
    """Project ids are sequential, so every path is checked against another
    operator's row rather than only against a missing one."""

    def test_another_operators_project_is_invisible(self, tmp_db, monkeypatch):
        from backend.database import db

        monkeypatch.setattr(db, "current_owner", lambda: "alice")
        theirs = create_project("Alice's engagement")

        monkeypatch.setattr(db, "current_owner", lambda: "bob")
        assert get_projects() == []
        assert get_project(theirs["id"]) is None
        assert update_project(theirs["id"], status="done") is None
        assert delete_project(theirs["id"]) is False

        # Untouched from its owner's side.
        monkeypatch.setattr(db, "current_owner", lambda: "alice")
        assert get_project(theirs["id"])["status"] == "active"

    def test_counts_are_owner_scoped(self, tmp_db, sample_scan, monkeypatch):
        from backend.database import db

        monkeypatch.setattr(db, "current_owner", lambda: "alice")
        p = create_project("Alice's engagement")
        _assign(save_scan(sample_scan), p["id"])

        monkeypatch.setattr(db, "current_owner", lambda: "bob")
        assert get_projects_with_counts() == []
