"""Per-user encrypted databases: the index, the key derivation, and the split.

S7 Phase 1.75 (SQLCipher). The properties under test are the ones
`docs/argus/ENCRYPTION.md` claims, stated as executable assertions — most
importantly that one operator's key cannot open another's file, which is the
whole reason the design splits databases at all.
"""
from __future__ import annotations

import json
import sqlite3

import pytest

from backend.config.settings import Settings
from backend.security import dbkey, dbsplit, session, userindex
from backend.security.crypto import InvalidPassphrase

pytestmark = pytest.mark.skipif(
    not dbkey.SQLCIPHER_AVAILABLE, reason="sqlcipher3 not installed"
)

PW_A = "password-for-operator-a"
PW_B = "password-for-priya"


@pytest.fixture(autouse=True)
def _clean_session():
    """No test may leak a login into the next — `session` is module state."""
    session.log_out()
    yield
    session.log_out()


# ---------------------------------------------------------------------------
# The account index
# ---------------------------------------------------------------------------

class TestUserIndex:
    def test_index_holds_no_secrets(self, tmp_db):
        """The one file readable before unlock must not contain key material."""
        dbkey.create_user_database("operator-a", PW_A)
        raw = userindex.index_path().read_text(encoding="utf-8")
        record = userindex.get_user("operator-a")

        assert PW_A not in raw
        for forbidden in ("password", "pw_hash", "key", "wrapped_dek"):
            assert forbidden not in record
        assert set(record) == {
            "username", "file_id", "salt", "time_cost", "memory_cost",
            "parallelism", "created_at", "is_first",
        }

    def test_first_user_flagged_once(self, tmp_db):
        assert dbkey.create_user_database("operator-a", PW_A)["record"]["is_first"]
        assert not dbkey.create_user_database("priya", PW_B)["record"]["is_first"]

    def test_duplicate_username_refused(self, tmp_db):
        dbkey.create_user_database("operator-a", PW_A)
        with pytest.raises(ValueError, match="already taken"):
            userindex.add_user("operator-a")

    def test_salts_differ_per_user(self, tmp_db):
        """Same password, different salt -> different key. The point of salting."""
        a = dbkey.create_user_database("operator-a", "identical-password")
        b = dbkey.create_user_database("priya", "identical-password")
        assert a["record"]["salt"] != b["record"]["salt"]
        assert a["key"] != b["key"]

    def test_filename_is_not_the_username(self, tmp_db):
        """A directory listing must not spell out who the operators are."""
        record = dbkey.create_user_database("operator-a", PW_A)["record"]
        assert "operator-a" not in userindex.db_filename_for(record)

    def test_newer_index_version_refused(self, tmp_db):
        dbkey.create_user_database("operator-a", PW_A)
        data = json.loads(userindex.index_path().read_text(encoding="utf-8"))
        data["version"] = userindex.INDEX_VERSION + 1
        userindex.index_path().write_text(json.dumps(data), encoding="utf-8")
        with pytest.raises(userindex.IndexError_, match="newer than this Argus"):
            userindex.get_user("operator-a")

    def test_update_cannot_repoint_the_database(self, tmp_db):
        """Changing file_id would orphan a database nobody could open again."""
        dbkey.create_user_database("operator-a", PW_A)
        with pytest.raises(ValueError, match="cannot be changed"):
            userindex.update_user("operator-a", file_id="deadbeef")
        with pytest.raises(ValueError, match="cannot be changed"):
            userindex.update_user("operator-a", username="someone-else")


# ---------------------------------------------------------------------------
# Login = opening the file
# ---------------------------------------------------------------------------

class TestAuthentication:
    def test_correct_password_opens(self, tmp_db):
        created = dbkey.create_user_database("operator-a", PW_A)
        record, key = dbkey.open_user_database("operator-a", PW_A)
        assert key == created["key"]
        assert record["username"] == "operator-a"

    def test_wrong_password_rejected(self, tmp_db):
        dbkey.create_user_database("operator-a", PW_A)
        with pytest.raises(InvalidPassphrase):
            dbkey.open_user_database("operator-a", "not-the-password")

    def test_unknown_user_rejected(self, tmp_db):
        dbkey.create_user_database("operator-a", PW_A)
        with pytest.raises(InvalidPassphrase):
            dbkey.open_user_database("nobody", PW_A)

    def test_failures_are_indistinguishable(self, tmp_db):
        """Same message for both, or the error enumerates accounts."""
        dbkey.create_user_database("operator-a", PW_A)
        with pytest.raises(InvalidPassphrase) as wrong_pw:
            dbkey.open_user_database("operator-a", "wrong")
        with pytest.raises(InvalidPassphrase) as no_user:
            dbkey.open_user_database("ghost", "wrong")
        assert str(wrong_pw.value) == str(no_user.value)

    def test_kdf_params_come_from_the_record(self, tmp_db):
        """Raising the defaults later must not lock out an existing account."""
        created = dbkey.create_user_database("operator-a", PW_A)
        userindex.update_user("operator-a", time_cost=999)
        record = userindex.get_user("operator-a")
        assert dbkey.derive_file_key(PW_A, record) != created["key"]


# ---------------------------------------------------------------------------
# The property the whole design exists for
# ---------------------------------------------------------------------------

class TestIsolation:
    def test_one_user_cannot_open_anothers_database(self, tmp_db):
        a = dbkey.create_user_database("operator-a", PW_A)
        b = dbkey.create_user_database("priya", PW_B)
        with pytest.raises(InvalidPassphrase):
            dbkey.connect_encrypted(dbkey.db_path_for(a["record"]), b["key"])

    def test_separate_files_per_user(self, tmp_db):
        a = dbkey.create_user_database("operator-a", PW_A)
        b = dbkey.create_user_database("priya", PW_B)
        assert dbkey.db_path_for(a["record"]) != dbkey.db_path_for(b["record"])
        assert dbkey.db_path_for(a["record"]).exists()

    def test_file_is_not_recognisable_as_sqlite(self, tmp_db):
        """Whole-file encryption: even the header is ciphertext."""
        record = dbkey.create_user_database("operator-a", PW_A)["record"]
        raw = dbkey.db_path_for(record).read_bytes()
        assert not raw.startswith(b"SQLite format 3")

    def test_plaintext_sqlite_cannot_open_it(self, tmp_db):
        record = dbkey.create_user_database("operator-a", PW_A)["record"]
        con = sqlite3.connect(str(dbkey.db_path_for(record)))
        try:
            with pytest.raises(sqlite3.DatabaseError):
                con.execute("SELECT count(*) FROM sqlite_master").fetchone()
        finally:
            con.close()

    def test_written_data_is_not_greppable(self, tmp_db):
        """The metadata leak this phase exists to close."""
        created = dbkey.create_user_database("operator-a", PW_A)
        con = dbkey.connect_encrypted(dbkey.db_path_for(created["record"]), created["key"])
        try:
            con.execute(
                "INSERT INTO scans (target, start_port, end_port, start_time,"
                " duration, total_ports, open_count, created_at, owner)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                ("203.0.113.99", 1, 100, "2026-08-08", 1.0, 100, 3, "2026-08-08", "operator-a"),
            )
            con.commit()
        finally:
            con.close()
        raw = dbkey.db_path_for(created["record"]).read_bytes()
        assert b"203.0.113.99" not in raw
        assert b"scans" not in raw  # even the table name is hidden


# ---------------------------------------------------------------------------
# The schema a new database gets
# ---------------------------------------------------------------------------

class TestSchema:
    def test_runtime_migrated_columns_are_present(self, tmp_db):
        """`schema.sql` alone is not the whole schema — regression test.

        `devices.tags`, the vuln feed columns and the `owner` columns are added
        by ALTER-based migrations, not by CREATE TABLE. A user database built
        without them fails on the first write that touches one.
        """
        created = dbkey.create_user_database("operator-a", PW_A)
        con = dbkey.connect_encrypted(dbkey.db_path_for(created["record"]), created["key"])
        try:
            devices = {r["name"] for r in con.execute("PRAGMA table_info(devices)")}
            vulns = {r["name"] for r in con.execute("PRAGMA table_info(vulnerabilities)")}
            assert "tags" in devices
            assert "owner" in devices
            assert {"cvss", "severity", "kev"} <= vulns
            for table in ("scans", "findings"):
                cols = {r["name"] for r in con.execute(f"PRAGMA table_info({table})")}
                assert "owner" in cols
        finally:
            con.close()


# ---------------------------------------------------------------------------
# Storage layer routing
# ---------------------------------------------------------------------------

class TestStorageRouting:
    def test_logged_in_writes_go_to_the_user_file(self, tmp_db):
        from backend.database import db

        created = dbkey.create_user_database("operator-a", PW_A)
        session.log_in(
            "operator-a", created["key"],
            file_key=created["key"],
            db_path=dbkey.db_path_for(created["record"]),
        )
        with db._conn() as con:
            con.execute(
                "INSERT INTO scans (target, start_port, end_port, start_time,"
                " duration, total_ports, open_count, created_at, owner)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                ("10.0.0.5", 1, 100, "2026-08-08", 1.0, 100, 3, "2026-08-08", "operator-a"),
            )
        session.log_out()

        # The shared database must not have received it.
        db.init_db()
        with db._conn() as con:
            assert con.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0

    def test_logged_out_falls_back_to_shared_database(self, tmp_db):
        """No account, no password: pre-1.75 behaviour, so a fresh install runs."""
        from backend.database import db

        db.init_db()
        assert session.current_file_key() is None
        with db._conn() as con:
            con.execute("SELECT COUNT(*) FROM scans").fetchone()

    def test_log_out_drops_the_file_key(self, tmp_db):
        created = dbkey.create_user_database("operator-a", PW_A)
        session.log_in(
            "operator-a", created["key"],
            file_key=created["key"],
            db_path=dbkey.db_path_for(created["record"]),
        )
        assert session.current_file_key() is not None
        session.log_out()
        assert session.current_file_key() is None
        assert session.current_db_path() is None


# ---------------------------------------------------------------------------
# Migration off a shared database
# ---------------------------------------------------------------------------

def _seed_shared_db(owners: dict[str, list[str]]) -> None:
    """Build a pre-split shared database with a full scan->port->vuln chain."""
    from backend.database import db

    db.init_db()
    con = sqlite3.connect(str(Settings.DB_PATH))
    try:
        for owner, targets in owners.items():
            for target in targets:
                scan_id = con.execute(
                    "INSERT INTO scans (target, start_port, end_port, start_time,"
                    " duration, total_ports, open_count, created_at, owner)"
                    " VALUES (?,?,?,?,?,?,?,?,?)",
                    (target, 1, 100, "2026-08-08", 1.0, 100, 3, "2026-08-08", owner),
                ).lastrowid
                port_id = con.execute(
                    "INSERT INTO ports (scan_id, port, protocol, state, service, banner)"
                    " VALUES (?,?,?,?,?,?)",
                    (scan_id, 22, "tcp", "open", "ssh", "OpenSSH 9.0"),
                ).lastrowid
                con.execute(
                    "INSERT INTO vulnerabilities (port_id, name, cve, description, severity)"
                    " VALUES (?,?,?,?,?)",
                    (port_id, "test", "CVE-2024-0001", "description", "high"),
                )
            con.execute(
                "INSERT INTO devices (identity_key, mac, ip, first_seen, last_seen,"
                " tags, owner) VALUES (?,?,?,?,?,?,?)",
                (f"{owner}-dev", "aa:bb:cc", "1.2.3.4", "2026-08-08", "2026-08-08",
                 '["lab"]', owner),
            )
        con.commit()
    finally:
        con.close()


class TestSplitMigration:
    def test_rows_land_with_the_right_owner(self, tmp_db):
        _seed_shared_db({"operator-a": ["10.0.0.1", "10.0.0.2"], "priya": ["192.168.1.1"]})
        result = dbsplit.split_shared_database({"operator-a": PW_A, "priya": PW_B})

        assert result["operator-a"]["scans"] == 2
        assert result["priya"]["scans"] == 1

        record, key = dbkey.open_user_database("operator-a", PW_A)
        con = dbkey.connect_encrypted(dbkey.db_path_for(record), key)
        try:
            targets = {r[0] for r in con.execute("SELECT target FROM scans")}
        finally:
            con.close()
        assert targets == {"10.0.0.1", "10.0.0.2"}
        assert "192.168.1.1" not in targets

    def test_foreign_key_chain_survives_id_remapping(self, tmp_db):
        """Destination ids are reassigned, so children must be repointed."""
        _seed_shared_db({"operator-a": ["10.0.0.1", "10.0.0.2"]})
        dbsplit.split_shared_database({"operator-a": PW_A})

        record, key = dbkey.open_user_database("operator-a", PW_A)
        con = dbkey.connect_encrypted(dbkey.db_path_for(record), key)
        try:
            joined = con.execute(
                "SELECT COUNT(*) FROM vulnerabilities v"
                " JOIN ports p ON p.id = v.port_id"
                " JOIN scans s ON s.id = p.scan_id"
            ).fetchone()[0]
        finally:
            con.close()
        assert joined == 2

    def test_original_is_kept_not_deleted(self, tmp_db):
        _seed_shared_db({"operator-a": ["10.0.0.1"]})
        dbsplit.split_shared_database({"operator-a": PW_A})
        assert dbsplit.presplit_path().exists()
        assert not dbsplit.shared_db_path().exists()

    def test_missing_password_aborts_before_writing(self, tmp_db):
        """An operator without a password cannot be migrated — refuse, don't drop."""
        _seed_shared_db({"operator-a": ["10.0.0.1"], "priya": ["192.168.1.1"]})
        with pytest.raises(dbsplit.SplitError, match="priya"):
            dbsplit.split_shared_database({"operator-a": PW_A})
        assert dbsplit.shared_db_path().exists()
        assert not dbsplit.presplit_path().exists()

    def test_needs_split_reflects_state(self, tmp_db):
        _seed_shared_db({"operator-a": ["10.0.0.1"]})
        assert dbsplit.needs_split()
        dbsplit.split_shared_database({"operator-a": PW_A})
        assert not dbsplit.needs_split()


class TestRekey:
    """Changing a password must re-encrypt the file, or the account is locked out.

    The file key is derived from the password through the salt in `users.json`.
    Changing one without the other leaves a database that the new password
    cannot open and the old password is no longer accepted for — and nothing
    reports it until the next login fails.
    """

    def test_new_password_opens_the_database(self, tmp_db):
        dbkey.create_user_database("operator-a", PW_A)
        dbkey.rekey_user_database("operator-a", PW_A, "a-brand-new-password")
        record, key = dbkey.open_user_database("operator-a", "a-brand-new-password")
        con = dbkey.connect_encrypted(dbkey.db_path_for(record), key)
        con.close()

    def test_old_password_stops_working(self, tmp_db):
        dbkey.create_user_database("operator-a", PW_A)
        dbkey.rekey_user_database("operator-a", PW_A, "a-brand-new-password")
        with pytest.raises(InvalidPassphrase):
            dbkey.open_user_database("operator-a", PW_A)

    def test_data_survives_the_rekey(self, tmp_db):
        created = dbkey.create_user_database("operator-a", PW_A)
        con = dbkey.connect_encrypted(dbkey.db_path_for(created["record"]), created["key"])
        try:
            con.execute(
                "INSERT INTO scans (target, start_port, end_port, start_time,"
                " duration, total_ports, open_count, created_at, owner)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                ("10.0.0.42", 1, 100, "2026-08-08", 1.0, 100, 3, "2026-08-08", "operator-a"),
            )
            con.commit()
        finally:
            con.close()

        dbkey.rekey_user_database("operator-a", PW_A, "a-brand-new-password")

        record, key = dbkey.open_user_database("operator-a", "a-brand-new-password")
        con = dbkey.connect_encrypted(dbkey.db_path_for(record), key)
        try:
            assert [r[0] for r in con.execute("SELECT target FROM scans")] == ["10.0.0.42"]
        finally:
            con.close()

    def test_wrong_old_password_changes_nothing(self, tmp_db):
        created = dbkey.create_user_database("operator-a", PW_A)
        salt_before = created["record"]["salt"]
        with pytest.raises(InvalidPassphrase):
            dbkey.rekey_user_database("operator-a", "not-the-password", "new-password-x")
        assert userindex.get_user("operator-a")["salt"] == salt_before
        dbkey.open_user_database("operator-a", PW_A)  # still works

    def test_salt_is_replaced(self, tmp_db):
        """A new password under the old salt would derive a related key."""
        created = dbkey.create_user_database("operator-a", PW_A)
        dbkey.rekey_user_database("operator-a", PW_A, "a-brand-new-password")
        assert userindex.get_user("operator-a")["salt"] != created["record"]["salt"]

    def test_unknown_user_is_a_noop(self, tmp_db):
        assert dbkey.rekey_user_database("ghost", PW_A, "whatever-x") is None


class TestAdoptSharedRows:
    """The other half of the first-account claim.

    Claiming stamps ownership in the shared database; adopting moves those rows
    into the operator's encrypted file. Without both, a first login is told its
    history was claimed and then shows an empty history — which is exactly how
    this was caught, by two failing web-auth tests.
    """

    def test_claimed_rows_reach_the_encrypted_database(self, tmp_db):
        _seed_shared_db({"operator-a": ["10.0.0.1", "10.0.0.2"]})
        created = dbkey.create_user_database("operator-a", PW_A)
        moved = dbsplit.adopt_shared_rows("operator-a", created["record"], created["key"])
        assert moved["scans"] == 2

        con = dbkey.connect_encrypted(
            dbkey.db_path_for(created["record"]), created["key"]
        )
        try:
            targets = {r[0] for r in con.execute("SELECT target FROM scans")}
        finally:
            con.close()
        assert targets == {"10.0.0.1", "10.0.0.2"}

    def test_moved_rows_leave_the_shared_database(self, tmp_db):
        """Otherwise the same scan is readable from two places at once."""
        _seed_shared_db({"operator-a": ["10.0.0.1"]})
        created = dbkey.create_user_database("operator-a", PW_A)
        dbsplit.adopt_shared_rows("operator-a", created["record"], created["key"])

        con = sqlite3.connect(str(Settings.DB_PATH))
        try:
            assert con.execute(
                "SELECT COUNT(*) FROM scans WHERE owner = 'operator-a'"
            ).fetchone()[0] == 0
            # The scan chain goes with it rather than being orphaned.
            assert con.execute("SELECT COUNT(*) FROM ports").fetchone()[0] == 0
        finally:
            con.close()

    def test_another_operators_rows_are_left_alone(self, tmp_db):
        _seed_shared_db({"operator-a": ["10.0.0.1"], "priya": ["192.168.1.1"]})
        created = dbkey.create_user_database("operator-a", PW_A)
        dbsplit.adopt_shared_rows("operator-a", created["record"], created["key"])

        con = sqlite3.connect(str(Settings.DB_PATH))
        try:
            remaining = {r[0] for r in con.execute("SELECT target FROM scans")}
        finally:
            con.close()
        assert remaining == {"192.168.1.1"}

    def test_nothing_to_move_is_not_an_error(self, tmp_db):
        from backend.database import db

        db.init_db()
        created = dbkey.create_user_database("operator-a", PW_A)
        moved = dbsplit.adopt_shared_rows("operator-a", created["record"], created["key"])
        assert not any(moved.values())
