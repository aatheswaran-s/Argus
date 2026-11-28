"""S7 Phase 1.75: per-user accounts with crypto-enforced isolation.

The load-bearing test here is `test_another_users_key_cannot_decrypt_your_rows`.
Every other assertion can pass while the feature still fails at its one job:
isolation must survive someone bypassing the query layer. That test reads
another user's row with **raw SQL** and proves their key cannot decrypt it —
because a `WHERE owner = ?` filter is only as good as the last developer who
remembered to write it, while the encryption boundary holds regardless.

The rest cover the shape around it: the storage layer never returns another
user's rows, ids are not a way around ownership, and the pre-accounts history
survives being claimed by the first account.
"""
from __future__ import annotations

import sqlite3
from datetime import datetime

import pytest

from backend.security import accounts
from backend.security.crypto import CipherError, InvalidPassphrase, decrypt_field

ALICE_PW = "alice-password"
BOB_PW = "bob-password"

ALICE_TARGET = "203.0.113.11"
BOB_TARGET = "198.51.100.22"
ALICE_BANNER = "ALICEBANNERMARKER OpenSSH_9.3"
BOB_BANNER = "BOBBANNERMARKER nginx/1.24"


@pytest.fixture()
def argus_env(tmp_path, monkeypatch):
    """Isolated data dir, with the session cleared before and after."""
    from backend.config import settings as settings_mod
    from backend.security import session, vault

    db_dir = tmp_path / "database"
    db_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(settings_mod.Settings, "_RUNTIME_DIR", tmp_path, raising=False)
    monkeypatch.setattr(settings_mod.Settings, "DB_DIR", db_dir, raising=False)
    monkeypatch.setattr(settings_mod.Settings, "DB_PATH", db_dir / "backend.db", raising=False)
    monkeypatch.setattr(settings_mod.Settings, "SESSIONS_DIR", tmp_path / "sessions", raising=False)
    monkeypatch.setattr(settings_mod.Settings, "EXPORTS_DIR", tmp_path / "exports", raising=False)
    monkeypatch.setattr(settings_mod.Settings, "RECORDS_DIR", tmp_path / "records", raising=False)
    monkeypatch.setattr(settings_mod.Settings, "LOGS_DIR", tmp_path / "logs", raising=False)
    monkeypatch.setattr(settings_mod.Settings, "migrate_legacy_data", staticmethod(lambda: {}))

    session.log_out()
    vault.lock()
    yield tmp_path
    session.log_out()
    vault.lock()


def _make_users(*names_and_passwords):
    """Create accounts and return {username: data key}."""
    from backend.database.db import _conn, init_db

    init_db()
    keys = {}
    with _conn() as con:
        for name, pw in names_and_passwords:
            accounts.create_user(con, name, pw)
            keys[name] = accounts.authenticate(con, name, pw)
    return keys


def _scan_as(username, key, target, banner):
    """Save one scan while logged in as *username*. Returns the scan id."""
    from backend.core.models import PortResult, ScanMeta, ScanResult
    from backend.database import db
    from backend.security import session

    session.log_in(username, key)
    meta = ScanMeta(target=target, start_port=1, end_port=10,
                    start_time=datetime.now())
    meta.end_time = datetime.now()
    meta.duration = 1.0
    meta.total_ports = 10
    meta.open_count = 1
    return db.save_scan(ScanResult(
        meta=meta,
        ports=[PortResult(port=22, protocol="tcp", state="open",
                          service="ssh", banner=banner)],
    ))


# ---------------------------------------------------------------------------
# Account basics
# ---------------------------------------------------------------------------

def test_create_and_authenticate(argus_env):
    keys = _make_users(("alice", ALICE_PW))
    from backend.database.db import _conn

    with _conn() as con:
        assert accounts.authenticate(con, "alice", ALICE_PW) == keys["alice"]


def test_wrong_password_is_rejected(argus_env):
    _make_users(("alice", ALICE_PW))
    from backend.database.db import _conn

    with _conn() as con:
        with pytest.raises(InvalidPassphrase):
            accounts.authenticate(con, "alice", BOB_PW)


def test_unknown_user_and_wrong_password_give_the_same_error(argus_env):
    """Different messages would let an attacker enumerate valid usernames."""
    _make_users(("alice", ALICE_PW))
    from backend.database.db import _conn

    with _conn() as con:
        with pytest.raises(InvalidPassphrase) as wrong_pw:
            accounts.authenticate(con, "alice", "not-the-password")
        with pytest.raises(InvalidPassphrase) as no_user:
            accounts.authenticate(con, "nobody", "not-the-password")
    assert str(wrong_pw.value) == str(no_user.value)


def test_each_user_gets_a_different_key(argus_env):
    keys = _make_users(("alice", ALICE_PW), ("bob", BOB_PW))
    assert keys["alice"] != keys["bob"]


def test_same_password_still_yields_different_keys(argus_env):
    """Per-user salts: two people who pick the same password must not share a
    key, or cracking one account would open the other."""
    keys = _make_users(("alice", "identical-password"), ("bob", "identical-password"))
    assert keys["alice"] != keys["bob"]


def test_duplicate_username_is_refused(argus_env):
    _make_users(("alice", ALICE_PW))
    from backend.database.db import _conn

    with _conn() as con:
        with pytest.raises(accounts.DuplicateUser):
            accounts.create_user(con, "alice", "another-password")


def test_short_password_is_refused(argus_env):
    from backend.database.db import _conn, init_db

    init_db()
    with _conn() as con:
        with pytest.raises(accounts.AccountError):
            accounts.create_user(con, "alice", "short")


def test_username_is_normalised_and_validated(argus_env):
    from backend.database.db import _conn, init_db

    init_db()
    with _conn() as con:
        accounts.create_user(con, "  AlIcE  ", ALICE_PW)
        assert accounts.user_exists(con, "alice")
        for bad in ("a", "has space", "-leading", "with/slash", "x" * 33):
            with pytest.raises(accounts.AccountError):
                accounts.create_user(con, bad, ALICE_PW)


def test_stored_hash_is_not_the_data_key(argus_env):
    """The hash sits on disk. If it were the key, reading the users table would
    hand an attacker the means to decrypt that user's rows."""
    keys = _make_users(("alice", ALICE_PW))
    from backend.database.db import _conn

    with _conn() as con:
        row = con.execute(
            "SELECT pw_hash, pw_salt, kek_salt FROM users WHERE username='alice'"
        ).fetchone()
    assert bytes.fromhex(row["pw_hash"]) != keys["alice"]
    assert row["pw_salt"] != row["kek_salt"]


def test_users_table_stores_no_plaintext_password(argus_env):
    _make_users(("alice", ALICE_PW))
    from backend.config.settings import Settings

    assert ALICE_PW.encode() not in Settings.DB_PATH.read_bytes()


def test_change_password_keeps_the_same_data_key(argus_env):
    """The point of wrapping: re-key the wrapper, leave every row untouched."""
    keys = _make_users(("alice", ALICE_PW))
    from backend.database.db import _conn

    with _conn() as con:
        accounts.change_password(con, "alice", ALICE_PW, "a-new-password")
        assert accounts.authenticate(con, "alice", "a-new-password") == keys["alice"]
        with pytest.raises(InvalidPassphrase):
            accounts.authenticate(con, "alice", ALICE_PW)


# ---------------------------------------------------------------------------
# Isolation — the reason this phase exists
# ---------------------------------------------------------------------------

def test_another_users_key_cannot_decrypt_your_rows(argus_env):
    """THE test. Bypass the query layer entirely: read Alice's row with raw SQL
    and try Bob's key on it.

    This is what makes the isolation real. A `WHERE owner = ?` filter is only as
    good as the last developer who remembered to add it; the encryption boundary
    holds even when the filter is missing, wrong, or deliberately stepped around.
    """
    from backend.config.settings import Settings

    keys = _make_users(("alice", ALICE_PW), ("bob", BOB_PW))
    _scan_as("alice", keys["alice"], ALICE_TARGET, ALICE_BANNER)

    con = sqlite3.connect(str(Settings.DB_PATH))
    con.row_factory = sqlite3.Row
    try:
        row = con.execute(
            "SELECT target FROM scans WHERE owner = 'alice'"
        ).fetchone()
        banner = con.execute(
            """SELECT p.banner FROM ports p
               JOIN scans s ON s.id = p.scan_id WHERE s.owner = 'alice'"""
        ).fetchone()
    finally:
        con.close()

    for value in (row["target"], banner["banner"]):
        with pytest.raises(CipherError):
            decrypt_field(value, keys["bob"])
    # ...and Alice's own key still works, so the data is not merely broken.
    assert decrypt_field(row["target"], keys["alice"]) == ALICE_TARGET


def test_users_only_see_their_own_scans(argus_env):
    from backend.database import db
    from backend.security import session

    keys = _make_users(("alice", ALICE_PW), ("bob", BOB_PW))
    _scan_as("alice", keys["alice"], ALICE_TARGET, ALICE_BANNER)
    _scan_as("bob", keys["bob"], BOB_TARGET, BOB_BANNER)

    session.log_in("alice", keys["alice"])
    assert [s["target"] for s in db.get_all_scans_with_vuln_count()] == [ALICE_TARGET]
    session.log_in("bob", keys["bob"])
    assert [s["target"] for s in db.get_all_scans_with_vuln_count()] == [BOB_TARGET]


def test_scan_ids_are_not_a_way_around_ownership(argus_env):
    """Ids are sequential and guessable, so `WHERE id = ?` alone would be a hole."""
    from backend.database import db
    from backend.security import session

    keys = _make_users(("alice", ALICE_PW), ("bob", BOB_PW))
    alice_scan = _scan_as("alice", keys["alice"], ALICE_TARGET, ALICE_BANNER)

    session.log_in("bob", keys["bob"])
    assert db.get_scan(alice_scan) is None
    assert db.delete_scan(alice_scan) is False

    session.log_in("alice", keys["alice"])
    assert db.get_scan(alice_scan)["target"] == ALICE_TARGET  # survived Bob


def test_dashboard_stats_are_per_user(argus_env):
    from backend.database import db
    from backend.security import session

    keys = _make_users(("alice", ALICE_PW), ("bob", BOB_PW))
    _scan_as("alice", keys["alice"], ALICE_TARGET, ALICE_BANNER)
    _scan_as("alice", keys["alice"], "203.0.113.12", ALICE_BANNER)
    _scan_as("bob", keys["bob"], BOB_TARGET, BOB_BANNER)

    session.log_in("alice", keys["alice"])
    assert db.get_dashboard_stats()["total_scans"] == 2
    session.log_in("bob", keys["bob"])
    assert db.get_dashboard_stats()["total_scans"] == 1


def test_service_distribution_is_per_user(argus_env):
    """Counted through the scans join; a missing scope would mix both users."""
    from backend.database import db
    from backend.security import session

    keys = _make_users(("alice", ALICE_PW), ("bob", BOB_PW))
    _scan_as("alice", keys["alice"], ALICE_TARGET, ALICE_BANNER)
    _scan_as("bob", keys["bob"], BOB_TARGET, BOB_BANNER)

    session.log_in("alice", keys["alice"])
    assert db.get_service_distribution() == [{"service": "ssh", "count": 1}]


def test_devices_and_findings_are_per_user(argus_env):
    """Two operators may legitimately scan the same host; each gets their own
    device row, and neither sees the other's notes about it."""
    from backend.database import db
    from backend.security import session

    keys = _make_users(("alice", ALICE_PW), ("bob", BOB_PW))
    shared_mac = "aa:bb:cc:00:11:22"

    class _Host:
        ip = "203.0.113.50"
        mac = shared_mac
        hostname = "shared-router"
        vendor = "Cisco"
        device_type = "router"
        open_ports = [443]
        custom_name = ""
        mdns_name = ""

    key = f"mac:{shared_mac}"

    session.log_in("alice", keys["alice"])
    db.record_sighting(_Host())
    db.add_finding(key, "ALICE-FINDING", "high", "alice body")
    db.set_device_tags(key, ["alice-tag"])

    session.log_in("bob", keys["bob"])
    db.record_sighting(_Host())            # same host, Bob's own row
    db.add_finding(key, "BOB-FINDING", "low", "bob body")

    assert [f["title"] for f in db.get_findings(key)] == ["BOB-FINDING"]
    assert db.get_device_tags(key) == []   # Alice's tag is not Bob's

    session.log_in("alice", keys["alice"])
    assert [f["title"] for f in db.get_findings(key)] == ["ALICE-FINDING"]
    assert db.get_device_tags(key) == ["alice-tag"]


def test_finding_ids_are_not_a_way_around_ownership(argus_env):
    from backend.database import db
    from backend.security import session

    keys = _make_users(("alice", ALICE_PW), ("bob", BOB_PW))

    class _Host:
        ip = "203.0.113.60"
        mac = "aa:bb:cc:33:44:55"
        hostname = "host"
        vendor = ""
        device_type = ""
        open_ports = [22]
        custom_name = ""
        mdns_name = ""

    key = "mac:aa:bb:cc:33:44:55"
    session.log_in("alice", keys["alice"])
    db.record_sighting(_Host())
    finding = db.add_finding(key, "ALICE-PRIVATE", "high", "secret")

    session.log_in("bob", keys["bob"])
    assert db.update_finding(finding["id"], title="hijacked") is None
    assert db.delete_finding(finding["id"]) is False

    session.log_in("alice", keys["alice"])
    assert db.get_findings(key)[0]["title"] == "ALICE-PRIVATE"


def test_logged_out_session_sees_nothing(argus_env):
    from backend.database import db
    from backend.security import session

    keys = _make_users(("alice", ALICE_PW))
    _scan_as("alice", keys["alice"], ALICE_TARGET, ALICE_BANNER)

    session.log_out()
    assert db.get_all_scans_with_vuln_count() == []
    assert db.get_dashboard_stats()["total_scans"] == 0


def test_a_finding_cannot_be_attached_to_another_users_device(argus_env):
    """Not "device unknown" from Bob's side — simply not visible, so refused."""
    from backend.database import db
    from backend.security import session

    keys = _make_users(("alice", ALICE_PW), ("bob", BOB_PW))

    class _Host:
        ip = "203.0.113.70"
        mac = "aa:bb:cc:66:77:88"
        hostname = "alice-host"
        vendor = ""
        device_type = ""
        open_ports = [22]
        custom_name = ""
        mdns_name = ""

    session.log_in("alice", keys["alice"])
    db.record_sighting(_Host())

    session.log_in("bob", keys["bob"])
    assert db.add_finding("mac:aa:bb:cc:66:77:88", "intruder") is None


# ---------------------------------------------------------------------------
# Claiming the pre-accounts history
# ---------------------------------------------------------------------------

def test_first_account_claims_existing_plaintext_history(argus_env):
    """The upgrade path: scans that predate accounts must survive, become
    private to the first account, and end up encrypted."""
    from backend.config.settings import Settings
    from backend.database import db
    from backend.security import session
    from backend.security.migrate import claim_existing_data_for_first_user

    # Pre-accounts: no login, so rows are written plaintext with owner ''.
    scan_id = _scan_as("", None, ALICE_TARGET, ALICE_BANNER)
    session.log_out()
    assert ALICE_TARGET.encode() in Settings.DB_PATH.read_bytes()

    keys = _make_users(("alice", ALICE_PW))
    counts = claim_existing_data_for_first_user("alice", keys["alice"], old_key=None)
    assert counts.get("scans") == 1

    session.log_in("alice", keys["alice"])
    got = db.get_scan(scan_id)
    assert got["target"] == ALICE_TARGET
    assert got["ports"][0]["banner"] == ALICE_BANNER


def test_claim_encrypts_child_rows_too(argus_env):
    """Regression: `ports`/`vulnerabilities` have no owner column, so the
    table loop skipped them and banners stayed in plaintext while every other
    value was encrypted. They are reached through the scans join instead."""
    from backend.config.settings import Settings
    from backend.security import session
    from backend.security.migrate import claim_existing_data_for_first_user

    _scan_as("", None, ALICE_TARGET, ALICE_BANNER)
    session.log_out()

    keys = _make_users(("alice", ALICE_PW))
    claim_existing_data_for_first_user("alice", keys["alice"], old_key=None)

    raw = Settings.DB_PATH.read_bytes()
    assert ALICE_BANNER.encode() not in raw, "child-row banner left in plaintext"
    assert ALICE_TARGET.encode() not in raw


def test_claimed_history_is_invisible_to_a_later_account(argus_env):
    from backend.database import db
    from backend.security import session
    from backend.security.migrate import claim_existing_data_for_first_user

    _scan_as("", None, ALICE_TARGET, ALICE_BANNER)
    session.log_out()

    keys = _make_users(("alice", ALICE_PW))
    claim_existing_data_for_first_user("alice", keys["alice"], old_key=None)

    from backend.database.db import _conn
    with _conn() as con:
        accounts.create_user(con, "bob", BOB_PW)
        bob_key = accounts.authenticate(con, "bob", BOB_PW)

    session.log_in("bob", bob_key)
    assert db.get_all_scans_with_vuln_count() == []


def test_only_the_first_account_is_marked_first(argus_env):
    from backend.database.db import _conn

    _make_users(("alice", ALICE_PW), ("bob", BOB_PW))
    with _conn() as con:
        assert accounts.first_user(con) == "alice"
        listed = {u["username"]: u["is_first"] for u in accounts.list_users(con)}
    assert listed == {"alice": True, "bob": False}


def test_list_users_exposes_no_key_material(argus_env):
    from backend.database.db import _conn

    _make_users(("alice", ALICE_PW))
    with _conn() as con:
        listed = accounts.list_users(con)
    assert set(listed[0]) == {"username", "created_at", "is_first"}


# ---------------------------------------------------------------------------
# CLI gate
# ---------------------------------------------------------------------------

def test_ensure_logged_in_is_a_noop_without_accounts(argus_env):
    """No accounts → False, and Argus behaves exactly as it did pre-1.75."""
    from backend.security.prompt import ensure_logged_in

    assert ensure_logged_in() is False


def test_ensure_logged_in_uses_the_environment(argus_env, monkeypatch):
    from backend.security import session, vault
    from backend.security.prompt import USER_ENV, ensure_logged_in

    _make_users(("alice", ALICE_PW))
    session.log_out()
    monkeypatch.setenv(USER_ENV, "alice")
    monkeypatch.setenv(vault.PASSPHRASE_ENV, ALICE_PW)

    assert ensure_logged_in() is True
    assert session.current_user() == "alice"


def test_username_without_password_is_reported(argus_env, monkeypatch):
    from backend.security import session, vault
    from backend.security.prompt import USER_ENV, PassphraseUnavailable, ensure_logged_in

    _make_users(("alice", ALICE_PW))
    session.log_out()
    monkeypatch.setenv(USER_ENV, "alice")
    monkeypatch.delenv(vault.PASSPHRASE_ENV, raising=False)

    with pytest.raises(PassphraseUnavailable, match="ARGUS_PASSPHRASE"):
        ensure_logged_in()


def test_wrong_environment_password_raises(argus_env, monkeypatch):
    from backend.security import session, vault
    from backend.security.prompt import USER_ENV, ensure_logged_in

    _make_users(("alice", ALICE_PW))
    session.log_out()
    monkeypatch.setenv(USER_ENV, "alice")
    monkeypatch.setenv(vault.PASSPHRASE_ENV, "not-the-password")

    with pytest.raises(InvalidPassphrase):
        ensure_logged_in()
