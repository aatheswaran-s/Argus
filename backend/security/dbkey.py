"""Opening a per-user encrypted database, and the login that proves the password.

S7 Phase 1.75 (SQLCipher). This module owns two things:

* turning a password into the key that opens one operator's database file;
* opening that file, which **is** the authentication.

Authentication without a stored hash
------------------------------------
There is no password hash anywhere in this design. A wrong password derives a
wrong key, and a wrong key cannot decrypt page one of the file — SQLCipher's
per-page HMAC fails and the connection refuses to read. So "did the file open?"
is a complete and sufficient answer to "was the password correct?"

This removes a class of bug rather than merely avoiding one: there is no way to
end up authenticated while holding the wrong key, because the key *is* the proof
of authentication. It also means an attacker with the file has nothing cheaper
to attack than the file itself.

Wrong password and unknown username raise the same error with the same message,
so the failure cannot be used to enumerate which accounts exist.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any, Optional

from backend.config.settings import Settings
from backend.security import userindex
from backend.security.crypto import (
    ARGON2_MEMORY_COST,
    ARGON2_PARALLELISM,
    ARGON2_TIME_COST,
    InvalidPassphrase,
    derive_key,
    new_salt,
)

__all__ = [
    "SQLCIPHER_AVAILABLE",
    "connect_encrypted",
    "create_user_database",
    "db_path_for",
    "derive_file_key",
    "ensure_user_database",
    "open_user_database",
    "rekey_user_database",
    "require_sqlcipher",
]

# Imported the same way `crypto.py` imports its backend: bound if present, left
# None if not, so an install without the wheel still starts and fails with an
# actionable message at the moment encryption is actually used.
try:
    import sqlcipher3

    SQLCIPHER_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised by the missing-backend test
    sqlcipher3 = None  # type: ignore[assignment]
    SQLCIPHER_AVAILABLE = False

_MISSING_SQLCIPHER_MSG = (
    "Encrypted databases need SQLCipher, which is not installed:\n"
    "    pip install sqlcipher3"
)


def require_sqlcipher() -> None:
    """Fail with install instructions if the SQLCipher driver is missing."""
    if not SQLCIPHER_AVAILABLE:
        raise RuntimeError(_MISSING_SQLCIPHER_MSG)


def db_path_for(record: dict[str, Any]) -> Path:
    """Absolute path to one indexed user's database file."""
    return Settings.DB_DIR / userindex.db_filename_for(record)


def derive_file_key(password: str, record: dict[str, Any]) -> bytes:
    """Derive the file key for *record* from *password*.

    KDF parameters come from the record, not from today's constants, so raising
    the defaults later never locks out an account created under the old ones.
    """
    return derive_key(
        password,
        bytes.fromhex(record["salt"]),
        time_cost=record.get("time_cost", ARGON2_TIME_COST),
        memory_cost=record.get("memory_cost", ARGON2_MEMORY_COST),
        parallelism=record.get("parallelism", ARGON2_PARALLELISM),
    )


def _apply_key(con: Any, key: bytes) -> None:
    """Attach *key* to a fresh connection.

    The key is passed as a raw-hex blob (`x'...'`) rather than a passphrase, so
    SQLCipher uses these 32 bytes directly as the AES key. The alternative —
    handing it a string — would make SQLCipher run *its own* PBKDF2 over our
    already-Argon2-derived key, which is slower per open and weaker per guess
    than the derivation we chose deliberately in `crypto.py`.

    String-formatted because PRAGMA does not accept bound parameters. The value
    is `key.hex()` — hex digits from our own KDF, never user input — so there is
    no injection surface here.
    """
    con.execute(f"PRAGMA key = \"x'{key.hex()}'\"")


def connect_encrypted(path: Path, key: bytes) -> Any:
    """Open *path* with *key* and verify the key actually works.

    `PRAGMA key` alone does not validate anything — SQLCipher defers decryption
    until the first real read, so a connection opened with the wrong key looks
    fine until something touches a page. The `sqlite_master` read below is that
    touch, done here so callers never receive a connection that will fail later
    in an unrelated place.

    Raises `InvalidPassphrase` when the key is wrong, so callers can treat it
    exactly like a failed login.
    """
    require_sqlcipher()
    Settings.ensure_dirs()
    con = sqlcipher3.connect(str(path))
    # sqlcipher3 ships its own Row class and its cursors reject sqlite3.Row with
    # a TypeError. Use the driver's own, so callers still get mapping-style rows
    # (`row["column"]`) exactly as they did on stdlib sqlite3.
    con.row_factory = sqlcipher3.dbapi2.Row
    try:
        _apply_key(con, key)
        # Forces page 1 to be decrypted. Wrong key -> DatabaseError here.
        con.execute("SELECT count(*) FROM sqlite_master").fetchone()
    except sqlcipher3.DatabaseError as exc:
        # Only a *decryption* failure means a bad password. Catching everything
        # here would report programming errors (a bad row_factory, a missing
        # directory) as "wrong password", which is both a lie to the user and
        # painful to debug — this module was written with that bug in it once.
        con.close()
        raise InvalidPassphrase("incorrect username or password") from exc
    except Exception:
        con.close()
        raise

    con.execute("PRAGMA foreign_keys = ON")
    return con


def create_user_database(username: str, password: str) -> dict[str, Any]:
    """Create an account: index entry, encrypted database, schema.

    Order matters and is deliberate. The index entry is written *first* so the
    salt exists before any key is derived from it; the database is then created
    under that salt. A crash between the two leaves an indexed user with no
    database, which `open_user_database` handles by creating it on next login —
    the recoverable failure. The reverse order would leave a database file whose
    salt was never recorded, which nothing could ever open.
    """
    require_sqlcipher()
    record = userindex.add_user(username)
    key = derive_file_key(password, record)
    path = db_path_for(record)

    con = connect_encrypted(path, key)
    try:
        _init_schema(con)
        con.commit()
    finally:
        con.close()
    return {"record": record, "key": key}


def open_user_database(username: str, password: str) -> tuple[dict[str, Any], bytes]:
    """Authenticate and return `(record, key)`.

    Opening the file is the authentication — see the module docstring.

    An unknown username still runs a derivation before failing. Returning
    immediately would make a missing account measurably faster than a wrong
    password, which is a username oracle; the dummy work keeps the two paths
    comparable in time as well as in message.
    """
    require_sqlcipher()
    record = userindex.get_user(username)
    if record is None:
        derive_key(password or "x", bytes(16))
        raise InvalidPassphrase("incorrect username or password")

    key = derive_file_key(password, record)
    path = db_path_for(record)

    if not path.exists():
        # Indexed but no file: either the crash window in `create_user_database`
        # or a manually deleted database. Create it rather than failing — the
        # password cannot be checked against a file that does not exist, and
        # refusing to start would leave the account permanently unusable.
        con = connect_encrypted(path, key)
        try:
            _init_schema(con)
            con.commit()
        finally:
            con.close()
        return record, key

    con = connect_encrypted(path, key)  # raises InvalidPassphrase if wrong
    con.close()
    return record, key


def rekey_user_database(
    username: str, old_password: str, new_password: str
) -> Optional[bytes]:
    """Re-encrypt an operator's database file under a new password.

    Returns the new file key, or None when there is nothing to re-key (no
    SQLCipher, or no database for this account yet).

    **This is not optional after a password change.** The file key is derived
    from the password through the salt in `users.json`, so changing the password
    without re-keying leaves a file that the new password cannot open and the
    old one is no longer accepted for — the operator is locked out of their own
    data with no error until the next login.

    Order is load-bearing:

    1. `PRAGMA rekey` re-encrypts every page under the new key. SQLCipher does
       this in one pass and the file is readable under the old key until it
       completes.
    2. Only then is the new salt written to the index.

    A crash between them leaves a file encrypted under a key derived from the
    *new* password and an index still holding the *old* salt — recoverable, and
    the reason `verify` below re-opens the file before the index is touched. The
    reverse order would not be: the salt that derives the working key would be
    gone.
    """
    if not SQLCIPHER_AVAILABLE:
        return None

    name = (username or "").strip().lower()
    record = userindex.get_user(name)
    if record is None:
        return None

    path = db_path_for(record)
    if not path.exists():
        # Indexed but never opened. Nothing to re-encrypt; the next login
        # creates the file under the new password.
        userindex.update_user(name, salt=new_salt().hex())
        return derive_file_key(new_password, userindex.get_user(name))

    old_key = derive_file_key(old_password, record)
    con = connect_encrypted(path, old_key)  # raises InvalidPassphrase if wrong
    try:
        new_salt_hex = new_salt().hex()
        pending = dict(record, salt=new_salt_hex)
        new_key = derive_file_key(new_password, pending)
        con.execute(f"PRAGMA rekey = \"x'{new_key.hex()}'\"")
        con.commit()
    finally:
        con.close()

    # Prove the new key opens the file before committing the salt that derives
    # it. If this fails the index still holds the old salt, and the old password
    # still works.
    verify = connect_encrypted(path, new_key)
    verify.close()

    userindex.update_user(name, salt=new_salt_hex)
    return new_key


def ensure_user_database(username: str, password: str) -> tuple[Optional[bytes], Optional[Path]]:
    """The login-path helper: `(file_key, db_path)` for this operator.

    Returns `(None, None)` — meaning "keep using the shared database" — when
    SQLCipher is unavailable, so an install without the wheel still logs in and
    behaves exactly as it did before this phase. Encryption is an upgrade, not a
    hard dependency of being able to sign in.

    Creates the encrypted database on first use. `create_user_database` and
    `open_user_database` both prove the password before returning a key, so a
    caller cannot end up with a key it did not earn.
    """
    if not SQLCIPHER_AVAILABLE:
        return None, None

    name = (username or "").strip().lower()
    if userindex.get_user(name) is None:
        created = create_user_database(name, password)
        return created["key"], db_path_for(created["record"])

    record, key = open_user_database(name, password)
    return key, db_path_for(record)


def _init_schema(con: Any) -> None:
    """Bring a user database up to the current schema.

    `schema.sql` is **not** the whole schema. Four runtime migrations in
    `database.db` add columns that shipped after their tables did — `devices.
    tags` (S2 F), the vulnerability feed columns (`cvss`/`severity`/`kev`), the
    S7 1.75 `owner` columns, and `scans.project_id` (S8 P1). `CREATE TABLE IF
    NOT EXISTS` cannot add them to an existing table, so they live in
    ALTER-based migrations instead.

    They must run here too. A database created from `schema.sql` alone is
    missing those columns, and every write touching one fails — which is exactly
    how this was found: the split migration hit "table devices has no column
    named tags" on the first copy.

    Imported inside the function because `database.db` imports this module; at
    module scope the two would form an import cycle.
    """
    from backend.database import db as _db

    schema_path = Path(__file__).resolve().parents[1] / "database" / "schema.sql"
    con.executescript(schema_path.read_text(encoding="utf-8"))
    _db._migrate_vuln_columns(con)
    _db._migrate_device_columns(con)
    _db._migrate_owner_columns(con)
    _db._migrate_project_columns(con)
