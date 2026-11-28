"""Split a shared `backend.db` into one encrypted database per operator.

S7 Phase 1.75 (SQLCipher). Installs predating this phase keep every operator's
rows in one file, separated by an `owner` column. Whole-file encryption needs
one key per file, and one key per file can only mean one key per user if each
user has their own file — so upgrading means splitting.

Safety rule, unchanged since Phase 1.5's migration: **copy first, verify, never
overwrite.**

1. Read the shared database.
2. Write each operator's rows into a fresh encrypted file under their key.
3. Verify per-table row counts against the source.
4. Only then rename the original to `backend.db.pre-split`.

The original is never deleted, only renamed. A migration that goes wrong costs
nothing because the previous state is still on disk — and unlike Phase 1.5's
`.bak`, keeping it is not a security regression here: it is the *same* file that
was already sitting there unencrypted, not a new plaintext copy of something
that had been encrypted.

Ordering matters
----------------
Verification happens before the rename, and the rename happens last. If
verification fails the operator still has an untouched shared database and an
Argus that keeps working exactly as it did — a failed upgrade, not lost data.
"""
from __future__ import annotations

import shutil
import sqlite3
from pathlib import Path
from typing import Any, Optional

from backend.config.settings import Settings
from backend.security import dbkey, userindex

__all__ = [
    "SplitError",
    "adopt_shared_rows",
    "needs_split",
    "owners_in",
    "presplit_path",
    "shared_db_path",
    "split_shared_database",
    "verify_split",
]

# Order matters: `scans` before `ports` before `vulnerabilities`, because the
# children carry foreign keys into their parents and the inserts replay in this
# order. `devices` and `findings` are independent of the scan chain.
_SCAN_CHAIN: tuple[str, ...] = ("scans", "ports", "vulnerabilities")
_OWNED_TABLES: tuple[str, ...] = ("scans", "devices", "findings")


class SplitError(RuntimeError):
    """Raised when a split cannot be completed safely. The source is untouched."""


def shared_db_path() -> Path:
    return Settings.DB_PATH


def presplit_path() -> Path:
    return Settings.DB_PATH.with_suffix(".db.pre-split")


def needs_split() -> bool:
    """True if a shared database exists that has not been split yet."""
    return shared_db_path().exists() and not presplit_path().exists()


def owners_in(con: sqlite3.Connection) -> list[str]:
    """Distinct non-legacy owners across the owned tables."""
    owners: set[str] = set()
    for table in _OWNED_TABLES:
        try:
            for row in con.execute(f"SELECT DISTINCT owner FROM {table}"):
                if row[0]:
                    owners.add(row[0])
        except sqlite3.OperationalError:
            # Table or column absent on a very old database; nothing to collect.
            continue
    return sorted(owners)


def _copy_rows_for_owner(
    src: sqlite3.Connection, dst: Any, owner: str
) -> dict[str, int]:
    """Copy one operator's rows from the shared database into their own.

    Scans are copied first and their new ids recorded, because `ports.scan_id`
    and `vulnerabilities.port_id` must be repointed: the destination assigns its
    own autoincrement ids, and replaying the source's would collide or dangle.
    """
    counts: dict[str, int] = {}

    scan_id_map: dict[int, int] = {}
    rows = src.execute("SELECT * FROM scans WHERE owner = ?", (owner,)).fetchall()
    for row in rows:
        data = {k: row[k] for k in row.keys() if k != "id"}
        cols = ", ".join(data)
        marks = ", ".join("?" for _ in data)
        cur = dst.execute(
            f"INSERT INTO scans ({cols}) VALUES ({marks})", tuple(data.values())
        )
        scan_id_map[row["id"]] = cur.lastrowid
    counts["scans"] = len(rows)

    port_id_map: dict[int, int] = {}
    if scan_id_map:
        marks = ", ".join("?" for _ in scan_id_map)
        rows = src.execute(
            f"SELECT * FROM ports WHERE scan_id IN ({marks})",
            tuple(scan_id_map),
        ).fetchall()
        for row in rows:
            data = {k: row[k] for k in row.keys() if k != "id"}
            data["scan_id"] = scan_id_map[row["scan_id"]]
            cols = ", ".join(data)
            qs = ", ".join("?" for _ in data)
            cur = dst.execute(
                f"INSERT INTO ports ({cols}) VALUES ({qs})", tuple(data.values())
            )
            port_id_map[row["id"]] = cur.lastrowid
        counts["ports"] = len(rows)
    else:
        counts["ports"] = 0

    if port_id_map:
        marks = ", ".join("?" for _ in port_id_map)
        rows = src.execute(
            f"SELECT * FROM vulnerabilities WHERE port_id IN ({marks})",
            tuple(port_id_map),
        ).fetchall()
        for row in rows:
            data = {k: row[k] for k in row.keys() if k != "id"}
            data["port_id"] = port_id_map[row["port_id"]]
            cols = ", ".join(data)
            qs = ", ".join("?" for _ in data)
            dst.execute(
                f"INSERT INTO vulnerabilities ({cols}) VALUES ({qs})",
                tuple(data.values()),
            )
        counts["vulnerabilities"] = len(rows)
    else:
        counts["vulnerabilities"] = 0

    # `devices` and `findings` carry no foreign key into the scan chain, so they
    # copy straight across.
    for table in ("devices", "findings"):
        rows = src.execute(
            f"SELECT * FROM {table} WHERE owner = ?", (owner,)
        ).fetchall()
        for row in rows:
            data = {k: row[k] for k in row.keys() if k != "id"}
            cols = ", ".join(data)
            qs = ", ".join("?" for _ in data)
            dst.execute(
                f"INSERT INTO {table} ({cols}) VALUES ({qs})", tuple(data.values())
            )
        counts[table] = len(rows)

    return counts


def verify_split(
    src_path: Path, owner: str, record: dict[str, Any], key: bytes,
    expected: dict[str, int],
) -> None:
    """Confirm the destination holds exactly what the source said it should.

    Compares per-table row counts. Raises `SplitError` on any mismatch, before
    the caller renames anything — so a bad split leaves the original in place.
    """
    dst_path = dbkey.db_path_for(record)
    con = dbkey.connect_encrypted(dst_path, key)
    try:
        for table, want in expected.items():
            got = con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            if got != want:
                raise SplitError(
                    f"verification failed for {owner}: {table} has {got} rows, "
                    f"expected {want}. The shared database is untouched."
                )
    finally:
        con.close()


def adopt_shared_rows(
    owner: str, record: dict[str, Any], key: bytes,
    db_path: Optional[Path] = None,
) -> dict[str, int]:
    """Move one operator's rows out of the shared database into their own file.

    The other half of `migrate.claim_existing_data_for_first_user`. Claiming
    stamps ownership on pre-accounts rows *in the shared database*; without this
    step those rows stay there while the session reads the operator's new
    encrypted file, so a first login would appear to have lost the history it
    had just claimed. Both halves have to run, in that order.

    Unlike `split_shared_database` this leaves the shared database in place: on
    a fresh install it is also where a *second* account's claim would read from,
    and other operators may still have rows in it. The copied rows are deleted
    from it so they cannot be read twice.

    Returns rows-moved per table; empty when there was nothing to move.
    """
    src_path = db_path or shared_db_path()
    if not src_path.exists():
        return {}

    src = sqlite3.connect(str(src_path))
    src.row_factory = sqlite3.Row
    # Off by default in sqlite3, and load-bearing here: deleting the moved scans
    # must cascade to their ports and vulnerabilities, or the shared database
    # keeps orphaned children of rows that no longer exist.
    src.execute("PRAGMA foreign_keys = ON")
    try:
        dst = dbkey.connect_encrypted(dbkey.db_path_for(record), key)
        try:
            dbkey._init_schema(dst)
            counts = _copy_rows_for_owner(src, dst, owner)
            dst.commit()
        except Exception:
            dst.rollback()
            raise
        finally:
            dst.close()

        if not any(counts.values()):
            return counts

        verify_split(src_path, owner, record, key, counts)

        # Verified present in the destination, so removing them from the shared
        # database cannot lose them. Children go via their parents' ids; the
        # scan chain is deleted by foreign-key cascade.
        with src:
            for table in _OWNED_TABLES:
                src.execute(f"DELETE FROM {table} WHERE owner = ?", (owner,))
    finally:
        src.close()
    return counts


def split_shared_database(
    credentials: dict[str, str], db_path: Optional[Path] = None
) -> dict[str, dict[str, int]]:
    """Split the shared database into per-user encrypted files.

    *credentials* maps username -> password. Every owner present in the shared
    database must appear, because their rows cannot be re-encrypted without a
    key and a key cannot exist without their password. A missing one aborts
    before anything is written, rather than silently dropping that operator's
    history.

    Returns rows-copied per user per table. Renames the source to
    `backend.db.pre-split` only after every user verifies.
    """
    dbkey.require_sqlcipher()
    src_path = db_path or shared_db_path()
    if not src_path.exists():
        return {}

    src = sqlite3.connect(str(src_path))
    src.row_factory = sqlite3.Row
    try:
        owners = owners_in(src)
        missing = [o for o in owners if o not in credentials]
        if missing:
            raise SplitError(
                f"no password supplied for: {', '.join(missing)}. "
                "Every operator in the shared database needs one, or their "
                "rows could not be re-encrypted. Nothing has been changed."
            )

        results: dict[str, dict[str, int]] = {}
        for owner in owners:
            record = userindex.get_user(owner)
            if record is None:
                created = dbkey.create_user_database(owner, credentials[owner])
                record, key = created["record"], created["key"]
            else:
                _, key = dbkey.open_user_database(owner, credentials[owner])

            dst = dbkey.connect_encrypted(dbkey.db_path_for(record), key)
            try:
                dbkey._init_schema(dst)
                counts = _copy_rows_for_owner(src, dst, owner)
                dst.commit()
            except Exception:
                dst.rollback()
                raise
            finally:
                dst.close()

            verify_split(src_path, owner, record, key, counts)
            results[owner] = counts
    finally:
        src.close()

    # Everything verified. Only now is the original moved aside, and moved
    # rather than deleted — the operator decides when it is safe to remove.
    shutil.move(str(src_path), str(presplit_path()))
    return results
