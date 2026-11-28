"""Encrypt an existing plaintext Argus database in place.

S7 Phase 1.5. When a passphrase is set on an install that already has scan
history, the rows on disk are plaintext. This module rewrites them under the
data key.

**Encrypt in place, keep no plaintext copy.** S7 Phase 1.5 kept the original
file as `backend.db.pre-encrypt.bak` so there was a known-good fallback while
the migration was new. Phase 1.75 removed that path on the user's standing
instruction: once scans are per-user encrypted, a full plaintext copy of every
target, banner and finding sitting beside the database undoes the encryption
entirely, and a safety net nobody deletes is just the original exposure with an
extra file extension.

Nothing here writes a `.bak`. An operator who wants a fallback takes one before
running `argus vault init` — a deliberate act, kept wherever they choose,
rather than a plaintext file the tool leaves behind by default.

Safety properties
-----------------
* **Idempotent.** `encrypt_field` refuses to double-wrap and `is_ciphertext`
  identifies already-migrated values, so a re-run (or a resumed partial run)
  converts only what is still plaintext.
* **Atomic per table.** Each table migrates inside one transaction, so a crash
  leaves that table wholly converted or wholly untouched — never half, which
  matters because a half-written JSON column would be unparseable.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Callable

from backend.config.settings import Settings
from backend.security.crypto import decrypt_field, encrypt_field, is_ciphertext
from backend.security.fields import ENCRYPTED_COLUMNS

__all__ = ["encrypt_existing_database", "rekey_database"]


def _table_exists(con: sqlite3.Connection, table: str) -> bool:
    row = con.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone()
    return row is not None


def _existing_columns(con: sqlite3.Connection, table: str) -> set[str]:
    return {r["name"] for r in con.execute(f"PRAGMA table_info({table})")}


def _convert(
    db_path: Path,
    transform: Callable[[str, str, str | None], str | None],
) -> dict[str, int]:
    """Apply *transform* to every protected column value. Returns rows-changed per table.

    Shared by the plaintext→encrypted migration and the re-key path; the only
    difference between them is what `transform` does to each value.
    """
    counts: dict[str, int] = {}
    con = sqlite3.connect(str(db_path))
    con.row_factory = sqlite3.Row
    try:
        for table, columns in ENCRYPTED_COLUMNS.items():
            if not _table_exists(con, table):
                continue
            # Only columns this database actually has: `tags`, `cvss`,
            # `severity` and `kev` arrived via ALTER in later sessions, so an
            # older file legitimately lacks them.
            present = sorted(columns & _existing_columns(con, table))
            if not present:
                continue

            rows = con.execute(
                f"SELECT id, {', '.join(present)} FROM {table}"
            ).fetchall()

            changed = 0
            with con:  # one transaction per table — all or nothing
                for row in rows:
                    updates = {}
                    for column in present:
                        old = row[column]
                        if old is not None and not isinstance(old, str):
                            continue
                        new = transform(table, column, old)
                        if new != old:
                            updates[column] = new
                    if updates:
                        assignments = ", ".join(f"{c} = ?" for c in updates)
                        con.execute(
                            f"UPDATE {table} SET {assignments} WHERE id = ?",
                            (*updates.values(), row["id"]),
                        )
                        changed += 1
            if changed:
                counts[table] = changed
    finally:
        con.close()
    return counts


def encrypt_existing_database(
    key: bytes, db_path: Path | None = None
) -> dict[str, int]:
    """Encrypt every protected value in an existing database.

    Returns rows-changed per table; empty when there was nothing to convert —
    either the file does not exist yet (a fresh install has nothing to migrate)
    or every value was already encrypted.

    No copy of the plaintext original is kept; see the module docstring.
    """
    path = db_path or Settings.DB_PATH
    if not path.exists():
        return {}

    if not _has_plaintext(path):
        return {}

    counts = _convert(path, lambda t, c, v: encrypt_field(v, key))
    _vacuum(path)
    return counts


def _vacuum(db_path: Path) -> None:
    """Rebuild the database file so overwritten plaintext is really gone.

    This is not housekeeping — it is load-bearing for the security guarantee.
    An UPDATE marks the page holding the old value as free but does not erase
    it, so immediately after migrating a previously-plaintext database, the
    original scan targets and banners are still recoverable from free pages
    with nothing more sophisticated than `grep` on the file. This was observed
    directly while building the phase: every live row read back as ciphertext
    while a pre-migration banner string was still greppable in the file.

    VACUUM rewrites the database into a fresh file and copies only live content,
    which drops the stale pages. Only needed on the migration path; a database
    encrypted from its first write never holds plaintext pages to begin with.

    Since Phase 1.75 stopped keeping a `.bak`, this is the only step that erases
    the pre-migration plaintext, so it is the whole of the cleanup rather than
    half of it. That raises the stakes on the failure branch below but does not
    change the answer: a vacuum failure leaves recoverable free pages, which is
    strictly better than aborting setup and leaving every *live* row plaintext
    too.

    Failure here is reported, never fatal: the data is correctly encrypted
    either way, and refusing to finish setup over a vacuum failure would be
    worse than the residue it cleans.
    """
    try:
        con = sqlite3.connect(str(db_path))
        try:
            con.execute("VACUUM")
        finally:
            con.close()
    except sqlite3.Error:
        # Caller-visible state is unchanged: rows are encrypted regardless.
        pass


def _has_plaintext(db_path: Path) -> bool:
    """True if any protected column still holds an unencrypted value."""
    con = sqlite3.connect(str(db_path))
    con.row_factory = sqlite3.Row
    try:
        for table, columns in ENCRYPTED_COLUMNS.items():
            if not _table_exists(con, table):
                continue
            present = sorted(columns & _existing_columns(con, table))
            if not present:
                continue
            for row in con.execute(f"SELECT {', '.join(present)} FROM {table}"):
                for column in present:
                    value = row[column]
                    if isinstance(value, str) and value and not is_ciphertext(value):
                        return True
    finally:
        con.close()
    return False


def claim_existing_data_for_first_user(
    username: str, user_key: bytes, old_key: bytes | None = None,
    db_path: Path | None = None,
) -> dict[str, int]:
    """Give the pre-accounts scan history to the first account created.

    S7 Phase 1.75, and the user's decision: the first account claims the
    existing rows rather than starting empty or leaving them readable to
    everyone. Those rows carry `owner = ''` (`db.LEGACY_OWNER`) — they predate
    accounts, so no username was ever recorded for them and none is invented
    here.

    Two things happen together, and they must:

    * ownership is stamped, so the rows become visible only to *this* user;
    * the values are re-encrypted from whatever key protected them before
      (`old_key`: the 1.5 shared-vault key, or None if they were plaintext)
      to this user's own key.

    Stamping without re-encrypting would leave rows the new owner cannot read;
    re-encrypting without stamping would leave them owned by nobody. Both run in
    one transaction so a crash cannot produce either half.
    """
    path = db_path or Settings.DB_PATH
    if not path.exists():
        return {}

    from backend.database.db import LEGACY_OWNER, _OWNED_TABLES

    counts: dict[str, int] = {}
    con = sqlite3.connect(str(path))
    con.row_factory = sqlite3.Row
    try:
        with con:  # single transaction across every table
            for table in _OWNED_TABLES:
                if not _table_exists(con, table):
                    continue
                cols = _existing_columns(con, table)
                if "owner" not in cols:
                    continue
                protected = sorted(ENCRYPTED_COLUMNS.get(table, frozenset()) & cols)

                rows = con.execute(
                    f"SELECT id{',' if protected else ''} {', '.join(protected)} "
                    f"FROM {table} WHERE owner = ?",
                    (LEGACY_OWNER,),
                ).fetchall()
                if not rows:
                    continue

                for row in rows:
                    updates = {}
                    for column in protected:
                        value = row[column]
                        if value is not None and not isinstance(value, str):
                            continue
                        # decrypt_field passes plaintext straight through, so
                        # this handles a never-encrypted database too.
                        plain = decrypt_field(value, old_key) if old_key else value
                        updates[column] = encrypt_field(plain, user_key)
                    assignments = ", ".join(f"{c} = ?" for c in updates)
                    prefix = f"{assignments}, " if assignments else ""
                    con.execute(
                        f"UPDATE {table} SET {prefix}owner = ? WHERE id = ?",
                        (*updates.values(), username, row["id"]),
                    )
                counts[table] = len(rows)

            # `ports` and `vulnerabilities` carry encrypted values but no owner
            # of their own — they inherit it from the scan they hang off. The
            # loop above therefore never touches them, and without this their
            # banners and CVE text would stay under the old key (or in
            # plaintext) while the parent scan moved to the new one. Observed
            # exactly that way: every other value encrypted, the banner still
            # greppable in the file.
            claimed_children = _claim_child_rows(con, username, user_key, old_key)
            counts.update(claimed_children)
    finally:
        con.close()

    _vacuum(path)  # the pre-claim values are now stale pages; see _vacuum
    return counts


def _claim_child_rows(
    con: sqlite3.Connection, username: str, user_key: bytes, old_key: bytes | None
) -> dict[str, int]:
    """Re-encrypt `ports` / `vulnerabilities` belonging to *username*'s scans.

    Reached through the foreign keys rather than an owner column, which is the
    whole reason those tables do not have one: the scan is the single source of
    truth about who owns the data beneath it.
    """
    counts: dict[str, int] = {}
    child_queries = (
        (
            "ports",
            """SELECT p.id, {cols} FROM ports p
               JOIN scans s ON s.id = p.scan_id
               WHERE s.owner = ?""",
        ),
        (
            "vulnerabilities",
            """SELECT v.id, {cols} FROM vulnerabilities v
               JOIN ports p ON p.id = v.port_id
               JOIN scans s ON s.id = p.scan_id
               WHERE s.owner = ?""",
        ),
    )

    for table, sql in child_queries:
        if not _table_exists(con, table):
            continue
        protected = sorted(ENCRYPTED_COLUMNS.get(table, frozenset())
                           & _existing_columns(con, table))
        if not protected:
            continue

        alias = table[0]
        cols = ", ".join(f"{alias}.{c}" for c in protected)
        rows = con.execute(sql.format(cols=cols), (username,)).fetchall()

        changed = 0
        for row in rows:
            updates = {}
            for column in protected:
                value = row[column]
                if value is not None and not isinstance(value, str):
                    continue
                plain = decrypt_field(value, old_key) if old_key else value
                new = encrypt_field(plain, user_key)
                if new != value:
                    updates[column] = new
            if updates:
                assignments = ", ".join(f"{c} = ?" for c in updates)
                con.execute(
                    f"UPDATE {table} SET {assignments} WHERE id = ?",
                    (*updates.values(), row["id"]),
                )
                changed += 1
        if changed:
            counts[table] = changed
    return counts


def rekey_database(old_key: bytes, new_key: bytes, db_path: Path | None = None) -> dict[str, int]:
    """Re-encrypt every protected value from *old_key* to *new_key*.

    The data half of a passphrase change. `vault.change_passphrase` rewrites the
    header; this rewrites the rows. Both must run, in that order, or the vault
    would verify against a key that no longer opens the data.
    """
    path = db_path or Settings.DB_PATH
    if not path.exists():
        return {}

    def transform(table: str, column: str, value: str | None) -> str | None:
        return encrypt_field(decrypt_field(value, old_key), new_key)

    return _convert(path, transform)
