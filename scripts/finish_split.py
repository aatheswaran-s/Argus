"""Finish an `adopt_shared_rows` that copied and verified but never cleaned up.

Why this exists
---------------
`argus user add` creates the account, claims the pre-accounts history, copies it
into the operator's encrypted database, verifies the copy, and *then* deletes the
originals from the shared `backend.db`. On a database carrying the stale
`findings -> devices(identity_key)` foreign key (see
`_migrate_findings_drop_device_fk`), that last delete raised
`foreign key mismatch` and the command died — after the copy had been verified.

The result is not data loss, it is duplication: the rows live in the encrypted
database (which the app reads) *and* in the shared file (which nothing reads).
That is harmless functionally and wrong from a privacy standpoint, because the
whole point of 1.75 is that scan history stops sitting in a plaintext file.

Re-running `argus user add` cannot fix it — `adopt_shared_rows` copies *then*
verifies, so a second run would insert a second copy of every row into the
encrypted database before checking anything. This script does only the half that
failed.

Safety
------
Follows the same rule as `dbsplit` itself: **verify first, never overwrite.**

1. Open the operator's encrypted database with their password.
2. Compare per-table row counts against what the shared database still holds.
3. Refuse outright unless the encrypted side holds *at least* as much as the
   shared side. A mismatch means the copy is not what we think it is, and the
   right answer is to leave both files alone.
4. Back the shared database up, then delete only that owner's rows from it.

The backup is a plain file copy taken before any write. It is a copy of a file
that was already sitting there unencrypted, so keeping it is not a new exposure
— but delete it once you are satisfied, because it is the plaintext history this
exercise is meant to remove.

Usage
-----
    python scripts/finish_split.py <username>
    python scripts/finish_split.py <username> --dry-run
"""
from __future__ import annotations

import argparse
import getpass
import shutil
import sqlite3
import sys
from datetime import datetime
from pathlib import Path

# Import path: this script lives in scripts/, the package is one level up.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.database.db import _conn, init_db          # noqa: E402
from backend.security import accounts, dbkey, dbsplit, userindex  # noqa: E402

# Same order and membership as dbsplit._OWNED_TABLES / _SCAN_CHAIN. `ports` and
# `vulnerabilities` carry no owner of their own — they hang off `scans` by
# foreign key and go with it via ON DELETE CASCADE.
_OWNED_TABLES = ("scans", "devices", "findings")
_CHAIN_TABLES = ("ports", "vulnerabilities")


def _counts_shared(con: sqlite3.Connection, owner: str) -> dict[str, int]:
    """Rows in the shared database belonging to *owner*.

    The chain tables are counted through their parent scan rather than directly,
    because that is the only thing that makes them attributable to an owner.
    """
    out: dict[str, int] = {}
    for table in _OWNED_TABLES:
        out[table] = con.execute(
            f"SELECT COUNT(*) FROM {table} WHERE owner = ?", (owner,)
        ).fetchone()[0]
    out["ports"] = con.execute(
        "SELECT COUNT(*) FROM ports p JOIN scans s ON s.id = p.scan_id "
        "WHERE s.owner = ?", (owner,)
    ).fetchone()[0]
    out["vulnerabilities"] = con.execute(
        "SELECT COUNT(*) FROM vulnerabilities v "
        "JOIN ports p ON p.id = v.port_id "
        "JOIN scans s ON s.id = p.scan_id WHERE s.owner = ?", (owner,)
    ).fetchone()[0]
    return out


def _counts_encrypted(con: sqlite3.Connection) -> dict[str, int]:
    """Rows in the operator's own database. Every row in it is theirs by
    construction — the file *is* the scoping — so nothing is filtered here."""
    return {
        t: con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
        for t in _OWNED_TABLES + _CHAIN_TABLES
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("username")
    ap.add_argument(
        "--dry-run", action="store_true",
        help="compare both sides and report, but change nothing",
    )
    args = ap.parse_args()
    owner = args.username.strip().lower()

    record = userindex.get_user(owner)
    if record is None:
        print(f"[!] No account named {owner!r}.")
        return 1

    enc_path = dbkey.db_path_for(record)
    if enc_path is None or not Path(enc_path).exists():
        print(f"[!] {owner!r} has no encrypted database — nothing was split.")
        return 1

    shared = dbsplit.shared_db_path()
    if not shared.exists():
        print("[*] No shared database left. Nothing to clean up.")
        return 0

    password = getpass.getpass(f"Password for {owner}: ")

    # Authenticating against the shared account table proves the password before
    # it is used to open the encrypted file, so a typo reports "wrong password"
    # rather than surfacing as an unreadable database.
    init_db()
    try:
        with _conn() as con:
            accounts.authenticate(con, owner, password)
    except accounts.AccountError as exc:
        print(f"[!] {exc}")
        return 1

    # Derived, not created: `ensure_user_database` would happily make a fresh
    # empty database if one were missing, and an empty destination is exactly
    # the state in which deleting the shared rows would lose them.
    file_key = dbkey.derive_file_key(password, record)

    enc = dbkey.connect_encrypted(Path(enc_path), file_key)
    try:
        have = _counts_encrypted(enc)
    finally:
        enc.close()

    src = sqlite3.connect(str(shared))
    src.row_factory = sqlite3.Row
    try:
        left = _counts_shared(src, owner)

        print(f"\n  {'table':18} {'encrypted':>10} {'shared':>10}")
        print("  " + "-" * 40)
        for t in _OWNED_TABLES + _CHAIN_TABLES:
            print(f"  {t:18} {have[t]:>10} {left[t]:>10}")
        print()

        if not any(left.values()):
            print("[*] The shared database holds nothing for this owner. Already clean.")
            return 0

        # The safety gate. The encrypted side must already hold everything the
        # shared side does, or the copy this script is meant to finish did not
        # actually happen and deleting would lose rows.
        short = [t for t in left if left[t] > have[t]]
        if short:
            print("[!] Refusing to delete: the encrypted database holds FEWER rows")
            print(f"    than the shared one for: {', '.join(sorted(short))}.")
            print("    Both files are untouched. Do not re-run `user add` — it would")
            print("    copy a second time. Investigate before going further.")
            return 1

        if args.dry_run:
            total = sum(left.values())
            print(f"[dry-run] Would remove {total} rows for {owner!r} from {shared}.")
            return 0

        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        backup = shared.with_suffix(shared.suffix + f".bak-{stamp}")
        shutil.copy2(shared, backup)
        print(f"[+] Backed up the shared database to {backup.name}")

        # ON to make the scan chain cascade: deleting a scan must take its ports
        # and their vulnerabilities with it. This is exactly the pragma that
        # exposed the stale findings FK — safe now that the FK is gone, and the
        # check below proves it rather than assuming it.
        src.execute("PRAGMA foreign_keys = ON")
        bad = list(src.execute("PRAGMA foreign_key_check"))
        if bad:
            print("[!] The shared database still fails foreign_key_check:")
            for row in bad[:5]:
                print(f"    {dict(row)}")
            print("    Run the app once to apply pending migrations, then retry.")
            return 1

        with src:
            for table in _OWNED_TABLES:
                src.execute(f"DELETE FROM {table} WHERE owner = ?", (owner,))

        after = _counts_shared(src, owner)
        if any(after.values()):
            print(f"[!] Rows remain after the delete: {after}. Backup kept.")
            return 1

        src.execute("VACUUM")
        print(f"[+] Removed {sum(left.values())} rows for {owner!r} from the shared database.")
        print(f"[*] Your history now lives only in {Path(enc_path).name} (encrypted).")
        print(f"[*] Delete {backup.name} once you are satisfied — it is plaintext.")
        return 0
    finally:
        src.close()


if __name__ == "__main__":
    raise SystemExit(main())
