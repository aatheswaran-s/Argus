"""The account index — the one thing readable before any database opens.

S7 Phase 1.75 (SQLCipher). Whole-file encryption creates a bootstrap problem
that this module exists to solve, and the reasoning is worth stating up front
because the file's *plaintext-ness* is a deliberate security decision rather
than an oversight.

The bootstrap problem
---------------------
Opening an encrypted database needs the key. Deriving the key from a password
needs the Argon2 **salt**. So if the salt lives inside the encrypted database::

    open the file  -> needs the key
    derive the key -> needs the salt
    read the salt  -> needs the file open        <- circular

`users.json` breaks the circle by holding exactly what must be legible before
anything is unlocked, and nothing else.

What is in here, and what is deliberately not
---------------------------------------------
**In:** username, KDF salt, KDF parameters, created-at, and the `is_first` flag.

**Not in, ever:** passwords, password hashes, derived keys, wrapped keys, or any
scan data. There is nothing in this file an attacker can turn into access. The
salt is not a secret — it is a per-user randomiser whose whole job is to make
two accounts with the same password derive different keys, and it is useless
without the password itself.

Why no password hash
--------------------
There is none, on purpose. Authentication is "does the derived key open your
database file?" — a wrong password derives a wrong key, and a wrong key cannot
decrypt page one. Storing a hash as well would add a second, weaker check for
an attacker to grind offline while buying no security the file itself does not
already provide.

Why usernames are visible
-------------------------
Someone holding the data directory learns that accounts exist and what they are
called. That is the accepted cost of the salts being readable, and usernames are
not recon data — they reveal nothing about who was scanned or what was found.
Encrypting the index would need its own key, which would need its own password
at startup, which is the two-password design this project rejected.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Final, Optional

from backend.config.settings import Settings
from backend.security.crypto import (
    ARGON2_MEMORY_COST,
    ARGON2_PARALLELISM,
    ARGON2_TIME_COST,
    new_salt,
)

__all__ = [
    "INDEX_VERSION",
    "IndexError_",
    "add_user",
    "all_users",
    "count_users",
    "db_filename_for",
    "get_user",
    "index_path",
    "is_initialized",
    "update_user",
    "user_exists",
]

INDEX_VERSION: Final[int] = 1

# Same rule as `accounts.USERNAME_RE`, restated rather than imported: this module
# must stay importable without pulling in the database layer, since it runs
# before any database exists.
USERNAME_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9][a-z0-9._-]{1,31}$")


class IndexError_(RuntimeError):
    """Raised when the account index is unreadable or malformed."""


def index_path() -> Path:
    """Location of the account index.

    Resolved per call rather than captured at import: the tests and the
    `audit_*` subprocesses repoint `ARGUS_DATA_DIR` at a scratch directory, and
    a module-level constant would freeze the real user path before they can.
    """
    return Settings.DB_DIR / "users.json"


def is_initialized() -> bool:
    """True once at least one account exists on this machine."""
    return index_path().exists()


def normalize_username(username: str) -> str:
    """Lowercase and validate a username, or raise `ValueError`."""
    name = (username or "").strip().lower()
    if not USERNAME_RE.match(name):
        raise ValueError(
            "username must be 2-32 characters, start with a letter or digit, "
            "and use only letters, digits, dot, dash or underscore"
        )
    return name


def db_filename_for(record: dict[str, Any]) -> str:
    """The database filename for an indexed user.

    Derived from a random `file_id` assigned at creation, **not** from the
    username. Two reasons, both deliberate:

    * the filename is the one part of this design visible without opening
      `users.json` at all — a directory listing should not spell out who the
      operators are;
    * usernames are user-supplied, and mapping them onto filenames would mean
      sanitising them against path traversal and Windows reserved names for the
      rest of the project's life. A random id has no such surface.
    """
    return f"u_{record['file_id']}.db"


# ---------------------------------------------------------------------------
# Read / write
# ---------------------------------------------------------------------------

def _empty_index() -> dict[str, Any]:
    return {"version": INDEX_VERSION, "users": []}


def _read() -> dict[str, Any]:
    path = index_path()
    if not path.exists():
        return _empty_index()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise IndexError_(f"account index is unreadable: {exc}") from exc

    if not isinstance(data, dict) or "users" not in data:
        raise IndexError_("account index is malformed (no 'users' list)")

    version = data.get("version", 1)
    if version > INDEX_VERSION:
        # Refuse rather than guess. A newer Argus may have changed the KDF or
        # the record layout; reading it under today's rules could "succeed"
        # while deriving the wrong key for every account in it.
        raise IndexError_(
            f"account index v{version} is newer than this Argus "
            f"(v{INDEX_VERSION}) — upgrade Argus to open it"
        )
    return data


def _write(data: dict[str, Any]) -> None:
    """Write the index atomically.

    Via temp file + `os.replace` because a half-written index is unrecoverable:
    losing a salt orphans that user's database permanently — the file would
    still be on disk and no password could ever open it again. `os.replace` is
    atomic on POSIX and Windows alike, so the destination is either the old
    index or the complete new one, never a truncated mix.
    """
    Settings.ensure_dirs()
    path = index_path()
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# Queries
# ---------------------------------------------------------------------------

def all_users() -> list[dict[str, Any]]:
    """Every account record, in creation order. Never includes key material."""
    return list(_read()["users"])


def count_users() -> int:
    return len(_read()["users"])


def get_user(username: str) -> Optional[dict[str, Any]]:
    """One account record by name, or None.

    Does not raise on a malformed username — an unknown name and an invalid one
    are the same answer here, so a caller cannot use validation errors to tell
    which names exist.
    """
    name = (username or "").strip().lower()
    for record in _read()["users"]:
        if record.get("username") == name:
            return record
    return None


def user_exists(username: str) -> bool:
    return get_user(username) is not None


# ---------------------------------------------------------------------------
# Mutations
# ---------------------------------------------------------------------------

def add_user(username: str) -> dict[str, Any]:
    """Create an index entry and return it.

    Assigns the salt, the KDF parameters and the random `file_id` that names the
    user's database. Does **not** create the database itself and does not see
    the password — the caller derives the key and opens the file, which is what
    keeps password material out of this module entirely.

    The first account is marked `is_first`, which is what lets a pre-accounts
    scan history be claimed by exactly one user during migration.
    """
    name = normalize_username(username)
    data = _read()

    if any(r.get("username") == name for r in data["users"]):
        raise ValueError(f"username {name!r} is already taken")

    record = {
        "username": name,
        # 8 bytes of hex: enough that filenames never collide, short enough to
        # stay readable in a directory listing during support and debugging.
        "file_id": os.urandom(8).hex(),
        "salt": new_salt().hex(),
        "time_cost": ARGON2_TIME_COST,
        "memory_cost": ARGON2_MEMORY_COST,
        "parallelism": ARGON2_PARALLELISM,
        "created_at": datetime.now().isoformat(),
        "is_first": len(data["users"]) == 0,
    }
    data["users"].append(record)
    _write(data)
    return record


def update_user(_username: str, /, **changes: Any) -> dict[str, Any]:
    """Replace fields on an existing record and return the updated copy.

    Used by the re-key path, which assigns a new salt after a password change.
    `username` and `file_id` are refused: renaming a user or repointing them at
    a different database file are not field edits, and doing either by accident
    would orphan a database nobody can open.

    The target is positional-only (`/`) so that `update_user("bo", username=…)`
    reaches the guard below instead of raising `TypeError: got multiple values`.
    With a normal parameter Python binds the keyword to it first, which made the
    `username` half of that guard unreachable.
    """
    protected = {"username", "file_id"} & changes.keys()
    if protected:
        raise ValueError(
            f"{', '.join(sorted(protected))} cannot be changed via update_user"
        )

    name = (_username or "").strip().lower()
    data = _read()
    for record in data["users"]:
        if record.get("username") == name:
            record.update(changes)
            _write(data)
            return dict(record)
    raise ValueError(f"no such user: {name!r}")
