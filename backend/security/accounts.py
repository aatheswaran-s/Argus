"""Per-user accounts with crypto-enforced isolation.

S7 Phase 1.75. Every operator gets their own password and sees **only their own
scans**. The boundary is mathematical, not a `WHERE owner_id = ?` that a query
bug, a forgotten filter or a direct sqlite3 session could step around: another
user's rows are encrypted under a key their login cannot produce.

This reverses Phase 1.5's Option A (one shared passphrase, "deliberately NOT
multi-user accounts"). The user changed that decision on review, correctly: one
door with one key is not authentication, it is a shared secret. 1.5's
`passphrase → key` layer becomes the per-user layer here, which is exactly what
its docstring anticipated — a widening, not a rewrite.

The two-key design (and why it is not over-engineering)
-------------------------------------------------------
Each user has:

* a **DEK** (data encryption key) — random, encrypts that user's rows.
* a **KEK** (key encryption key) — derived from their password, and used only
  to wrap the DEK.

The DEK never leaves storage unwrapped, and the password never touches a row.
Two properties fall out that a single-key design cannot offer:

* **Changing a password is cheap.** Rewrap one 32-byte key. A single-key scheme
  would have to decrypt and re-encrypt every row the user owns, which on a large
  history is slow, and is a window where a crash leaves the data half-converted.
* **Row secrecy does not ride on password strength.** A weak password weakens
  the wrapper, not the AES-256 key protecting the rows.

Authentication vs. key derivation
---------------------------------
The stored password *hash* (for "is this the right password?") and the *KEK*
(for "unwrap the data") are derived separately, from the same password but with
different salts. They must never be the same bytes: the hash is stored on disk,
so if it doubled as the key, anyone reading the users table would hold the key
that decrypts the user it belongs to.

No recovery
-----------
No reset, no admin override, no security questions — same rule as 1.5, and for
the same reason. An admin key able to open everyone's data would rebuild the
single point of compromise this phase exists to remove; the user was offered
that design and declined it.
"""
from __future__ import annotations

import re
import sqlite3
from datetime import datetime
from typing import Any, Final, Optional

from backend.security.crypto import (
    ARGON2_MEMORY_COST,
    ARGON2_PARALLELISM,
    ARGON2_TIME_COST,
    InvalidPassphrase,
    derive_key,
    new_data_key,
    new_salt,
    unwrap_key,
    wrap_key,
)

__all__ = [
    "MIN_PASSWORD_LEN",
    "AccountError",
    "DuplicateUser",
    "NoSuchUser",
    "USERNAME_RE",
    "authenticate",
    "change_password",
    "count_users",
    "create_user",
    "list_users",
    "user_exists",
]

MIN_PASSWORD_LEN: Final[int] = 8

# Deliberately narrow: usernames appear in CLI arguments, file paths and log
# lines, so anything exotic buys nothing and invites quoting bugs. Lowercased on
# the way in so `Alice` and `alice` cannot become two accounts that look
# identical in a terminal.
USERNAME_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9][a-z0-9._-]{1,31}$")


class AccountError(Exception):
    """Base for account problems that are the caller's to report."""


class DuplicateUser(AccountError):
    """Raised when a username is already taken."""


class NoSuchUser(AccountError):
    """Raised when a named account does not exist."""


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------

# Kept here rather than in schema.sql: this table is meaningless without the
# code that maintains its invariants, and colocating them makes the security
# surface reviewable in one place.
#
# Every column is metadata or ciphertext — there is nothing here that reveals
# what a user scanned. `pw_salt`/`kek_salt` are random per user, so two accounts
# with the same password share no derived value, and one cracked account tells
# an attacker nothing about the next.
USERS_SCHEMA: Final[str] = """
CREATE TABLE IF NOT EXISTS users (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    username    TEXT    NOT NULL UNIQUE,
    pw_salt     TEXT    NOT NULL,   -- salt for the auth hash
    pw_hash     TEXT    NOT NULL,   -- Argon2id(password, pw_salt) -- auth only
    kek_salt    TEXT    NOT NULL,   -- salt for the key-encryption key
    wrapped_dek TEXT    NOT NULL,   -- this user's data key, sealed under the KEK
    time_cost   INTEGER NOT NULL,   -- KDF params recorded per user, so raising
    memory_cost INTEGER NOT NULL,   -- the defaults later never locks anyone out
    parallelism INTEGER NOT NULL,
    created_at  TEXT    NOT NULL,
    is_first    INTEGER NOT NULL DEFAULT 0  -- claimed the pre-accounts history
);
"""


def ensure_schema(con: sqlite3.Connection) -> None:
    """Create the users table if absent. Idempotent."""
    con.execute(USERS_SCHEMA)


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def _normalize_username(username: str) -> str:
    name = (username or "").strip().lower()
    if not USERNAME_RE.match(name):
        raise AccountError(
            "username must be 2-32 characters, start with a letter or digit, "
            "and use only letters, digits, dot, dash or underscore"
        )
    return name


def _check_password(password: str) -> None:
    if len(password or "") < MIN_PASSWORD_LEN:
        raise AccountError(
            f"password must be at least {MIN_PASSWORD_LEN} characters"
        )


# ---------------------------------------------------------------------------
# Account operations
# ---------------------------------------------------------------------------

def create_user(con: sqlite3.Connection, username: str, password: str) -> dict:
    """Create an account and return its record (without any key material).

    The first account created is marked `is_first`, which is what lets the
    pre-accounts scan history be claimed by exactly one user — see
    `migrate.claim_existing_data_for_first_user`.
    """
    ensure_schema(con)
    name = _normalize_username(username)
    _check_password(password)

    if user_exists(con, name):
        raise DuplicateUser(f"username {name!r} is already taken")

    pw_salt = new_salt()
    kek_salt = new_salt()
    # Two independent derivations from the same password. Same cost parameters,
    # different salts, so pw_hash and kek are unrelated values — storing the
    # first cannot reveal the second.
    pw_hash = derive_key(password, pw_salt)
    kek = derive_key(password, kek_salt)

    dek = new_data_key()  # random; never derived from the password
    first = count_users(con) == 0

    con.execute(
        """
        INSERT INTO users
            (username, pw_salt, pw_hash, kek_salt, wrapped_dek,
             time_cost, memory_cost, parallelism, created_at, is_first)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            name,
            pw_salt.hex(),
            pw_hash.hex(),
            kek_salt.hex(),
            wrap_key(dek, kek),
            ARGON2_TIME_COST,
            ARGON2_MEMORY_COST,
            ARGON2_PARALLELISM,
            datetime.now().isoformat(),
            int(first),
        ),
    )
    return {"username": name, "is_first": first}


def authenticate(con: sqlite3.Connection, username: str, password: str) -> bytes:
    """Verify a login and return that user's unwrapped data key.

    Returning the DEK *is* the authentication result: there is no "logged in but
    no key" state, because without the key there is nothing the session could
    read. A wrong password cannot produce it.

    Raises `InvalidPassphrase` for both a wrong password and an unknown user —
    deliberately the same error, so the response cannot be used to enumerate
    which usernames exist.
    """
    ensure_schema(con)
    name = (username or "").strip().lower()
    row = con.execute(
        "SELECT * FROM users WHERE username = ?", (name,)
    ).fetchone()
    if row is None:
        # Derive anyway before failing. Returning immediately would make an
        # unknown username measurably faster than a wrong password, which is a
        # username oracle; the dummy work keeps the two paths comparable.
        derive_key(password or "x", new_salt())
        raise InvalidPassphrase("incorrect username or password")

    kek = derive_key(
        password,
        bytes.fromhex(row["kek_salt"]),
        time_cost=row["time_cost"],
        memory_cost=row["memory_cost"],
        parallelism=row["parallelism"],
    )
    # unwrap_key raises InvalidPassphrase on a wrong password: GCM's tag is the
    # real check, so the stored pw_hash is a convenience, not the gate.
    #
    # Its message is re-raised as the *same* text used for an unknown username.
    # Letting "incorrect password" through here would undo the enumeration
    # defence above: a caller could tell a real account with a bad password from
    # an account that does not exist just by reading the error.
    try:
        return unwrap_key(row["wrapped_dek"], kek)
    except InvalidPassphrase:
        raise InvalidPassphrase("incorrect username or password") from None


def change_password(
    con: sqlite3.Connection, username: str, old_password: str, new_password: str
) -> None:
    """Re-wrap a user's data key under a new password.

    Rows are untouched — the DEK does not change, only the wrapper around it.
    That is the point of the two-key design: no re-encryption, no window where a
    crash leaves the data half-converted.
    """
    ensure_schema(con)
    _check_password(new_password)
    name = (username or "").strip().lower()

    dek = authenticate(con, name, old_password)  # raises if old_password is wrong

    pw_salt = new_salt()
    kek_salt = new_salt()
    con.execute(
        """
        UPDATE users
        SET pw_salt = ?, pw_hash = ?, kek_salt = ?, wrapped_dek = ?,
            time_cost = ?, memory_cost = ?, parallelism = ?
        WHERE username = ?
        """,
        (
            pw_salt.hex(),
            derive_key(new_password, pw_salt).hex(),
            kek_salt.hex(),
            wrap_key(dek, derive_key(new_password, kek_salt)),
            ARGON2_TIME_COST,
            ARGON2_MEMORY_COST,
            ARGON2_PARALLELISM,
            name,
        ),
    )
    if con.total_changes == 0 and not user_exists(con, name):
        raise NoSuchUser(f"no such user: {name}")


# ---------------------------------------------------------------------------
# Queries
# ---------------------------------------------------------------------------

def user_exists(con: sqlite3.Connection, username: str) -> bool:
    ensure_schema(con)
    row = con.execute(
        "SELECT 1 FROM users WHERE username = ?", ((username or "").strip().lower(),)
    ).fetchone()
    return row is not None


def count_users(con: sqlite3.Connection) -> int:
    ensure_schema(con)
    return int(con.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"])


def list_users(con: sqlite3.Connection) -> list[dict[str, Any]]:
    """Account metadata only. No salts, no hashes, no wrapped keys —
    this feeds a CLI listing and an admin-less UI, neither of which has any use
    for key material."""
    ensure_schema(con)
    rows = con.execute(
        "SELECT username, created_at, is_first FROM users ORDER BY id"
    ).fetchall()
    return [
        {
            "username": r["username"],
            "created_at": r["created_at"],
            "is_first": bool(r["is_first"]),
        }
        for r in rows
    ]


def first_user(con: sqlite3.Connection) -> Optional[str]:
    """The account that claimed the pre-accounts history, if any."""
    ensure_schema(con)
    row = con.execute(
        "SELECT username FROM users WHERE is_first = 1 LIMIT 1"
    ).fetchone()
    return row["username"] if row else None
