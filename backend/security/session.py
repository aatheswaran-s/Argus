"""Who is logged in right now, and the key that unlocks their data.

S7 Phase 1.75. Replaces Phase 1.5's single process-wide key with a per-user
one. The storage layer asks this module two questions and nothing else:

* `current_user()` — whose rows may I touch?
* `current_key()`  — what decrypts them?

Both answers come from the same login, so they cannot disagree. There is no way
to be authenticated as one user while holding another's key: `accounts.
authenticate` returns the key *as* the login result, and this module stores the
pair together.

Why the key lives in memory only
--------------------------------
It is never written to disk, never logged, and never rendered into a template or
an API response. A stolen `backend.db` is inert without a password, and that
property would be destroyed by caching the unwrapped key anywhere persistent.

Threading
---------
State is module-level, which suits the CLI (one user per process) and the
current single-process server. When the web layer lands it will map an HTTP
session cookie to one of these, rather than reusing one global — noted here so
the limitation is visible rather than discovered later.
"""
from __future__ import annotations

from pathlib import Path
from typing import Optional

__all__ = [
    "NotLoggedIn",
    "current_db_path",
    "current_file_key",
    "current_key",
    "current_user",
    "is_logged_in",
    "log_in",
    "log_out",
    "require_key",
    "require_user",
]


class NotLoggedIn(RuntimeError):
    """Raised when user-owned data is touched with nobody logged in.

    A programming-order error rather than a user error: it means a code path
    reached storage without passing the login gate.
    """


_username: Optional[str] = None
_key: Optional[bytes] = None
# S7 1.75 (SQLCipher): the key that opens this operator's *database file*, and
# where that file lives. Distinct from `_key`, which decrypts individual column
# values inside it — the two layers protect different things (see
# docs/argus/ENCRYPTION.md) and are deliberately not the same secret.
_file_key: Optional[bytes] = None
_db_path: Optional[Path] = None


def log_in(
    username: str,
    key: bytes,
    file_key: Optional[bytes] = None,
    db_path: Optional[Path] = None,
) -> None:
    """Record the authenticated user, their data key, and their database.

    Called only by the paths that have actually verified a password —
    `dbkey.open_user_database` proves it by opening the encrypted file, and
    `accounts.authenticate` by unwrapping the DEK. Neither is possible with the
    wrong password.

    `file_key`/`db_path` are optional so the pre-SQLCipher login path (shared
    plaintext `backend.db`, no accounts) keeps working unchanged; when they are
    absent the storage layer falls back to the shared database.
    """
    global _username, _key, _file_key, _db_path
    _username = username
    _key = key
    _file_key = file_key
    _db_path = db_path


def log_out() -> None:
    """Forget the user and drop both keys. Storage reads become inert again."""
    global _username, _key, _file_key, _db_path
    _username = None
    _key = None
    _file_key = None
    _db_path = None


def current_file_key() -> Optional[bytes]:
    """The key that opens this operator's database file, or None.

    None means "no per-user encrypted database in play" — a no-account install
    or the test suite — and the storage layer then uses the shared plaintext
    database, which is the pre-1.75 behaviour.
    """
    return _file_key


def current_db_path() -> Optional[Path]:
    """Path to this operator's encrypted database, or None when not logged in."""
    return _db_path


def is_logged_in() -> bool:
    return _username is not None and _key is not None


def current_user() -> Optional[str]:
    """The logged-in username, or None."""
    return _username


def current_key() -> Optional[bytes]:
    """The logged-in user's data key, or None.

    The non-raising accessor, used by storage paths that must stay functional on
    an install with no accounts yet (pre-1.75 behaviour, plaintext).
    """
    return _key


def require_user() -> str:
    """The logged-in username, or raise."""
    if _username is None:
        raise NotLoggedIn("no user is logged in")
    return _username


def require_key() -> bytes:
    """The logged-in user's data key, or raise."""
    if _key is None:
        raise NotLoggedIn("no user is logged in")
    return _key
