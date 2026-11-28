"""Server-side web sessions: a cookie on one side, a user's data key on the other.

S7 Phase 1.75. The browser holds an opaque random id and nothing else. The key
that decrypts a user's scans lives only in this process's memory, keyed by that
id — it is never placed in a cookie, a JWT, a template, or an API response, so a
stolen cookie file yields an identifier that is worthless once the server
forgets it.

Why this exists separately from `security/session.py`
-----------------------------------------------------
That module holds **one** logged-in user for the whole process, which is right
for the CLI (one operator per invocation) and wrong for a server (many
concurrent requests, potentially different users). The middleware binds the
per-process state to the requesting user for the duration of a single request
and clears it afterwards, so the storage layer keeps its simple
`session.current_key()` interface while the web layer stays correct.

That binding is why `_LOCK` matters: two requests must not interleave between
"log in as this user" and "clear". The server is single-process, so a lock is
sufficient; if Argus ever runs multi-process, the store moves to shared storage
and the keys must not follow it there.

Timeout, chosen with the user
-----------------------------
30 minutes idle. Sessions survive a tab close (a persistent cookie) but not
inactivity, which is the combination that was approved: closing a tab is not a
statement of intent, whereas walking away is.
"""
from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Optional

__all__ = [
    "COOKIE_NAME",
    "IDLE_TIMEOUT_SECONDS",
    "clear",
    "create",
    "resolve",
    "resolve_full",
    "touch",
]

COOKIE_NAME: Final[str] = "argus_session"

# 30 minutes of inactivity, approved by the user. Every authenticated request
# refreshes it, so the clock measures idleness rather than session age.
IDLE_TIMEOUT_SECONDS: Final[int] = 30 * 60

# A generous ceiling so a single browser cannot exhaust memory by requesting
# login pages forever. Far above any realistic number of concurrent operators.
_MAX_SESSIONS: Final[int] = 512


@dataclass
class _Session:
    username: str
    key: bytes
    # S7 1.75 (SQLCipher): the key that opens this operator's database *file*,
    # and where it lives. Optional because an install that has not been split
    # yet still uses the shared database, where neither applies.
    file_key: Optional[bytes] = None
    db_path: Optional[Path] = None
    last_seen: float = field(default_factory=time.monotonic)


_sessions: dict[str, _Session] = {}
_LOCK = threading.Lock()


def create(
    username: str,
    key: bytes,
    file_key: Optional[bytes] = None,
    db_path: Optional[Path] = None,
) -> str:
    """Start a session and return its id, to be set as an HttpOnly cookie.

    `token_urlsafe(32)` is 256 bits from the OS CSPRNG — not guessable, and not
    derived from the username or either key, so the id reveals nothing about who
    holds it.
    """
    session_id = secrets.token_urlsafe(32)
    with _LOCK:
        _evict_expired_locked()
        if len(_sessions) >= _MAX_SESSIONS:
            # Drop the least recently used rather than refusing the login: a
            # full table is an abuse signal, and locking out a real operator
            # would be the worse failure.
            oldest = min(_sessions, key=lambda sid: _sessions[sid].last_seen)
            del _sessions[oldest]
        _sessions[session_id] = _Session(
            username=username, key=key, file_key=file_key, db_path=db_path
        )
    return session_id


def resolve(session_id: Optional[str]) -> Optional[tuple[str, bytes]]:
    """Return `(username, key)` for a live session, or None.

    Kept at two values so existing callers are unaffected; the storage keys are
    read with `resolve_full`.

    Expiry is enforced here rather than by a background sweeper, so a session
    that has aged out is never usable even if the sweeper never ran.
    """
    resolved = resolve_full(session_id)
    if resolved is None:
        return None
    return resolved[0], resolved[1]


def resolve_full(
    session_id: Optional[str],
) -> Optional[tuple[str, bytes, Optional[bytes], Optional[Path]]]:
    """Return `(username, key, file_key, db_path)` for a live session, or None.

    The gate uses this so a request can be bound to the operator's own encrypted
    database, not just to their field-decryption key.
    """
    if not session_id:
        return None
    with _LOCK:
        entry = _sessions.get(session_id)
        if entry is None:
            return None
        if time.monotonic() - entry.last_seen > IDLE_TIMEOUT_SECONDS:
            del _sessions[session_id]
            return None
        return entry.username, entry.key, entry.file_key, entry.db_path


def touch(session_id: str) -> None:
    """Reset the idle clock. Called on each authenticated request."""
    with _LOCK:
        entry = _sessions.get(session_id)
        if entry is not None:
            entry.last_seen = time.monotonic()


def clear(session_id: Optional[str]) -> None:
    """End one session (logout). The key is dropped with it."""
    if not session_id:
        return
    with _LOCK:
        _sessions.pop(session_id, None)


def clear_all() -> None:
    """Drop every session. Used by tests, and on shutdown."""
    with _LOCK:
        _sessions.clear()


def _evict_expired_locked() -> None:
    """Remove timed-out sessions. Caller must hold `_LOCK`."""
    now = time.monotonic()
    for sid in [
        sid for sid, s in _sessions.items()
        if now - s.last_seen > IDLE_TIMEOUT_SECONDS
    ]:
        del _sessions[sid]
