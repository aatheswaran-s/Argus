"""Terminal passphrase prompts — the CLI half of the Phase 1.5 gate.

Kept apart from `vault.py` so the vault stays pure key handling with no I/O:
the web unlock screen and the CLI share `vault`, and only this module knows
about terminals.

Resolution order, highest first:

1. ``ARGUS_PASSPHRASE`` — the headless path. CI, scripts, and the `audit_*`
   subprocesses cannot answer a prompt.
2. An interactive prompt via `getpass` (never echoes).
3. Neither available → refuse, and say which of the two to use.

Rule 3 is why this module exists. Without it, a piped or service-run Argus
would block forever on a prompt nobody can see.
"""
from __future__ import annotations

import getpass
import sys
import threading
from typing import Final

from backend.security import vault
from backend.security.crypto import InvalidPassphrase

__all__ = ["MIN_PASSPHRASE_LEN", "PassphraseUnavailable", "ensure_unlocked"]

# Short enough not to nag, long enough that Argon2's cost actually matters —
# a 4-character passphrase falls to brute force regardless of KDF parameters.
MIN_PASSPHRASE_LEN: Final[int] = 8

_MAX_ATTEMPTS: Final[int] = 3

# How long to wait at a passphrase prompt before concluding nobody is there.
# Generous on purpose: this is a backstop against an unattended process hanging
# forever, not a UX timer, and it must never cut off someone reading the
# no-recovery notice or typing carefully. Two minutes is far longer than a real
# person needs and far shorter than "never".
_PROMPT_TIMEOUT_SECONDS: Final[float] = 120.0

_NO_RECOVERY_NOTICE = """
  Argus encrypts your scan data with this passphrase.

  There is NO recovery. No reset, no backdoor, no support route.
  If you forget it, the data is gone — that is what encryption means.

  It protects data AT REST: a stolen laptop, a copied database file, a
  synced folder, a shared machine. It does NOT protect a session that is
  already unlocked — anyone at this keyboard can read everything.
"""


class PassphraseUnavailable(RuntimeError):
    """No passphrase could be obtained (not in the env, and no terminal to ask)."""


def _can_prompt() -> bool:
    """True if there *might* be a terminal to read a passphrase from.

    Deliberately a cheap best-effort check, not a guarantee — on Windows there
    is no reliable way to answer this, and pretending otherwise is what causes
    hangs. Two things were measured on this platform while building the phase:

    * `sys.stdin.isatty()` returns **True even for `< /dev/null`** under Git
      Bash, so a tty check alone decides to prompt when nobody is there.
    * Git Bash's `/dev/null` is itself a **character device**, so
      `stat.S_ISCHR` cannot tell it apart from a real console either.

    And the prompt it guards cannot self-rescue: `getpass.getpass` on Windows is
    `getpass.win_getpass`, which reads the console device directly via msvcrt,
    ignores redirected stdin, and therefore never raises `EOFError` — it just
    blocks forever.

    So detection is unreliable by nature, and the actual protection against
    hanging is the timeout in `_read_passphrase`. This check only skips a prompt
    in the clear-cut cases (a pipe, a closed stdin) where it is obviously
    pointless.
    """
    try:
        return sys.stdin is not None and sys.stdin.isatty()
    except (AttributeError, ValueError):
        return False


def _read_passphrase(prompt_text: str) -> str:
    """Read one passphrase without echoing; give up rather than block forever.

    The read runs on a daemon thread with a bounded wait. This is what actually
    keeps a non-interactive run from hanging: `_can_prompt` cannot reliably
    detect a missing terminal on Windows (see its docstring), and `win_getpass`
    reads the console directly, so it will never see EOF and never return on a
    redirected stdin.

    A daemon thread is used deliberately. A blocked `win_getpass` cannot be
    cancelled from outside, so the thread may still be sitting on the console
    read when the timeout fires; marking it daemon lets the process exit anyway
    instead of being held open by an unkillable reader.

    `ARGUS_PASSPHRASE` remains the supported way to run headless, and the error
    raised on timeout says so.
    """
    result: list[str] = []
    error: list[BaseException] = []

    def _read() -> None:
        try:
            result.append(getpass.getpass(prompt_text))
        except BaseException as exc:  # EOFError on POSIX, KeyboardInterrupt, etc.
            error.append(exc)

    thread = threading.Thread(target=_read, daemon=True)
    thread.start()
    thread.join(_PROMPT_TIMEOUT_SECONDS)

    if thread.is_alive():
        # Still waiting on input that is never going to arrive.
        raise _unavailable()
    if error:
        raise _unavailable() from None
    return result[0] if result else ""


def _unavailable() -> PassphraseUnavailable:
    return PassphraseUnavailable(
        f"Argus data is encrypted and no passphrase was supplied.\n"
        f"Set {vault.PASSPHRASE_ENV} in the environment, or run from a terminal "
        f"where you can be prompted."
    )


def ensure_unlocked(*, quiet: bool = False) -> bool:
    """Make sure the vault is open before any encrypted data is touched.

    Returns True when the data is available and False when encryption is simply
    not in use on this install (no vault has ever been set up) — in that case
    Argus behaves exactly as it did before Phase 1.5, which is what keeps the
    feature opt-in rather than a forced migration on first upgrade.

    *quiet* suppresses the informational lines for ``--json``, whose contract is
    that stdout carries the JSON document and nothing else. The interactive
    prompt itself is unaffected: `getpass` writes to stderr, not stdout.
    """
    if vault.is_unlocked():
        return True
    if not vault.is_initialized():
        return False  # no passphrase set — plaintext mode, unchanged behaviour

    # 1. Environment (headless).
    try:
        if vault.unlock_from_env() is not None:
            return True
    except InvalidPassphrase:
        # An explicitly-set, wrong value is an error worth failing on rather
        # than falling through to a prompt that would mask the bad config.
        raise InvalidPassphrase(
            f"{vault.PASSPHRASE_ENV} is set but incorrect."
        ) from None

    # 2. Interactive.
    if not _can_prompt():
        raise _unavailable()

    for remaining in range(_MAX_ATTEMPTS - 1, -1, -1):
        passphrase = _read_passphrase("Argus passphrase: ")
        try:
            vault.unlock(passphrase)
            return True
        except InvalidPassphrase:
            if remaining:
                print(f"Incorrect passphrase — {remaining} attempt(s) left.",
                      file=sys.stderr)

    raise InvalidPassphrase("Incorrect passphrase.")


USER_ENV: Final[str] = "ARGUS_USER"


def ensure_logged_in(*, quiet: bool = False) -> bool:
    """Log the operator in before any user-owned data is touched (S7 1.75).

    Returns True when a session is open, and False when accounts are simply not
    in use on this install — no `users` table rows means pre-1.75 behaviour,
    which keeps the feature opt-in rather than a forced migration on upgrade.

    Resolution mirrors `ensure_unlocked`: `ARGUS_USER` + `ARGUS_PASSPHRASE` for
    headless runs, an interactive prompt otherwise. A wrong password raises
    rather than falling through, so a bad credential in the environment is
    reported instead of silently leaving the session empty.
    """
    import os

    from backend.security import accounts, dbkey, session

    if session.is_logged_in():
        return True

    from backend.database.db import _conn, init_db

    init_db()
    with _conn() as con:
        if accounts.count_users(con) == 0:
            return False  # no accounts — plaintext/shared mode, unchanged

        username = os.environ.get(USER_ENV, "").strip()
        password = os.environ.get(vault.PASSPHRASE_ENV, "")
        if username and password:
            key = accounts.authenticate(con, username, password)
            file_key, db_path = dbkey.ensure_user_database(username, password)
            session.log_in(username.lower(), key, file_key=file_key, db_path=db_path)
            return True
        if username and not password:
            raise PassphraseUnavailable(
                f"{USER_ENV} is set but {vault.PASSPHRASE_ENV} is not — "
                f"both are needed for a headless login."
            )

        if not _can_prompt():
            raise PassphraseUnavailable(
                f"Argus data is per-user and no credentials were supplied.\n"
                f"Set {USER_ENV} and {vault.PASSPHRASE_ENV} in the environment, "
                f"or run from a terminal where you can be prompted."
            )

        for remaining in range(_MAX_ATTEMPTS - 1, -1, -1):
            # `_read_line`/`_read_passphrase` raise the generic
            # "no passphrase supplied" error on a dead stdin, which names only
            # ARGUS_PASSPHRASE. A per-user login needs ARGUS_USER as well, so
            # the accounts-specific message is restored here rather than
            # letting the caller act on half the instructions.
            try:
                name = _read_line("Argus username: ")
                pw = _read_passphrase("Password: ")
            except PassphraseUnavailable:
                raise PassphraseUnavailable(
                    f"Argus data is per-user and no credentials were supplied.\n"
                    f"Set {USER_ENV} and {vault.PASSPHRASE_ENV} in the "
                    f"environment, or run from a terminal where you can be "
                    f"prompted."
                ) from None
            try:
                key = accounts.authenticate(con, name, pw)
                file_key, db_path = dbkey.ensure_user_database(name, pw)
                session.log_in(name.lower(), key, file_key=file_key, db_path=db_path)
                return True
            except InvalidPassphrase:
                if remaining:
                    print(f"Incorrect — {remaining} attempt(s) left.", file=sys.stderr)
        raise InvalidPassphrase("incorrect username or password")


def _read_line(prompt_text: str) -> str:
    """Read one echoed line, bounded by the same timeout as the password read.

    Usernames are not secret, so `input` is fine — but it blocks just as
    permanently as `getpass` on a stdin nobody is attached to, so it gets the
    same daemon-thread treatment.
    """
    result: list[str] = []
    error: list[BaseException] = []

    def _read() -> None:
        try:
            result.append(input(prompt_text))
        except BaseException as exc:
            error.append(exc)

    thread = threading.Thread(target=_read, daemon=True)
    thread.start()
    thread.join(_PROMPT_TIMEOUT_SECONDS)
    if thread.is_alive() or error:
        raise _unavailable()
    return result[0] if result else ""


def setup_first_account_interactive() -> tuple[str, bytes]:
    """First-launch account creation on the CLI. Returns `(username, data key)`.

    The same no-recovery notice as the 1.5 passphrase flow, because the stakes
    are identical: this password is the only thing that can decrypt this
    operator's data.
    """
    from backend.security import accounts
    from backend.database.db import _conn, init_db

    if not _can_prompt():
        raise _unavailable()

    print(_NO_RECOVERY_NOTICE)
    init_db()
    while True:
        username = _read_line("Choose a username: ").strip().lower()
        first = _read_passphrase("Set a password: ")
        if len(first) < MIN_PASSPHRASE_LEN:
            print(f"Too short — use at least {MIN_PASSPHRASE_LEN} characters.\n",
                  file=sys.stderr)
            continue
        if first != _read_passphrase("Confirm password: "):
            print("Those do not match. Try again.\n", file=sys.stderr)
            continue
        try:
            with _conn() as con:
                accounts.create_user(con, username, first)
                return username, accounts.authenticate(con, username, first)
        except accounts.AccountError as exc:
            print(f"{exc}\n", file=sys.stderr)


def setup_passphrase_interactive() -> bytes:
    """First-launch setup on the CLI: explain the stakes, then take a passphrase twice.

    Confirmation is required because a mistyped passphrase on a *new* vault is
    unrecoverable in the worst way — it would encrypt the data under something
    the operator does not know they typed.
    """
    if not _can_prompt():
        raise _unavailable()

    print(_NO_RECOVERY_NOTICE)
    while True:
        first = _read_passphrase("Set a passphrase: ")
        if len(first) < MIN_PASSPHRASE_LEN:
            print(f"Too short — use at least {MIN_PASSPHRASE_LEN} characters.\n",
                  file=sys.stderr)
            continue
        second = _read_passphrase("Confirm passphrase: ")
        if first != second:
            print("Those do not match. Try again.\n", file=sys.stderr)
            continue
        return vault.initialize(first)
