"""Argus vault — the passphrase gate and the process-lifetime data key.

S7 Phase 1.5. The vault owns three things:

* **`vault.json`** — a small header file holding the salt, the Argon2 parameters
  the vault was created with, and a verifier token. It holds **no** passphrase
  and **no** key; everything in it is safe to read.
* **Unlock** — turning a passphrase into the in-memory data key, once per
  process, after checking it against the verifier.
* **The unlocked key** — held in module state for the life of the process and
  never written anywhere.

Design (Option A, single-operator, chosen with the user)
--------------------------------------------------------
ONE passphrase does double duty: it unlocks the dashboard AND derives the key
that decrypts the data. There is no users table, no roles, no registration and
no reset — deliberately not multi-user accounts. If multi-user is ever wanted,
the passphrase→key step becomes per-user and the rest of this module is
unchanged; A is a stepping stone, not a dead end.

There is no recovery path. A forgotten passphrase means the data is gone, and
the UI says so loudly at setup time. Any "reset" that preserved the data would
be a backdoor, which would defeat the whole phase.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Final

from backend.config.settings import Settings
from backend.security.crypto import (
    ARGON2_PARALLELISM,
    ARGON2_TIME_COST,
    ARGON2_MEMORY_COST,
    InvalidPassphrase,
    derive_key,
    new_salt,
    verifier_for,
    verify_passphrase,
)

__all__ = [
    "PASSPHRASE_ENV",
    "VaultLocked",
    "change_passphrase",
    "current_key",
    "is_initialized",
    "is_unlocked",
    "initialize",
    "lock",
    "require_key",
    "unlock",
    "vault_path",
]

VAULT_VERSION: Final[int] = 1
PASSPHRASE_ENV: Final[str] = "ARGUS_PASSPHRASE"

# The unlocked data key, for this process only. Never persisted, never logged,
# never sent to a template or an API response.
_key: bytes | None = None


class VaultLocked(RuntimeError):
    """Raised when encrypted data is touched before the vault is unlocked.

    This is a programming-order error, not a user error: it means a code path
    reached storage without going through the unlock gate.
    """


# ---------------------------------------------------------------------------
# Vault file
# ---------------------------------------------------------------------------

def vault_path() -> Path:
    """Location of the vault header.

    Resolved on each call rather than captured at import: the tests and the
    `audit_*` subprocesses point `ARGUS_DATA_DIR` at a scratch directory, and a
    module-level constant would freeze the real user path before they can.
    """
    return Settings.DB_DIR / "vault.json"


def is_initialized() -> bool:
    """True if a passphrase has been set up on this machine."""
    return vault_path().exists()


def _read_header() -> dict[str, Any]:
    try:
        return json.loads(vault_path().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise VaultLocked(f"vault header is unreadable: {exc}") from exc


def _write_header(header: dict[str, Any]) -> None:
    """Write the header atomically.

    Via a temp file + `os.replace` because a half-written vault header is
    unrecoverable data loss: the salt would be lost and every encrypted row
    would become undecryptable. `os.replace` is atomic on both POSIX and
    Windows, so the destination is either the old header or the complete new
    one, never a truncated mix.
    """
    Settings.ensure_dirs()
    path = vault_path()
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(header, indent=2), encoding="utf-8")
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# Setup / unlock
# ---------------------------------------------------------------------------

def initialize(passphrase: str) -> bytes:
    """Create the vault for a first launch and return the derived key.

    Refuses to overwrite an existing vault. Replacing the header would discard
    the salt and orphan every encrypted row already on disk — the data would
    still be there and would never be readable again. Re-keying is
    `change_passphrase`, which re-encrypts instead of discarding.
    """
    if is_initialized():
        raise FileExistsError(
            f"a vault already exists at {vault_path()}; "
            "use change_passphrase() to re-key it"
        )
    if not passphrase:
        raise ValueError("passphrase must not be empty")

    salt = new_salt()
    key = derive_key(passphrase, salt)
    _write_header(
        {
            "version": VAULT_VERSION,
            "kdf": "argon2id",
            "salt": salt.hex(),
            "time_cost": ARGON2_TIME_COST,
            "memory_cost": ARGON2_MEMORY_COST,
            "parallelism": ARGON2_PARALLELISM,
            "verifier": verifier_for(key),
        }
    )
    global _key
    _key = key
    return key


def unlock(passphrase: str) -> bytes:
    """Verify *passphrase* against the vault and hold the key for this process.

    The KDF parameters come from the header, not from the current constants, so
    a vault created under older settings still opens after the defaults are
    raised.
    """
    header = _read_header()
    if header.get("version", 1) > VAULT_VERSION:
        # Refuse rather than guess. A newer Argus may have changed the KDF or
        # the record layout; deriving with today's rules could "succeed" against
        # a file we would then misread.
        raise VaultLocked(
            f"vault format v{header['version']} is newer than this Argus "
            f"(v{VAULT_VERSION}) — upgrade Argus to open it"
        )

    key = derive_key(
        passphrase,
        bytes.fromhex(header["salt"]),
        time_cost=header.get("time_cost", ARGON2_TIME_COST),
        memory_cost=header.get("memory_cost", ARGON2_MEMORY_COST),
        parallelism=header.get("parallelism", ARGON2_PARALLELISM),
    )
    if not verify_passphrase(header["verifier"], key):
        raise InvalidPassphrase("incorrect passphrase")

    global _key
    _key = key
    return key


def lock() -> None:
    """Drop the in-memory key. The next storage access raises `VaultLocked`."""
    global _key
    _key = None


def is_unlocked() -> bool:
    return _key is not None


def current_key() -> bytes | None:
    """The unlocked key, or None. Prefer `require_key` on storage paths."""
    return _key


def require_key() -> bytes:
    """Return the unlocked key or raise. The guard used by the storage layer."""
    if _key is None:
        raise VaultLocked("vault is locked — unlock with the passphrase first")
    return _key


def unlock_from_env() -> bytes | None:
    """Unlock using `ARGUS_PASSPHRASE` if it is set, else return None.

    The headless path: CI, scripts, and the `audit_*` subprocesses that cannot
    answer an interactive prompt. Returns None (rather than raising) when the
    variable is absent so callers can fall back to prompting; a *wrong* value
    still raises, because silently continuing locked would be confusing.
    """
    passphrase = os.environ.get(PASSPHRASE_ENV)
    if not passphrase:
        return None
    return unlock(passphrase)


def change_passphrase(old: str, new: str) -> tuple[bytes, bytes]:
    """Re-key the vault. Returns `(new_key, old_key)`.

    The old key comes back because the caller needs it: rows on disk are still
    encrypted under it and must be re-encrypted before it is discarded.

    This rewrites the *header* only. Re-encrypting stored rows is
    `backend.security.migrate.rekey_database`, which drives both steps together
    so the header and the data can never drift apart.
    """
    if not new:
        raise ValueError("passphrase must not be empty")
    old_key = unlock(old)  # raises InvalidPassphrase if `old` is wrong

    salt = new_salt()
    new_key = derive_key(new, salt)
    header = _read_header()
    header.update(
        {
            "version": VAULT_VERSION,
            "kdf": "argon2id",
            "salt": salt.hex(),
            "time_cost": ARGON2_TIME_COST,
            "memory_cost": ARGON2_MEMORY_COST,
            "parallelism": ARGON2_PARALLELISM,
            "verifier": verifier_for(new_key),
        }
    )
    _write_header(header)
    global _key
    _key = new_key
    return new_key, old_key
