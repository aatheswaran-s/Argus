"""Argus crypto core — passphrase → key derivation, and field-level encryption.

S7 Phase 1.5. Two responsibilities, deliberately kept in one small module so the
security-critical surface is auditable in a single read:

1. **Key derivation** — a passphrase becomes a 256-bit key via Argon2id. The
   passphrase itself is never written to disk, and neither is the key.
2. **Field encryption** — AES-256-GCM over individual column values.

Field-level encryption and SQLCipher
------------------------------------
Field encryption came first (Phase 1.5), when SQLCipher had no Windows wheel.
`sqlcipher3` now ships prebuilt wheels, and whole-file encryption of each
operator's database lives in `backend.security.dbkey`. This module still
supplies the Argon2id key derivation that `dbkey` uses, and the field layer.

What this protects, stated honestly (honesty-first law)
-------------------------------------------------------
Encrypted: every value that carries recon meaning — scan targets, banners,
service strings, hostnames, MACs, vendors, operator findings.

**NOT** encrypted, and the UI must not imply otherwise: the schema itself.
Table names, column names, row counts and timestamps stay readable in the file.
An attacker with the `.db` learns *that* scans happened and roughly when and how
many — but not *who was scanned* or *what was found*. Integers used for
ordering, joining and counting (ids, ports, foreign keys) stay plaintext because
the database must still be able to join and sort on them.

This protects data **at rest** — stolen laptop, copied file, synced folder,
shared machine. It does nothing for a running, unlocked session: anyone at the
keyboard sees everything. That is the correct and normal scope of encryption at
rest.

Forgotten passphrase = unrecoverable. There is no backdoor and no reset. That is
what encryption *means*.
"""
from __future__ import annotations

import hmac
import os
import secrets
from typing import Final

# Imported lazily-but-eagerly: the names are bound at import if the wheels are
# present, and left as None if not. `db.py` imports this module unconditionally,
# so a hard ImportError here would stop Argus from starting for users who never
# enable encryption — an opt-in feature must not become a hard dependency of the
# whole app. `_require_backend()` raises a clear, actionable error at the moment
# crypto is actually used instead.
try:
    from argon2.low_level import Type, hash_secret_raw
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    CRYPTO_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised by test_missing_backend
    Type = hash_secret_raw = AESGCM = None  # type: ignore[assignment]

    class InvalidTag(Exception):  # type: ignore[no-redef]
        """Stand-in so `except InvalidTag` stays valid without `cryptography`."""

    CRYPTO_AVAILABLE = False


_MISSING_BACKEND_MSG = (
    "Encryption at rest needs two packages that are not installed:\n"
    "    pip install argus[crypto]\n"
    "or: pip install cryptography argon2-cffi"
)

__all__ = [
    "ARGON2_PARAMS",
    "CipherError",
    "InvalidPassphrase",
    "decrypt_field",
    "derive_key",
    "encrypt_field",
    "is_ciphertext",
    "new_data_key",
    "new_salt",
    "unwrap_key",
    "verifier_for",
    "verify_passphrase",
    "wrap_key",
]


# ---------------------------------------------------------------------------
# Parameters
# ---------------------------------------------------------------------------

# Argon2id. Memory cost is the parameter that actually buys GPU resistance, so
# it is spent there rather than on iterations.
#
# These sit deliberately ABOVE the OWASP floor (19 MiB / t=2). Measured on the
# development machine, that floor derives in ~0.019s — fast enough that an
# attacker holding the file can grind a weak passphrase cheaply. 128 MiB / t=3
# measures ~0.21s: imperceptible on a once-per-launch unlock, but roughly an
# order of magnitude more expensive per guess, and the memory cost is what
# makes parallel GPU cracking hurt.
#
# Recorded in the vault header alongside the salt, so raising them later does
# not lock out an existing vault — old vaults keep deriving with the parameters
# they were created under.
ARGON2_TIME_COST: Final[int] = 3
ARGON2_MEMORY_COST: Final[int] = 131072  # KiB == 128 MiB
ARGON2_PARALLELISM: Final[int] = 1
ARGON2_KEY_LEN: Final[int] = 32  # 256-bit, for AES-256-GCM
SALT_LEN: Final[int] = 16
NONCE_LEN: Final[int] = 12  # 96-bit, the GCM standard

ARGON2_PARAMS: Final[dict[str, int]] = {
    "time_cost": ARGON2_TIME_COST,
    "memory_cost": ARGON2_MEMORY_COST,
    "parallelism": ARGON2_PARALLELISM,
}

# Every ciphertext value carries this prefix. It makes encrypted values
# self-identifying, which is what lets a half-migrated table be read without a
# schema flag: a row written before encryption has no prefix and is returned
# as-is. The "v1" is a format version — a future change to the cipher or
# encoding gets a new prefix rather than silently misreading old rows.
CIPHER_PREFIX: Final[str] = "argus:v1:"


class CipherError(Exception):
    """Raised when a value cannot be decrypted (corrupt, truncated, or tampered)."""


class InvalidPassphrase(CipherError):
    """Raised when a passphrase does not match the vault it was tried against."""


def _require_backend() -> None:
    """Fail with install instructions if the crypto wheels are missing.

    Called at the entry points that genuinely need them (`derive_key`,
    `encrypt_field`), so an install without the optional packages runs normally
    until someone actually tries to turn encryption on.
    """
    if not CRYPTO_AVAILABLE:
        raise CipherError(_MISSING_BACKEND_MSG)


# ---------------------------------------------------------------------------
# Key derivation
# ---------------------------------------------------------------------------

def new_salt() -> bytes:
    """Return a fresh random salt for a new vault."""
    return secrets.token_bytes(SALT_LEN)


def derive_key(
    passphrase: str,
    salt: bytes,
    *,
    time_cost: int = ARGON2_TIME_COST,
    memory_cost: int = ARGON2_MEMORY_COST,
    parallelism: int = ARGON2_PARALLELISM,
) -> bytes:
    """Derive the 256-bit data key from *passphrase* and *salt* using Argon2id.

    Argon2**id** specifically: the hybrid mode is the one resistant to both
    side-channel and GPU-cracking attacks, and is the variant recommended for
    password hashing where the attacker may get the file.

    The parameters are arguments rather than constants so a vault created under
    older settings still derives correctly — the vault header records what it
    was made with.
    """
    _require_backend()
    if not passphrase:
        raise ValueError("passphrase must not be empty")
    return hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
        hash_len=ARGON2_KEY_LEN,
        type=Type.ID,
    )


# ---------------------------------------------------------------------------
# Passphrase verification
# ---------------------------------------------------------------------------

def verifier_for(key: bytes) -> str:
    """Return a token proving knowledge of *key*, safe to store in the clear.

    This is an encryption of a fixed marker under the data key. Checking it is
    how "wrong passphrase" is detected *before* any table is touched, rather
    than by watching every column fail to decrypt.

    Storing this does not weaken the key: recovering the key from the token
    means breaking AES-256-GCM, and the token is generated with a random nonce
    so it differs on every vault even for the same passphrase.
    """
    return encrypt_field("argus-vault-ok", key)


def verify_passphrase(verifier: str, key: bytes) -> bool:
    """Return True if *key* is the key that produced *verifier*.

    Compared with `hmac.compare_digest` rather than `==`. GCM authentication
    already makes a forged token fail, but a constant-time compare keeps the
    check itself from leaking anything through timing.
    """
    try:
        plaintext = decrypt_field(verifier, key)
    except CipherError:
        return False
    return hmac.compare_digest(plaintext, "argus-vault-ok")


# ---------------------------------------------------------------------------
# Field encryption
# ---------------------------------------------------------------------------

def new_data_key() -> bytes:
    """Generate a random 256-bit data key (a DEK).

    S7 Phase 1.75. A user's rows are encrypted under this key, which is itself
    stored **wrapped** by a key derived from their password. The indirection is
    what makes a password change cheap: rewrap this one small key and every row
    stays valid, instead of decrypting and re-encrypting the whole database.

    It also means the row key never depends on password strength — the password
    only has to protect the wrapper.
    """
    return secrets.token_bytes(ARGON2_KEY_LEN)


def wrap_key(data_key: bytes, wrapping_key: bytes) -> str:
    """Encrypt *data_key* under *wrapping_key* for storage (AES-256-GCM).

    Hex-encoded rather than raw bytes so it can live in a TEXT column beside
    everything else, and be compared/inspected without a BLOB round-trip.
    """
    _require_backend()
    nonce = os.urandom(NONCE_LEN)
    return (nonce + AESGCM(wrapping_key).encrypt(nonce, data_key, None)).hex()


def unwrap_key(wrapped: str, wrapping_key: bytes) -> bytes:
    """Recover a data key wrapped by `wrap_key`.

    Raises `InvalidPassphrase` when *wrapping_key* is wrong. GCM authenticates,
    so a wrong password fails here cleanly rather than yielding a plausible-
    looking key that would then decrypt every row to garbage.
    """
    _require_backend()
    try:
        raw = bytes.fromhex(wrapped)
    except ValueError as exc:
        raise CipherError("wrapped key is not valid hex") from exc
    if len(raw) <= NONCE_LEN:
        raise CipherError("wrapped key is too short")
    try:
        return AESGCM(wrapping_key).decrypt(raw[:NONCE_LEN], raw[NONCE_LEN:], None)
    except InvalidTag as exc:
        raise InvalidPassphrase("incorrect password") from exc


def is_ciphertext(value: object) -> bool:
    """True if *value* is an Argus ciphertext string.

    Used to keep migration and reads idempotent: encrypting an already-encrypted
    value would double-wrap it, and decrypting a plaintext row from a
    pre-encryption database must be a no-op rather than an error.
    """
    return isinstance(value, str) and value.startswith(CIPHER_PREFIX)


def encrypt_field(value: str | None, key: bytes) -> str | None:
    """Encrypt one column value with AES-256-GCM under *key*.

    `None` passes through unchanged: SQL NULL has to stay NULL or every
    `IS NULL` check and LEFT JOIN in the codebase changes meaning. The empty
    string is likewise preserved — encrypting it would turn a column the app
    treats as "absent" into a non-empty blob that reads as present.

    A fresh random 96-bit nonce is generated per call. Nonce reuse under a fixed
    key is the one catastrophic failure mode of GCM, so it is never derived from
    the value or a counter.
    """
    if value is None or value == "":
        return value
    if is_ciphertext(value):
        return value  # already encrypted — do not double-wrap
    _require_backend()
    nonce = os.urandom(NONCE_LEN)
    blob = AESGCM(key).encrypt(nonce, str(value).encode("utf-8"), None)
    return CIPHER_PREFIX + (nonce + blob).hex()


def decrypt_field(value: str | None, key: bytes) -> str | None:
    """Reverse `encrypt_field`.

    A value without the Argus prefix is returned untouched — that is a row
    written before encryption was enabled, and the mixed state is legitimate
    during migration.

    A value that *is* prefixed but fails to decrypt raises `CipherError`: it
    means the wrong key, or a modified file. GCM authenticates the ciphertext,
    so tampering is detected here rather than surfacing as corrupt output.
    """
    if value is None or value == "":
        return value
    if not is_ciphertext(value):
        return value  # pre-encryption plaintext row
    # Only past this point are the wheels actually needed: plaintext rows read
    # fine without them, an encrypted one cannot.
    _require_backend()
    try:
        raw = bytes.fromhex(value[len(CIPHER_PREFIX):])
    except ValueError as exc:
        raise CipherError("ciphertext is not valid hex") from exc
    if len(raw) <= NONCE_LEN:
        raise CipherError("ciphertext too short to contain a nonce")
    nonce, blob = raw[:NONCE_LEN], raw[NONCE_LEN:]
    try:
        return AESGCM(key).decrypt(nonce, blob, None).decode("utf-8")
    except InvalidTag as exc:
        raise CipherError("wrong key, or the data has been modified") from exc
