"""Which columns are encrypted, and the row codec that applies it.

S7 Phase 1.5. This module is the single declaration of what encryption at rest
covers. It is intentionally a data table plus two small functions, so the answer
to "is my scan target encrypted?" is one file away and not scattered across
`db.py`.

Choosing the columns
--------------------
A column is encrypted when its VALUE carries recon meaning — something that
identifies a target or reveals what was found on it.

A column is left plaintext when the database itself needs to operate on it:
primary keys, foreign keys, and anything sorted or counted in SQL. Encrypting
those would break joins and ordering, and they leak nothing about *who* was
scanned. Timestamps stay plaintext for the same reason (history sorts on them,
and Phase 2 #5 is about making that sort correct) — they reveal that a scan
happened and when, which is the documented, accepted limit of this design.

`identity_key` is the interesting case and is deliberately **plaintext**: it is
the join key between `devices` and `findings`, used in `WHERE identity_key = ?`
lookups and an `ON DELETE CASCADE` foreign key. Encrypting it would break both,
since a fresh nonce per write means the same device would never match itself.
Its components (`mac`, `ip`) *are* encrypted, so the recon value is protected;
what remains is an opaque correlator.
"""
from __future__ import annotations

from typing import Any, Final, Mapping

from backend.security.crypto import decrypt_field, encrypt_field

__all__ = ["ENCRYPTED_COLUMNS", "decrypt_row", "encrypt_value", "encrypted_columns_for"]


# table -> the columns whose values are encrypted at rest.
ENCRYPTED_COLUMNS: Final[dict[str, frozenset[str]]] = {
    # The scan target is the single most sensitive value Argus stores: it is
    # the address of somebody's network.
    "scans": frozenset({"target"}),
    # Banners are verbatim service output — versions, hostnames, sometimes
    # credentials-adjacent detail. `service` names what is exposed.
    "ports": frozenset({"service", "banner"}),
    # What was found to be wrong, and where. `severity`/`cvss`/`kev` stay
    # plaintext: they are a rating, not an identifier, and keeping them
    # queryable lets severity filtering stay in SQL.
    "vulnerabilities": frozenset({"name", "cve", "description"}),
    # Device memory. `identity_key` is excluded on purpose — see module docstring.
    "devices": frozenset(
        {"mac", "ip", "device_type", "vendor", "names", "services", "tags"}
    ),
    # Operator conclusions — free text, often the most sensitive thing in the
    # file. `severity` stays plaintext so findings can be filtered/sorted in SQL.
    "findings": frozenset({"title", "body"}),
    # S8 P1: engagements. The client's name is the recon-sensitive part — "who
    # is this operator working for" is exactly the question a stolen file should
    # not answer — and the project name usually carries it too. `status` and
    # `colour` stay plaintext so the projects page can filter and sort in SQL,
    # the same trade `findings.severity` makes; neither identifies anybody.
    "projects": frozenset({"name", "client", "notes"}),
    # S8 P5: resolve state per finding identity. `host` and `name` are copies of
    # already-encrypted values (scans.target, vulnerabilities.name) kept for
    # display, so they are protected here too — storing them in the clear would
    # undo the protection those columns already have. `identity_key` is excluded
    # for the same reason `devices.identity_key` is: it is the lookup key, and a
    # fresh nonce per write means an encrypted key could never match itself.
    # `state`/`resolved_at` stay plaintext so the findings page can filter in
    # SQL, the same trade `findings.severity` makes.
    "finding_state": frozenset({"host", "name", "note"}),
}


def encrypted_columns_for(table: str) -> frozenset[str]:
    """Columns encrypted in *table*; empty for tables with nothing sensitive."""
    return ENCRYPTED_COLUMNS.get(table, frozenset())


def encrypt_value(table: str, column: str, value: Any, key: bytes) -> Any:
    """Encrypt *value* if `table.column` is a protected column, else pass through.

    Non-string values are returned untouched. The protected columns are all TEXT,
    so a non-str here means a caller passed an int/float/None — encrypting it
    would change the column's type on the way back out.
    """
    if column not in encrypted_columns_for(table):
        return value
    if value is not None and not isinstance(value, str):
        return value
    return encrypt_field(value, key)


def decrypt_row(table: str, row: Mapping[str, Any] | None, key: bytes) -> dict | None:
    """Return *row* as a plain dict with its protected columns decrypted.

    `None` in, `None` out, so this can wrap a `fetchone()` directly.

    Only columns actually present are touched, which matters because several
    queries select a subset (`SELECT names, services, ...`) or add computed
    columns (`vuln_count`). Values written before encryption was enabled are
    returned as-is — `decrypt_field` detects the missing prefix — so a
    partially-migrated table reads correctly.
    """
    if row is None:
        return None
    protected = encrypted_columns_for(table)
    out = dict(row)
    for column in protected & out.keys():
        value = out[column]
        if value is None or isinstance(value, str):
            out[column] = decrypt_field(value, key)
    return out
