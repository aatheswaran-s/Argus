"""SQLite persistence layer for backend.

Public API
----------
save_scan(result, project_id=None) -> int   persist a ScanResult; return row id
get_scan(scan_id)     -> dict | None  full scan data with ports + vulns
delete_scan(scan_id)  -> bool         delete a scan and its children
get_device_tags(key)  -> list[str]    user-assigned tags for one device (S2 F)
set_device_tags(key, tags) -> bool    replace a device's tag set (S2 F)
get_findings(key)     -> list[dict]   operator findings for one device (S6 6.1)
count_findings(key)   -> int          how many findings a device carries (S6 6.1)
add_finding(key, ...) -> dict | None  attach a finding to a known device (S6 6.1)
update_finding(id, ...) -> dict|None  edit one finding in place (S6 6.1)
delete_finding(id)    -> bool         remove one finding (S6 6.1)
create_project(name, ...) -> dict|None   start an engagement (S8 P1)
get_project(id)       -> dict | None  one project, owner-scoped (S8 P1)
get_projects()        -> list[dict]   every project, newest first (S8 P1)
get_projects_with_counts() -> list[dict]  projects + scan/finding/host counts
get_unassigned_summary() -> dict      the same counts for project-less scans (S8 P2)
update_project(id, ...) -> dict|None  edit one project in place (S8 P1)
delete_project(id)    -> bool         delete a project, keeping its scans
get_hosts(project=None)      -> list[dict]  one row per host, across scans (S8 P4)
get_host_detail(host, ...)   -> dict|None   one host's ports/findings/history
get_all_findings(project=None) -> list[dict]  findings by identity, worst first (S8 P5)
set_finding_state(key, ...)  -> dict | None  resolve/reopen one finding (S8 P5)

Encryption at rest (S7 Phase 1.5)
---------------------------------
Sensitive column values are encrypted with AES-256-GCM under a key derived from
the operator's passphrase. Which columns, and why those, is declared in
`backend.security.fields`; the crypto itself is in `backend.security.crypto`.

Two rules keep this layer honest:

* **Writes** go through `_enc()`, **reads** through `_dec_row()`. A new query
  that touches a protected column and skips them will return ciphertext to the
  caller, which is loud and obvious rather than silently insecure.
* When the vault is **locked or absent**, both helpers become pass-throughs and
  the database behaves exactly as it did before this phase. That keeps the
  pre-passphrase state, the test suite, and any not-yet-migrated install
  working, rather than making an un-set-up Argus fail to start.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Generator, List, Optional, Mapping

from backend.config.settings import Settings
from backend.core.models import ScanResult
from backend.security import dbkey as _dbkey
from backend.security import fields as _fields
from backend.security import session as _session
from backend.security import vault as _vault


# ---------------------------------------------------------------------------
# Encryption helpers (S7 Phase 1.5)
# ---------------------------------------------------------------------------

def _active_key() -> Optional[bytes]:
    """The key that encrypts the current actor's data, or None for plaintext.

    Resolution order, and the order matters:

    1. **A logged-in user's key** (S7 1.75). Per-user, so one operator's rows are
       encrypted under a key another operator's login cannot produce.
    2. **The shared vault key** (S7 1.5). The single-passphrase mode, still
       supported for installs that set one up before accounts existed.
    3. **None** — no accounts and no passphrase: plaintext, exactly as Argus
       behaved before either phase.
    """
    return _session.current_key() or _vault.current_key()


def current_owner() -> str:
    """Which operator's rows the current call may see.

    `LEGACY_OWNER` (empty) when nobody is logged in, which is both the
    pre-accounts state and the value carried by pre-accounts rows — so a
    single-operator install keeps seeing its own history unchanged.
    """
    return _session.current_user() or LEGACY_OWNER


def _enc(table: str, column: str, value: Any) -> Any:
    """Encrypt one value on its way into *table*, if that column is protected.

    No key means encryption is not in use and the value is stored as-is, which
    is what keeps an install that never opted in working unchanged.
    """
    key = _active_key()
    if key is None:
        return value
    return _fields.encrypt_value(table, column, value, key)


def _dec_row(table: str, row: Mapping[str, Any] | None) -> Optional[dict]:
    """Decrypt a fetched row into a plain dict (None-safe).

    Rows written before encryption carry no ciphertext marker and pass through
    untouched, so a partially-migrated table reads correctly.
    """
    if row is None:
        return None
    key = _active_key()
    if key is None:
        return dict(row)
    return _fields.decrypt_row(table, row, key)


# ---------------------------------------------------------------------------
# Connection helper
# ---------------------------------------------------------------------------

@contextmanager
def _conn() -> Generator[sqlite3.Connection, None, None]:
    """Yield a connection to the *current operator's* database.

    Two shapes, chosen by whether anyone is logged in:

    * **Logged in** — the per-user encrypted file (S7 1.75 SQLCipher), opened
      with the key derived at login. One operator's file cannot be opened with
      another's key, so isolation here is cryptographic rather than a `WHERE`
      clause.
    * **Nobody logged in** — the shared plaintext `backend.db`, exactly as
      before accounts existed. That keeps a fresh install, the test suite and
      the `audit_*` subprocesses working without a password, and it is the file
      the split migration reads from.

    This is the only place in the project that opens a database, which is what
    made the encrypted-file swap a change to one function rather than to every
    query.
    """
    Settings.ensure_dirs()
    session_key = _session.current_file_key()
    if session_key is not None:
        con = _dbkey.connect_encrypted(_session.current_db_path(), session_key)
    else:
        con = sqlite3.connect(str(Settings.DB_PATH))
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys = ON")
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


# ---------------------------------------------------------------------------
# Schema initialisation
# ---------------------------------------------------------------------------

def init_db() -> None:
    """Create tables if they do not exist (idempotent)."""
    # S7 #4: runtime data now lives in the OS user-data dir. Move any pre-S7
    # data across *before* the first connection opens, otherwise sqlite creates
    # an empty backend.db at the new location and the migration then declines
    # to overwrite it — the user's scan history would still be on disk, but the
    # app would show none of it. Runs at most once; never raises.
    Settings.migrate_legacy_data()
    schema_path: Path = Path(__file__).parent / "schema.sql"
    with _conn() as con:
        con.executescript(schema_path.read_text(encoding="utf-8"))
        _migrate_vuln_columns(con)
        _migrate_device_columns(con)
        _migrate_owner_columns(con)
        _migrate_project_columns(con)
        _migrate_finding_state(con)


# Tables whose rows belong to one operator (S7 Phase 1.75). `ports` and
# `vulnerabilities` are absent on purpose: they hang off `scans` by foreign key
# and inherit its owner, so duplicating the column there would create a second
# copy of the truth that could disagree with the first.
_OWNED_TABLES: tuple[str, ...] = ("scans", "devices", "findings")

# Rows written before accounts existed. The first account created claims them
# (see `security.migrate.claim_existing_data_for_first_user`); until then they
# are visible to a no-account install, which is exactly the pre-1.75 behaviour.
LEGACY_OWNER: str = ""


def _migrate_owner_columns(con: sqlite3.Connection) -> None:
    """Add per-user ownership to the user-scoped tables (S7 Phase 1.75).

    Existing rows get `LEGACY_OWNER` (empty string), not a guessed username:
    inventing an owner for data that predates accounts would be a lie about
    provenance, and the empty value is what
    `claim_existing_data_for_first_user` looks for.

    `devices.identity_key` also loses its global UNIQUE constraint here. It was
    correct for one operator and wrong for several: two users who scan the same
    router legitimately each need their own device row, and a global UNIQUE
    would make the second one collide with the first — leaking the existence of
    another user's device, and letting one user's sighting overwrite another's.
    Uniqueness becomes (owner, identity_key), enforced by the index below.
    """
    for table in _OWNED_TABLES:
        existing = {r["name"] for r in con.execute(f"PRAGMA table_info({table})")}
        if "owner" not in existing:
            con.execute(
                f"ALTER TABLE {table} ADD COLUMN owner TEXT NOT NULL DEFAULT ''"
            )
        con.execute(
            f"CREATE INDEX IF NOT EXISTS idx_{table}_owner ON {table}(owner)"
        )

    _migrate_device_identity_uniqueness(con)
    _migrate_findings_drop_device_fk(con)

    # Created here rather than in schema.sql because it indexes `owner`, which
    # the loop above may have only just added: schema.sql also runs against
    # pre-1.75 databases, where indexing that column first fails outright.
    con.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_devices_owner_identity "
        "ON devices(owner, identity_key)"
    )


def _migrate_device_identity_uniqueness(con: sqlite3.Connection) -> None:
    """Move `devices` from UNIQUE(identity_key) to UNIQUE(owner, identity_key).

    SQLite cannot drop a column constraint in place, so the table is rebuilt.
    Done only when the old constraint is actually present, which keeps this a
    no-op on every run after the first.

    The findings foreign key referenced `devices(identity_key)` — a reference
    that can no longer be unique per-device once two users may each have a row
    for the same host. Findings are therefore scoped by (owner, identity_key)
    in the queries instead, and the rebuilt table drops the FK. Cascade delete
    is replaced by an explicit delete in `delete_device`, so the behaviour is
    preserved rather than silently lost.
    """
    ddl_row = con.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='devices'"
    ).fetchone()
    if ddl_row is None:
        return
    ddl = ddl_row["sql"] or ""
    # Match the *inline column constraint* specifically — a pre-1.75 table
    # declared `identity_key TEXT NOT NULL UNIQUE`. Testing for the bare word
    # "UNIQUE" would also match the new `idx_devices_owner_identity` index on a
    # freshly-created database and rebuild a table that is already correct.
    if not re.search(r"identity_key\s+TEXT[^,]*\bUNIQUE\b", ddl, re.IGNORECASE):
        return  # already rebuilt, or created fresh under the 1.75 schema

    device_cols = ", ".join(r["name"] for r in con.execute("PRAGMA table_info(devices)"))
    finding_cols = ", ".join(r["name"] for r in con.execute("PRAGMA table_info(findings)"))

    # `findings` is rebuilt in the same step, and it has to be: its FK points at
    # `devices(identity_key)`, and SQLite requires an FK's target to be unique.
    # Leaving the old FK in place once that constraint is gone makes every
    # findings write fail with "foreign key mismatch" — which is exactly what
    # happened when this migration first landed without the findings half.
    #
    # The FK bought two behaviours, and both are preserved explicitly rather
    # than dropped: `add_finding` already refuses a finding whose device is not
    # visible (the orphan check), and `delete_device` below does the cascade.
    con.executescript(
        f"""
        PRAGMA foreign_keys = OFF;

        CREATE TABLE devices_new (
            id             INTEGER PRIMARY KEY AUTOINCREMENT,
            identity_key   TEXT    NOT NULL,
            mac            TEXT    DEFAULT '',
            ip             TEXT    NOT NULL,
            device_type    TEXT    DEFAULT '',
            vendor         TEXT    DEFAULT '',
            names          TEXT    DEFAULT '[]',
            services       TEXT    DEFAULT '[]',
            first_seen     TEXT    NOT NULL,
            last_seen      TEXT    NOT NULL,
            sighting_count INTEGER DEFAULT 0,
            tags           TEXT    DEFAULT '[]',
            owner          TEXT    NOT NULL DEFAULT ''
        );
        INSERT INTO devices_new ({device_cols}) SELECT {device_cols} FROM devices;
        DROP TABLE devices;
        ALTER TABLE devices_new RENAME TO devices;

        CREATE TABLE findings_new (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            identity_key TEXT    NOT NULL,
            title        TEXT    NOT NULL,
            severity     TEXT    NOT NULL DEFAULT 'info',
            body         TEXT    DEFAULT '',
            created_at   TEXT    NOT NULL,
            updated_at   TEXT    NOT NULL,
            owner        TEXT    NOT NULL DEFAULT ''
        );
        INSERT INTO findings_new ({finding_cols}) SELECT {finding_cols} FROM findings;
        DROP TABLE findings;
        ALTER TABLE findings_new RENAME TO findings;

        CREATE UNIQUE INDEX IF NOT EXISTS idx_devices_owner_identity
            ON devices(owner, identity_key);
        CREATE INDEX IF NOT EXISTS idx_devices_owner ON devices(owner);
        CREATE INDEX IF NOT EXISTS idx_findings_device ON findings(identity_key);
        CREATE INDEX IF NOT EXISTS idx_findings_owner ON findings(owner);
        PRAGMA foreign_keys = ON;
        """
    )


def _migrate_findings_drop_device_fk(con: sqlite3.Connection) -> None:
    """Drop the `findings -> devices(identity_key)` foreign key.

    A repair for databases caught between the two halves of 1.75.
    `_migrate_device_identity_uniqueness` rebuilds `devices` AND `findings`
    together, but it is guarded on `devices` still carrying the inline UNIQUE.
    A database whose `devices` had already been rebuilt — while `findings` only
    ever got `owner` bolted on by ALTER TABLE — takes that guard's early return
    and never has its `findings` FK removed. One guard, two tables, so the
    second one is left behind.

    The result is a table whose FK targets a column that is no longer unique,
    which SQLite rejects at *use* time rather than at definition time: every
    findings write, every FK-enforced delete on `devices`, and even
    `PRAGMA foreign_key_check` fails with "foreign key mismatch". That is what
    crashed `dbsplit.adopt_shared_rows` mid-way through creating the first
    account — after the copy had been verified, while deleting the originals.

    Checked on `findings` itself rather than on `devices`, so it is independent
    of whatever state the other table is in. A no-op once the FK is gone.
    """
    ddl_row = con.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='findings'"
    ).fetchone()
    if ddl_row is None:
        return
    if "REFERENCES devices" not in (ddl_row["sql"] or ""):
        return  # already rebuilt, or created fresh under the 1.75 schema

    # Preserved verbatim from the columns actually present: a database reaching
    # this point may have had `owner` added by ALTER TABLE, and naming the
    # columns explicitly keeps the copy correct whatever the order.
    finding_cols = ", ".join(r["name"] for r in con.execute("PRAGMA table_info(findings)"))

    # foreign_keys OFF for the rebuild: the FK being removed is itself invalid,
    # so leaving enforcement on would fail the very DELETE/DROP doing the repair.
    con.executescript(
        f"""
        PRAGMA foreign_keys = OFF;

        CREATE TABLE findings_new (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            identity_key TEXT    NOT NULL,
            title        TEXT    NOT NULL,
            severity     TEXT    NOT NULL DEFAULT 'info',
            body         TEXT    DEFAULT '',
            created_at   TEXT    NOT NULL,
            updated_at   TEXT    NOT NULL,
            owner        TEXT    NOT NULL DEFAULT ''
        );
        INSERT INTO findings_new ({finding_cols}) SELECT {finding_cols} FROM findings;
        DROP TABLE findings;
        ALTER TABLE findings_new RENAME TO findings;

        CREATE INDEX IF NOT EXISTS idx_findings_device ON findings(identity_key);
        CREATE INDEX IF NOT EXISTS idx_findings_owner ON findings(owner);
        PRAGMA foreign_keys = ON;
        """
    )


def _migrate_project_columns(con: sqlite3.Connection) -> None:
    """Attach scans to projects (S8 Phase 1).

    One ADD COLUMN and one index. `projects` itself is created by `schema.sql`;
    this adds the only thing that script cannot, since `CREATE TABLE IF NOT
    EXISTS` will not alter the already-existing `scans` table.

    **The guard reads the column it is about to add**, never the state of a
    sibling table. That distinction is not stylistic: `_migrate_findings_drop_
    device_fk` exists precisely because 1.75 guarded a two-table rebuild on
    `devices` alone, so a database whose `devices` was already converted took
    the early return and left `findings` carrying a foreign key to a
    no-longer-unique column — which then crashed the first account creation.
    A guard that only ever asks about its own target cannot desynchronise that
    way.

    `project_id` is deliberately declared **without** `REFERENCES projects(id)`.
    SQLite cannot add a foreign key by ALTER TABLE, so an FK would mean
    rebuilding `scans` — 541 rows and the session's whole migration budget — to
    buy a constraint this design does not want anyway. Deleting a project must
    not delete its scan history, so `delete_project` nulls the column in an
    explicit UPDATE. The behaviour is the same; nothing is left to the engine.

    Existing rows get NULL and read as "Unassigned", the same way `owner = ''`
    carried pre-accounts data.
    """
    existing = {r["name"] for r in con.execute("PRAGMA table_info(scans)")}
    if "project_id" not in existing:
        con.execute("ALTER TABLE scans ADD COLUMN project_id INTEGER")

    # Both indexes live here rather than in schema.sql for the same reason the
    # owner ones do: that script also runs against databases where the column
    # being indexed does not exist yet, and indexing it there fails outright.
    con.execute(
        "CREATE INDEX IF NOT EXISTS idx_scans_project ON scans(project_id)"
    )
    con.execute(
        "CREATE INDEX IF NOT EXISTS idx_projects_owner ON projects(owner)"
    )


def _migrate_finding_state(con: sqlite3.Connection) -> None:
    """Index `finding_state` (S8 Phase 5).

    The table itself is created by `schema.sql`; this adds only what that script
    cannot safely declare inline — the same split `_migrate_project_columns`
    makes, and for a related reason: a UNIQUE constraint declared on the table
    would not be applied to a `finding_state` created by an earlier run, because
    `CREATE TABLE IF NOT EXISTS` never alters an existing table. Declaring it as
    an index here means every database converges on the same shape whether the
    table was made a minute ago or a release ago.

    **Uniqueness is the load-bearing part.** One identity holds one state; the
    unique index is what lets `set_finding_state` be an idempotent upsert rather
    than a read-then-write that two concurrent scans could interleave into two
    rows for the same finding. `owner` leads it because every read is
    owner-scoped first.

    No ADD COLUMN and no rebuild — this phase spends the session's one remaining
    new table and leaves the remaining ADD COLUMN unspent.
    """
    con.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_finding_state_identity "
        "ON finding_state(owner, identity_key)"
    )


def _migrate_vuln_columns(con: sqlite3.Connection) -> None:
    """Add the feed-enrichment columns to pre-existing vulnerabilities tables.

    CREATE TABLE IF NOT EXISTS won't alter an older table, so add any missing
    columns here. Localized to the vuln-persistence changes for easy preservation.
    """
    existing = {row["name"] for row in con.execute("PRAGMA table_info(vulnerabilities)")}
    for col, ddl in (
        ("cvss", "ALTER TABLE vulnerabilities ADD COLUMN cvss REAL"),
        ("severity", "ALTER TABLE vulnerabilities ADD COLUMN severity TEXT DEFAULT ''"),
        ("kev", "ALTER TABLE vulnerabilities ADD COLUMN kev INTEGER DEFAULT 0"),
    ):
        if col not in existing:
            con.execute(ddl)


def _migrate_device_columns(con: sqlite3.Connection) -> None:
    """S2 Phase F: user-assigned tags per device, added after `devices` shipped
    in Phase B. Same pattern as `_migrate_vuln_columns` — `CREATE TABLE IF NOT
    EXISTS` won't alter an already-existing table.
    """
    existing = {row["name"] for row in con.execute("PRAGMA table_info(devices)")}
    if "tags" not in existing:
        con.execute("ALTER TABLE devices ADD COLUMN tags TEXT DEFAULT '[]'")


# ---------------------------------------------------------------------------
# Write operations
# ---------------------------------------------------------------------------

def save_scan(result: ScanResult, project_id: Optional[int] = None) -> int:
    """Persist *result* to SQLite. Returns the new scan row id.

    *project_id* is the engagement this scan belongs to, or None for
    "Unassigned" — which is what the CLI passes (it has no project context) and
    what every one of the 541 pre-Session-8 rows already holds. Defaulting it
    keeps every existing caller correct without a change: a scan with no project
    is not an error state, it is the unscoped install.

    The id is passed **explicitly** rather than read from ambient state the way
    `current_owner()` is. Owner cannot change while a scan runs; the current
    project can — the operator is free to switch engagements in another tab
    while a long scan is in flight. Resolving it here would file the scan under
    whichever project happened to be selected at the moment the write landed,
    minutes after the operator started it somewhere else. It is captured once at
    submit and carried down (see `scan_tasks.ScanTask.project_id`).

    Not validated against `projects` here. The write path takes the id it is
    given: the routes above it own the check, `delete_project` nulls the column
    rather than leaving a dangling id, and a stale id would in any case read as
    "Unassigned" everywhere it is joined — the same fallback a deleted project
    already gets in `resolve_current_project`.
    """
    init_db()
    meta = result.meta

    with _conn() as con:
        cur = con.execute(
            """
            INSERT INTO scans
                (target, start_port, end_port, start_time, end_time,
                 duration, total_ports, open_count, created_at, owner,
                 project_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                _enc("scans", "target", meta.target),
                meta.start_port,
                meta.end_port,
                meta.start_time.isoformat(),
                meta.end_time.isoformat() if meta.end_time else None,
                meta.duration,
                meta.total_ports,
                meta.open_count,
                # created_at is written explicitly rather than left to the column
                # default `datetime('now')`, which records UTC truncated to whole
                # seconds. That put every row hours out of step with start_time
                # (stored as local isoformat) and made scans in the same second
                # tie, so "newest first" ordering came out arbitrary. Local time
                # with microseconds keeps the two columns consistent and every
                # row distinctly sortable.
                datetime.now().isoformat(),
                current_owner(),
                project_id,
            ),
        )
        scan_id: int = cur.lastrowid  # type: ignore[assignment]

        for pr in result.ports:
            cur2 = con.execute(
                """
                INSERT INTO ports (scan_id, port, protocol, state, service, banner)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    pr.port,
                    pr.protocol,
                    pr.state,
                    _enc("ports", "service", pr.service),
                    _enc("ports", "banner", pr.banner),
                ),
            )
            port_id: int = cur2.lastrowid  # type: ignore[assignment]

            for vuln in pr.vulnerabilities:
                con.execute(
                    """
                    INSERT INTO vulnerabilities
                        (port_id, name, cve, description, confirmed, cvss, severity, kev)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        port_id,
                        _enc("vulnerabilities", "name", vuln.name),
                        _enc("vulnerabilities", "cve", vuln.cve),
                        _enc("vulnerabilities", "description", vuln.description),
                        int(vuln.confirmed),
                        getattr(vuln, "cvss", None),
                        getattr(vuln, "severity", ""),
                        int(getattr(vuln, "kev", False)),
                    ),
                )

    return scan_id


def _device_identity_key(mac: str, ip: str) -> str:
    """MAC is stable per-SSID even under randomization (S2 finding); IP is the
    fallback for hosts we never got a MAC for (remote targets, ARP-blind)."""
    return f"mac:{mac.lower()}" if mac else f"ip:{ip}"


def record_sighting(host) -> None:
    """Upsert a device-memory row for one discovered host (S2 Phase B).

    Called once per host per discovery run. Merges into whatever is already
    known: names and services accumulate (deduped, order-preserving), the
    identity key stays MAC-first so a device is recognised across DHCP
    reassignment, and last_seen/sighting_count advance forward only.
    """
    init_db()
    mac = getattr(host, "mac", "") or ""
    ip = host.ip
    key = _device_identity_key(mac, ip)
    now = datetime.now().isoformat()

    observed_names = [
        n for n in (
            getattr(host, "custom_name", ""),
            getattr(host, "hostname", ""),
            getattr(host, "mdns_name", ""),
        )
        if n
    ]
    observed_services = [f"{p}/tcp" for p in getattr(host, "open_ports", [])]

    with _conn() as con:
        row = con.execute(
            "SELECT names, services, sighting_count, first_seen FROM devices "
            "WHERE identity_key = ? AND owner = ?",
            (key, current_owner()),
        ).fetchone()

        if row is None:
            con.execute(
                """
                INSERT INTO devices
                    (identity_key, mac, ip, device_type, vendor, names, services,
                     first_seen, last_seen, sighting_count, owner)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    # identity_key stays plaintext: it is the lookup key and the
                    # link findings hang off. See security/fields.py.
                    key,
                    _enc("devices", "mac", mac),
                    _enc("devices", "ip", ip),
                    _enc("devices", "device_type", getattr(host, "device_type", "") or ""),
                    _enc("devices", "vendor", getattr(host, "vendor", "") or ""),
                    # The JSON *string* is what gets encrypted, so the list is
                    # serialised first and parsed after decryption on read.
                    _enc("devices", "names", json.dumps(observed_names)),
                    _enc("devices", "services", json.dumps(observed_services)),
                    now, now,
                    current_owner(),
                ),
            )
        else:
            # Decrypt the stored JSON before merging, or the accumulated history
            # would be parsed as ciphertext and the device's known names lost.
            prior = _dec_row("devices", row)
            names = list(dict.fromkeys(json.loads(prior["names"]) + observed_names))
            services = list(dict.fromkeys(json.loads(prior["services"]) + observed_services))
            con.execute(
                """
                UPDATE devices
                SET ip = ?, device_type = ?, vendor = ?, names = ?, services = ?,
                    last_seen = ?, sighting_count = sighting_count + 1
                WHERE identity_key = ? AND owner = ?
                """,
                (
                    _enc("devices", "ip", ip),
                    _enc("devices", "device_type", getattr(host, "device_type", "") or ""),
                    _enc("devices", "vendor", getattr(host, "vendor", "") or ""),
                    _enc("devices", "names", json.dumps(names)),
                    _enc("devices", "services", json.dumps(services)),
                    now, key, current_owner(),
                ),
            )


def get_device(identity_key: str) -> Optional[dict]:
    """Return one device-memory row by its identity key ("mac:.."/"ip:.."), or None.

    S5 P5: no route or template reads `get_device`/`get_all_devices` yet — the
    `devices` table has accumulated a row per device since S2 Phase B as a
    store with no reader. Recorded rather than removed (both are covered by
    `tests/test_device_memory.py`, and every discovery scan writes through
    `record_sighting`); a device-history view is a feature, not a cleanup.
    """
    init_db()
    with _conn() as con:
        row = con.execute(
            "SELECT * FROM devices WHERE identity_key = ? AND owner = ?",
            (identity_key, current_owner()),
        ).fetchone()
    if row is None:
        return None
    d = _dec_row("devices", row)
    d["names"] = json.loads(d["names"])
    d["services"] = json.loads(d["services"])
    d["tags"] = json.loads(d["tags"])
    return d


def get_all_devices() -> List[dict]:
    """Return every remembered device, most recently seen first."""
    init_db()
    with _conn() as con:
        rows = con.execute(
            "SELECT * FROM devices WHERE owner = ? ORDER BY last_seen DESC, id DESC",
            (current_owner(),),
        ).fetchall()
    devices = []
    for row in rows:
        d = _dec_row("devices", row)
        d["names"] = json.loads(d["names"])
        d["services"] = json.loads(d["services"])
        d["tags"] = json.loads(d["tags"])
        devices.append(d)
    return devices


def get_device_tags(identity_key: str) -> List[str]:
    """Return the user-assigned tags for one device (S2 Phase F), or `[]` if unknown."""
    init_db()
    with _conn() as con:
        row = con.execute(
            "SELECT tags FROM devices WHERE identity_key = ? AND owner = ?",
            (identity_key, current_owner()),
        ).fetchone()
    if row is None:
        return []
    return json.loads(_dec_row("devices", row)["tags"])


def set_device_tags(identity_key: str, tags: List[str]) -> bool:
    """Replace the full tag set for one device. Returns False if no such device
    is remembered yet (nothing to attach the tag to — sighting must land first).
    """
    init_db()
    # Free text from the user; dedupe case-sensitively, strip, drop empties,
    # and cap both length and count so a pasted essay can't bloat the row.
    clean = list(dict.fromkeys(t.strip()[:40] for t in tags if t.strip()))[:20]
    with _conn() as con:
        cur = con.execute(
            "UPDATE devices SET tags = ? WHERE identity_key = ? AND owner = ?",
            (_enc("devices", "tags", json.dumps(clean)), identity_key, current_owner()),
        )
        return cur.rowcount > 0


# ---------------------------------------------------------------------------
# Findings (S6 6.1) — what the operator concluded, not what a probe observed
# ---------------------------------------------------------------------------

# Fixed severity scale rather than free text, so findings sort, filter and
# export consistently — and so the UI can reuse the badge colours the risk
# column already uses. Ordered weakest-first; the index doubles as the sort key.
FINDING_SEVERITIES = ("info", "low", "medium", "high", "critical")

_FINDING_TITLE_MAX = 120
_FINDING_BODY_MAX = 4000
_FINDINGS_PER_DEVICE_MAX = 100


def _normalize_severity(severity: str) -> str:
    """Coerce *severity* onto the fixed scale, defaulting to the weakest claim.

    An unrecognised value becomes "info" rather than raising: the caller is a
    JSON body, and the honest fallback for "we could not read the severity" is
    the level that asserts least, not a rejected save that loses the note.
    """
    s = (severity or "").strip().lower()
    return s if s in FINDING_SEVERITIES else "info"


def _finding_row(row: sqlite3.Row) -> dict:
    """One findings row as a plain dict (no JSON columns to decode here).

    Every findings read funnels through here, so decrypting at this one point
    covers `get_findings`, `add_finding` and `update_finding` together — there
    is no read path that could quietly return ciphertext to a caller.
    """
    d = _dec_row("findings", row)
    return {
        "id": d["id"],
        "identity_key": d["identity_key"],
        "title": d["title"],
        "severity": d["severity"],
        "body": d["body"] or "",
        "created_at": d["created_at"],
        "updated_at": d["updated_at"],
    }


def get_findings(identity_key: str) -> List[dict]:
    """Every finding for one device, newest first. `[]` when there are none."""
    init_db()
    with _conn() as con:
        rows = con.execute(
            "SELECT * FROM findings WHERE identity_key = ? AND owner = ? "
            "ORDER BY created_at DESC, id DESC",
            (identity_key, current_owner()),
        ).fetchall()
    return [_finding_row(r) for r in rows]


def count_findings(identity_key: str) -> int:
    """How many findings one device carries.

    Its own query rather than `len(get_findings(...))` because the node
    serialiser calls this once per host on every scan and monitor snapshot —
    a count is all the map needs, and fetching every body to discard it would
    put the whole findings table through a /24 sweep.
    """
    init_db()
    with _conn() as con:
        row = con.execute(
            "SELECT COUNT(*) AS n FROM findings WHERE identity_key = ? AND owner = ?",
            (identity_key, current_owner()),
        ).fetchone()
    return int(row["n"]) if row else 0


def add_finding(identity_key: str, title: str, severity: str = "info",
                body: str = "") -> Optional[dict]:
    """Attach a new finding to a remembered device.

    Returns the created finding, or None when the device is not in memory yet
    (nothing to attach it to — a sighting must land first, same rule as tags)
    or when the per-device cap is already reached.
    """
    init_db()
    clean_title = (title or "").strip()[:_FINDING_TITLE_MAX]
    if not clean_title:
        return None
    clean_body = (body or "").strip()[:_FINDING_BODY_MAX]
    sev = _normalize_severity(severity)
    now = datetime.now().isoformat()

    with _conn() as con:
        known = con.execute(
            "SELECT 1 FROM devices WHERE identity_key = ? AND owner = ?",
            (identity_key, current_owner()),
        ).fetchone()
        if known is None:
            # Also the isolation guard: annotating another user's device is not
            # "device unknown" from their side, it is simply not visible here.
            return None
        n = con.execute(
            "SELECT COUNT(*) AS n FROM findings WHERE identity_key = ? AND owner = ?",
            (identity_key, current_owner()),
        ).fetchone()["n"]
        if n >= _FINDINGS_PER_DEVICE_MAX:
            return None

        cur = con.execute(
            """
            INSERT INTO findings
                (identity_key, title, severity, body, created_at, updated_at, owner)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                identity_key,
                _enc("findings", "title", clean_title),
                sev,
                _enc("findings", "body", clean_body),
                now, now,
                current_owner(),
            ),
        )
        row = con.execute("SELECT * FROM findings WHERE id = ?", (cur.lastrowid,)).fetchone()
    return _finding_row(row)


def update_finding(finding_id: int, title: Optional[str] = None,
                   severity: Optional[str] = None,
                   body: Optional[str] = None) -> Optional[dict]:
    """Edit one finding in place. Returns the updated row, or None if absent.

    Every field is optional and only the ones passed are written, so a caller
    changing just the severity cannot blank the body it never sent. `updated_at`
    advances on any real change; `created_at` never moves.
    """
    init_db()
    sets: list[str] = []
    vals: list = []
    if title is not None:
        clean_title = title.strip()[:_FINDING_TITLE_MAX]
        if not clean_title:
            return None          # a finding with no title is not a finding
        sets.append("title = ?")
        vals.append(_enc("findings", "title", clean_title))
    if severity is not None:
        sets.append("severity = ?")
        vals.append(_normalize_severity(severity))
    if body is not None:
        sets.append("body = ?")
        vals.append(_enc("findings", "body", body.strip()[:_FINDING_BODY_MAX]))

    with _conn() as con:
        if sets:
            sets.append("updated_at = ?")
            vals.append(datetime.now().isoformat())
            vals.append(finding_id)
            # Scoped by owner as well as id: ids are sequential and guessable,
            # so `WHERE id = ?` alone would let one operator edit another's
            # finding by trying numbers.
            vals.append(current_owner())
            cur = con.execute(
                f"UPDATE findings SET {', '.join(sets)} WHERE id = ? AND owner = ?",
                vals,
            )
            if cur.rowcount == 0:
                return None
        row = con.execute(
            "SELECT * FROM findings WHERE id = ? AND owner = ?",
            (finding_id, current_owner()),
        ).fetchone()
    return _finding_row(row) if row else None


def delete_finding(finding_id: int) -> bool:
    """Delete one finding. True when a row was actually removed."""
    init_db()
    with _conn() as con:
        cur = con.execute(
            "DELETE FROM findings WHERE id = ? AND owner = ?",
            (finding_id, current_owner()),
        )
        return cur.rowcount > 0


def delete_device(identity_key: str) -> bool:
    """Delete one device and its findings. True when a device row was removed.

    S7 1.75. This *is* the cascade that `findings`' foreign key used to perform:
    the FK had to go when `devices.identity_key` stopped being globally unique
    (SQLite requires an FK target to be unique), so the behaviour is performed
    explicitly here rather than quietly lost.

    Both deletes are owner-scoped, so one operator removing their device cannot
    reach another operator's rows for the same host.
    """
    init_db()
    owner = current_owner()
    with _conn() as con:
        con.execute(
            "DELETE FROM findings WHERE identity_key = ? AND owner = ?",
            (identity_key, owner),
        )
        cur = con.execute(
            "DELETE FROM devices WHERE identity_key = ? AND owner = ?",
            (identity_key, owner),
        )
        return cur.rowcount > 0


def delete_scan(scan_id: int) -> bool:
    """Delete scan *scan_id* and its child rows. Returns True if a row was deleted."""
    init_db()
    with _conn() as con:
        cur = con.execute(
            "DELETE FROM scans WHERE id = ? AND owner = ?",
            (scan_id, current_owner()),
        )
        return cur.rowcount > 0


# ---------------------------------------------------------------------------
# Projects (S8 P1) — the engagement a scan belongs to
# ---------------------------------------------------------------------------

# Fixed vocabulary rather than free text, so the projects page can filter on it
# in SQL and two operators cannot invent two spellings of "finished".
PROJECT_STATUSES = ("active", "paused", "done")

_PROJECT_NAME_MAX = 120
_PROJECT_CLIENT_MAX = 120
_PROJECT_NOTES_MAX = 4000
_PROJECT_COLOUR_MAX = 32


def _normalize_status(status: str) -> str:
    """Coerce *status* onto the fixed scale, defaulting to `active`.

    An unrecognised value becomes "active" rather than raising, matching
    `_normalize_severity`: the caller is a form or a JSON body, and losing a
    project because its status was misspelled is worse than filing it under the
    state that assumes the least.
    """
    s = (status or "").strip().lower()
    return s if s in PROJECT_STATUSES else "active"


def _project_row(row: sqlite3.Row | Mapping[str, Any] | None) -> Optional[dict]:
    """One projects row as a plain dict, decrypted. None-safe.

    Every project read funnels through here for the same reason `_finding_row`
    exists: one decryption point means no read path can quietly hand ciphertext
    back to a caller. Count columns are passed through untouched when present,
    so `get_projects_with_counts` can share it.
    """
    if row is None:
        return None
    d = _dec_row("projects", row)
    out = {
        "id": d["id"],
        "name": d["name"],
        "client": d["client"] or "",
        "status": d["status"],
        "colour": d["colour"] or "",
        "notes": d["notes"] or "",
        "created_at": d["created_at"],
    }
    for extra in ("scan_count", "finding_count", "host_count", "last_activity"):
        if extra in d:
            out[extra] = d[extra]
    return out


# Sentinel for "scans that belong to no project". `None` already means "do not
# filter at all" on every read below, and the two are genuinely different
# questions — "show me everything" versus "show me the 541 rows that predate
# projects" — so they cannot share a value. An int is impossible (ids are
# positive) and a string cannot collide with one.
UNASSIGNED = "unassigned"


def _project_scope(project: Optional[int | str], column: str = "project_id"
                   ) -> tuple[str, list]:
    """SQL fragment + params restricting a query to *project*.

    Three states, which is the whole reason this is a function and not an
    inlined `AND project_id = ?`:

    * `None` — **All projects**. No fragment at all, so an unscoped install and
      an operator who has deliberately selected "All projects" run exactly the
      query they ran before this phase.
    * `UNASSIGNED` — `IS NULL`, not `= ?`. SQLite compares NULL to everything as
      unknown, so `project_id = NULL` matches zero rows and would silently
      report an empty database for the one selection that must show the most
      history.
    * an int — that project.

    Returned as a fragment rather than applied, because the three callers embed
    it at different depths (a bare `scans` query, and two that reach `scans`
    through a join alias) and *which table* the column belongs to is the
    caller's knowledge, not this function's.
    """
    if project is None:
        return "", []
    if project == UNASSIGNED:
        return f" AND {column} IS NULL", []
    return f" AND {column} = ?", [project]


def create_project(name: str, client: str = "", status: str = "active",
                   colour: str = "", notes: str = "") -> Optional[dict]:
    """Create a project owned by the current operator.

    Returns the created row, or None when the name is empty — a project with no
    name cannot be picked out of a switcher, so there is nothing to create.
    """
    init_db()
    clean_name = (name or "").strip()[:_PROJECT_NAME_MAX]
    if not clean_name:
        return None
    now = datetime.now().isoformat()

    with _conn() as con:
        cur = con.execute(
            """
            INSERT INTO projects
                (name, client, status, colour, notes, created_at, owner)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                _enc("projects", "name", clean_name),
                _enc("projects", "client", (client or "").strip()[:_PROJECT_CLIENT_MAX]),
                _normalize_status(status),
                (colour or "").strip()[:_PROJECT_COLOUR_MAX],
                _enc("projects", "notes", (notes or "").strip()[:_PROJECT_NOTES_MAX]),
                now,
                current_owner(),
            ),
        )
        row = con.execute(
            "SELECT * FROM projects WHERE id = ?", (cur.lastrowid,)
        ).fetchone()
    return _project_row(row)


def get_project(project_id: int) -> Optional[dict]:
    """One project by id, or None when it is absent or another operator's.

    Owner-scoped like `get_scan`: project ids are sequential and guessable, so
    `WHERE id = ?` alone would let one operator read another's engagement by
    counting upwards.
    """
    init_db()
    with _conn() as con:
        row = con.execute(
            "SELECT * FROM projects WHERE id = ? AND owner = ?",
            (project_id, current_owner()),
        ).fetchone()
    return _project_row(row)


def get_projects() -> List[dict]:
    """Every project this operator owns, newest first.

    Ordered on `created_at`/`id` — both plaintext — so the sort stays in SQL.
    Ordering by name could not: each name carries its own nonce, so sorting
    ciphertext would produce an arbitrary order (the same trap that made
    `get_service_distribution` group in Python).
    """
    init_db()
    with _conn() as con:
        rows = con.execute(
            "SELECT * FROM projects WHERE owner = ? "
            "ORDER BY created_at DESC, id DESC",
            (current_owner(),),
        ).fetchall()
    return [_project_row(r) for r in rows]


def get_projects_with_counts() -> List[dict]:
    """Every project with its scan, finding and host counts, newest first.

    One query, owner-scoped, rather than N+1 — the projects page renders every
    row of this at once.

    Two things are worth stating about the counts:

    * They are reached through `scans`, because `ports` and `vulnerabilities`
      carry no owner of their own (they inherit it by foreign key, so there is
      one source of truth). The join is therefore also what scopes them.
    * `host_count` counts distinct `s.target`. That column is encrypted with a
      fresh nonce per row, so `COUNT(DISTINCT s.target)` in SQL would count
      *rows*, not hosts — the exact failure mode `get_service_distribution`
      documents. Targets are decrypted and counted in Python below instead.

    A project with no scans yet reports zeroes and a NULL `last_activity`,
    rather than being dropped by the join — an empty engagement is a real state
    the page has to show.
    """
    init_db()
    owner = current_owner()
    with _conn() as con:
        rows = con.execute(
            "SELECT * FROM projects WHERE owner = ? "
            "ORDER BY created_at DESC, id DESC",
            (owner,),
        ).fetchall()

        # Scan count and last activity: both plaintext columns, so SQL does it.
        # COALESCE to start_time for the same reason `get_dashboard_stats` does
        # — `created_at` is when the row was written, which is one instant for a
        # batch of replayed scans that actually ran days apart.
        activity = {
            r["project_id"]: r
            for r in con.execute(
                """SELECT project_id,
                          COUNT(*) AS scan_count,
                          MAX(COALESCE(start_time, created_at)) AS last_activity
                   FROM scans
                   WHERE owner = ? AND project_id IS NOT NULL
                   GROUP BY project_id""",
                (owner,),
            ).fetchall()
        }

        finding_counts = {
            r["project_id"]: r["n"]
            for r in con.execute(
                """SELECT s.project_id AS project_id, COUNT(v.id) AS n
                   FROM vulnerabilities v
                   JOIN ports p ON p.id = v.port_id
                   JOIN scans s ON s.id = p.scan_id
                   WHERE s.owner = ? AND s.project_id IS NOT NULL
                   GROUP BY s.project_id""",
                (owner,),
            ).fetchall()
        }

        target_rows = con.execute(
            "SELECT project_id, target FROM scans "
            "WHERE owner = ? AND project_id IS NOT NULL",
            (owner,),
        ).fetchall()

    hosts: dict[int, set] = {}
    for r in target_rows:
        target = _dec_row("scans", r)["target"]
        hosts.setdefault(r["project_id"], set()).add(target)

    out = []
    for row in rows:
        project = _project_row(row)
        stats = activity.get(project["id"])
        project["scan_count"] = int(stats["scan_count"]) if stats else 0
        project["last_activity"] = stats["last_activity"] if stats else None
        project["finding_count"] = int(finding_counts.get(project["id"], 0))
        project["host_count"] = len(hosts.get(project["id"], ()))
        out.append(project)
    return out


def get_unassigned_summary() -> dict:
    """Counts for the scans that belong to no project (S8 P2).

    The same three numbers `get_projects_with_counts` reports per project, for
    the rows where `project_id IS NULL` — scans that predate this session, and
    scans left behind when their project was deleted.

    This exists so the projects page can show that history rather than omit it.
    541 scans that silently vanish from a page listing everything you own read
    as data loss, and "Unassigned" is a real state with a real count, not a
    placeholder.

    Same encryption constraint as the per-project version: `target` carries a
    fresh nonce per row, so hosts are decrypted and counted in Python. Doing it
    in SQL would count rows and report 541 hosts where there are 31.
    """
    init_db()
    owner = current_owner()
    with _conn() as con:
        stats = con.execute(
            """SELECT COUNT(*) AS scan_count,
                      MAX(COALESCE(start_time, created_at)) AS last_activity
               FROM scans
               WHERE owner = ? AND project_id IS NULL""",
            (owner,),
        ).fetchone()

        finding_count = con.execute(
            """SELECT COUNT(v.id) AS n
               FROM vulnerabilities v
               JOIN ports p ON p.id = v.port_id
               JOIN scans s ON s.id = p.scan_id
               WHERE s.owner = ? AND s.project_id IS NULL""",
            (owner,),
        ).fetchone()["n"]

        target_rows = con.execute(
            "SELECT target FROM scans WHERE owner = ? AND project_id IS NULL",
            (owner,),
        ).fetchall()

    hosts = {_dec_row("scans", r)["target"] for r in target_rows}

    return {
        "scan_count": int(stats["scan_count"]) if stats else 0,
        "last_activity": stats["last_activity"] if stats else None,
        "finding_count": int(finding_count),
        "host_count": len(hosts),
    }


def update_project(project_id: int, name: Optional[str] = None,
                   client: Optional[str] = None, status: Optional[str] = None,
                   colour: Optional[str] = None,
                   notes: Optional[str] = None) -> Optional[dict]:
    """Edit one project in place. Returns the updated row, or None if absent.

    Every field is optional and only the ones passed are written, so a caller
    changing just the status cannot blank the notes it never sent — same
    contract as `update_finding`.
    """
    init_db()
    sets: list[str] = []
    vals: list = []
    if name is not None:
        clean_name = name.strip()[:_PROJECT_NAME_MAX]
        if not clean_name:
            return None          # a project with no name is not a project
        sets.append("name = ?")
        vals.append(_enc("projects", "name", clean_name))
    if client is not None:
        sets.append("client = ?")
        vals.append(_enc("projects", "client", client.strip()[:_PROJECT_CLIENT_MAX]))
    if status is not None:
        sets.append("status = ?")
        vals.append(_normalize_status(status))
    if colour is not None:
        sets.append("colour = ?")
        vals.append(colour.strip()[:_PROJECT_COLOUR_MAX])
    if notes is not None:
        sets.append("notes = ?")
        vals.append(_enc("projects", "notes", notes.strip()[:_PROJECT_NOTES_MAX]))

    with _conn() as con:
        if sets:
            vals.append(project_id)
            # Owner-scoped for the same reason `update_finding` is: ids are
            # guessable, so `WHERE id = ?` alone is not an isolation boundary.
            vals.append(current_owner())
            cur = con.execute(
                f"UPDATE projects SET {', '.join(sets)} WHERE id = ? AND owner = ?",
                vals,
            )
            if cur.rowcount == 0:
                return None
        row = con.execute(
            "SELECT * FROM projects WHERE id = ? AND owner = ?",
            (project_id, current_owner()),
        ).fetchone()
    return _project_row(row)


def delete_project(project_id: int) -> bool:
    """Delete a project, keeping its scans. True when a row was removed.

    **Deleting a project must not delete its scan history.** Its scans are
    unassigned instead — `project_id` back to NULL, which reads as "Unassigned"
    exactly like the rows that predate this phase. That is why `project_id`
    carries no foreign key: the decision about what happens to a scan when its
    engagement ends is made here, deliberately, rather than delegated to an
    `ON DELETE` clause where it would be easy to change by accident.

    Both statements are owner-scoped, so deleting a project cannot reach another
    operator's scans even if the ids collide.
    """
    init_db()
    owner = current_owner()
    with _conn() as con:
        cur = con.execute(
            "DELETE FROM projects WHERE id = ? AND owner = ?",
            (project_id, owner),
        )
        if cur.rowcount == 0:
            return False
        con.execute(
            "UPDATE scans SET project_id = NULL WHERE project_id = ? AND owner = ?",
            (project_id, owner),
        )
        return True


# ---------------------------------------------------------------------------
# Read operations
# ---------------------------------------------------------------------------

def get_dashboard_stats(project: Optional[int | str] = None) -> dict:
    """Aggregate stats for the dashboard overview cards.

    *project* scopes every figure to one engagement (S8 P3) — see
    `_project_scope` for the three states it accepts. This is the change that
    makes the numbers mean something: "108 open ports" summed across a home
    router and a client's /24 is a figure with no referent, which is the whole
    argument for projects existing.

    `total_devices` is deliberately **not** scoped. Devices come from network
    discovery, which has no project column of its own — filtering it by a
    project it does not carry would report 0 for every project, and inventing a
    join through `scans.target` would be a guess about which engagement saw a
    device rather than a fact.
    """
    init_db()
    with _conn() as con:
        owner = current_owner()
        # `scans` is the bare table in these two, so the column needs no alias;
        # the joined queries below pass `s.project_id` instead.
        scope, scope_params = _project_scope(project)
        # Joined queries reach `scans` as `s`, and an unqualified `project_id`
        # there is ambiguous to no reader but this one — spell it out.
        jscope, jscope_params = _project_scope(project, "s.project_id")

        total_scans = con.execute(
            "SELECT COUNT(*) FROM scans WHERE owner = ?" + scope,
            (owner, *scope_params),
        ).fetchone()[0]
        total_open = con.execute(
            "SELECT COALESCE(SUM(open_count), 0) FROM scans WHERE owner = ?" + scope,
            (owner, *scope_params),
        ).fetchone()[0]
        # Vulnerabilities carry no owner of their own — they hang off ports,
        # which hang off scans. Counted through that chain so the number
        # reflects this operator's scans and not the whole file.
        total_vulns = con.execute(
            """SELECT COUNT(*) FROM vulnerabilities v
               JOIN ports p ON p.id = v.port_id
               JOIN scans s ON s.id = p.scan_id
               WHERE s.owner = ?""" + jscope,
            (owner, *jscope_params),
        ).fetchone()[0]
        # S7 P5 (#2): the dashboard's lead figure is "findings needing review",
        # which splits the same total into confirmed vs potential. `confirmed`
        # is a plaintext INTEGER (only the text columns are encrypted), so it
        # can still be aggregated in SQL rather than decrypted row by row.
        confirmed_vulns = con.execute(
            """SELECT COUNT(*) FROM vulnerabilities v
               JOIN ports p ON p.id = v.port_id
               JOIN scans s ON s.id = p.scan_id
               WHERE s.owner = ? AND v.confirmed = 1""" + jscope,
            (owner, *jscope_params),
        ).fetchone()[0]
        # Hosts carrying at least one finding — "37 findings across 12 hosts".
        # Counted over scan targets, since a vulnerability is reached through a
        # scan and `target` is what the operator recognises as the host.
        #
        # S8 P4: this was `COUNT(DISTINCT s.target)` and over-counted on every
        # encrypted install. `target` carries a fresh nonce per row, so two
        # scans of the same host store different ciphertext and SQL counts
        # *scans*, reporting 47 hosts where there are 12. Phase 3 recorded the
        # bug and deferred it to here, where the correct shape — select, then
        # decrypt, then reduce in Python — is the one every host aggregate uses.
        vuln_target_rows = con.execute(
            """SELECT DISTINCT s.id, s.target FROM vulnerabilities v
               JOIN ports p ON p.id = v.port_id
               JOIN scans s ON s.id = p.scan_id
               WHERE s.owner = ?""" + jscope,
            (owner, *jscope_params),
        ).fetchall()
        hosts_with_vulns = len(
            {_dec_row("scans", r)["target"] for r in vuln_target_rows}
        )
        total_devices = con.execute(
            "SELECT COUNT(*) FROM devices WHERE owner = ?", (owner,)
        ).fetchone()[0]
        # COALESCE to start_time: `created_at` is when the ROW was written, which
        # is the same instant for a batch of imported or replayed scans even
        # though they ran days apart. start_time is when the scan actually ran,
        # and is what the scans table displays — the two pages must not disagree
        # about the same scan.
        last_row = con.execute(
            "SELECT COALESCE(start_time, created_at) AS created_at, target FROM scans "
            "WHERE owner = ? ORDER BY COALESCE(start_time, created_at) DESC, id DESC LIMIT 1",
            (owner,),
        ).fetchone()
    return {
        "total_scans": total_scans,
        "total_open_ports": total_open,
        "total_vulnerabilities": total_vulns,
        "confirmed_vulnerabilities": confirmed_vulns,
        # Derived rather than queried: the two must always sum to the total, and
        # a second COUNT could disagree with the first if a row changed between
        # them. Same reason `hosts_with_vulns` is not recomputed per tier.
        "potential_vulnerabilities": total_vulns - confirmed_vulns,
        "hosts_with_vulns": hosts_with_vulns,
        "total_devices": total_devices,
        "last_scan_time": dict(last_row)["created_at"] if last_row else None,
        "last_scan_target": _dec_row("scans", last_row)["target"] if last_row else None,
    }


def get_service_distribution(limit: int = 8,
                             project: Optional[int | str] = None) -> List[dict]:
    """Return top N services by open port count (for bar chart).

    Grouped in Python, not in SQL. `service` is encrypted at rest (S7 1.5) and
    every value carries its own random nonce, so two ports running the same
    service store different ciphertext — `GROUP BY service` would return one
    bucket per row and the chart would show every service with a count of 1.
    Decrypting first and counting here keeps the output identical to the
    pre-encryption query.

    The LIMIT likewise cannot stay in SQL: it has to apply to the ranked real
    services, not to a pre-ranking slice of ciphertext.
    """
    init_db()
    scope, scope_params = _project_scope(project, "s.project_id")
    with _conn() as con:
        # Joined through scans: `ports` has no owner column of its own, so this
        # is how the chart stays limited to this operator's data — and, since
        # S8 P3, to the current project. Both restrictions ride the same join
        # for the same reason: `project_id` lives on the scan, not the port.
        rows = con.execute(
            """SELECT p.service FROM ports p
               JOIN scans s ON s.id = p.scan_id
               WHERE p.state = 'open' AND s.owner = ?""" + scope,
            (current_owner(), *scope_params),
        ).fetchall()

    counts: dict[str, int] = {}
    for row in rows:
        service = _dec_row("ports", row)["service"] or "unknown"
        counts[service] = counts.get(service, 0) + 1

    # Sort by count desc, then name, so equal counts have a stable order rather
    # than depending on dict insertion (i.e. on row order).
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    return [{"service": s, "count": c} for s, c in ranked[:limit]]


def get_activity_series(days: int = 30,
                        project: Optional[int | str] = None) -> List[dict]:
    """Scans and findings per day for the last *days* days (S8 P7).

    One entry per calendar day, oldest first, including days with no activity —
    the chart plots a time axis, and skipping empty days would compress a
    fortnight of silence into the same width as a busy afternoon, i.e. draw a
    trend that did not happen.

    Bucketed in SQL, which the encryption permits here and does not permit for
    the service and host aggregates above: the columns being grouped
    (`start_time`, `created_at`) are plaintext, since only `scans.target` is
    encrypted on this table. Findings are counted through `ports -> scans` and
    dated by *their scan*, because `vulnerabilities` carries no timestamp of its
    own — a finding is discovered the day the scan that saw it ran.

    Counts observations, not identities: the same telnet port found on eight
    days is eight points of activity, which is what an activity chart is
    reporting. `get_all_findings` is the one that reduces to one row per
    identity, and it answers a different question.
    """
    init_db()
    owner = current_owner()
    scope, scope_params = _project_scope(project, "s.project_id")

    # The window is computed here rather than in SQL so both queries below share
    # exactly one boundary; two `date('now', '-30 days')` calls could straddle
    # midnight and disagree about which day the series starts on.
    today = datetime.now().date()
    start = today - timedelta(days=days - 1)
    start_iso = start.isoformat()

    with _conn() as con:
        # DATE() over the same COALESCE the rest of the dashboard uses:
        # `created_at` is when the row was written, which is identical for a
        # batch of imported scans that actually ran days apart.
        scan_rows = con.execute(
            f"""SELECT DATE(COALESCE(s.start_time, s.created_at)) AS day,
                       COUNT(*) AS n
                FROM scans s
                WHERE s.owner = ?{scope}
                  AND DATE(COALESCE(s.start_time, s.created_at)) >= ?
                GROUP BY day""",
            (owner, *scope_params, start_iso),
        ).fetchall()

        finding_rows = con.execute(
            f"""SELECT DATE(COALESCE(s.start_time, s.created_at)) AS day,
                       COUNT(*) AS n
                FROM vulnerabilities v
                JOIN ports p ON p.id = v.port_id
                JOIN scans s ON s.id = p.scan_id
                WHERE s.owner = ?{scope}
                  AND DATE(COALESCE(s.start_time, s.created_at)) >= ?
                GROUP BY day""",
            (owner, *scope_params, start_iso),
        ).fetchall()

    scans_by_day = {r["day"]: r["n"] for r in scan_rows}
    finds_by_day = {r["day"]: r["n"] for r in finding_rows}

    series = []
    for offset in range(days):
        day = (start + timedelta(days=offset)).isoformat()
        series.append({
            "day": day,
            "scans": scans_by_day.get(day, 0),
            "findings": finds_by_day.get(day, 0),
        })
    return series


def get_activity_deltas(window: int = 7,
                        project: Optional[int | str] = None) -> dict:
    """Change in scans and findings vs the *window* days before that (S8 P7).

    The prototype's strip shows `7 ▲4` — a figure and how it moved. Movement
    needs a comparison period, and the honest one is the immediately preceding
    window of equal length: "this week vs last week", not "vs all time", which
    would make every figure on a growing install point up forever.

    Returns raw differences, not percentages. A percentage over a base of zero
    is undefined, and the base here is legitimately zero on any new project —
    "+4" says what happened; "+∞%" says nothing.
    """
    init_db()
    owner = current_owner()
    scope, scope_params = _project_scope(project, "s.project_id")

    today = datetime.now().date()
    current_start = (today - timedelta(days=window - 1)).isoformat()
    prior_start = (today - timedelta(days=window * 2 - 1)).isoformat()

    def _count(con, sql: str, lo: str, hi: Optional[str]) -> int:
        # `hi` is exclusive and None means "no upper bound" — the current
        # window runs to today and must include rows written later today.
        bound = " AND DATE(COALESCE(s.start_time, s.created_at)) < ?" if hi else ""
        params = [owner, *scope_params, lo] + ([hi] if hi else [])
        return con.execute(sql.format(bound=bound), params).fetchone()[0]

    scan_sql = (
        "SELECT COUNT(*) FROM scans s WHERE s.owner = ?" + scope +
        " AND DATE(COALESCE(s.start_time, s.created_at)) >= ?{bound}"
    )
    find_sql = (
        """SELECT COUNT(*) FROM vulnerabilities v
           JOIN ports p ON p.id = v.port_id
           JOIN scans s ON s.id = p.scan_id
           WHERE s.owner = ?""" + scope +
        " AND DATE(COALESCE(s.start_time, s.created_at)) >= ?{bound}"
    )

    with _conn() as con:
        scans_now = _count(con, scan_sql, current_start, None)
        scans_prior = _count(con, scan_sql, prior_start, current_start)
        finds_now = _count(con, find_sql, current_start, None)
        finds_prior = _count(con, find_sql, prior_start, current_start)

    return {
        "scans": scans_now - scans_prior,
        "findings": finds_now - finds_prior,
        "window": window,
    }


# ---------------------------------------------------------------------------
# Hosts: one row per machine, aggregated across scans (S8 P4)
# ---------------------------------------------------------------------------
#
# Everything below reads the *scan* history, not the `devices` table, and the
# distinction is the page's whole shape rather than an implementation detail.
#
# Argus holds two independent notions of a host. `devices` is network
# discovery's memory — MAC, vendor, device type — and carries no `project_id`,
# because discovery sweeps a network rather than running under an engagement
# (see `get_dashboard_stats`, which for the same reason never scopes
# `total_devices`). Scan targets do carry a project, and they are the only side
# holding ports and vulnerabilities. Since this page exists to answer "what is
# on this engagement's hosts", it is built on scan targets; a device row is
# read only to *enrich* a host that scans already found, and can never put a
# row on the page by itself. Sourcing rows from both would mean listing hosts
# that belong to no project on a page that claims to be filtered by one.
#
# The aggregation cannot be done in SQL. `scans.target`, `ports.service` and
# `vulnerabilities.name` are all encrypted with a fresh nonce per row (S7 1.5),
# so two rows holding the same host store different ciphertext and `GROUP BY
# target` returns one bucket per scan — the failure mode
# `get_service_distribution` documents, and the one already known to make
# `hosts_with_vulns` over-count on an encrypted database. Every query here
# therefore selects rows, decrypts them, and groups in Python. What stays in
# SQL is the owner and project filtering (plaintext columns, and the boundary
# that must not be reimplemented in Python) and the joins.


def _host_timestamp(row: Mapping[str, Any]) -> Optional[str]:
    """When a scan RAN, preferring `start_time` over the row's insert time.

    Same rule as the dashboard and the scans table: `created_at` is when the row
    was written, which is one instant for a batch of replayed scans that
    actually ran days apart. Every host date on the page flows through here so
    the three surfaces cannot disagree about the same scan.
    """
    return row["start_time"] or row["created_at"]


def get_hosts(project: Optional[int | str] = None) -> List[dict]:
    """One row per host across every scan, newest activity first (S8 P4).

    *project* scopes the list exactly as it scopes the dashboard — see
    `_project_scope` for the three states. A host appears once no matter how
    many times it was scanned; `scan_count` is how many times.

    Each row carries:

    * `host` — the scan target, which is what the operator recognises;
    * `open_ports` — distinct port numbers currently open, where "currently"
      means *as of that host's most recent scan*, not the union of every scan
      ever run. A port closed last week must stop being listed as open, and a
      union would keep it forever;
    * `finding_count` / `confirmed_count` — over the same latest scan, for the
      same reason;
    * `first_seen` / `last_seen` / `scan_count` — over all of its history;
    * `trend` — findings per scan, oldest to newest, for the sparkline.

    `vendor` and `mac` are filled in from `devices` when discovery has seen the
    same address, and are absent otherwise. They are enrichment: a host is on
    this page because a scan found it, never because a device row exists.
    """
    init_db()
    owner = current_owner()
    scope, scope_params = _project_scope(project, "s.project_id")

    with _conn() as con:
        # Scans first. Ordered oldest-first so the per-host reduction below can
        # treat "the last row seen" as the most recent scan, and so `trend`
        # comes out in chronological order without a second sort.
        scan_rows = con.execute(
            f"""SELECT s.id, s.target, s.start_time, s.created_at
                FROM scans s
                WHERE s.owner = ?{scope}
                ORDER BY COALESCE(s.start_time, s.created_at) ASC, s.id ASC""",
            (owner, *scope_params),
        ).fetchall()

        # Open ports per scan. Fetched for every scan in scope in one query
        # rather than per host: the alternative is N queries for N hosts, and
        # this page's whole point is that N is large.
        port_rows = con.execute(
            f"""SELECT p.scan_id, p.port
                FROM ports p
                JOIN scans s ON s.id = p.scan_id
                WHERE s.owner = ? AND p.state = 'open'{scope}""",
            (owner, *scope_params),
        ).fetchall()

        # Findings per scan, split by `confirmed`. That column is a plaintext
        # INTEGER (only the text columns are encrypted), so the split can be
        # counted in SQL — which is why this is a counting query while the two
        # above return rows.
        vuln_rows = con.execute(
            f"""SELECT p.scan_id AS scan_id,
                       COUNT(v.id) AS n,
                       COALESCE(SUM(v.confirmed), 0) AS confirmed
                FROM vulnerabilities v
                JOIN ports p ON p.id = v.port_id
                JOIN scans s ON s.id = p.scan_id
                WHERE s.owner = ?{scope}
                GROUP BY p.scan_id""",
            (owner, *scope_params),
        ).fetchall()

        # Per-finding ratings for the host risk score (`risk.host_risk`).
        # `cvss`, `severity` and `kev` are plaintext columns, so nothing here
        # needs decrypting.
        rating_rows = con.execute(
            f"""SELECT p.scan_id AS scan_id, p.port AS port,
                       v.cvss AS cvss, v.severity AS severity, v.kev AS kev
                FROM vulnerabilities v
                JOIN ports p ON p.id = v.port_id
                JOIN scans s ON s.id = p.scan_id
                WHERE s.owner = ?{scope}""",
            (owner, *scope_params),
        ).fetchall()

        device_rows = con.execute(
            "SELECT ip, mac, vendor, device_type FROM devices WHERE owner = ?",
            (owner,),
        ).fetchall()

    ports_by_scan: dict[int, set] = {}
    for row in port_rows:
        ports_by_scan.setdefault(row["scan_id"], set()).add(row["port"])

    vulns_by_scan = {
        row["scan_id"]: (int(row["n"]), int(row["confirmed"])) for row in vuln_rows
    }

    ratings_by_scan: dict[int, list] = {}
    for row in rating_rows:
        ratings_by_scan.setdefault(row["scan_id"], []).append({
            "port": row["port"], "cvss": row["cvss"],
            "severity": row["severity"] or "", "kev": bool(row["kev"]),
        })

    # Device enrichment, keyed by the decrypted IP. Built once for the whole
    # page; `ip` is encrypted, so this is another group-in-Python.
    devices_by_ip: dict[str, dict] = {}
    for row in device_rows:
        device = _dec_row("devices", row)
        ip = (device.get("ip") or "").strip()
        if ip:
            devices_by_ip[ip] = device

    hosts: dict[str, dict] = {}
    for row in scan_rows:
        target = _dec_row("scans", row)["target"]
        when = _host_timestamp(row)
        found, confirmed = vulns_by_scan.get(row["id"], (0, 0))

        host = hosts.get(target)
        if host is None:
            host = hosts[target] = {
                "host": target,
                "first_seen": when,
                "scan_count": 0,
                "trend": [],
            }
        host["scan_count"] += 1
        host["trend"].append(found)
        # Overwritten on every iteration, so what survives is the newest scan's
        # picture — the rows arrive oldest-first precisely so this works.
        host["last_seen"] = when
        host["last_scan_id"] = row["id"]
        host["open_ports"] = sorted(ports_by_scan.get(row["id"], ()))
        host["finding_count"] = found
        host["confirmed_count"] = confirmed
        host["risk_findings"] = ratings_by_scan.get(row["id"], [])

    out = []
    for host in hosts.values():
        host["port_count"] = len(host["open_ports"])
        device = devices_by_ip.get(host["host"])
        # Only ever added when discovery actually saw this address. An absent
        # key reads as "not known" in the template; a blank string would read
        # as "known to be nothing", which is a different and false claim.
        if device:
            host["mac"] = device.get("mac") or ""
            host["vendor"] = device.get("vendor") or ""
            host["device_type"] = device.get("device_type") or ""
        out.append(host)

    # Most recently seen first, then by host so equal timestamps have a stable
    # order rather than one that depends on dict insertion (i.e. on row order).
    out.sort(key=lambda h: (h["last_seen"] or "", h["host"]), reverse=True)
    return out


def get_host_detail(host: str, project: Optional[int | str] = None) -> Optional[dict]:
    """One host's full record: current ports, findings and scan history (S8 P4).

    Returns None when *host* has no scans in scope — which covers a host that
    does not exist, one belonging to another operator, and one outside the
    current project. They are deliberately indistinguishable, the same rule
    `get_scan` follows: telling them apart would confirm that a host exists for
    somebody.

    The matching cannot be a `WHERE target = ?`, because the column is
    encrypted per row. Every in-scope target is decrypted and compared here
    instead, which is the same trade every aggregate on this page makes.

    `ports` and `findings` describe the **latest** scan; `history` is every
    scan, newest first, each carrying what changed against the one before it —
    that delta is what makes the timeline worth reading rather than a list of
    dates.
    """
    init_db()
    owner = current_owner()
    scope, scope_params = _project_scope(project, "s.project_id")
    wanted = (host or "").strip()
    if not wanted:
        return None

    with _conn() as con:
        scan_rows = con.execute(
            f"""SELECT s.id, s.target, s.start_time, s.created_at, s.duration,
                       s.start_port, s.end_port, s.project_id
                FROM scans s
                WHERE s.owner = ?{scope}
                ORDER BY COALESCE(s.start_time, s.created_at) ASC, s.id ASC""",
            (owner, *scope_params),
        ).fetchall()

        # Decrypt-then-match, oldest first, so `history` can be built by walking
        # forward and comparing each scan with its predecessor.
        mine = [r for r in scan_rows if _dec_row("scans", r)["target"] == wanted]
        if not mine:
            return None

        scan_ids = [r["id"] for r in mine]
        placeholders = ",".join("?" * len(scan_ids))

        port_rows = con.execute(
            f"""SELECT scan_id, port, protocol, service, banner
                FROM ports
                WHERE scan_id IN ({placeholders}) AND state = 'open'
                ORDER BY port ASC""",
            scan_ids,
        ).fetchall()

        vuln_rows = con.execute(
            f"""SELECT v.id, v.port_id, v.name, v.cve, v.description,
                       v.confirmed, v.severity, v.cvss, v.kev, p.scan_id, p.port
                FROM vulnerabilities v
                JOIN ports p ON p.id = v.port_id
                WHERE p.scan_id IN ({placeholders})""",
            scan_ids,
        ).fetchall()

        device_rows = con.execute(
            "SELECT ip, mac, vendor, device_type, first_seen, last_seen "
            "FROM devices WHERE owner = ?",
            (owner,),
        ).fetchall()

    ports_by_scan: dict[int, list] = {}
    for row in port_rows:
        ports_by_scan.setdefault(row["scan_id"], []).append(_dec_row("ports", row))

    findings_by_scan: dict[int, list] = {}
    for row in vuln_rows:
        finding = _dec_row("vulnerabilities", row)
        findings_by_scan.setdefault(row["scan_id"], []).append(finding)

    latest = mine[-1]
    latest_ports = ports_by_scan.get(latest["id"], [])
    latest_findings = findings_by_scan.get(latest["id"], [])

    # History, newest first, each entry against its predecessor. Ports compare
    # as sets of numbers; findings compare as sets of names, since a finding's
    # row id changes on every rescan and would report everything as new.
    history = []
    for index in range(len(mine) - 1, -1, -1):
        row = mine[index]
        ports = {p["port"] for p in ports_by_scan.get(row["id"], [])}
        names = {f["name"] for f in findings_by_scan.get(row["id"], [])}

        entry = {
            "scan_id": row["id"],
            "when": _host_timestamp(row),
            "port_count": len(ports),
            "finding_count": len(names),
            "duration": row["duration"],
            "range": f"{row['start_port']}-{row['end_port']}",
        }
        if index > 0:
            previous = mine[index - 1]
            prev_ports = {p["port"] for p in ports_by_scan.get(previous["id"], [])}
            prev_names = {f["name"] for f in findings_by_scan.get(previous["id"], [])}
            entry["ports_opened"] = sorted(ports - prev_ports)
            entry["ports_closed"] = sorted(prev_ports - ports)
            entry["findings_new"] = sorted(names - prev_names)
            entry["findings_gone"] = sorted(prev_names - names)
        else:
            # The first scan has nothing to compare against. Left empty rather
            # than reported as "every port newly open", which would read as a
            # change on a baseline where nothing changed.
            entry["first"] = True
        history.append(entry)

    detail = {
        "host": wanted,
        "first_seen": _host_timestamp(mine[0]),
        "last_seen": _host_timestamp(latest),
        "scan_count": len(mine),
        "last_scan_id": latest["id"],
        "ports": latest_ports,
        "port_count": len(latest_ports),
        "findings": latest_findings,
        "finding_count": len(latest_findings),
        "confirmed_count": sum(1 for f in latest_findings if f.get("confirmed")),
        "history": history,
        "trend": [len(findings_by_scan.get(r["id"], [])) for r in mine],
    }

    for row in device_rows:
        device = _dec_row("devices", row)
        if (device.get("ip") or "").strip() == wanted:
            detail["mac"] = device.get("mac") or ""
            detail["vendor"] = device.get("vendor") or ""
            detail["device_type"] = device.get("device_type") or ""
            detail["device_first_seen"] = device.get("first_seen")
            detail["device_last_seen"] = device.get("last_seen")
            break

    return detail


# ---------------------------------------------------------------------------
# Findings across scans (S8 Phase 5)
# ---------------------------------------------------------------------------

# Worst first. `vulnerabilities.severity` is the scanner's own per-row rating
# and stays plaintext, so this ordering is a lookup rather than a decrypt — but
# it is applied in Python, because the rows have to be grouped by a decrypted
# identity before there is anything to sort.
#
# Public because the findings page sorts client-side on the same ranking: two
# copies of this mapping is two chances for the table to re-sort into a
# different order than the one the page was rendered in.
SEVERITY_RANK: dict[str, int] = {
    "critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4, "": 5,
}

# Anything the feed did not rate sorts below every rated finding. Not treated as
# harmless — `severity_class` refuses to colour it green for the same reason —
# only as unrankable.
SEVERITY_UNRATED: int = 5

# The vocabulary is `risk.py`'s, not a second scale (S8 P5 spec). `risk_bucket`
# maps a *count* to these labels; a finding's own `severity` column already
# holds one of them per row, which is what this page sorts on.
FINDING_STATES: tuple[str, ...] = ("open", "resolved")


def finding_identity(host: str, port: Optional[int], name: str,
                     owner: Optional[str] = None) -> str:
    """The stable key for one finding, across every scan that observes it.

    A finding is "the same finding" when it is the same *problem on the same
    place*: host, port and vulnerability name. Not the row id — a rescan writes
    a new row, which is exactly why resolve state cannot live on the row.

    Hashed rather than stored as a composite key for one reason: `host` and
    `name` are encrypted with a fresh nonce per write, so a composite lookup
    would never match itself. The digest is deterministic, so it can. This is
    the `devices.identity_key` trade — an opaque plaintext correlator whose
    components are encrypted — and the file it sits in is itself SQLCipher-
    encrypted per operator.

    *owner* is part of the digest, defaulting to the current operator. Without
    it two operators scanning the same router would share one identity, and
    resolving on one account would silently resolve on the other —
    `vulnerabilities` has no owner column to prevent that, since it inherits
    ownership through `ports -> scans`.

    A `None` port is distinct from port 0 by construction: it hashes as the
    empty string, and there is no port whose decimal form is empty.
    """
    who = current_owner() if owner is None else owner
    port_part = "" if port is None else str(port)
    raw = "\x1f".join((who, (host or "").strip(), port_part, (name or "").strip()))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _finding_states_by_key(con: sqlite3.Connection, owner: str) -> dict[str, dict]:
    """Every stored state for *owner*, keyed by identity.

    Read in one query and joined in Python rather than joined in SQL: the
    findings themselves cannot be grouped in SQL at all (their host and name are
    encrypted), so by the time there is an identity to match on, the rows are
    already in memory.
    """
    rows = con.execute(
        "SELECT identity_key, state, note, resolved_at, updated_at "
        "FROM finding_state WHERE owner = ?",
        (owner,),
    ).fetchall()
    return {r["identity_key"]: _dec_row("finding_state", r) for r in rows}


def get_all_findings(project: Optional[int | str] = None,
                     include_resolved: bool = True) -> List[dict]:
    """Every finding in scope, one row per identity, worst first (S8 P5).

    **One row per finding, not per observation.** A host scanned eight times
    with the same open telnet port is one finding here, seen eight times — the
    page answers "what is wrong in this engagement", and eight identical rows
    answer it eight times over. `times_seen` carries the count, `first_seen` and
    `last_seen` the span.

    What each row reports is the finding's **most recent** observation: severity
    and CVSS can change between scans as the feed is updated, and the newest
    reading is the one to act on. `scan_id` is likewise the latest scan that saw
    it, so the evidence link points at a scan whose findings still include it.

    `state` comes from `finding_state`, keyed on identity — which is what makes
    resolving survive a rescan. A finding nobody has touched has no row there
    and reads as `open`, the same way a pre-projects scan reads as Unassigned.

    `stale` marks a finding that the host's latest scan no longer reports.
    Deliberately not auto-resolved: a port that stopped answering may have been
    fixed, or may have been up for maintenance, and Argus cannot tell which. It
    is surfaced for the operator to close, not closed on their behalf.
    """
    init_db()
    owner = current_owner()
    scope, scope_params = _project_scope(project, "s.project_id")

    with _conn() as con:
        # Oldest first, so the per-identity reduction below can let each later
        # observation overwrite the earlier one and end holding the newest —
        # the same shape `get_hosts` uses, for the same reason.
        rows = con.execute(
            f"""SELECT v.id, v.name, v.cve, v.description, v.confirmed,
                       v.severity, v.cvss, v.kev,
                       p.port, p.service, p.scan_id,
                       s.target, s.start_time, s.created_at, s.project_id
                FROM vulnerabilities v
                JOIN ports p ON p.id = v.port_id
                JOIN scans s ON s.id = p.scan_id
                WHERE s.owner = ?{scope}
                ORDER BY COALESCE(s.start_time, s.created_at) ASC, s.id ASC""",
            (owner, *scope_params),
        ).fetchall()

        states = _finding_states_by_key(con, owner)

        # Which scan is each host's latest, so a finding can be marked stale
        # when the newest scan of its host no longer reports it. Computed from
        # the same scope, so "latest" means latest *in this project* — a
        # different project's scan of the same host must not silence a finding
        # here.
        scan_rows = con.execute(
            f"""SELECT s.id, s.target, s.start_time, s.created_at
                FROM scans s
                WHERE s.owner = ?{scope}
                ORDER BY COALESCE(s.start_time, s.created_at) ASC, s.id ASC""",
            (owner, *scope_params),
        ).fetchall()

    latest_scan_by_host: dict[str, int] = {}
    for row in scan_rows:
        # Ascending order means the last write wins, i.e. the newest scan.
        latest_scan_by_host[_dec_row("scans", row)["target"]] = row["id"]

    findings: dict[str, dict] = {}
    for row in rows:
        scan = _dec_row("scans", row)
        vuln = _dec_row("vulnerabilities", row)
        port = _dec_row("ports", row)

        host = (scan.get("target") or "").strip()
        name = (vuln.get("name") or "").strip()
        key = finding_identity(host, row["port"], name, owner=owner)
        when = _host_timestamp(row)

        finding = findings.get(key)
        if finding is None:
            finding = findings[key] = {
                "identity_key": key,
                "host": host,
                "port": row["port"],
                "name": name,
                "first_seen": when,
                "times_seen": 0,
            }
        finding["times_seen"] += 1
        # Everything below is the latest observation's reading, overwritten on
        # each pass because the rows arrive oldest-first.
        finding["last_seen"] = when
        finding["scan_id"] = row["scan_id"]
        finding["vuln_id"] = row["id"]
        finding["cve"] = vuln.get("cve") or ""
        finding["description"] = vuln.get("description") or ""
        finding["service"] = port.get("service") or ""
        finding["confirmed"] = bool(row["confirmed"])
        finding["severity"] = (row["severity"] or "").strip()
        finding["cvss"] = row["cvss"]
        finding["kev"] = bool(row["kev"])

    out = []
    for finding in findings.values():
        stored = states.get(finding["identity_key"])
        finding["state"] = (stored or {}).get("state") or "open"
        finding["note"] = (stored or {}).get("note") or ""
        finding["resolved_at"] = (stored or {}).get("resolved_at")
        # Seen by a scan that is not its host's most recent one: the latest
        # scan no longer reports it. Left for the operator to judge, never
        # auto-resolved — see the docstring.
        finding["stale"] = (
            latest_scan_by_host.get(finding["host"]) != finding["scan_id"]
        )
        if not include_resolved and finding["state"] == "resolved":
            continue
        out.append(finding)

    # Worst first, then most recent, then host/port so equal rows have a stable
    # order rather than one that depends on dict insertion. Resolved findings
    # sink below open ones at every severity: they are still readable, but they
    # are not what the page is for.
    out.sort(key=lambda f: (
        f["state"] == "resolved",
        SEVERITY_RANK.get((f["severity"] or "").lower(), SEVERITY_UNRATED),
        # CVSS descending within a severity band, so "High 8.8" outranks
        # "High 7.1". Negated rather than reverse-sorted: the key is a tuple and
        # only this element inverts.
        -(f["cvss"] or 0),
        f["last_seen"] or "",
        f["host"],
        f["port"] or 0,
    ))
    return out


def set_finding_state(identity_key: str, state: str, *, host: str = "",
                      port: Optional[int] = None, name: str = "",
                      note: str = "") -> Optional[dict]:
    """Resolve or reopen one finding, by identity (S8 P5).

    Returns the stored row, or None when *state* is not one of
    `FINDING_STATES` — an unrecognised state is a caller bug, and writing it
    would put a value in the column that no filter on the page can reach.

    An upsert on `(owner, identity_key)`, which is what makes this idempotent:
    resolving an already-resolved finding is a no-op rather than a second row,
    and the unique index enforces that rather than a read-then-write that two
    requests could interleave.

    `host`/`port`/`name` are stored for display only — the identity is already
    hashed into the key, and these let the resolved-findings list name what was
    closed even after the scan that found it is deleted. They are written on
    insert and refreshed on update, so a row created by an earlier call without
    them is completed by a later one that has them.

    `resolved_at` is set when closing and **cleared when reopening**: a reopened
    finding that kept its old timestamp would read as resolved-and-still-open at
    once, and the page's honesty rules do not allow a field that contradicts the
    state beside it.
    """
    if state not in FINDING_STATES:
        return None
    init_db()
    owner = current_owner()
    key = (identity_key or "").strip()
    if not key:
        return None

    now = datetime.now().isoformat()
    resolved_at = now if state == "resolved" else None

    with _conn() as con:
        con.execute(
            """
            INSERT INTO finding_state
                (identity_key, host, port, name, state, note, resolved_at,
                 created_at, updated_at, owner)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(owner, identity_key) DO UPDATE SET
                state       = excluded.state,
                note        = excluded.note,
                resolved_at = excluded.resolved_at,
                updated_at  = excluded.updated_at,
                -- Refreshed only when the caller actually supplied them, so an
                -- update that omits them cannot blank a row that has them.
                host        = COALESCE(NULLIF(excluded.host, ''), finding_state.host),
                name        = COALESCE(NULLIF(excluded.name, ''), finding_state.name),
                port        = COALESCE(excluded.port, finding_state.port)
            """,
            (
                key,
                _enc("finding_state", "host", (host or "").strip()),
                port,
                _enc("finding_state", "name", (name or "").strip()),
                state,
                _enc("finding_state", "note", (note or "").strip()),
                resolved_at,
                now,
                now,
                owner,
            ),
        )
        row = con.execute(
            "SELECT * FROM finding_state WHERE owner = ? AND identity_key = ?",
            (owner, key),
        ).fetchone()

    return _dec_row("finding_state", row)


def get_finding_state(identity_key: str) -> Optional[dict]:
    """One finding's stored state, or None if it has never been touched.

    None is not an error: an untouched finding is `open`, and callers read it
    that way rather than this function inventing a row that was never written.
    """
    init_db()
    with _conn() as con:
        row = con.execute(
            "SELECT * FROM finding_state WHERE owner = ? AND identity_key = ?",
            (current_owner(), (identity_key or "").strip()),
        ).fetchone()
    return _dec_row("finding_state", row)


def get_all_scans_with_vuln_count(project: Optional[int | str] = None) -> List[dict]:
    """Return all scan rows with an extra vuln_count column, newest first.

    *project* scopes the list to one engagement (S8 P3). `UNASSIGNED` returns
    the rows that predate projects, which is the only way to reach them once
    other projects exist — they must stay navigable, not become invisible
    history.

    Ordering falls back to `s.id DESC` because rows written before created_at was
    stored explicitly hold a UTC value truncated to whole seconds: two scans in
    the same second tie, and the tiebreak was arbitrary, so the newest scan did
    not reliably come first. Row id is monotonic per insert, which makes the sort
    total for old and new rows alike.
    """
    init_db()
    # Interpolated before GROUP BY, not appended to the statement: the scope is
    # a WHERE clause and everything after it here is aggregation and ordering.
    scope, scope_params = _project_scope(project, "s.project_id")
    with _conn() as con:
        rows = con.execute(
            f"""SELECT s.*,
                      COUNT(v.id) AS vuln_count
               FROM scans s
               LEFT JOIN ports p ON p.scan_id = s.id
               LEFT JOIN vulnerabilities v ON v.port_id = p.id
               WHERE s.owner = ?{scope}
               GROUP BY s.id
               ORDER BY s.created_at DESC, s.id DESC""",
            (current_owner(), *scope_params),
        ).fetchall()
    # Ordering is on created_at/id, both plaintext, so the sort is unaffected
    # by encryption and stays in SQL.
    return [_dec_row("scans", r) for r in rows]


def get_scan(scan_id: int) -> Optional[dict]:
    """Return a scan with nested ports and vulnerabilities, or None if not found."""
    init_db()
    with _conn() as con:
        # Owner-scoped: scan ids are sequential, so without this an operator
        # could read another's scan simply by asking for the next id.
        row = con.execute(
            "SELECT * FROM scans WHERE id = ? AND owner = ?",
            (scan_id, current_owner()),
        ).fetchone()
        if row is None:
            return None
        scan = _dec_row("scans", row)

        ports_rows = con.execute(
            "SELECT * FROM ports WHERE scan_id = ? ORDER BY port", (scan_id,)
        ).fetchall()

        ports = []
        for pr in ports_rows:
            port_dict = _dec_row("ports", pr)
            vuln_rows = con.execute(
                "SELECT * FROM vulnerabilities WHERE port_id = ?", (pr["id"],)
            ).fetchall()
            port_dict["vulnerabilities"] = [
                _dec_row("vulnerabilities", v) for v in vuln_rows
            ]
            ports.append(port_dict)

        scan["ports"] = ports
    return scan
