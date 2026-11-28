-- Argus SQLite schema
-- Version: 1.0.0

CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    target      TEXT    NOT NULL,
    start_port  INTEGER NOT NULL,
    end_port    INTEGER NOT NULL,
    start_time  TEXT    NOT NULL,
    end_time    TEXT,
    duration    REAL,
    total_ports INTEGER,
    open_count  INTEGER,
    created_at  TEXT    DEFAULT (datetime('now')),
    -- S7 1.75: owning operator; '' predates accounts. `ports` and
    -- `vulnerabilities` deliberately have no owner of their own — they hang off
    -- this row by foreign key and inherit it, so there is one source of truth.
    owner       TEXT    NOT NULL DEFAULT ''
);

-- S8 P1: engagements. A scan belongs to at most one project, and the project is
-- what makes an aggregate mean something — "108 open ports" summed across a
-- home router and a client's /24 is a number with no referent.
--
-- Owner-scoped like every other user table: a project belongs to one operator.
--
-- NOTE: `scans.project_id` is added by `_migrate_project_columns`, not declared
-- on the `scans` table above. This script also runs against pre-S8 databases,
-- and `CREATE TABLE IF NOT EXISTS` will not alter one that already exists — so
-- the column has to arrive by ALTER TABLE, exactly as `owner` did.
CREATE TABLE IF NOT EXISTS projects (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT    NOT NULL,
    client     TEXT    DEFAULT '',
    status     TEXT    NOT NULL DEFAULT 'active',  -- active|paused|done
    colour     TEXT    DEFAULT '',
    notes      TEXT    DEFAULT '',
    created_at TEXT    NOT NULL,
    owner      TEXT    NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS ports (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id  INTEGER NOT NULL,
    port     INTEGER NOT NULL,
    protocol TEXT    DEFAULT 'tcp',
    state    TEXT    DEFAULT 'open',
    service  TEXT,
    banner   TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    port_id     INTEGER NOT NULL,
    name        TEXT    NOT NULL,
    cve         TEXT,
    description TEXT,
    confirmed   INTEGER DEFAULT 0,
    cvss        REAL,               -- CVSS base score from the synced feed
    severity    TEXT    DEFAULT '', -- Critical / High / Medium / Low
    kev         INTEGER DEFAULT 0,  -- listed in CISA Known Exploited Vulnerabilities
    FOREIGN KEY (port_id) REFERENCES ports(id) ON DELETE CASCADE
);

-- S8 P5: resolve state for a finding, keyed on the finding's IDENTITY rather
-- than on any one observation of it.
--
-- The distinction is the whole point of this table. A `vulnerabilities` row
-- belongs to one scan and IS the record of what that scan saw; rescan the host
-- and a second row is written. Putting `state` on that row would mean "resolved
-- in scan #541" — the next scan resurrects everything the operator just closed,
-- which is the failure mode Phase 5's blocking question was about.
--
-- The alternative considered and rejected was to make a rescan UPDATE the
-- previous row in place. That keeps state on the finding, but leaves the new
-- scan owning no vulnerability rows at all — which breaks the Hosts page
-- timeline (it diffs per-scan finding sets by name) and makes an old scan
-- appear to contain findings discovered after it ran. History stays truthful
-- here; only the operator's conclusion is stored per-identity.
--
-- `identity_key` is a plaintext opaque correlator, exactly like
-- `devices.identity_key` and for exactly the same reason: it is looked up with
-- `WHERE identity_key = ?`, and the columns it is built from (`host`, `name`)
-- are encrypted with a fresh nonce per write, so an encrypted key could never
-- match itself. Its components are stored encrypted alongside it for display,
-- so the recon value is protected and what remains queryable is opaque.
--
-- `owner` is part of the identity, not decoration: `vulnerabilities` has no
-- owner column of its own (it inherits one through ports -> scans), so an
-- identity without it would let one operator's rescan flip another's state.
CREATE TABLE IF NOT EXISTS finding_state (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    identity_key TEXT    NOT NULL,        -- sha256 of owner|host|port|name
    host         TEXT    NOT NULL,        -- encrypted; display only
    port         INTEGER,                 -- NULL for a host-level finding
    name         TEXT    NOT NULL,        -- encrypted; display only
    state        TEXT    NOT NULL DEFAULT 'open',  -- open|resolved
    note         TEXT    DEFAULT '',      -- encrypted; why it was closed
    resolved_at  TEXT,                    -- NULL while open
    created_at   TEXT    NOT NULL,
    updated_at   TEXT    NOT NULL,
    owner        TEXT    NOT NULL DEFAULT ''
);

-- S2 B: device memory. One row per distinct device, identified by MAC where
-- known (stable per-SSID even under randomization, per the S2 finding) and by
-- IP otherwise (remote targets, ARP-blind hosts). Accumulates across scans so
-- a device's history survives past any single discovery run.
CREATE TABLE IF NOT EXISTS devices (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    -- S7 1.75: NOT globally unique any more. Two operators who scan the same
    -- router each need their own row, so uniqueness is (owner, identity_key),
    -- enforced by idx_devices_owner_identity below.
    identity_key   TEXT    NOT NULL,        -- "mac:<mac>" or "ip:<ip>"
    mac            TEXT    DEFAULT '',
    ip             TEXT    NOT NULL,        -- most recently observed IP
    device_type    TEXT    DEFAULT '',
    vendor         TEXT    DEFAULT '',
    names          TEXT    DEFAULT '[]',    -- JSON array, every distinct name ever observed
    services       TEXT    DEFAULT '[]',    -- JSON array, every distinct "port/proto" ever seen open
    first_seen     TEXT    NOT NULL,
    last_seen      TEXT    NOT NULL,
    sighting_count INTEGER DEFAULT 0,
    -- S7 1.75: which operator this row belongs to. '' means it predates
    -- accounts; the first account created claims those rows.
    owner          TEXT    NOT NULL DEFAULT ''
);

-- S6 6.1: findings. What the *operator* concluded about a device, as opposed to
-- what a probe observed — the note that today lives in Notepad, bound to the
-- host it is about and therefore exportable with it (6.2).
--
-- Keyed on devices.identity_key, not on IP: a finding written about a phone
-- must still be that phone's finding after DHCP hands it a new address, which
-- is the same reason tags and sightings key this way. The FK is declared
-- against the UNIQUE identity_key column so ON DELETE CASCADE can reap a
-- device's findings with it, rather than leaving orphans keyed to nothing.
--
-- A device must be sighted before it can be annotated (the FK enforces it),
-- which is deliberate: a finding about a host Argus has never seen has no
-- device row to hang provenance off, and silently creating one would invent a
-- device that no scan ever found.
-- S7 1.75: the FK to devices(identity_key) is gone. Once several operators may
-- each hold a row for the same host, identity_key can no longer be globally
-- UNIQUE, and SQLite requires an FK's target to be unique — keeping it would
-- make every findings write fail with "foreign key mismatch".
--
-- Both behaviours it provided are preserved in code rather than lost:
-- `add_finding` refuses a finding whose device is not visible to the caller
-- (the orphan check), and `delete_device` deletes a device's findings with it
-- (the cascade). Scoping is by (owner, identity_key) throughout.
CREATE TABLE IF NOT EXISTS findings (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    identity_key TEXT    NOT NULL,
    title        TEXT    NOT NULL,
    severity     TEXT    NOT NULL DEFAULT 'info', -- info|low|medium|high|critical
    body         TEXT    DEFAULT '',
    created_at   TEXT    NOT NULL,
    updated_at   TEXT    NOT NULL,
    owner        TEXT    NOT NULL DEFAULT ''   -- S7 1.75, as above
);

-- Findings are always read for one device at a time (the detail panel) or
-- grouped by device (the 6.2 export), never scanned globally.
CREATE INDEX IF NOT EXISTS idx_findings_device ON findings(identity_key);

-- NOTE: the (owner, identity_key) unique index that replaces the old global
-- UNIQUE on devices.identity_key is created in `_migrate_owner_columns`, not
-- here. This script also runs against databases created before 1.75, whose
-- `devices` table has no `owner` column yet — indexing it here would fail with
-- "no such column: owner" before the migration that adds it ever runs.
