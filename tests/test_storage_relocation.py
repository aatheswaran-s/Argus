"""S7 Phase 1 (#4): runtime data lives in the OS user-data dir, not the repo.

Two things are being pinned here, and the second matters more than the first:

1. Paths resolve to the OS convention per platform, and ``ARGUS_DATA_DIR``
   still overrides them (every ``tests/audit_*.py`` depends on that override to
   redirect a subprocess it cannot monkeypatch).
2. The one-time migration is **non-destructive**. It copies, never moves; it
   never overwrites a file already at the destination; and it does not repeat.
   A migration that loses a pentester's scan history is worse than no
   migration at all, so each of those is asserted rather than assumed.
"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from backend.config.settings import Settings, _user_data_dir


# ---------------------------------------------------------------------------
# Path resolution
# ---------------------------------------------------------------------------

def test_runtime_dir_is_outside_the_project_tree():
    """The whole point of #4: a pip-installed app must not write into itself."""
    # No override in the ambient environment for this assertion to mean anything.
    if os.environ.get("ARGUS_DATA_DIR"):
        pytest.skip("ARGUS_DATA_DIR is set in this environment")
    project = Settings.PROJECT_ROOT.resolve()
    runtime = Settings._RUNTIME_DIR.resolve()
    assert project not in runtime.parents and runtime != project, (
        f"runtime data still inside the project tree: {runtime}"
    )


def test_reference_data_stays_in_the_install_tree():
    """The OUI table and vuln feed ship with the code and are never relocated.

    An audit pointed at a scratch dir still needs the real IEEE registry, or
    every vendor lookup it makes is meaningless.
    """
    project = Settings.PROJECT_ROOT.resolve()
    assert project in Settings.OUI_DB_PATH.resolve().parents
    assert project in Settings.VULN_FEED_DIR.resolve().parents


@pytest.mark.parametrize("system,env,expected_tail", [
    ("Windows", {"APPDATA": r"C:\Users\x\AppData\Roaming"}, ("AppData", "Roaming", "Argus")),
    ("Linux",   {"XDG_DATA_HOME": "/home/x/.local/share"},  (".local", "share", "argus")),
    ("Darwin",  {},                                          ("Library", "Application Support", "Argus")),
])
def test_user_data_dir_follows_os_convention(monkeypatch, system, env, expected_tail):
    monkeypatch.setattr("platform.system", lambda: system)
    for key in ("APPDATA", "XDG_DATA_HOME"):
        monkeypatch.delenv(key, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    parts = _user_data_dir().parts
    assert parts[-len(expected_tail):] == expected_tail


def test_env_override_still_wins(tmp_path):
    """The audit scripts' only lever — it must survive the relocation.

    Exercised in a subprocess rather than via ``importlib.reload``. Reloading
    the module rebinds ``Settings`` to a *new class object* while every module
    that did ``from … import Settings`` keeps the old one — so a later
    ``monkeypatch.setattr(Settings, …)`` patches a class nothing reads. That
    silently broke four ``test_vuln_feed`` tests when this file happened to run
    first, which is exactly the kind of order-dependent failure a fresh
    interpreter avoids.
    """
    import subprocess
    import sys

    code = (
        "from backend.config.settings import Settings as S;"
        "print(S.DB_PATH);print(S.RECORDS_DIR)"
    )
    out = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True, text=True,
        env={**os.environ, "ARGUS_DATA_DIR": str(tmp_path)},
        cwd=str(Settings.PROJECT_ROOT),
    )
    assert out.returncode == 0, out.stderr
    db_line, records_line = out.stdout.strip().splitlines()
    assert Path(db_line) == tmp_path / "database" / "backend.db"
    assert Path(records_line) == tmp_path / "records"


# ---------------------------------------------------------------------------
# Migration — the non-destructive guarantees
# ---------------------------------------------------------------------------

@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    """Settings pointed at a throwaway legacy tree + destination."""
    legacy, dest = tmp_path / "legacy", tmp_path / "userdata"
    for sub in ("database", "records", "exports", "logs"):
        (legacy / sub).mkdir(parents=True)
    monkeypatch.setattr(Settings, "_runtime_override", None)
    monkeypatch.setattr(Settings, "LEGACY_RUNTIME_DIR", legacy)
    monkeypatch.setattr(Settings, "_RUNTIME_DIR", dest)
    monkeypatch.setattr(Settings, "RECORDS_DIR", dest / "records")
    monkeypatch.setattr(Settings, "DB_DIR", dest / "database")
    monkeypatch.setattr(Settings, "EXPORTS_DIR", dest / "exports")
    monkeypatch.setattr(Settings, "LOGS_DIR", dest / "logs")
    monkeypatch.setattr(Settings, "MIGRATION_MARKER", dest / ".migrated")
    return legacy, dest


def test_migration_copies_database_and_records(sandbox):
    legacy, dest = sandbox
    (legacy / "database" / "backend.db").write_text("OLD")
    (legacy / "records" / "scan1.txt").write_text("r1")
    (legacy / "records" / "scan2.txt").write_text("r2")

    assert Settings.migrate_legacy_data() == {"database": 1, "records": 2}
    assert (dest / "database" / "backend.db").read_text() == "OLD"
    assert {p.name for p in (dest / "records").iterdir()} == {"scan1.txt", "scan2.txt"}


def test_migration_leaves_the_original_in_place(sandbox):
    """Copy, never move. A bad migration must cost the user nothing."""
    legacy, _ = sandbox
    (legacy / "database" / "backend.db").write_text("OLD")
    Settings.migrate_legacy_data()
    assert (legacy / "database" / "backend.db").read_text() == "OLD"


def test_migration_never_overwrites_live_data(sandbox):
    """If both sides hold a backend.db, the live one wins — always."""
    legacy, dest = sandbox
    (legacy / "database" / "backend.db").write_text("OLD")
    (dest / "database").mkdir(parents=True)
    (dest / "database" / "backend.db").write_text("LIVE")

    Settings.migrate_legacy_data()
    assert (dest / "database" / "backend.db").read_text() == "LIVE"


def test_migration_runs_only_once(sandbox):
    legacy, dest = sandbox
    (legacy / "records" / "scan1.txt").write_text("r1")
    assert Settings.migrate_legacy_data() == {"records": 1}

    # A second launch finds the marker and does nothing, even though the legacy
    # tree is still sitting there.
    (legacy / "records" / "scan2.txt").write_text("r2")
    assert Settings.migrate_legacy_data() == {}
    assert not (dest / "records" / "scan2.txt").exists()


def test_migration_skips_gitkeep(sandbox):
    """.gitkeep is packaging scaffolding, not the user's data."""
    legacy, dest = sandbox
    (legacy / "records" / ".gitkeep").write_text("")
    assert Settings.migrate_legacy_data() == {}
    assert not (dest / "records" / ".gitkeep").exists()


def test_migration_is_skipped_under_an_explicit_override(sandbox, monkeypatch):
    """A scratch dir is deliberate — never migrate real history into it."""
    legacy, dest = sandbox
    (legacy / "database" / "backend.db").write_text("OLD")
    monkeypatch.setattr(Settings, "_runtime_override", str(dest))

    assert Settings.migrate_legacy_data() == {}
    assert not (dest / "database" / "backend.db").exists()


def test_migration_marks_done_even_with_nothing_to_copy(sandbox):
    """A fresh install must not re-walk the tree on every launch."""
    _, dest = sandbox
    assert Settings.migrate_legacy_data() == {}
    assert Settings.MIGRATION_MARKER.exists()


def test_migration_never_raises_on_an_unreadable_source(sandbox, monkeypatch):
    """A failed copy costs the extra data, never the app's ability to start."""
    legacy, _ = sandbox
    (legacy / "records" / "scan1.txt").write_text("r1")

    def _boom(*a, **kw):
        raise OSError("permission denied")

    monkeypatch.setattr("shutil.copy2", _boom)
    assert Settings.migrate_legacy_data() == {}   # reported honestly as nothing moved
