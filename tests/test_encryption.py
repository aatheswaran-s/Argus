"""S7 Phase 1.5: encryption at rest — passphrase gate, field cipher, migration.

The load-bearing assertion in this file is `test_database_file_has_no_plaintext_recon`:
everything else can pass while the feature still fails at its one job, which is
that a copied `backend.db` must not surrender the network it describes. That
test greps the actual bytes on disk rather than trusting the API round-trip.

Two regressions found while building the phase are pinned here so they cannot
come back silently:

* **Freelist residue** — after migrating a plaintext database, UPDATE leaves the
  old values in freed pages, greppable in the file. `encrypt_existing_database`
  VACUUMs; `test_migration_leaves_no_plaintext_residue` proves it.
* **Non-interactive hang** — `getpass` on Windows reads the console directly and
  never sees redirected stdin, so an unattended run blocked forever.
  `test_prompt_times_out_instead_of_hanging` pins the bounded wait.
"""
from __future__ import annotations

import importlib
import json
import sqlite3
from datetime import datetime
from pathlib import Path

import pytest

from backend.security import crypto
from backend.security.crypto import (
    CipherError,
    decrypt_field,
    derive_key,
    encrypt_field,
    is_ciphertext,
    new_salt,
    verifier_for,
    verify_passphrase,
)


PASSPHRASE = "a-test-passphrase"
OTHER_PASSPHRASE = "a-different-passphrase"

# Distinctive strings so a grep of the raw file cannot match by accident.
SECRET_TARGET = "203.0.113.77"
SECRET_BANNER = "OpenSSH_9.3 UNIQUEBANNERMARKER"
SECRET_FINDING = "UNIQUEFINDINGMARKER default credentials"


@pytest.fixture()
def argus_env(tmp_path, monkeypatch):
    """An isolated Argus data dir with the vault and DB modules pointed at it.

    `Settings` reads `ARGUS_DATA_DIR` at import time (see settings.py), so the
    class attributes are patched directly — setting the env var alone would not
    affect an already-imported Settings.
    """
    from backend.config import settings as settings_mod
    from backend.security import vault

    db_dir = tmp_path / "database"
    db_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(settings_mod.Settings, "_RUNTIME_DIR", tmp_path, raising=False)
    monkeypatch.setattr(settings_mod.Settings, "DB_DIR", db_dir, raising=False)
    monkeypatch.setattr(settings_mod.Settings, "DB_PATH", db_dir / "backend.db", raising=False)
    monkeypatch.setattr(settings_mod.Settings, "SESSIONS_DIR", tmp_path / "sessions", raising=False)
    monkeypatch.setattr(settings_mod.Settings, "EXPORTS_DIR", tmp_path / "exports", raising=False)
    monkeypatch.setattr(settings_mod.Settings, "RECORDS_DIR", tmp_path / "records", raising=False)
    monkeypatch.setattr(settings_mod.Settings, "LOGS_DIR", tmp_path / "logs", raising=False)
    # A migration from the real user dir would drag real data into the test.
    monkeypatch.setattr(settings_mod.Settings, "migrate_legacy_data", staticmethod(lambda: {}))

    vault.lock()
    yield tmp_path
    vault.lock()


def _save_secret_scan():
    """Persist one scan carrying every marker string."""
    from backend.core.models import PortResult, ScanMeta, ScanResult
    from backend.database import db

    meta = ScanMeta(target=SECRET_TARGET, start_port=1, end_port=100,
                    start_time=datetime.now())
    meta.end_time = datetime.now()
    meta.duration = 1.0
    meta.total_ports = 100
    meta.open_count = 1
    return db.save_scan(ScanResult(
        meta=meta,
        ports=[PortResult(port=22, protocol="tcp", state="open",
                          service="ssh", banner=SECRET_BANNER)],
    ))


# ---------------------------------------------------------------------------
# Crypto primitives
# ---------------------------------------------------------------------------

def test_encrypt_decrypt_round_trip():
    key = derive_key(PASSPHRASE, new_salt())
    assert decrypt_field(encrypt_field(SECRET_BANNER, key), key) == SECRET_BANNER


def test_wrong_key_cannot_decrypt():
    """The core promise: another passphrase yields nothing, and fails loudly."""
    salt = new_salt()
    blob = encrypt_field(SECRET_TARGET, derive_key(PASSPHRASE, salt))
    with pytest.raises(CipherError):
        decrypt_field(blob, derive_key(OTHER_PASSPHRASE, salt))


def test_same_plaintext_encrypts_differently_each_time():
    """Fresh nonce per write. Equal ciphertexts would leak equality between
    rows — an attacker could tell which hosts share a banner without decrypting."""
    key = derive_key(PASSPHRASE, new_salt())
    assert encrypt_field("ssh", key) != encrypt_field("ssh", key)


def test_tampered_ciphertext_is_rejected():
    """GCM authenticates: a modified file is detected, not silently misread."""
    key = derive_key(PASSPHRASE, new_salt())
    blob = encrypt_field(SECRET_BANNER, key)
    flipped = blob[:-2] + ("00" if blob[-2:] != "00" else "11")
    with pytest.raises(CipherError):
        decrypt_field(flipped, key)


def test_null_and_empty_pass_through_unchanged():
    """NULL must stay NULL or every IS NULL check and LEFT JOIN changes meaning."""
    key = derive_key(PASSPHRASE, new_salt())
    assert encrypt_field(None, key) is None
    assert encrypt_field("", key) == ""
    assert decrypt_field(None, key) is None


def test_encrypting_twice_does_not_double_wrap():
    """Migration must be re-runnable; double-wrapping would corrupt on read."""
    key = derive_key(PASSPHRASE, new_salt())
    once = encrypt_field(SECRET_TARGET, key)
    assert encrypt_field(once, key) == once
    assert decrypt_field(once, key) == SECRET_TARGET


def test_plaintext_value_passes_through_decrypt():
    """Rows written before encryption stay readable — a half-migrated table works."""
    key = derive_key(PASSPHRASE, new_salt())
    assert decrypt_field("legacy-plaintext", key) == "legacy-plaintext"
    assert not is_ciphertext("legacy-plaintext")


def test_same_passphrase_different_salt_gives_different_key():
    """Per-vault salt: one cracked vault must not unlock another."""
    assert derive_key(PASSPHRASE, new_salt()) != derive_key(PASSPHRASE, new_salt())


def test_verifier_accepts_only_its_own_key():
    salt = new_salt()
    key = derive_key(PASSPHRASE, salt)
    verifier = verifier_for(key)
    assert verify_passphrase(verifier, key)
    assert not verify_passphrase(verifier, derive_key(OTHER_PASSPHRASE, salt))


def test_kdf_parameters_meet_the_documented_floor():
    """The chosen cost is a security property, so it is pinned rather than left
    to drift. Loosening it should require editing this assertion on purpose."""
    assert crypto.ARGON2_MEMORY_COST >= 131072   # >= 128 MiB
    assert crypto.ARGON2_TIME_COST >= 3
    assert crypto.ARGON2_KEY_LEN == 32           # AES-256


# ---------------------------------------------------------------------------
# Vault
# ---------------------------------------------------------------------------

def test_initialize_then_unlock(argus_env):
    from backend.security import vault

    key = vault.initialize(PASSPHRASE)
    vault.lock()
    assert not vault.is_unlocked()
    assert vault.unlock(PASSPHRASE) == key


def test_unlock_with_wrong_passphrase_raises_and_stays_locked(argus_env):
    from backend.security import vault
    from backend.security.crypto import InvalidPassphrase

    vault.initialize(PASSPHRASE)
    vault.lock()
    with pytest.raises(InvalidPassphrase):
        vault.unlock(OTHER_PASSPHRASE)
    assert not vault.is_unlocked()


def test_vault_file_holds_no_passphrase_or_key(argus_env):
    """The header is stored in the clear, so it must not contain the secret."""
    from backend.security import vault

    key = vault.initialize(PASSPHRASE)
    raw = vault.vault_path().read_text(encoding="utf-8")
    assert PASSPHRASE not in raw
    assert key.hex() not in raw
    header = json.loads(raw)
    assert header["kdf"] == "argon2id"
    assert set(header) >= {"salt", "verifier", "time_cost", "memory_cost"}


def test_initialize_refuses_to_overwrite_existing_vault(argus_env):
    """Overwriting the salt would orphan every encrypted row on disk."""
    from backend.security import vault

    vault.initialize(PASSPHRASE)
    with pytest.raises(FileExistsError):
        vault.initialize(OTHER_PASSPHRASE)


def test_vault_refuses_newer_format_version(argus_env):
    """Same rule as the .argus loader: refuse the future rather than misread it."""
    from backend.security import vault

    vault.initialize(PASSPHRASE)
    header = json.loads(vault.vault_path().read_text(encoding="utf-8"))
    header["version"] = vault.VAULT_VERSION + 1
    vault.vault_path().write_text(json.dumps(header), encoding="utf-8")
    vault.lock()
    with pytest.raises(vault.VaultLocked):
        vault.unlock(PASSPHRASE)


def test_unlock_honours_parameters_recorded_in_the_header(argus_env, monkeypatch):
    """A vault made under older costs must still open after defaults are raised."""
    from backend.security import vault

    vault.initialize(PASSPHRASE)
    vault.lock()
    monkeypatch.setattr(crypto, "ARGON2_MEMORY_COST", crypto.ARGON2_MEMORY_COST * 2)
    monkeypatch.setattr(crypto, "ARGON2_TIME_COST", crypto.ARGON2_TIME_COST + 1)
    assert vault.unlock(PASSPHRASE)  # header params win over the new defaults


def test_require_key_raises_when_locked(argus_env):
    from backend.security import vault

    vault.initialize(PASSPHRASE)
    vault.lock()
    with pytest.raises(vault.VaultLocked):
        vault.require_key()


# ---------------------------------------------------------------------------
# Database round-trip and the on-disk guarantee
# ---------------------------------------------------------------------------

def test_scan_round_trips_through_encrypted_database(argus_env):
    from backend.database import db
    from backend.security import vault

    vault.initialize(PASSPHRASE)
    scan_id = _save_secret_scan()
    got = db.get_scan(scan_id)
    assert got["target"] == SECRET_TARGET
    assert got["ports"][0]["banner"] == SECRET_BANNER
    assert got["ports"][0]["service"] == "ssh"


def test_database_file_has_no_plaintext_recon(argus_env):
    """THE test for this phase: the bytes on disk must not name the target.

    Read as bytes and searched directly — an API round-trip proves the app can
    read its data, not that a thief cannot.
    """
    from backend.config.settings import Settings
    from backend.security import vault

    vault.initialize(PASSPHRASE)
    _save_secret_scan()

    raw = Settings.DB_PATH.read_bytes()
    for secret in (SECRET_TARGET, SECRET_BANNER):
        assert secret.encode() not in raw, f"{secret!r} is readable in {Settings.DB_PATH}"


def test_rows_on_disk_are_actually_ciphertext(argus_env):
    """Reading the columns raw proves encryption, not just absence of a substring."""
    from backend.config.settings import Settings
    from backend.security import vault

    vault.initialize(PASSPHRASE)
    _save_secret_scan()

    con = sqlite3.connect(str(Settings.DB_PATH))
    try:
        target = con.execute("SELECT target FROM scans").fetchone()[0]
        banner = con.execute("SELECT banner FROM ports").fetchone()[0]
    finally:
        con.close()
    assert is_ciphertext(target) and is_ciphertext(banner)


def test_locked_vault_cannot_read_back_secrets(argus_env):
    """Wrong passphrase → nothing decrypts. The data is inert without the key."""
    from backend.database import db
    from backend.security import vault

    vault.initialize(PASSPHRASE)
    scan_id = _save_secret_scan()
    vault.lock()

    got = db.get_scan(scan_id)
    assert got["target"] != SECRET_TARGET
    assert is_ciphertext(got["target"])


def test_devices_findings_and_tags_round_trip(argus_env):
    """The JSON columns are the fiddly ones: encrypted as strings, parsed after."""
    from backend.database import db
    from backend.security import vault

    vault.initialize(PASSPHRASE)

    class _Host:
        ip = "203.0.113.20"
        mac = "aa:bb:cc:11:22:33"
        hostname = "UNIQUEHOSTMARKER"
        vendor = "Cisco"
        device_type = "router"
        open_ports = [443]
        custom_name = ""
        mdns_name = ""

    db.record_sighting(_Host())
    key = "mac:aa:bb:cc:11:22:33"
    db.set_device_tags(key, ["crown-jewel"])
    db.add_finding(key, SECRET_FINDING, "high", "body UNIQUEBODYMARKER")

    device = db.get_device(key)
    assert device["ip"] == "203.0.113.20"
    assert device["vendor"] == "Cisco"
    assert device["names"] == ["UNIQUEHOSTMARKER"]
    assert device["tags"] == ["crown-jewel"]

    finding = db.get_findings(key)[0]
    assert finding["title"] == SECRET_FINDING
    assert finding["body"] == "body UNIQUEBODYMARKER"

    from backend.config.settings import Settings
    raw = Settings.DB_PATH.read_bytes()
    for secret in ("UNIQUEHOSTMARKER", "crown-jewel", "UNIQUEBODYMARKER", "Cisco"):
        assert secret.encode() not in raw, f"{secret!r} readable on disk"


def test_sighting_merge_preserves_history_across_runs(argus_env):
    """The merge path decrypts stored JSON before merging; if it did not, a
    device's accumulated names would be lost on its second sighting."""
    from backend.database import db
    from backend.security import vault

    vault.initialize(PASSPHRASE)

    class _Host:
        ip = "203.0.113.30"
        mac = "aa:bb:cc:44:55:66"
        hostname = "first-name"
        vendor = ""
        device_type = ""
        open_ports = [22]
        custom_name = ""
        mdns_name = ""

    db.record_sighting(_Host())
    _Host.hostname = "second-name"
    _Host.open_ports = [80]
    db.record_sighting(_Host())

    device = db.get_device("mac:aa:bb:cc:44:55:66")
    assert device["names"] == ["first-name", "second-name"]
    assert set(device["services"]) == {"22/tcp", "80/tcp"}
    assert device["sighting_count"] == 2


def test_service_distribution_groups_after_decryption(argus_env):
    """`GROUP BY service` in SQL would bucket per-row once values are encrypted
    (every row has its own nonce). Grouping must happen after decryption."""
    from backend.database import db
    from backend.security import vault

    vault.initialize(PASSPHRASE)
    _save_secret_scan()
    _save_secret_scan()

    dist = db.get_service_distribution()
    assert dist == [{"service": "ssh", "count": 2}], dist


def test_dashboard_and_history_decrypt_targets(argus_env):
    from backend.database import db
    from backend.security import vault

    vault.initialize(PASSPHRASE)
    _save_secret_scan()

    assert db.get_dashboard_stats()["last_scan_target"] == SECRET_TARGET
    assert db.get_all_scans_with_vuln_count()[0]["target"] == SECRET_TARGET


def test_database_without_vault_behaves_exactly_as_before(argus_env):
    """Phase 1.5 is opt-in: no passphrase means unchanged, plaintext behaviour."""
    from backend.config.settings import Settings
    from backend.database import db

    scan_id = _save_secret_scan()
    assert db.get_scan(scan_id)["target"] == SECRET_TARGET
    assert SECRET_TARGET.encode() in Settings.DB_PATH.read_bytes()


# ---------------------------------------------------------------------------
# Migration of an existing plaintext database
# ---------------------------------------------------------------------------

def test_migration_encrypts_existing_rows(argus_env):
    from backend.config.settings import Settings
    from backend.database import db
    from backend.security import vault
    from backend.security.migrate import encrypt_existing_database

    scan_id = _save_secret_scan()                      # plaintext, pre-1.5
    assert SECRET_TARGET.encode() in Settings.DB_PATH.read_bytes()

    key = vault.initialize(PASSPHRASE)
    counts = encrypt_existing_database(key)

    assert counts.get("scans") == 1 and counts.get("ports") == 1
    assert db.get_scan(scan_id)["target"] == SECRET_TARGET


def test_migration_leaves_no_plaintext_copy_beside_the_database(argus_env):
    """S7 Phase 1.75: Phase 1.5 kept the pre-encryption original as a `.bak`.

    That file was a full plaintext copy of every target, banner and finding,
    sitting next to the database it was supposed to protect. Nothing may write
    one now — so this asserts on the *directory*, not on the old filename: a
    differently-named copy would be the same leak.
    """
    from backend.config.settings import Settings
    from backend.security import vault
    from backend.security.migrate import encrypt_existing_database

    _save_secret_scan()
    encrypt_existing_database(vault.initialize(PASSPHRASE))

    db_path = Settings.DB_PATH
    for sibling in db_path.parent.iterdir():
        if not sibling.is_file():
            continue
        raw = sibling.read_bytes()
        assert SECRET_TARGET.encode() not in raw, f"plaintext target in {sibling.name}"
        assert SECRET_BANNER.encode() not in raw, f"plaintext banner in {sibling.name}"


def test_migration_leaves_no_plaintext_residue(argus_env):
    """Regression: UPDATE frees the old page without erasing it, so the original
    plaintext stayed greppable in the file until VACUUM rebuilt it."""
    from backend.config.settings import Settings
    from backend.security import vault
    from backend.security.migrate import encrypt_existing_database

    _save_secret_scan()
    encrypt_existing_database(vault.initialize(PASSPHRASE))

    raw = Settings.DB_PATH.read_bytes()
    assert SECRET_BANNER.encode() not in raw, "freed pages still hold plaintext"
    assert SECRET_TARGET.encode() not in raw


def test_migration_is_idempotent(argus_env):
    from backend.security import vault
    from backend.security.migrate import encrypt_existing_database

    _save_secret_scan()
    key = vault.initialize(PASSPHRASE)
    encrypt_existing_database(key)

    counts = encrypt_existing_database(key)
    assert counts == {}


def test_change_passphrase_rekeys_data(argus_env):
    from backend.database import db
    from backend.security import vault
    from backend.security.crypto import InvalidPassphrase
    from backend.security.migrate import rekey_database

    vault.initialize(PASSPHRASE)
    scan_id = _save_secret_scan()

    new_key, old_key = vault.change_passphrase(PASSPHRASE, OTHER_PASSPHRASE)
    rekey_database(old_key, new_key)

    vault.lock()
    with pytest.raises(InvalidPassphrase):
        vault.unlock(PASSPHRASE)          # the old passphrase is dead
    vault.unlock(OTHER_PASSPHRASE)
    assert db.get_scan(scan_id)["target"] == SECRET_TARGET


# ---------------------------------------------------------------------------
# .argus capture files
# ---------------------------------------------------------------------------

def _nodes():
    return [{"ip": "203.0.113.90", "hostname": "UNIQUECAPTUREMARKER", "open_ports": [22]}]


def test_session_file_is_encrypted_and_round_trips(argus_env, tmp_path):
    from backend.core.discovery.session import load_session, save_session
    from backend.security import vault

    vault.initialize(PASSPHRASE)
    path = save_session(_nodes(), tmp_path / "cap.argus", {}, {}, embed_findings=False)

    raw = path.read_text(encoding="utf-8")
    assert "UNIQUECAPTUREMARKER" not in raw
    # The envelope stays identifiable so a locked file can be explained, not
    # reported as corrupt.
    assert json.loads(raw)["encrypted"] is True
    assert load_session(path)["nodes"][0]["hostname"] == "UNIQUECAPTUREMARKER"


def test_encrypted_session_refuses_to_load_while_locked(argus_env, tmp_path):
    from backend.core.discovery.session import SessionError, load_session, save_session
    from backend.security import vault

    vault.initialize(PASSPHRASE)
    path = save_session(_nodes(), tmp_path / "cap.argus", {}, {}, embed_findings=False)
    vault.lock()

    with pytest.raises(SessionError, match="encrypted"):
        load_session(path)


def test_session_saved_without_vault_still_loads(argus_env, tmp_path):
    """Pre-1.5 captures keep opening — the format change is backward compatible."""
    from backend.core.discovery.session import load_session, save_session

    path = save_session(_nodes(), tmp_path / "plain.argus", {}, {}, embed_findings=False)
    assert "UNIQUECAPTUREMARKER" in path.read_text(encoding="utf-8")
    assert load_session(path)["nodes"][0]["hostname"] == "UNIQUECAPTUREMARKER"


def test_session_from_another_passphrase_is_refused(argus_env, tmp_path):
    from backend.core.discovery.session import SessionError, load_session, save_session
    from backend.security import vault

    vault.initialize(PASSPHRASE)
    path = save_session(_nodes(), tmp_path / "cap.argus", {}, {}, embed_findings=False)

    # A different operator's key: same file, no access.
    vault.lock()
    vault._key = derive_key(OTHER_PASSPHRASE, new_salt())
    with pytest.raises(SessionError, match="different passphrase|modified"):
        load_session(path)


# ---------------------------------------------------------------------------
# CLI / headless behaviour
# ---------------------------------------------------------------------------

def test_ensure_unlocked_is_a_noop_without_a_vault(argus_env):
    """No passphrase set → False, and Argus carries on exactly as before."""
    from backend.security.prompt import ensure_unlocked

    assert ensure_unlocked() is False


def test_ensure_unlocked_uses_the_environment_variable(argus_env, monkeypatch):
    from backend.security import vault
    from backend.security.prompt import ensure_unlocked

    vault.initialize(PASSPHRASE)
    vault.lock()
    monkeypatch.setenv(vault.PASSPHRASE_ENV, PASSPHRASE)
    assert ensure_unlocked() is True
    assert vault.is_unlocked()


def test_wrong_environment_passphrase_raises_rather_than_prompting(argus_env, monkeypatch):
    """A bad env var is a config error; falling through to a prompt would mask it."""
    from backend.security import vault
    from backend.security.crypto import InvalidPassphrase
    from backend.security.prompt import ensure_unlocked

    vault.initialize(PASSPHRASE)
    vault.lock()
    monkeypatch.setenv(vault.PASSPHRASE_ENV, OTHER_PASSPHRASE)
    with pytest.raises(InvalidPassphrase):
        ensure_unlocked()


def test_prompt_times_out_instead_of_hanging(argus_env, monkeypatch):
    """Regression: `getpass` on Windows reads the console directly and never
    sees redirected stdin, so an unattended run blocked forever. The bounded
    wait is what guarantees the process exits."""
    import backend.security.prompt as prompt_mod
    from backend.security import vault

    vault.initialize(PASSPHRASE)
    vault.lock()
    monkeypatch.delenv(vault.PASSPHRASE_ENV, raising=False)
    monkeypatch.setattr(prompt_mod, "_can_prompt", lambda: True)
    monkeypatch.setattr(prompt_mod, "_PROMPT_TIMEOUT_SECONDS", 0.3)

    def _never_returns(_prompt):
        import time
        time.sleep(30)

    monkeypatch.setattr(prompt_mod.getpass, "getpass", _never_returns)
    with pytest.raises(prompt_mod.PassphraseUnavailable):
        prompt_mod.ensure_unlocked()


def test_prompt_unlocks_on_correct_input(argus_env, monkeypatch):
    import backend.security.prompt as prompt_mod
    from backend.security import vault

    vault.initialize(PASSPHRASE)
    vault.lock()
    monkeypatch.delenv(vault.PASSPHRASE_ENV, raising=False)
    monkeypatch.setattr(prompt_mod, "_can_prompt", lambda: True)
    monkeypatch.setattr(prompt_mod.getpass, "getpass", lambda _p: PASSPHRASE)

    assert prompt_mod.ensure_unlocked() is True


def test_missing_crypto_backend_degrades_instead_of_breaking_argus(monkeypatch):
    """The crypto wheels are an optional extra, so their absence must not stop
    Argus from starting for anyone who never turns encryption on.

    `db.py` imports this module unconditionally; a hard ImportError at the top
    of crypto.py would have made an opt-in feature a hard dependency of the
    whole application.
    """
    monkeypatch.setattr(crypto, "CRYPTO_AVAILABLE", False)

    # Plaintext still flows — an unencrypted install is fully functional.
    assert crypto.decrypt_field("legacy-plaintext", b"key") == "legacy-plaintext"
    assert crypto.encrypt_field(None, b"key") is None

    # Turning encryption on fails with instructions, not an ImportError.
    with pytest.raises(CipherError, match="pip install"):
        crypto.derive_key(PASSPHRASE, new_salt())
    with pytest.raises(CipherError, match="pip install"):
        crypto.encrypt_field("secret", b"key")


def test_prompt_gives_up_after_repeated_wrong_input(argus_env, monkeypatch):
    import backend.security.prompt as prompt_mod
    from backend.security import vault
    from backend.security.crypto import InvalidPassphrase

    vault.initialize(PASSPHRASE)
    vault.lock()
    monkeypatch.delenv(vault.PASSPHRASE_ENV, raising=False)
    monkeypatch.setattr(prompt_mod, "_can_prompt", lambda: True)
    monkeypatch.setattr(prompt_mod.getpass, "getpass", lambda _p: OTHER_PASSPHRASE)

    with pytest.raises(InvalidPassphrase):
        prompt_mod.ensure_unlocked()
    assert not vault.is_unlocked()
