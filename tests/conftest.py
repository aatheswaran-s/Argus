"""Shared pytest fixtures."""
import pytest
from datetime import datetime
from backend.core.models import ScanResult, ScanMeta, PortResult, Vulnerability


@pytest.fixture(autouse=True)
def _no_live_ipv6(monkeypatch):
    """Keep the IPv6 tier (S6 P6.5) off the real network during tests.

    `discover_network` tests stub the IPv4 calls one by one, so a new tier that
    transmits is live by default in every one of them — two suites started
    reporting the author's actual router and laptop as extra hosts, failing on
    machines with IPv6 and passing on machines without. Tests that exercise the
    tier deliberately override this with their own stub.
    """
    from backend.core import ipv6 as _ipv6
    monkeypatch.setattr(_ipv6, "discover_ipv6", lambda should_stop=None: [])


@pytest.fixture(autouse=True)
def _isolated_runtime_dirs(tmp_path_factory, monkeypatch):
    """Point every writable runtime path at a fresh temp dir, per test.

    Runtime data lives in the OS user-data dir (%APPDATA%\\Argus etc.), so
    without this the suite reads the developer's real `users.json`. Any machine
    that has ever created an Argus account then sees the login gate closed, and
    every route test written for the no-accounts state fails with 401 — while
    passing on a clean machine. It also kept tests from writing scan rows into
    the real data dir. Fixtures that redirect further (`tmp_db`, the encrypted-
    dir fixtures) still win, because they run after this one.
    """
    from backend.config import settings as s
    root = tmp_path_factory.mktemp("argus-runtime")
    monkeypatch.setattr(s.Settings, "_RUNTIME_DIR", root, raising=False)
    for attr, sub in (("RECORDS_DIR", "records"), ("DB_DIR", "database"),
                      ("EXPORTS_DIR", "exports"), ("LOGS_DIR", "logs"),
                      ("SESSIONS_DIR", "sessions")):
        monkeypatch.setattr(s.Settings, attr, root / sub)
    monkeypatch.setattr(s.Settings, "DB_PATH", root / "database" / "backend.db")
    monkeypatch.setattr(s.Settings, "MIGRATION_MARKER", root / ".migrated")


@pytest.fixture(autouse=True)
def _no_leftover_web_session():
    """Clear web sessions between tests (S7 1.75).

    The session store is module state, so a session created by one test would
    otherwise still resolve in the next — masking exactly the gate failures
    these tests exist to catch.

    No fixture is needed to *open* the gate: an install with no accounts is
    unauthenticated by design, which is the state every pre-1.75 route test runs
    in. `tests/test_web_auth.py` creates accounts and gets the gated behaviour.
    """
    from backend.security import session, websession
    websession.clear_all()
    session.log_out()
    yield
    websession.clear_all()
    session.log_out()


@pytest.fixture
def sample_vuln():
    return Vulnerability(name="Test Vuln", cve="CVE-2024-0001", description="Test", confirmed=False)


@pytest.fixture
def sample_port(sample_vuln):
    return PortResult(port=80, service="http", banner="Apache/2.4.49", vulnerabilities=[sample_vuln])


@pytest.fixture
def sample_scan(sample_port):
    meta = ScanMeta(
        target="127.0.0.1",
        start_port=1,
        end_port=100,
        start_time=datetime(2024, 1, 1, 12, 0, 0),
        end_time=datetime(2024, 1, 1, 12, 0, 5),
        duration=5.0,
        total_ports=100,
        open_count=1,
    )
    return ScanResult(meta=meta, ports=[sample_port])


@pytest.fixture
def tmp_db(tmp_path, monkeypatch):
    """Point the database at a temp directory for isolation."""
    from backend.config import settings as s
    monkeypatch.setattr(s.Settings, "DB_DIR", tmp_path)
    monkeypatch.setattr(s.Settings, "DB_PATH", tmp_path / "test_backend.db")
    monkeypatch.setattr(s.Settings, "RECORDS_DIR", tmp_path / "records")
    monkeypatch.setattr(s.Settings, "EXPORTS_DIR", tmp_path / "exports")
    monkeypatch.setattr(s.Settings, "LOGS_DIR", tmp_path / "logs")
    return tmp_path
