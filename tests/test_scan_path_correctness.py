"""S5 Phase 3 — scan-path correctness.

Three jobs, one file (job 4 — the decoy join — has its own file since it needs
real threads and timing, not just scanner.py). Shared theme: *the scan does
what it says it does.*
"""
import re
import socket
import time
from pathlib import Path

import pytest

from backend.core import scanner as core_scanner

_REPO_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# Job 1 — `--delay` did nothing on the CLI: `commands.py` read it into a local
# never used again, and `scanner.scan()` had no `probe_delay` parameter to
# receive it. Fixed by adding `probe_delay` to `scan()` and forwarding it to
# `scan_iter` (which already honoured it — that is why the web form, which
# calls `scan_iter` directly, was never affected).
# ---------------------------------------------------------------------------

class TestProbeDelayWiring:
    def test_scan_forwards_probe_delay_to_scan_iter(self, monkeypatch):
        captured = {}

        def _fake_scan_iter(target, start_port, end_port, timeout, threads,
                            probe_delay=0.0, recon=False, **kw):
            captured["probe_delay"] = probe_delay
            return iter(())

        monkeypatch.setattr(core_scanner, "scan_iter", _fake_scan_iter)
        core_scanner.scan("127.0.0.1", start_port=1, end_port=1, probe_delay=0.42)

        assert captured["probe_delay"] == 0.42

    def test_default_probe_delay_is_zero_unchanged_behaviour(self, monkeypatch):
        """A caller that never passes probe_delay (every pre-Phase-3 call site)
        must keep getting the old zero-delay behaviour."""
        captured = {}

        def _fake_scan_iter(target, start_port, end_port, timeout, threads,
                            probe_delay=0.0, recon=False, **kw):
            captured["probe_delay"] = probe_delay
            return iter(())

        monkeypatch.setattr(core_scanner, "scan_iter", _fake_scan_iter)
        core_scanner.scan("127.0.0.1", start_port=1, end_port=1)

        assert captured["probe_delay"] == 0.0

    def test_delay_measurably_slows_a_real_scan(self):
        """Live, not mocked — this is the actual done condition from the spec:
        `argus <target> -p <range> --delay 0.2` must be measurably slower than
        the same scan without it. `probe_delay` sleeps per port *per worker
        thread* (`_scan_port` sleeps before connecting), so threads=1 makes the
        delay apply once per port, serially — the only way to observe it
        reliably in a short-lived test.
        """
        no_delay_start = time.time()
        core_scanner.scan("127.0.0.1", start_port=65530, end_port=65532,
                          timeout=0.2, threads=1, probe_delay=0.0)
        no_delay_elapsed = time.time() - no_delay_start

        delayed_start = time.time()
        core_scanner.scan("127.0.0.1", start_port=65530, end_port=65532,
                          timeout=0.2, threads=1, probe_delay=0.25)
        delayed_elapsed = time.time() - delayed_start

        # 3 ports x 0.25s serial delay = 0.75s floor, vs. near-instant refused
        # connections on loopback without it. Generous margin either side.
        assert delayed_elapsed > no_delay_elapsed + 0.5

    def test_cli_preview_emits_delay_flag(self):
        """job 1's other half: `scan.html`'s CLI preview never showed `--delay`
        even though the form has a `probe_delay` field. Static check that the
        template's preview builder concatenates a `--delay` token — the same
        pattern already used for `--no-vulns` / `--ping-check`."""
        html = (_REPO_ROOT / "frontend" / "templates" / "scan.html").read_text(encoding="utf-8")
        assert "--delay" in html
        assert re.search(r"delay\w*\s*>\s*0\s*\?\s*`\s*--delay", html), \
            "preview string must conditionally include --delay like the other flags"


# ---------------------------------------------------------------------------
# Job 2 — `packaging` was imported unconditionally by `vuln_feed.py` but
# declared in neither manifest, present only transitively via pytest/
# setuptools. A regression here is exactly the setup job 3 protects against.
# ---------------------------------------------------------------------------

class TestPackagingDeclaredAsADependency:
    def test_requirements_txt_declares_packaging(self):
        text = (_REPO_ROOT / "requirements.txt").read_text()
        assert re.search(r"(?m)^packaging\b", text)

    def test_pyproject_core_dependencies_declare_packaging(self):
        """Must be in [project.dependencies] (core), not the `web` extra —
        vuln_feed.py sits on the core scan path, used by the CLI with no
        optional extras installed."""
        text = (_REPO_ROOT / "pyproject.toml").read_text()
        m = re.search(r"(?m)^dependencies\s*=\s*\[(.*?)\]", text, re.DOTALL)
        assert m, "could not find [project] dependencies array"
        assert "packaging" in m.group(1)

    def test_vuln_feed_module_imports_cleanly(self):
        """The thing the manifest fix actually protects: importing the module
        that does the unconditional `from packaging.version import ...`."""
        import importlib
        mod = importlib.import_module("backend.core.vuln_feed")
        assert hasattr(mod, "Version") or hasattr(mod, "sync_feed")


# ---------------------------------------------------------------------------
# Job 3 — a `ModuleNotFoundError` (or any non-socket exception) inside
# `_scan_port` surfaced inside an executor future, and `scan_iter`'s blanket
# `except Exception: pass` swallowed it — an open port silently vanished and
# the scan reported a clean host instead of an error. Fixed by narrowing
# `scan_iter`'s catch to the same (socket.error, socket.timeout) pair
# `_scan_port` itself already uses for "this individual port failed", per the
# spec's trap: this is not a rewrite of the error-handling, just closing the
# one gap.
# ---------------------------------------------------------------------------

class TestScanIterDoesNotSwallowRealErrors:
    def test_a_non_socket_exception_propagates(self, monkeypatch):
        def _boom(*a, **kw):
            raise ImportError("simulated missing dependency")

        monkeypatch.setattr(core_scanner, "_scan_port", _boom)

        with pytest.raises(ImportError):
            list(core_scanner.scan_iter(
                "127.0.0.1", start_port=65530, end_port=65531,
                timeout=0.2, threads=2))

    def test_a_socket_error_is_still_silently_skipped(self, monkeypatch):
        """Regression guard: the narrowed except must still swallow the same
        socket-level failures it always did — this is a fix, not a rewrite."""
        def _closed(*a, **kw):
            raise socket.timeout("simulated timeout")

        monkeypatch.setattr(core_scanner, "_scan_port", _closed)

        results = list(core_scanner.scan_iter(
            "127.0.0.1", start_port=65530, end_port=65531,
            timeout=0.2, threads=2))
        assert results == []

    def test_a_real_closed_port_is_unaffected(self):
        """No mocking — an actually-closed loopback port must still just be
        absent from the results, not raise."""
        results = list(core_scanner.scan_iter(
            "127.0.0.1", start_port=65533, end_port=65533,
            timeout=0.2, threads=1))
        assert results == []
