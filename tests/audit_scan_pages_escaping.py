"""Session 5 Phase 1 verification: scan-page output escaping, driven in a real
browser.

`scans.html` (Target column) and `scan_detail.html` (Banner column) both build
Tabulator cells by returning an HTML string a formatter hands to Tabulator,
which inserts it as the cell's `innerHTML`. Two of those strings were
interpolated with no escaping — the banner is raw bytes from a remote service,
the most attacker-controlled string anywhere in the app; the target is
attacker-controlled too (self-XSS, since `POST /api/scan` only `.strip()`s it).
`network_discovery.html` already has this property, tested by
`audit_detail_panel.py` check 9 — this is the same check for the two pages
that didn't have it.

**pytest cannot see this.** `innerHTML` is a browser property; a Python test
asserting the stored string proves nothing about how it renders.

**DB isolation.** Unlike the other `audit_*.py` scripts (a pre-existing gap
Session 5 Phase 7 owns), this one does not write into the tracked
`data/database/backend.db`. `Settings.DB_PATH`/`RECORDS_DIR` are patched to a
temp directory *before* the in-process server thread starts — `db._conn()`
reads `Settings.DB_PATH` fresh on every call, so the server thread (same
process, same imported `Settings` object) picks up the redirect too. A
seeded XSS-payload scan is exactly the kind of row that should not survive
a `git status` diff.

Run:  python tests/audit_scan_pages_escaping.py
"""
from __future__ import annotations

import socket
import sys
import tempfile
import threading
import time
from contextlib import closing
from datetime import datetime
from pathlib import Path

import uvicorn
from playwright.sync_api import sync_playwright

# Leading `">` specifically targets the Banner column's title="..." attribute
# — the surface that already had quote-escaping before this phase, so the
# payload has to carry a quote to prove that surface didn't regress, not just
# that the (previously unescaped) text node got fixed.
PAYLOAD = '"><img src=x onerror=window.__pwned=1>'

fails = []
checks = 0


def check(name, ok, detail=""):
    global checks
    checks += 1
    if ok:
        print(f"  PASS  {name}")
    else:
        print(f"  FAIL  {name} {detail}")
        fails.append(name)


def _free_port() -> int:
    with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _serve(port: int):
    from backend.app import app
    cfg = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(cfg)
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(100):
        try:
            with closing(socket.create_connection(("127.0.0.1", port), timeout=0.2)):
                return server
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("server did not start")


def _seed_scan() -> int:
    """Insert a scan whose target and one port's banner both carry PAYLOAD,
    via the real save path — same models/db code a real scan would use."""
    from backend.core.models import PortResult, ScanMeta, ScanResult
    from backend.database.db import save_scan

    meta = ScanMeta(
        target=PAYLOAD,
        start_port=1,
        end_port=100,
        start_time=datetime(2024, 1, 1, 12, 0, 0),
        end_time=datetime(2024, 1, 1, 12, 0, 5),
        duration=5.0,
        total_ports=100,
        open_count=1,
    )
    port = PortResult(port=80, service="http", banner=PAYLOAD)
    return save_scan(ScanResult(meta=meta, ports=[port]))


def audit() -> int:
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)

        from backend.config.settings import Settings
        Settings.DATA_DIR = tmp
        Settings.RECORDS_DIR = tmp / "records"
        Settings.DB_DIR = tmp / "database"
        Settings.EXPORTS_DIR = tmp / "exports"
        Settings.LOGS_DIR = tmp / "logs"
        Settings.DB_PATH = Settings.DB_DIR / "backend.db"

        scan_id = _seed_scan()

        port = _free_port()
        server = _serve(port)
        base = f"http://127.0.0.1:{port}"

        with sync_playwright() as p:
            browser = p.chromium.launch()
            ctx = browser.new_context(viewport={"width": 1400, "height": 900})

            # ── /scans — Target column ─────────────────────────────────
            pg = ctx.new_page()
            errors = []
            pg.on("pageerror", lambda e: errors.append(str(e)))
            pg.goto(f"{base}/scans", wait_until="load")
            pg.wait_for_selector("#scansTable .tabulator-row", timeout=5000)
            pg.wait_for_timeout(200)

            result = pg.evaluate("""() => ({
              pwned: !!window.__pwned,
              imgs: document.querySelectorAll('#scansTable img').length,
              text: document.querySelector('#scansTable').innerText,
            })""")
            print("\n[scans.html] Target column")
            check("no injected script ran (target)", not result["pwned"])
            check("no <img> created from target", result["imgs"] == 0,
                  str(result["imgs"]))
            check("hostile target rendered as visible text",
                  "<img" in result["text"], result["text"][:120])

            # ── /scans/{id} — Banner column ────────────────────────────
            pg.goto(f"{base}/scans/{scan_id}", wait_until="load")
            pg.wait_for_selector("#portsTable .tabulator-row", timeout=5000)
            pg.wait_for_timeout(200)

            result = pg.evaluate("""() => ({
              pwned: !!window.__pwned,
              imgs: document.querySelectorAll('#portsTable img').length,
              text: document.querySelector('#portsTable').innerText,
              title: document.querySelector('#portsTable [title]')?.getAttribute('title') || '',
            })""")
            print("\n[scan_detail.html] Banner column")
            check("no injected script ran (banner)", not result["pwned"])
            check("no <img> created from banner", result["imgs"] == 0,
                  str(result["imgs"]))
            check("hostile banner rendered as visible text",
                  "<img" in result["text"], result["text"][:120])
            # If the quote had broken out of title="...", the attribute would
            # have been truncated at the injected `"` instead of round-tripping
            # whole through the browser's own attribute-value parsing.
            check("title attribute survived whole (no quote breakout)",
                  result["title"] == PAYLOAD, result["title"][:120])

            check("no uncaught page errors", not errors, errors)
            pg.close()
            browser.close()

        server.should_exit = True
        time.sleep(0.3)

    print(f"\n{checks - len(fails)}/{checks} checks passed")
    if fails:
        print("FAILED: " + ", ".join(fails))
        return 1
    print("Phase 1 scan-page escaping browser checks OK")
    return 0


if __name__ == "__main__":
    sys.exit(audit())
