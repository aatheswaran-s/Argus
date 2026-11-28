"""Automated audit for the sidebar first-paint flash bug.

Loads the real dashboard/network-discovery/scans pages in a headless Chromium with the
saved sidebar state = COLLAPSED (the state that exhibits the 248->64 flash) and
captures every compositor frame painted during load. If the sidebar is ever
painted at the expanded width (248px) before settling to collapsed (64px), that
is the flash — the audit fails and prints the offending frames.

**The saved state is a COOKIE** (`argus_sidebar_collapsed`), not localStorage.
That is the entire point of the fix being audited: the server reads the cookie
and renders the final width itself, so no JS correction happens after first
paint and there is no frame the sidebar can be wrong in. Prime the cookie —
priming localStorage tests nothing, because the server cannot see it. (This
audit did exactly that for a while and reported a phantom 50-frame flash on `/`
as a result; the sidebar was simply rendering expanded, correctly, for a
collapsed state that had never actually been set.)

The same mechanism now carries the theme (`argus_theme`) — see
`tests/audit_theme.py`.

Run:  python tests/audit_sidebar_flash.py
"""
from __future__ import annotations

import socket
import sys
import tempfile
import threading
import time
from contextlib import closing
from pathlib import Path

import uvicorn

EXPANDED = 248
COLLAPSED = 64

# The sidebar is dark (#111827). The content area is light (#F5F7FA). We sample a
# pixel at x=100 (past collapsed 64px, well inside expanded 248px). If that pixel
# is EVER dark during load, the sidebar was painted expanded = the flash. rAF /
# getBoundingClientRect can't see a sub-frame paint (proven: they read 64px even
# with the buggy CSS), so we capture actual PIXELS via a CSS-driven witness.
#
# Witness: an init-script that, before first paint, installs a CSS animation on a
# fixed marker positioned at the sidebar's right edge. If the sidebar paints wide,
# the marker records it. But the most reliable cross-frame capture is screenshots
# — we take a burst of them during load and read the pixel column ourselves.
SAMPLE_X = 100   # px: inside expanded (248) sidebar, outside collapsed (64)
SAMPLE_Y = 300   # px: down the sidebar, clear of the topbar
DARK_MAX = 80    # sidebar #111827 -> each channel < 80; light content >> 200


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
    # wait until it accepts connections
    for _ in range(100):
        try:
            with closing(socket.create_connection(("127.0.0.1", port), timeout=0.2)):
                return server
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("server did not start")


VIEWPORT_W = 1536

def _pixel_is_dark(png_bytes: bytes, x: int, y: int) -> tuple[bool, tuple]:
    """Return (is_dark, (r,g,b)) for viewport pixel (x,y). The screencast frame
    may be scaled down from the 1536px viewport, so map x/y into frame space."""
    from io import BytesIO
    from PIL import Image
    im = Image.open(BytesIO(png_bytes)).convert("RGB")
    scale = im.width / VIEWPORT_W
    fx = min(int(x * scale), im.width - 1)
    fy = min(int(y * scale), im.height - 1)
    r, g, b = im.getpixel((fx, fy))
    return (r < DARK_MAX and g < DARK_MAX and b < DARK_MAX), (r, g, b)


def _capture_during_load(ctx, url: str, settle_ms: int = 900):
    """Open `url` and capture EVERY compositor frame the browser paints during
    load via CDP Page.startScreencast. Unlike screenshot()/rAF (which land after
    the sub-frame flash — proven), the screencast delivers each painted frame, so
    a one-frame wrong-width paint is captured. Returns list of png_bytes."""
    import base64
    page = ctx.new_page()
    cdp = ctx.new_cdp_session(page)
    frames = []

    def _on_frame(evt):
        try:
            frames.append(base64.b64decode(evt["data"]))
            cdp.send("Page.screencastFrameAck", {"sessionId": evt["sessionId"]})
        except Exception:
            pass

    cdp.on("Page.screencastFrame", _on_frame)
    cdp.send("Page.startScreencast", {
        "format": "png", "everyNthFrame": 1,
        "maxWidth": 260, "maxHeight": 400,
    })
    page.goto(url, wait_until="commit")
    page.wait_for_timeout(settle_ms)
    try:
        cdp.send("Page.stopScreencast")
    except Exception:
        pass
    page.close()
    return frames


def audit() -> int:
    from playwright.sync_api import sync_playwright

    failures = []

    # Isolated from the tracked backend.db — same in-process patch as
    # audit_scan_pages_escaping.py (Session 5 Phase 7). The server thread
    # shares this process's imported Settings object, so this is enough; no
    # env var needed here (that's only for the subprocess-launched audits).
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        from backend.config.settings import Settings
        Settings.RECORDS_DIR = tmp / "records"
        Settings.DB_DIR = tmp / "database"
        Settings.EXPORTS_DIR = tmp / "exports"
        Settings.LOGS_DIR = tmp / "logs"
        Settings.DB_PATH = Settings.DB_DIR / "backend.db"

        port = _free_port()
        server = _serve(port)
        base = f"http://127.0.0.1:{port}"

        with sync_playwright() as p:
            browser = p.chromium.launch()
            ctx = browser.new_context(viewport={"width": 1536, "height": 900})

            # Prime the COOKIE to COLLAPSED (the flash-prone state).
            #
            # This used to prime `localStorage` instead, which silently stopped
            # working: the collapsed state moved to the argus_sidebar_collapsed
            # COOKIE so the server could render the final width itself (that server
            # render is the whole fix this audit guards). localStorage is invisible
            # to the server, so every page came back EXPANDED — the audit then saw a
            # steady 248px sidebar and reported it as a 50-frame "flash", and the
            # toggle check started from the wrong state too. Both failures were the
            # audit's, not the app's.
            ctx.add_cookies([{
                "name": "argus_sidebar_collapsed", "value": "1", "url": base,
            }])

            # For each heavy page: capture a screenshot burst during load and check
            # whether the pixel at x=100 (only covered when the sidebar is EXPANDED)
            # is ever the dark sidebar colour. Dark there = the sidebar was painted
            # wide before collapsing = the flash the user sees.
            for path in ("/", "/network-discovery", "/scans"):
                frames = _capture_during_load(ctx, f"{base}{path}")
                dark_hits = []
                for i, png in enumerate(frames):
                    dark, rgb = _pixel_is_dark(png, SAMPLE_X, SAMPLE_Y)
                    if dark:
                        dark_hits.append((i, rgb))
                status = "OK"
                if dark_hits:
                    status = f"FLASH ({len(dark_hits)} frames)"
                    failures.append((path, dark_hits[:5]))
                print(f"  {path:12} frames={len(frames)}  dark@x{SAMPLE_X}={len(dark_hits)}  -> {status}")

            # Regression guard: a real toggle click must still change the width.
            # Start EXPANDED — again via the cookie, not localStorage (see above).
            # The click must both animate the width and rewrite the cookie, since
            # that cookie is what the next page load renders from.
            ctx.clear_cookies()
            ctx.add_cookies([{
                "name": "argus_sidebar_collapsed", "value": "0", "url": base,
            }])
            pg = ctx.new_page()
            pg.goto(f"{base}/", wait_until="load")
            pg.wait_for_timeout(300)
            before = pg.evaluate("Math.round(document.getElementById('sidebar').getBoundingClientRect().width)")
            pg.click("#sidebarToggle")
            pg.wait_for_timeout(400)
            after = pg.evaluate("Math.round(document.getElementById('sidebar').getBoundingClientRect().width)")
            print(f"  toggle click: {before}px -> {after}px  (expect ~248 -> ~64)")
            if not (before >= EXPANDED - 5 and after <= COLLAPSED + 5):
                failures.append(("toggle", [before, after]))

            # The click must also PERSIST the new state. Checking the width alone
            # would not have caught the localStorage/cookie drift that broke this
            # audit — the sidebar animated fine, it just wasn't remembered in the
            # place the server reads. This asserts the contract that actually
            # matters: after a toggle, the next server render is correct.
            saved = {c["name"]: c["value"] for c in ctx.cookies()}.get(
                "argus_sidebar_collapsed")
            print(f"  cookie after toggle: argus_sidebar_collapsed={saved!r}  (expect '1')")
            if saved != "1":
                failures.append(("toggle-cookie", [saved]))

            # And the server must actually honour it on the next load.
            pg.goto(f"{base}/", wait_until="load")
            pg.wait_for_timeout(200)
            reloaded = pg.evaluate(
                "Math.round(document.getElementById('sidebar').getBoundingClientRect().width)")
            print(f"  width after reload: {reloaded}px  (expect ~64 — server-rendered)")
            if reloaded > COLLAPSED + 5:
                failures.append(("toggle-persist", [reloaded]))
            pg.close()

            browser.close()

        server.should_exit = True
        time.sleep(0.3)

    print()
    if failures:
        print("AUDIT FAILED — flash detected (sidebar painted expanded before collapsing):")
        for path, hits in failures:
            print(f"   {path}: {hits}")
        return 1
    print("AUDIT PASSED — no frame ever painted the sidebar expanded; collapsed from first paint.")
    return 0


if __name__ == "__main__":
    sys.exit(audit())
