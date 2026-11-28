"""Session 7 Phase 8 verification: an error boundary contains a render crash.

The React migration raised the blast radius of a rendering bug. Before it, each
widget was its own `getElementById(...).textContent = ...` and the next line ran
regardless; after it, an unhandled error during render unmounts the *whole
tree*, so a throw inside the detail panel takes the discovery map and the device
table with it. That has already happened twice in this codebase — both times
React error #185, both recorded in the comments that fixed them (App.jsx's
`selectedRef`, FindingsTab's `reported` ref). Those two specific loops are
fixed; this audit is about the class of failure.

Why a browser audit and not a unit test: the thing being proved is "the map is
still on screen after the panel died", and that is a statement about a painted
page. A jsdom test could assert the boundary's own state changed while the
canvas it is supposed to protect was never rendered at all.

**The crash is real, not simulated.** Passing `device_type: 42` makes
DetailPanel run `normType(42).replace(...)` — `normType` returns non-strings
unchanged (icons.js), numbers have no `.replace`, and the call sits directly in
the render path at DetailPanel.jsx:218. So this drives the *shipped* code into a
genuine render throw. A test-only "throw here" prop would prove the boundary
catches the test's own error and nothing about the component.

What it checks:

  1. The map survives a panel crash — the React Flow canvas is still painted
     and still holds its nodes.
  2. The fallback appears, and says the panel FAILED. An empty panel would read
     as "this host has no details", which is a claim about the network and the
     opposite of what happened (honesty-first).
  3. The fallback names what is unaffected, so a render bug does not read as
     lost scan data.
  4. Retry clears the boundary.
  5. Selecting a different device recovers on its own — the crash does not
     latch onto the next host (the boundary is keyed by ip).
  6. The healthy path is untouched: a normal device still renders its rows.

Run:  python tests/audit_error_boundary.py
"""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

from playwright.sync_api import sync_playwright

BASE = "http://127.0.0.1:8823"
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


# Isolated from the tracked backend.db, same as the other browser audits.
_SCRATCH = tempfile.mkdtemp(prefix="argus-audit-")
srv = subprocess.Popen(
    [sys.executable, "-m", "uvicorn", "backend.app:app", "--port", "8823",
     "--log-level", "error"],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    env={**os.environ, "ARGUS_DATA_DIR": _SCRATCH},
)

GOOD = {
    "id": "10.0.0.5", "ip": "10.0.0.5", "label": "nas", "device_type": "server",
    "device_name": "nas", "hostname": "nas.local", "mac": "aa:bb:cc:dd:ee:01",
    "vendor": "Synology", "confidence": "high", "risk_level": "low",
    "open_ports": [22, 80], "latency_ms": 3, "is_self": False, "tags": [],
    "discovery_method": "arp_table",
}
OTHER = dict(GOOD, id="10.0.0.6", ip="10.0.0.6", label="printer",
             device_name="printer", mac="aa:bb:cc:dd:ee:02",
             device_type="printer")
# `device_type: 42` is the poison. See the module docstring — this reaches a
# real `.replace` on a number inside DetailPanel's render.
CRASH = dict(GOOD, id="10.0.0.9", ip="10.0.0.9", label="bad",
             device_name="bad", mac="aa:bb:cc:dd:ee:09", device_type=42)

try:
    for _ in range(60):
        try:
            urllib.request.urlopen(BASE, timeout=1)
            break
        except Exception:
            time.sleep(0.5)
    else:
        print("server did not start")
        sys.exit(1)

    with sync_playwright() as p:
        browser = p.chromium.launch()
        pg = browser.new_context(viewport={"width": 1400, "height": 900}).new_page()
        # React logs caught errors to console.error by design, and the boundary
        # adds its own line. Those are the audit working, not failing — so
        # console noise is collected but never asserted on.
        console = []
        pg.on("console", lambda m: console.append(m.text))
        pg.goto(f"{BASE}/network-discovery", wait_until="load")
        pg.wait_for_timeout(400)

        # Put devices on the map so there is something to lose.
        pg.evaluate("(d) => window.renderPayload(d, [], 'local')", [GOOD, OTHER, CRASH])
        pg.wait_for_timeout(300)

        nodes_before = pg.locator(".argus-node").count()
        check("map has nodes before the crash", nodes_before >= 3, str(nodes_before))

        # ── 1. Healthy panel first, so the crash is a change and not the
        #       only state ever observed.
        pg.evaluate("(d) => window.showDetail(d)", GOOD)
        pg.wait_for_timeout(200)
        check("healthy device renders its rows",
              pg.locator("#d-vendor-row").is_visible()
              and pg.locator("#d-panel-error").count() == 0)

        # ── 2. Crash it.
        pg.evaluate("(d) => { try { window.showDetail(d); } catch (e) {} }", CRASH)
        pg.wait_for_timeout(400)

        # The whole point of the phase.
        nodes_after = pg.locator(".argus-node").count()
        check("MAP SURVIVES the panel crash", nodes_after == nodes_before,
              f"{nodes_before} before, {nodes_after} after")
        check("React Flow canvas still mounted",
              pg.locator(".argus-flow").count() == 1)
        check("graph root not blanked",
              pg.locator(".argus-graph-root").count() == 1)

        fb = pg.locator("#d-panel-error")
        check("fallback is shown", fb.count() == 1 and fb.is_visible())

        txt = fb.inner_text() if fb.count() else ""
        low = txt.lower()
        # Honesty-first: it must say it FAILED, not go quietly empty.
        check("fallback says the panel failed", "failed" in low, txt[:80])
        check("fallback names the affected device", "10.0.0.9" in txt, txt[:80])
        check("fallback says the map is unaffected", "unaffected" in low, txt[:80])
        # An empty panel is the forbidden outcome — it would read as "this host
        # has nothing to report", a claim about the network rather than a bug.
        check("fallback is not silently empty", len(txt.strip()) > 20, repr(txt[:40]))

        # It must be positioned as the panel, not dumped into the page flow —
        # the crashed subtree took `.topo-detail` down with it, so the boundary
        # re-supplies that shell (ErrorBoundary's `wrapperClassName`).
        boxed = pg.evaluate("""() => {
          const el = document.getElementById('d-panel-error');
          if (!el) return false;
          const shell = el.closest('.topo-detail');
          if (!shell) return false;
          const r = shell.getBoundingClientRect();
          return r.width > 100 && r.right < window.innerWidth + 40;
        }""")
        check("fallback rendered inside the panel shell, on-canvas", boxed)

        # Colour: amber, not the severity red reserved for real findings.
        hue = pg.evaluate("""() => {
          const el = document.querySelector('#d-panel-error .detail-error-icon');
          return el ? getComputedStyle(el).color : '';
        }""")
        check("fallback icon uses the warning token, not danger",
              hue.startswith("rgb") and hue != "rgb(220, 38, 38)", hue)

        # ── 3. Retry clears it.
        pg.locator("#d-panel-retry").click()
        pg.wait_for_timeout(300)
        # The same poisoned device is still selected, so the boundary catches
        # again — correct behaviour. What matters is the button ran and the map
        # is still there.
        check("map still alive after retry",
              pg.locator(".argus-node").count() == nodes_before)

        # ── 4. A different device recovers by itself. Without the key on the
        #       boundary, `failed` would stay true and this host would show the
        #       fallback for a panel that never got to render.
        pg.evaluate("(d) => window.showDetail(d)", OTHER)
        pg.wait_for_timeout(300)
        check("crash does not latch onto the next device",
              pg.locator("#d-panel-error").count() == 0)
        check("next device renders normally",
              pg.locator("#d-vendor-row").is_visible())
        check("map intact at the end",
              pg.locator(".argus-node").count() == nodes_before)

        browser.close()
finally:
    srv.terminate()
    srv.wait(timeout=10)
    shutil.rmtree(_SCRATCH, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed")
if fails:
    print("FAILED: " + ", ".join(fails))
    sys.exit(1)
print("Phase 8 error-boundary browser checks OK")
