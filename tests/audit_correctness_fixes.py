"""Session 7 Phase 2 — the four correctness fixes, driven in a browser.

None of these are visible to pytest: every one is a bug in how the page
*behaves* under a sequence of real clicks, and three of the four were invisible
to reading the code as well.

  #1  **Discovery sidebar.** The resize handle writes an inline `style.width`,
      and an inline width beats the `.collapsed` class rule that is supposed to
      shrink the rail. Once the sidebar had been dragged even once, collapsing
      it flipped the chevron and the tooltip while the sidebar itself did not
      move — the "stuck" state. Pinned here as *width actually changes*, not as
      "the class was applied", because the class was always applied correctly;
      it was the geometry that lied.

  #5  **Scan history sort.** "Scanned At" sorted with Tabulator's `'string'`
      sorter. The subtle part: the raw `scanned_at` values are ISO strings, so
      on rows that *have* one the string order happens to be right, and a naive
      test passes over the mutation. It breaks on the rows the column is
      actually derived for — `scanned_at` is a *derived* column (the API
      prefers `start_time`, and older rows only ever had `created_at`), so
      `scanDate` resolves across three fields while the sorter only ever saw
      one. Rows missing `scanned_at` sort as empty strings and collapse to one
      end regardless of when they ran. The fixture below mixes all three
      provenances for exactly that reason.

  #10 **Aggressive preset.** It only ever `add`ed `is-active`, so a second
      click restyled nothing and left 0.3s/300 threads applied with no way back
      short of retyping both fields.

  #9b **Clear confirmation.** Clear wiped the map instantly. A discovery map is
      not re-derivable by re-running — a passive sensor hears what it happens
      to hear — so this checks the confirmation, that cancelling is really
      inert, that "Save & clear" produces a real `.argus` download *before*
      anything is wiped, and that an empty map skips the prompt entirely
      (a confirmation over no data trains people to click through
      confirmations).

Every check here was mutation-tested: reverting each fix in turn makes this
script fail, and each failure reproduces the original symptom rather than
merely differing.

**Requires the graph bundle** — `frontend/static/vendor/graph/` is gitignored:

    cd frontend/graph && npm install && npm run build

Run:  python tests/audit_correctness_fixes.py
"""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

BASE = "http://127.0.0.1:8837"
BUNDLE = Path(__file__).parent.parent / "frontend" / "static" / "vendor" / "graph" / "graph.js"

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


def node(ip, label, **kw):
    d = {
        "id": ip, "ip": ip, "label": label, "device_type": "laptop",
        "device_name": "", "mdns_name": "", "hostname": "", "mac": "",
        "vendor": "", "confidence": "medium", "risk_level": "none",
        "open_ports": [], "latency_ms": 1, "is_self": False,
        "is_gateway": False, "tags": [], "discovery_method": "ping",
        "quiet": False, "findings_count": 0,
    }
    d.update(kw)
    return d


GW = node("10.0.0.1", "gateway", device_type="router", is_gateway=True)
HOSTS = [GW] + [node(f"10.0.0.{i}", f"host-{i}") for i in range(2, 7)]
EDGES = [{"source": h["ip"], "target": GW["ip"]} for h in HOSTS[1:]]
STATS = {"total": len(HOSTS), "risky": 0, "ports": 0, "subnet": "10.0.0.0/24",
         "mode": "arp_table", "scan_scope": "local"}

# Mixed provenance on purpose — see the #5 note in the module docstring. Rows 2
# and 4 carry their date in the fallback fields, which is what separates a
# sorter reading the raw column from one resolving it the way the formatter does.
SCAN_ROWS = [
    {"id": 1, "target": "10.0.0.1", "start_port": 1, "end_port": 100,
     "open_count": 1, "vuln_count": 0, "duration": 1.0,
     "scanned_at": "2026-02-01T10:00:00"},
    {"id": 2, "target": "10.0.0.2", "start_port": 1, "end_port": 100,
     "open_count": 2, "vuln_count": 6, "duration": 2.0,
     "scanned_at": None, "start_time": "2026-04-01T10:00:00"},
    {"id": 3, "target": "10.0.0.3", "start_port": 1, "end_port": 100,
     "open_count": 3, "vuln_count": 3, "duration": 3.0,
     "scanned_at": "2026-08-01T10:00:00"},
    {"id": 4, "target": "10.0.0.4", "start_port": 1, "end_port": 100,
     "open_count": 4, "vuln_count": 1, "duration": 4.0,
     "scanned_at": None, "created_at": "2026-12-01T10:00:00"},
]


if not BUNDLE.exists():
    print(f"graph.js not built at {BUNDLE}")
    print("run: cd frontend/graph && npm install && npm run build")
    sys.exit(1)

# Isolated from the tracked backend.db — a real server subprocess that
# monkeypatch cannot reach; see Settings.ARGUS_DATA_DIR (Session 5 Phase 7).
_SCRATCH = tempfile.mkdtemp(prefix="argus-audit-")
srv = subprocess.Popen(
    [sys.executable, "-m", "uvicorn", "backend.app:app", "--port", "8837",
     "--log-level", "error"],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    env={**os.environ, "ARGUS_DATA_DIR": _SCRATCH},
)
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
        ctx = browser.new_context(viewport={"width": 1400, "height": 900},
                                  accept_downloads=True)

        # ── #1. Sidebar: resize, then collapse ────────────────────────────
        print("\n[#1] Discovery sidebar survives resize-then-collapse")
        pg = ctx.new_page()
        errs = []
        pg.on("pageerror", lambda e: errs.append(str(e)))
        pg.goto(f"{BASE}/network-discovery", wait_until="load")
        pg.wait_for_timeout(1100)

        def sidebar_state():
            return pg.evaluate(
                "() => { const s = document.getElementById('topo-sidebar');"
                " return { collapsed: s.classList.contains('collapsed'),"
                "  w: Math.round(s.getBoundingClientRect().width),"
                "  icon: document.getElementById('sidebar-toggle-icon').className,"
                "  title: document.getElementById('sidebar-toggle').title }; }")

        handle = pg.evaluate(
            "() => { const r = document.getElementById('sidebar-resize-handle')"
            "  .getBoundingClientRect();"
            " return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; }")
        pg.mouse.move(handle["x"], handle["y"])
        pg.mouse.down()
        pg.mouse.move(handle["x"] + 150, handle["y"], steps=10)
        pg.mouse.up()
        pg.wait_for_timeout(400)

        resized = sidebar_state()
        check("dragging the handle widens the sidebar", resized["w"] > 300, str(resized))
        # Dragging expands, so the toggle must not still offer to expand.
        check("resize keeps the toggle's tooltip truthful",
              resized["title"] == "Collapse sidebar", str(resized))

        pg.click("#sidebar-toggle")
        pg.wait_for_timeout(600)
        collapsed = sidebar_state()
        check("collapse after a resize actually shrinks the rail",
              collapsed["collapsed"] and collapsed["w"] < 60, str(collapsed))

        pg.click("#sidebar-toggle")
        pg.wait_for_timeout(600)
        expanded = sidebar_state()
        # The user sized it deliberately; expanding restores *their* width
        # rather than snapping back to the 240px default.
        check("expanding restores the width the user chose",
              (not expanded["collapsed"]) and expanded["w"] == resized["w"],
              str(expanded))
        check("no page errors (#1)", not errs, str(errs))

        # ── #9b. Clear confirmation ───────────────────────────────────────
        print("\n[#9b] Clear confirms, and can save the capture first")
        pg.evaluate("([n, e, s]) => renderPayload(n, e, s)", [HOSTS, EDGES, STATS])
        pg.wait_for_timeout(800)

        pg.click("#btn-clear-map")
        pg.wait_for_timeout(700)
        check("Clear opens a confirmation instead of wiping",
              pg.evaluate("() => document.getElementById('clear-confirm-modal')"
                          ".classList.contains('show')"))
        count_text = pg.inner_text("#clear-confirm-count")
        check("the confirmation names what will be lost", "6 devices" in count_text,
              count_text)
        check("the map is untouched while confirming",
              pg.evaluate("() => window.ArgusGraph.nodeCount()") == 6)

        # `.btn-ghost`, not `.btn-link`: S7 P4 #14 collapsed the button tiers to
        # primary / ghost / danger-ghost, and this audit was left pointing at
        # the retired class — so it timed out on a Cancel button that was on
        # screen the whole time. Scoped to the footer so it cannot match the
        # header's `.btn-close`, which also carries data-bs-dismiss.
        pg.click("#clear-confirm-modal .modal-footer button[data-bs-dismiss='modal'].btn-ghost")
        pg.wait_for_timeout(600)
        check("cancelling really is inert",
              pg.evaluate("() => window.ArgusGraph.nodeCount()") == 6)

        # Save & clear: the download must happen before the wipe, so a failed
        # save cannot cost the operator the map.
        pg.click("#btn-clear-map")
        pg.wait_for_timeout(700)
        with pg.expect_download(timeout=15000) as dl:
            pg.click("#clear-confirm-modal button.btn-primary")
        download = dl.value
        check("Save & clear produces a real .argus capture",
              download.suggested_filename.endswith(".argus"),
              download.suggested_filename)
        pg.wait_for_timeout(1200)
        check("the map is cleared once the capture is saved",
              pg.evaluate("() => window.ArgusGraph.nodeCount()") == 0)
        check("the empty state comes back",
              pg.evaluate("() => getComputedStyle("
                          "document.getElementById('topo-empty')).display") != "none")

        # Nothing to lose → no prompt. A confirmation over no data is how
        # people learn to click through confirmations.
        pg.click("#btn-clear-map")
        pg.wait_for_timeout(600)
        check("an empty map clears with no prompt at all",
              not pg.evaluate("() => document.getElementById('clear-confirm-modal')"
                              ".classList.contains('show')"))
        check("no page errors (#9b)", not errs, str(errs))
        pg.close()

        # ── #10. Aggressive preset is a real on/off ───────────────────────
        print("\n[#10] Aggressive preset toggles both ways")
        sp = ctx.new_page()
        serrs = []
        sp.on("pageerror", lambda e: serrs.append(str(e)))
        sp.goto(f"{BASE}/scan", wait_until="load")
        sp.wait_for_timeout(700)

        def preset_state():
            return sp.evaluate(
                "() => ({ t: document.getElementById('timeout').value,"
                "  th: document.getElementById('threads').value,"
                "  active: document.getElementById('aggressivePreset')"
                "    .classList.contains('is-active'),"
                "  pressed: document.getElementById('aggressivePreset')"
                "    .getAttribute('aria-pressed') })")

        before = preset_state()
        check("starts inactive", not before["active"] and before["pressed"] == "false",
              str(before))

        sp.click("#aggressivePreset")
        sp.wait_for_timeout(500)
        on = preset_state()
        check("clicking on applies 0.3s / 300 threads",
              on["t"] == "0.3" and on["th"] == "300" and on["active"], str(on))
        check("aria-pressed reports the on state", on["pressed"] == "true", str(on))

        sp.click("#aggressivePreset")
        sp.wait_for_timeout(500)
        off = preset_state()
        check("clicking off restores the previous values",
              off["t"] == before["t"] and off["th"] == before["th"],
              f"{before} -> {off}")
        check("clicking off clears the active state",
              not off["active"] and off["pressed"] == "false", str(off))

        # A manual edit means the fields are the user's own now, so the
        # snapshot is dropped with the highlight — a later toggle-off must not
        # resurrect values the user has since replaced.
        sp.click("#aggressivePreset")
        sp.wait_for_timeout(300)
        sp.fill("#threads", "77")
        sp.wait_for_timeout(300)
        check("a manual edit clears the active state",
              not preset_state()["active"], str(preset_state()))
        sp.click("#aggressivePreset")
        sp.wait_for_timeout(300)
        sp.click("#aggressivePreset")
        sp.wait_for_timeout(400)
        check("off after a manual edit restores the edited value, not the original",
              preset_state()["th"] == "77", str(preset_state()))
        check("no page errors (#10)", not serrs, str(serrs))
        sp.close()

        # ── #5. Scan history sorting ──────────────────────────────────────
        print("\n[#5] Scan history sorts on real values")
        hp = ctx.new_page()
        herrs = []
        hp.on("pageerror", lambda e: herrs.append(str(e)))
        hp.goto(f"{BASE}/scans", wait_until="load")
        hp.wait_for_timeout(1500)

        # Tabulator keys a column by `field`, so two columns sharing one make
        # the second unaddressable — it cannot be sorted or filtered
        # independently, and getColumn(field) returns the first.
        cols = hp.evaluate(
            "() => [...document.querySelectorAll('.tabulator-col[tabulator-field]')]"
            "  .map(c => c.getAttribute('tabulator-field'))")
        real = [c for c in cols if c]
        check("no duplicate field keys across columns", len(real) == len(set(real)),
              str(cols))

        titles = hp.evaluate(
            "() => [...document.querySelectorAll('.tabulator-col-title')]"
            "  .map(e => e.textContent.trim())")
        check("Scanned At column present", "Scanned At" in titles, str(titles))
        check("Risk column present", "Risk" in titles, str(titles))

        loaded = hp.evaluate(
            "(rows) => { const t = Tabulator.findTable('#scansTable')[0];"
            " if (!t) return false; t.setData(rows); return true; }", SCAN_ROWS)
        check("fixture rows loaded", loaded)
        hp.wait_for_timeout(600)

        def sort_by_title(title, direction):
            hp.evaluate(
                "([title, dir]) => { const t = Tabulator.findTable('#scansTable')[0];"
                " const col = t.getColumns()"
                "   .find(c => c.getDefinition().title === title);"
                " t.setSort([{ column: col.getField() || col, dir }]); }",
                [title, direction])
            hp.wait_for_timeout(500)
            return hp.evaluate(
                "() => Tabulator.findTable('#scansTable')[0]"
                "  .getRows('active').map(r => r.getData().id)")

        asc = sort_by_title("Scanned At", "asc")
        check("Scanned At sorts chronologically across all three date fields",
              asc == [1, 2, 3, 4], f"got {asc}, want [1, 2, 3, 4]")
        desc = sort_by_title("Scanned At", "desc")
        check("Scanned At descending is the exact reverse", desc == [4, 3, 2, 1],
              f"got {desc}, want [4, 3, 2, 1]")

        # Risk is derived from vuln_count, so it declares no field and sorts
        # through the row data. Badge text would sort clean < high < low <
        # medium, which is severity order only by accident at the ends.
        risk = sort_by_title("Risk", "asc")
        check("Risk sorts by severity, not by badge text", risk == [1, 4, 3, 2],
              f"got {risk}, want [1, 4, 3, 2]")
        check("no page errors (#5)", not herrs, str(herrs))
        hp.close()

        browser.close()
finally:
    srv.terminate()
    srv.wait(timeout=10)
    shutil.rmtree(_SCRATCH, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed")
if fails:
    print("FAILED: " + ", ".join(fails))
    sys.exit(1)
print("Session 7 Phase 2 browser checks OK")
