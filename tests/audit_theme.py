"""Automated audit for dark mode (theme toggle + persistence + canvas colours).

Checks what a server-render test cannot: that the topbar button really switches
Light <-> Dark, that the argus_theme cookie survives navigation, that
the dark tokens resolve to the intended values in a real browser, and that no
light frame is painted before a dark page appears — the same class of
first-paint flash the sidebar audit guards against, which is why the theme is a
server-read cookie rather than localStorage.

**Sections 5/6/6b/6c rewritten in Session 3 Phase 7.** They used to read
Cytoscape's stylesheet (`cy.style().json()`), guarding two canvas-specific
traps this audit found during Phase D: `cy.style().selector(...).update()`
appended a rule per toggle instead of patching one, and `cy.nodes().style()`
only reached nodes that existed at that moment, so hosts streamed in by a
running discovery kept the old theme's label colour. Cytoscape is gone and
React Flow renders DOM, so every one of those assertions would now pass while
testing nothing.

Both traps are structurally impossible against a CSS token, but the *property*
they protected is not: a graph label still has to be readable in both themes,
after repeated toggles, and on nodes added later. That is what the rewritten
sections assert — against computed style and a real contrast ratio.

Requires playwright (`pip install playwright && playwright install chromium`)
and the graph bundle (`cd frontend/graph && npm run build`).

Run:  python tests/audit_theme.py
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

import urllib.request
from playwright.sync_api import sync_playwright

BASE = "http://127.0.0.1:8811"
fails = []


def check(cond, msg):
    if not cond:
        fails.append(msg)


# Isolated from the tracked backend.db — a real server subprocess that
# monkeypatch cannot reach; see Settings.ARGUS_DATA_DIR (Session 5 Phase 7).
_SCRATCH = tempfile.mkdtemp(prefix="argus-audit-")
srv = subprocess.Popen(
    [sys.executable, "-m", "uvicorn", "backend.app:app", "--port", "8811", "--log-level", "error"],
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

        # ── 1. Toggle alternates light ⇄ dark ───────────────────────────
        # Two stops since S7 P4 #7 dropped "System"; the third click must come
        # back to light rather than landing on a removed value.
        ctx = browser.new_context()
        pg = ctx.new_page()
        pg.goto(BASE, wait_until="load")
        seen = [pg.get_attribute("html", "data-theme")]
        for _ in range(3):
            pg.click("#themeToggle")
            pg.wait_for_timeout(120)
            seen.append(pg.get_attribute("html", "data-theme"))
        check(seen == ["light", "dark", "light", "dark"],
              f"toggle cycle wrong: {seen}")
        print(f"[1] toggle alternates: {' -> '.join(seen)}")

        # ── 2. Cookie is written and survives navigation ────────────────
        # Click until dark rather than a fixed number of times: with two stops
        # the count depends on where section 1 left off, and a hardcoded click
        # silently tested the wrong theme when the cycle lost its third stop.
        for _ in range(2):
            if pg.get_attribute("html", "data-theme") == "dark":
                break
            pg.click("#themeToggle")
            pg.wait_for_timeout(120)
        check(pg.get_attribute("html", "data-theme") == "dark",
              "could not reach the dark theme from the toggle")
        cookie = next((c for c in ctx.cookies() if c["name"] == "argus_theme"), None)
        check(cookie is not None and cookie["value"] == "dark",
              f"argus_theme cookie not written: {cookie}")
        pg.goto(f"{BASE}/scans", wait_until="load")
        check(pg.get_attribute("html", "data-theme") == "dark",
              "theme lost across navigation")
        check(pg.get_attribute("html", "data-bs-theme") == "dark",
              "data-bs-theme not dark after navigation")
        print("[2] cookie written and survives navigation")

        # ── 3. Dark tokens actually applied (computed, not declared) ────
        bg = pg.evaluate("getComputedStyle(document.body).backgroundColor")
        fg = pg.evaluate("getComputedStyle(document.body).color")
        check(bg == "rgb(15, 20, 26)", f"body bg not dark token: {bg}")
        check(fg == "rgb(230, 237, 243)", f"body text not dark token: {fg}")
        print(f"[3] computed dark tokens applied: bg={bg} text={fg}")

        # ── 4. NO LIGHT FLASH: sample the very first painted frame ──────
        # The whole reason the theme is a cookie. Load a fresh dark page and
        # read the background before any paint could have been corrected.
        pg2 = ctx.new_page()
        pg2.goto(f"{BASE}/", wait_until="commit")
        early = pg2.evaluate("getComputedStyle(document.documentElement).getPropertyValue('--bg-app').trim()")
        check(early.lower() == "#0f141a", f"first-frame --bg-app not dark: {early!r}")
        print(f"[4] no light flash — first frame --bg-app = {early}")
        pg2.close()

        # ── 5. Graph node labels follow the theme ───────────────
        # S3 P7 rewrite. This block used to read Cytoscape's stylesheet
        # (`cy.style().json()`) because Cytoscape painted labels onto a canvas
        # and could not see CSS tokens — the colour had to be handed to it in
        # JS and re-handed on every toggle. React Flow renders DOM, so the
        # label is styled by `--text-primary` in graph.css and the question
        # becomes a computed-style one.
        #
        # Every `cy.*` assertion here would now pass while testing nothing,
        # which is the exact failure this phase's audit rewrite exists to
        # prevent. What is checked instead is the property those assertions
        # were protecting: a label on the live map is readable against the
        # surface it sits on, before AND after a toggle, for nodes that existed
        # at load and for nodes added afterwards.
        pg.goto(f"{BASE}/network-discovery", wait_until="load")
        pg.wait_for_timeout(900)

        # THEME_CANVAS survives the cutover for one reason: the PNG export
        # paints onto a canvas of its own and so has no stylesheet to read.
        t = pg.evaluate("canvasTheme()")
        check(t["label"] == "#E6EDF3", f"dark export label wrong: {t}")
        check(t["exportBg"] == "#0F141A", f"dark export bg wrong: {t}")

        HOSTS = [{"id": "10.0.0.1", "ip": "10.0.0.1", "label": "gw",
                  "device_type": "router", "device_name": "", "mdns_name": "",
                  "hostname": "", "mac": "", "vendor": "", "confidence": "high",
                  "risk_level": "none", "open_ports": [], "latency_ms": 1,
                  "is_self": False, "is_gateway": True, "tags": [],
                  "discovery_method": "ping", "quiet": False}]
        pg.evaluate("(p) => renderPayload(p.nodes, [], 'local')", {"nodes": HOSTS})
        pg.wait_for_timeout(700)

        def label_colours(page):
            """(label colour, page background) as actually rendered."""
            return page.evaluate(
                """() => {
                     const el = document.querySelector('.argus-node__label');
                     const rgb = c => c.match(/[0-9]+/g).slice(0, 3).map(Number);
                     return { label: rgb(getComputedStyle(el).color),
                              surface: rgb(getComputedStyle(document.body)
                                             .backgroundColor) };
                   }"""
            )

        def contrast(a, b):
            def lum(c):
                ch = []
                for v in c:
                    sv = v / 255
                    ch.append(sv / 12.92 if sv <= 0.03928 else ((sv + 0.055) / 1.055) ** 2.4)
                return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2]
            la, lb = lum(a), lum(b)
            return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)

        dark = label_colours(pg)
        check(dark["label"] == [230, 237, 243],
              f"node label not the dark token: {dark['label']}")
        check(contrast(dark["label"], dark["surface"]) >= 4.5,
              f"dark node label contrast below AA: "
              f"{contrast(dark['label'], dark['surface']):.2f}:1")
        print(f"[5] graph label follows dark theme: {dark['label']} on "
              f"{dark['surface']} ({contrast(dark['label'], dark['surface']):.1f}:1)")

        # ── 6. Live restyle on toggle, no reload ───────────────────
        # The Cytoscape version needed an explicit `argus:themechange` handler
        # to repaint. The DOM version must follow the token with no JS at all,
        # which is why S3 P7 deleted that handler.
        pg.click("#themeToggle")          # dark -> light
        pg.wait_for_timeout(300)
        t2 = pg.evaluate("canvasTheme()")
        check(t2["label"] == "#1e293b", f"light export label wrong after toggle: {t2}")
        light = label_colours(pg)
        check(light["label"] == [30, 41, 59],
              f"node label did not follow the toggle to light: {light['label']}")
        check(contrast(light["label"], light["surface"]) >= 4.5,
              f"light node label contrast below AA: "
              f"{contrast(light['label'], light['surface']):.2f}:1")
        print(f"[6] graph label restyled live on toggle: {light['label']} on "
              f"{light['surface']} ({contrast(light['label'], light['surface']):.1f}:1)")

        # ── 6b. Repeated toggling stays stable ──────────────────
        # The original counted Cytoscape stylesheet rules, because
        # `cy.style().selector(...).style().update()` APPENDED a rule per call
        # and leaked one per toggle. That class of bug went with the canvas —
        # a CSS token cannot accumulate. The observable half is still worth
        # pinning: six toggles must land back on exactly the colour one toggle
        # produces, not drift.
        for _ in range(6):                       # two full theme cycles
            pg.click("#themeToggle")
            pg.wait_for_timeout(80)
        pg.wait_for_timeout(250)
        after_cycles = label_colours(pg)
        check(after_cycles == light,
              f"label colour drifted over 6 toggles: {light} -> {after_cycles}")
        print(f"[6b] stable over 6 toggles: {after_cycles['label']}")

        # ── 6c. Nodes added AFTER a toggle inherit the current theme ───
        # Discovery streams hosts in live, so a node created post-toggle must
        # not keep the previous theme's label colour. On the Cytoscape path
        # this was a real bug (`cy.nodes().style()` only reached nodes that
        # existed at that moment). On the DOM path a late node inherits the
        # token like any other element — asserted rather than assumed, since
        # "it cannot happen any more" is exactly what a silently-passing audit
        # would also say.
        late = dict(HOSTS[0])
        late.update({"id": "10.0.0.99", "ip": "10.0.0.99", "label": "late-node",
                     "device_type": "desktop", "is_gateway": False})
        pg.evaluate("(p) => applyLiveUpdate(p.nodes, [])", {"nodes": HOSTS + [late]})
        pg.wait_for_timeout(700)
        late_colour = pg.evaluate(
            """() => {
                 const el = [...document.querySelectorAll('.argus-node__label')]
                   .find(e => e.textContent === 'late-node');
                 return el ? getComputedStyle(el).color.match(/[0-9]+/g)
                   .slice(0, 3).map(Number) : null;
               }"""
        )
        check(late_colour is not None, "late-added node did not render")
        check(late_colour == after_cycles["label"],
              f"late-added node has stale label colour: {late_colour} "
              f"!= {after_cycles['label']}")
        print(f"[6c] node added after toggle inherits theme: {late_colour}")

        # ── 7. Sidebar collapse still works alongside the theme ────────
        pg.goto(BASE, wait_until="load")
        pg.click("#sidebarToggle")
        pg.wait_for_timeout(400)
        collapsed = pg.evaluate("document.getElementById('sidebar').classList.contains('collapsed')")
        check(collapsed, "sidebar toggle broken")
        pg.click("#themeToggle")
        pg.wait_for_timeout(150)
        pg.goto(f"{BASE}/scan", wait_until="load")
        still = pg.evaluate("document.getElementById('sidebar').classList.contains('collapsed')")
        check(still, "sidebar collapse lost after theme change + navigation")
        print("[7] sidebar collapse unaffected by theme")

        # ── 8. A stale "system" cookie migrates to what it was showing ──
        # S7 P4 #7 removed the third theme. An operator who was on System must
        # keep the palette they were ALREADY seeing, so the OS preference is
        # resolved once, pinned, and written back to the cookie — after which
        # the setting stops tracking the OS.
        #
        # The server cannot do this (a request carries no colour-scheme), so it
        # renders a stale cookie as 'light' and base.html corrects it in <head>,
        # before the first paint. A System-on-dark-OS operator must therefore
        # land on dark with no light frame in between.
        ctx2 = browser.new_context(color_scheme="dark")
        ctx2.add_cookies([{"name": "argus_theme", "value": "system",
                           "url": BASE}])
        pg3 = ctx2.new_page()
        pg3.goto(BASE, wait_until="load")
        bg3 = pg3.evaluate("getComputedStyle(document.body).backgroundColor")
        dt3 = pg3.get_attribute("html", "data-theme")
        bs3 = pg3.get_attribute("html", "data-bs-theme")
        check(bg3 == "rgb(15, 20, 26)", f"system+OS-dark did not resolve to dark: {bg3}")
        check(dt3 == "dark", f"system+OS-dark: data-theme = {dt3} (want 'dark')")
        check(bs3 == "dark", f"system+OS-dark: data-bs-theme = {bs3}")

        ctx3 = browser.new_context(color_scheme="light")
        ctx3.add_cookies([{"name": "argus_theme", "value": "system", "url": BASE}])
        pg4 = ctx3.new_page()
        pg4.goto(BASE, wait_until="load")
        bg4 = pg4.evaluate("getComputedStyle(document.body).backgroundColor")
        dt4 = pg4.get_attribute("html", "data-theme")
        check(bg4 == "rgb(245, 247, 250)", f"system+OS-light did not resolve to light: {bg4}")
        check(dt4 == "light", f"system+OS-light: data-theme = {dt4} (want 'light')")
        print(f"[8] stale 'system' resolves to what it was showing: "
              f"OS-dark -> {dt3}, OS-light -> {dt4}")

        # ── 8b. The migration is one-time: the cookie is rewritten ──────
        # If it were not, every load would re-resolve against the OS and the
        # theme would still be tracking it — i.e. System by another name.
        ck = [c for c in ctx2.cookies() if c["name"] == "argus_theme"]
        check(ck and ck[0]["value"] == "dark",
              f"cookie not migrated: {ck[0]['value'] if ck else 'absent'}")

        # And it must now IGNORE the OS. Same context (cookie is 'dark' now),
        # but emulate a light OS: a System user would flip, a migrated one holds.
        pg3.emulate_media(color_scheme="light")
        pg3.reload(wait_until="load")
        bg5 = pg3.evaluate("getComputedStyle(document.body).backgroundColor")
        check(bg5 == "rgb(15, 20, 26)",
              f"migrated theme still follows the OS: {bg5} (want dark)")
        print(f"[8b] cookie pinned to '{ck[0]['value']}'; OS change no longer flips it")

        # ── 9. Contrast sanity on real rendered text ───────────────────
        pg3.goto(f"{BASE}/scans", wait_until="load")
        pg3.wait_for_timeout(500)
        ratio = pg3.evaluate("""() => {
          const lum = (c) => {
            const [r,g,b] = c.match(/\\d+/g).map(Number).map(v => {
              const s = v/255;
              return s <= 0.03928 ? s/12.92 : Math.pow((s+0.055)/1.055, 2.4);
            });
            return 0.2126*r + 0.7152*g + 0.0722*b;
          };
          const el = document.querySelector('.page-title') || document.body;
          const fg = lum(getComputedStyle(el).color);
          const bg = lum(getComputedStyle(document.body).backgroundColor);
          return (Math.max(fg,bg)+0.05) / (Math.min(fg,bg)+0.05);
        }""")
        check(ratio >= 4.5, f"page title contrast below AA in dark: {ratio:.2f}:1")
        print(f"[9] rendered contrast (page title on app bg): {ratio:.1f}:1")

        browser.close()
finally:
    srv.terminate()
    srv.wait(timeout=10)
    shutil.rmtree(_SCRATCH, ignore_errors=True)

print()
if fails:
    print(f"FAILED ({len(fails)}):")
    for f in fails:
        print("  -", f)
    sys.exit(1)
print("ALL BEHAVIOURAL CHECKS PASSED")
