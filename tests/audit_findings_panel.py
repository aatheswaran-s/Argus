"""Session 6 Phase 6.1 verification: the findings editor, driven in a real browser.

`tests/test_findings.py` proves the backend stores and serves findings correctly.
This proves the panel *is* a working editor over that API — which is a different
claim, and the one that past phases repeatedly got wrong in ways no headless
check could see (Phase E's invisible glyphs, Phase 4's never-rendered selection).

Findings are written against a real server with a real database, so this drives
the actual create/edit/delete path rather than stubbing fetch.

What it checks:

  1. The panel opens on Overview, not Findings — findings are a place you go,
     not something that displaces the device facts you clicked the node for.
  2. The Open Ports caption states this was a quick check, not a full scan.
  3. Writing a finding persists it and re-renders it, with the severity badge
     the fixed scale assigns.
  4. The tab count and heading track the list.
  5. Editing changes only what was edited — the bug that would silently destroy
     a written note when its severity is changed.
  6. Deleting removes it.
  7. **Switching nodes does not carry findings across.** The panel is reused
     rather than rebuilt, so a host's notes appearing under the next host's name
     is the defining bug of this design, and it is checked in both directions.
  8. Free text is escaped — the operator's own paste buffer is the threat here,
     not a hostile host, but the handling has to be identical.
  9. The empty state explains itself instead of leaving an unexplained blank.

Run:  python tests/audit_findings_panel.py
"""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

from playwright.sync_api import sync_playwright

BASE = "http://127.0.0.1:8817"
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


# Isolated from the tracked backend.db (Session 5 Phase 7): this launches a real
# uvicorn subprocess, which monkeypatch cannot reach.
_SCRATCH = tempfile.mkdtemp(prefix="argus-findings-audit-")
srv = subprocess.Popen(
    [sys.executable, "-m", "uvicorn", "backend.app:app", "--port", "8817",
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

    # Two devices must exist in device memory before they can be annotated —
    # that is the rule the API enforces, so the audit satisfies it the same way a
    # real scan would, by recording sightings.
    #
    # There is no HTTP route that records a sighting (it is a side effect of
    # scanning), so this writes straight to the same SQLite file the server
    # subprocess is using: Settings reads ARGUS_DATA_DIR at import time, so the
    # env var is set and the two modules reloaded before the DB layer is touched.
    os.environ["ARGUS_DATA_DIR"] = _SCRATCH
    import importlib
    from backend.config import settings as _settings
    importlib.reload(_settings)
    from backend.database import db as _db
    importlib.reload(_db)
    from backend.core.network import DiscoveredHost

    HOST_A = DiscoveredHost(ip="10.0.0.20", mac="aa:bb:cc:dd:ee:ff",
                            device_type="server", vendor="Synology", open_ports=[22, 80])
    HOST_B = DiscoveredHost(ip="10.0.0.21", mac="11:22:33:44:55:66",
                            device_type="printer", vendor="HP", open_ports=[9100])
    _db.record_sighting(HOST_A)
    _db.record_sighting(HOST_B)

    NODE_A = {
        "id": "10.0.0.20", "ip": "10.0.0.20", "label": "nas",
        "device_type": "server", "device_name": "nas", "hostname": "nas.local",
        "mac": "aa:bb:cc:dd:ee:ff", "vendor": "Synology", "confidence": "high",
        "risk_level": "low", "open_ports": [22, 80], "latency_ms": 3,
        "is_self": False, "tags": [], "findings_count": 0,
        "discovery_method": "arp_table", "os_hint": "Ubuntu", "os_source": "banner",
    }
    NODE_B = {
        "id": "10.0.0.21", "ip": "10.0.0.21", "label": "printer",
        "device_type": "printer", "device_name": "printer", "hostname": "",
        "mac": "11:22:33:44:55:66", "vendor": "HP", "confidence": "medium",
        "risk_level": "none", "open_ports": [9100], "latency_ms": 0,
        "is_self": False, "tags": [], "findings_count": 0,
        "discovery_method": "arp_table", "os_hint": "", "os_source": "",
    }

    with sync_playwright() as p:
        browser = p.chromium.launch()
        pg = browser.new_context(viewport={"width": 1400, "height": 900}).new_page()
        errors = []
        pg.on("pageerror", lambda e: errors.append(str(e)))
        pg.goto(f"{BASE}/network-discovery", wait_until="load")
        pg.wait_for_timeout(400)

        pg.evaluate("""(nodes) => {
          window._A = nodes.a; window._B = nodes.b;
          window._state = () => ({
            overviewActive: document.getElementById('d-panel-overview').classList.contains('is-active'),
            findingsActive: document.getElementById('d-panel-findings').classList.contains('is-active'),
            tabCount:  document.getElementById('d-findings-count').textContent,
            heading:   document.getElementById('d-findings-heading').textContent,
            cards:     [...document.querySelectorAll('#d-findings-list .finding-card')].map(c => ({
                         title: c.querySelector('.finding-title').textContent,
                         sev:   c.querySelector('.badge').textContent,
                         sevCls: c.querySelector('.badge').className,
                         body:  (c.querySelector('.finding-body') || {}).textContent || '',
                       })),
            emptyShown: document.getElementById('d-findings-empty').style.display !== 'none',
            formShown:  document.getElementById('d-finding-form').style.display !== 'none',
            portsNote:  (document.querySelector('#d-panel-overview .detail-section-note') || {}).textContent || '',
          });
          window._write = async (title, sev, body) => {
            openFindingForm();
            document.getElementById('d-finding-title').value = title;
            document.getElementById('d-finding-body').value = body || '';
            [...document.querySelectorAll('#d-finding-sev .sev-opt')]
              .find(b => b.textContent.toLowerCase() === sev).click();
            await saveFinding();
          };
        }""", {"a": NODE_A, "b": NODE_B})

        # ── 1. Opens on Overview ──────────────────────────────────────────
        print("\n[1] Panel opens on Overview, not Findings")
        st = pg.evaluate("() => { showDetail(window._A); return window._state(); }")
        check("Overview tab is the active one", st["overviewActive"])
        check("Findings tab is not showing", not st["findingsActive"])

        # ── 2. The ports caption ──────────────────────────────────────────
        print("\n[2] Open Ports is labelled as a preliminary check")
        note = st["portsNote"].lower()
        check("caption says it is a quick check", "quick" in note and "check" in note,
              st["portsNote"])
        check("caption says it is not a full scan", "not a full scan" in note,
              st["portsNote"])

        # ── 3. Writing a finding ──────────────────────────────────────────
        print("\n[3] Writing a finding persists and renders it")
        pg.evaluate("() => setDetailTab('findings')")
        pg.wait_for_timeout(250)
        st = pg.evaluate("() => window._state()")
        check("empty state explains itself", st["emptyShown"])

        pg.evaluate("async () => { await window._write('Default creds on admin panel', 'critical', 'admin/admin works on :8080'); }")
        pg.wait_for_timeout(300)
        st = pg.evaluate("() => window._state()")
        check("finding rendered", len(st["cards"]) == 1, str(st["cards"]))
        check("title preserved", st["cards"][0]["title"] == "Default creds on admin panel")
        check("body preserved", "admin/admin" in st["cards"][0]["body"])
        check("severity badge reads Critical", st["cards"][0]["sev"] == "Critical")
        check("severity uses the danger badge", "badge-danger" in st["cards"][0]["sevCls"],
              st["cards"][0]["sevCls"])
        check("empty note gone once a finding exists", not st["emptyShown"])
        check("form closed after save", not st["formShown"])

        # ── 4. Count tracking ─────────────────────────────────────────────
        print("\n[4] Tab count and heading track the list")
        check("tab shows the count", "1" in st["tabCount"], st["tabCount"])
        check("heading is singular for one", st["heading"] == "1 finding", st["heading"])
        pg.evaluate("async () => { await window._write('Second note', 'low', ''); }")
        pg.wait_for_timeout(300)
        st = pg.evaluate("() => window._state()")
        check("count follows a second write", "2" in st["tabCount"], st["tabCount"])
        check("heading pluralises", st["heading"] == "2 findings", st["heading"])
        check("newest first", st["cards"][0]["title"] == "Second note",
              str([c["title"] for c in st["cards"]]))

        # ── 5. Editing preserves what was not edited ──────────────────────
        print("\n[5] Editing changes only what was edited")
        pg.evaluate("""async () => {
          const target = currentFindings.find(f => f.title === 'Default creds on admin panel');
          openFindingForm(target.id);
          [...document.querySelectorAll('#d-finding-sev .sev-opt')]
            .find(b => b.textContent === 'Medium').click();
          await saveFinding();
        }""")
        pg.wait_for_timeout(300)
        st = pg.evaluate("() => window._state()")
        edited = [c for c in st["cards"] if c["title"] == "Default creds on admin panel"][0]
        check("severity changed", edited["sev"] == "Medium", edited["sev"])
        check("body survived the severity edit", "admin/admin" in edited["body"],
              edited["body"])
        check("title survived the severity edit",
              edited["title"] == "Default creds on admin panel")
        check("still two findings", len(st["cards"]) == 2, str(len(st["cards"])))

        # ── 6. Deleting ───────────────────────────────────────────────────
        print("\n[6] Deleting removes one finding")
        pg.evaluate("""async () => {
          const target = currentFindings.find(f => f.title === 'Second note');
          await deleteFindingById(target.id);
        }""")
        pg.wait_for_timeout(300)
        st = pg.evaluate("() => window._state()")
        check("one finding removed", len(st["cards"]) == 1, str(len(st["cards"])))
        check("the right one survived",
              st["cards"][0]["title"] == "Default creds on admin panel")
        check("count follows the delete", "1" in st["tabCount"], st["tabCount"])

        # ── 7. Findings do not leak between nodes ─────────────────────────
        print("\n[7] Switching nodes does not carry findings across")
        st = pg.evaluate("() => { showDetail(window._B); return window._state(); }")
        check("new node opens on Overview", st["overviewActive"])
        check("previous host's cards are gone", len(st["cards"]) == 0, str(st["cards"]))
        check("count reset for the new host", st["tabCount"] == "", repr(st["tabCount"]))

        pg.evaluate("() => setDetailTab('findings')")
        pg.wait_for_timeout(250)
        st = pg.evaluate("() => window._state()")
        check("host B genuinely has none", len(st["cards"]) == 0, str(st["cards"]))
        check("host B shows the empty state", st["emptyShown"])

        # …and back again: host A's finding must still be there.
        pg.evaluate("() => showDetail(window._A)")
        pg.evaluate("() => setDetailTab('findings')")
        pg.wait_for_timeout(300)
        st = pg.evaluate("() => window._state()")
        check("host A's finding is still its own", len(st["cards"]) == 1, str(st["cards"]))
        check("host A's finding is unchanged",
              st["cards"][0]["title"] == "Default creds on admin panel")

        # An open edit form must not follow the user to another node either.
        pg.evaluate("() => { openFindingForm(); showDetail(window._B); }")
        pg.wait_for_timeout(150)
        st = pg.evaluate("() => window._state()")
        check("open form closes when the node changes", not st["formShown"])

        # ── 8. Escaping ───────────────────────────────────────────────────
        print("\n[8] Operator free text is escaped, never markup")
        pg.evaluate("() => showDetail(window._A)")
        pg.evaluate("() => setDetailTab('findings')")
        pg.wait_for_timeout(250)
        pg.evaluate("""async () => {
          await window._write('<img src=x onerror=window.__pwned=1>', 'info',
                              '<script>window.__pwned2=1</script>');
        }""")
        pg.wait_for_timeout(350)
        xss = pg.evaluate("""() => ({
          pwned: !!window.__pwned || !!window.__pwned2,
          imgs: document.getElementById('d-findings-list').querySelectorAll('img').length,
          scripts: document.getElementById('d-findings-list').querySelectorAll('script').length,
          text: document.getElementById('d-findings-list').innerText,
        })""")
        check("no injected script ran", not xss["pwned"])
        check("no element created from the title", xss["imgs"] == 0, str(xss["imgs"]))
        check("no script element created from the body", xss["scripts"] == 0,
              str(xss["scripts"]))
        check("hostile string rendered as visible text", "<img" in xss["text"],
              xss["text"][:60])

        check("no uncaught page errors", not errors, str(errors))
        browser.close()
finally:
    srv.terminate()
    srv.wait(timeout=10)
    shutil.rmtree(_SCRATCH, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed")
if fails:
    print("FAILED: " + ", ".join(fails))
    sys.exit(1)
print("Phase 6.1 findings-panel browser checks OK")
