"""Session 3 Phase 5 verification: the device table view, driven in a browser.

Phase 5 adds a Tabulator table over the same node data the graph draws — the
reason a 500-node graph stops being the only way to read a scan. None of this
is visible to pytest, so it is proven here the same way Phases 3/4 were:

  1. The view toggle is visible at ANY device count (the user's explicit call
     — a 70-node hairball is worth escaping regardless of a threshold), and
     switches which container is shown.
  2. The table renders one row per node, with the columns the phase names:
     name/IP, type, vendor, MAC, risk, open ports, confidence, latency, tags.
  3. A row click opens the SAME detail panel a graph node-click opens —
     one detail panel, two ways in, the phase's explicit contract.
  4. 50+ devices shows a hint (graph stays); 100+ auto-switches to the table;
     both are still toggleable back, and a manual pick beats the thresholds.
  5. The table survives a live update (Monitor Mode snapshot) independent of
     which graph engine is active — it must not depend on `rawNodes`, which
     the React renderer never touches (see the code comment in
     network_discovery.html:renderPayload).
  6. Clear wipes the table along with the graph.

Payloads are injected straight into the page's own renderPayload/
applyLiveUpdate entry points, same reasoning as audit_scan_modes.py and
audit_react_graph.py: the contract under test is the rendering seam, not
whatever happens to be on a live segment today.

Run:  python tests/audit_device_table.py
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


def node(ip, label, dtype="laptop", risk="none", **kw):
    d = {
        "id": ip, "ip": ip, "label": label, "device_type": dtype,
        "device_name": "", "mdns_name": "", "hostname": "", "mac": "",
        "vendor": "", "confidence": "medium", "risk_level": risk,
        "open_ports": [], "latency_ms": 5, "is_self": False, "is_gateway": False,
        "tags": [], "discovery_method": "ping", "quiet": False,
    }
    d.update(kw)
    return d


GW = node("10.0.0.1", "gateway", "router", is_gateway=True, confidence="high")
HOSTS = [GW] + [node(f"10.0.0.{i}", f"host-{i}", vendor="Acme", mac=f"AA:BB:CC:00:00:{i:02x}",
                     open_ports=[22, 80] if i % 2 == 0 else [], tags=["office"] if i == 3 else [])
                for i in range(2, 8)]
EDGES = [{"source": h["ip"], "target": GW["ip"]} for h in HOSTS[1:]]
STATS = {"total": len(HOSTS), "risky": 0, "ports": 0, "subnet": "10.0.0.0/24",
         "mode": "arp_table", "scan_scope": "local"}


def many_nodes(n):
    return [GW] + [node(f"10.0.1.{i}", f"bulk-{i}") for i in range(1, n)]


# Isolated from the tracked backend.db — a real server subprocess that
# monkeypatch cannot reach; see Settings.ARGUS_DATA_DIR (Session 5 Phase 7).
_SCRATCH = tempfile.mkdtemp(prefix="argus-audit-")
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

    with sync_playwright() as p:
        browser = p.chromium.launch()
        ctx = browser.new_context(viewport={"width": 1400, "height": 900})

        # ── A. Toggle is always visible, at any device count ──────────────
        print("\n[A] View toggle visible at a small device count")
        pg = ctx.new_page()
        errors = []
        pg.on("pageerror", lambda e: errors.append(str(e)))
        pg.goto(f"{BASE}/network-discovery", wait_until="load")
        pg.wait_for_timeout(500)

        pg.evaluate("(p) => renderPayload(p.nodes, p.edges, 'local')",
                    {"nodes": HOSTS, "edges": EDGES})
        pg.wait_for_timeout(300)

        state = pg.evaluate(
            "() => ({ toggleVisible: getComputedStyle(document.getElementById('view-switch'))"
            ".display !== 'none',"
            " hintVisible: getComputedStyle(document.getElementById('view-hint')).display !== 'none',"
            " graphVisible: getComputedStyle(document.getElementById('cy')).display !== 'none' })"
        )
        check("toggle is visible with only 7 devices (no threshold gate)", state["toggleVisible"])
        check("hint is NOT shown below 50 devices", not state["hintVisible"], state)
        check("graph is the default view", state["graphVisible"])

        # ── B. Switching to the table renders the rows ────────────────────
        print("\n[B] Table view renders one row per device")
        pg.evaluate("() => setDeviceView('table')")
        pg.wait_for_timeout(300)

        t = pg.evaluate(
            "() => ({ graphHidden: getComputedStyle(document.getElementById('cy')).display === 'none',"
            " tableVisible: getComputedStyle(document.getElementById('topo-table-wrap')).display !== 'none',"
            " rows: document.querySelectorAll('#topo-table .tabulator-row').length })"
        )
        check("graph hides when table is active", t["graphHidden"])
        check("table container is visible", t["tableVisible"])
        check("one row per device", t["rows"] == len(HOSTS), t["rows"])

        cols = pg.evaluate(
            "() => [...document.querySelectorAll('#topo-table .tabulator-col-title')]"
            ".map(e => e.textContent.trim())"
        )
        for expected in ("Name / IP", "Type", "Vendor", "MAC", "Risk",
                          "Open Ports", "Confidence", "Latency", "Tags"):
            check(f"column '{expected}' present", expected in cols, cols)

        # ── C. Row click opens the same detail panel a graph node uses ────
        print("\n[C] Row click opens the shared detail panel")
        pg.evaluate("""() => {
          const cell = [...document.querySelectorAll('#topo-table .tabulator-row')]
            .find(r => r.textContent.includes('10.0.0.3'));
          cell.click();
        }""")
        pg.wait_for_timeout(200)
        detail = pg.evaluate(
            "() => ({ open: document.getElementById('topo-detail').classList.contains('open'),"
            " ip: document.getElementById('d-ip').textContent })"
        )
        check("detail panel opens from a table row click", detail["open"])
        check("detail panel shows the clicked row's IP", detail["ip"] == "10.0.0.3", detail)
        pg.evaluate("() => closeDetail()")

        # ── D. Switch back to graph, still reversible ─────────────────────
        print("\n[D] Toggle back to graph")
        pg.evaluate("() => setDeviceView('graph')")
        pg.wait_for_timeout(200)
        back = pg.evaluate(
            "() => ({ graphVisible: getComputedStyle(document.getElementById('cy')).display !== 'none',"
            " tableHidden: getComputedStyle(document.getElementById('topo-table-wrap')).display === 'none' })"
        )
        check("graph is visible again", back["graphVisible"])
        check("table hides again", back["tableHidden"])
        pg.close()

        # ── E. 50+ hints, 100+ auto-switches, both reversible ─────────────
        print("\n[E] Thresholds: hint at 50+, auto-switch at 100+")
        pg = ctx.new_page()
        errors2 = []
        pg.on("pageerror", lambda e: errors2.append(str(e)))
        pg.goto(f"{BASE}/network-discovery", wait_until="load")
        pg.wait_for_timeout(500)

        nodes60 = many_nodes(60)
        pg.evaluate("(p) => renderPayload(p.nodes, p.edges, 'local')",
                    {"nodes": nodes60, "edges": []})
        pg.wait_for_timeout(300)
        mid = pg.evaluate(
            "() => ({ hint: getComputedStyle(document.getElementById('view-hint')).display !== 'none',"
            " graphStillActive: getComputedStyle(document.getElementById('cy')).display !== 'none' })"
        )
        check("hint appears at 60 devices", mid["hint"])
        check("graph stays the active view at 60 (hint, not a switch)", mid["graphStillActive"])

        nodes120 = many_nodes(120)
        pg.evaluate("(p) => renderPayload(p.nodes, p.edges, 'local')",
                    {"nodes": nodes120, "edges": []})
        pg.wait_for_timeout(300)
        # Tabulator virtualizes row rendering (only mounts rows near the
        # viewport), so DOM row count is not the data count -- read the
        # page's own tableNodes array, the same source the table is fed from.
        big = pg.evaluate(
            "() => ({ tableActive: getComputedStyle(document.getElementById('topo-table-wrap'))"
            ".display !== 'none',"
            " rows: typeof tableNodes !== 'undefined' ? tableNodes.length : -1 })"
        )
        check("auto-switches to table at 120 devices", big["tableActive"])
        check("all 120 rows present in the table's data", big["rows"] == 120, big["rows"])

        # Still reversible even after an auto-switch.
        pg.evaluate("() => setDeviceView('graph')")
        pg.wait_for_timeout(200)
        check("auto-switch is still reversible",
              pg.evaluate("() => getComputedStyle(document.getElementById('cy')).display !== 'none'"))

        # A manual pick beats the threshold on the next payload.
        nodes150 = many_nodes(150)
        pg.evaluate("(p) => renderPayload(p.nodes, p.edges, 'local')",
                    {"nodes": nodes150, "edges": []})
        pg.wait_for_timeout(300)
        check("a manual graph pick is not overridden by a later 150-node payload",
              pg.evaluate("() => getComputedStyle(document.getElementById('cy')).display !== 'none'"))
        pg.close()

        # ── F. Live update reaches the table regardless of graph engine ───
        print("\n[F] Table survives a live update (Monitor Mode snapshot)")
        pg = ctx.new_page()
        errors3 = []
        pg.on("pageerror", lambda e: errors3.append(str(e)))
        pg.goto(f"{BASE}/network-discovery?graph=react", wait_until="load")
        pg.wait_for_timeout(700)
        check("React renderer is active for this check", pg.evaluate("() => !!window.ArgusGraph"))

        pg.evaluate("(p) => renderPayload(p.nodes, p.edges, 'local')",
                    {"nodes": HOSTS[:4], "edges": EDGES[:3]})
        pg.evaluate("() => setDeviceView('table')")
        pg.wait_for_timeout(300)
        before = pg.evaluate(
            "() => document.querySelectorAll('#topo-table .tabulator-row').length"
        )
        check("table has the initial 4 rows under the React engine", before == 4, before)

        NEW_HOST = node("10.0.0.9", "host-9", vendor="NewCo")
        pg.evaluate("(p) => applyLiveUpdate(p.nodes, p.edges)",
                    {"nodes": HOSTS[:4] + [NEW_HOST], "edges": EDGES[:3]})
        pg.wait_for_timeout(300)
        after = pg.evaluate(
            "() => document.querySelectorAll('#topo-table .tabulator-row').length"
        )
        check("table picks up a live-added device under the React engine",
              after == 5, after)
        check("no page errors on the React + table path", not errors3, errors3)
        pg.close()

        # ── G. Clear wipes the table too ──────────────────────────────────
        print("\n[G] Clear wipes the table")
        pg = ctx.new_page()
        pg.goto(f"{BASE}/network-discovery", wait_until="load")
        pg.wait_for_timeout(500)
        pg.evaluate("(p) => renderPayload(p.nodes, p.edges, 'local')",
                    {"nodes": HOSTS, "edges": EDGES})
        pg.evaluate("() => setDeviceView('table')")
        pg.wait_for_timeout(300)
        # S7 P2 (#9b): Clear now confirms first, so the wipe itself is
        # `clearDiscoveryMapNow`. This check is about the table emptying, not
        # about the confirmation, so it drives the destructive half directly.
        pg.evaluate("() => clearDiscoveryMapNow()")
        pg.wait_for_timeout(200)
        cleared = pg.evaluate(
            "() => document.querySelectorAll('#topo-table .tabulator-row').length"
        )
        check("table is empty after Clear", cleared == 0, cleared)
        pg.close()

        check("no uncaught page errors overall", not errors, errors)
        browser.close()
finally:
    srv.terminate()
    srv.wait(timeout=10)
    shutil.rmtree(_SCRATCH, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed")
if fails:
    print("FAILED: " + ", ".join(fails))
    sys.exit(1)
print("Phase 5 browser checks OK")
