"""Session 6 Phase 6.2 verification: the recon export, driven in a real browser.

`tests/test_recon_export.py` proves the builders render correct text and the
route joins findings to devices. That is a claim about strings. This is the
different claim: that clicking a button in Argus actually **puts a file on
disk** with the operator's own notes in it — the whole point of the phase, and
the part no unit test can see.

The download is intercepted and read back, so every check below is against real
bytes that really landed, not against a fetch that was mocked.

What it checks:

  1. Argus never offers to write an empty report. (S7 P5 #6/#9c moved the
     three sidebar buttons into the shared export menu on the canvas toolbar,
     which is always mounted — so the property is now "there is nothing to
     export", enforced by the export refusing rather than by the control
     being absent.)
  2. Markdown downloads under the server's filename and contains the devices.
  3. **A finding written through the 6.1 panel is in the exported file.** This
     is the note→report loop end to end: type it in the UI, get it out in the
     document, no re-typing.
  4. CSV downloads and parses as a table with one row per device.
  5. JSON downloads and parses, with findings nested under their own device.
  6. Free text pasted by the operator is inert in every downloaded format —
     no live HTML in the Markdown, no live formula in the CSV.
  7. Clearing the map disarms the export instead of exporting the scan that
     was just cleared.
  8. A device's notes never appear under another device.

Run:  python tests/audit_recon_export.py
"""
import csv
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

from playwright.sync_api import sync_playwright

BASE = "http://127.0.0.1:8818"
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


# Isolated from the tracked backend.db (Session 5 Phase 7): a real uvicorn
# subprocess is out of monkeypatch's reach, so the data dir is redirected.
_SCRATCH = tempfile.mkdtemp(prefix="argus-export-audit-")
srv = subprocess.Popen(
    [sys.executable, "-m", "uvicorn", "backend.app:app", "--port", "8818",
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

    # Both devices must be in device memory before they can be annotated — the
    # same rule the findings API enforces. Written straight to the SQLite file
    # the server subprocess uses, because recording a sighting is a side effect
    # of scanning and has no HTTP route.
    os.environ["ARGUS_DATA_DIR"] = _SCRATCH
    import importlib
    from backend.config import settings as _settings
    importlib.reload(_settings)
    from backend.database import db as _db
    importlib.reload(_db)
    from backend.core.network import DiscoveredHost

    HOST_A = DiscoveredHost(ip="10.0.0.20", mac="aa:bb:cc:dd:ee:ff",
                            device_type="server", vendor="Synology",
                            open_ports=[22, 80])
    HOST_B = DiscoveredHost(ip="10.0.0.21", mac="11:22:33:44:55:66",
                            device_type="printer", vendor="HP", open_ports=[9100])
    _db.record_sighting(HOST_A)
    _db.record_sighting(HOST_B)

    NODE_A = {
        "id": "10.0.0.20", "ip": "10.0.0.20", "label": "nas",
        "device_type": "server", "device_name": "nas", "hostname": "nas.local",
        "mac": "aa:bb:cc:dd:ee:ff", "vendor": "Synology", "confidence": "high",
        "risk_level": "low", "open_ports": [22, 80], "latency_ms": 3,
        "is_self": False, "tags": ["prod"], "findings_count": 0,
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
    STATS = {
        "total": 2, "risky": 0, "ports": 3, "subnet": "10.0.0.0/24",
        "mode": "quick", "scan_scope": "local", "by_method": {"arp_table": 2},
    }

    with sync_playwright() as p:
        browser = p.chromium.launch()
        ctx = browser.new_context(viewport={"width": 1400, "height": 900},
                                  accept_downloads=True)
        pg = ctx.new_page()
        errors = []
        pg.on("pageerror", lambda e: errors.append(str(e)))
        pg.goto(f"{BASE}/network-discovery", wait_until="load")
        pg.wait_for_timeout(400)

        def download(fmt):
            """Pick one format from the export menu; return (filename, text).

            S7 P5 #6/#9c: the three inline sidebar buttons became items in the
            shared export menu on the canvas toolbar, so a download is now
            open-the-menu-then-click rather than one click. The menu closes on
            selection, hence re-opening it per format.
            """
            pg.click('#graph-toolbar [data-export-toggle]')
            pg.wait_for_timeout(150)
            with pg.expect_download(timeout=15000) as dl:
                pg.click(f'#graph-toolbar [data-export-format="{fmt}"]')
            d = dl.value
            with open(d.path(), "rb") as fh:
                return d.suggested_filename, fh.read().decode("utf-8")

        pg.evaluate("""(d) => {
          window._A = d.a; window._B = d.b; window._S = d.s;
          window._hint = () => document.getElementById('export-recon-hint').textContent;
          // S7 P5 #6/#9c: the export controls are now a menu on the canvas
          // toolbar, which is always mounted — so "is the button on screen"
          // no longer expresses the property this audit cares about. What
          // still matters is that Argus does not offer to write a document
          // out of nothing: with no devices, choosing a format must refuse
          // rather than download an empty report. That is what is asserted.
          window._exportVisible = () =>
            document.getElementById('topo-stats').style.display === 'block' &&
            _devices().length > 0;
          window._write = async (node, title, sev, body) => {
            showDetail(node);
            setDetailTab('findings');
            openFindingForm();
            document.getElementById('d-finding-title').value = title;
            document.getElementById('d-finding-body').value = body || '';
            [...document.querySelectorAll('#d-finding-sev .sev-opt')]
              .find(b => b.textContent.toLowerCase() === sev).click();
            await saveFinding();
            closeDetail();
          };
        }""", {"a": NODE_A, "b": NODE_B, "s": STATS})

        # ── 1. Not offered before there is anything to export ─────────────
        print("\n[1] The export is not offered before a scan")
        check("nothing to export with no discovery data",
              not pg.evaluate("() => window._exportVisible()"))

        pg.evaluate("() => { renderPayload(window._A ? [window._A, window._B] : [], [], 'local'); _paintStats(window._S); }")
        pg.wait_for_timeout(400)
        check("export has real devices once a payload lands",
              pg.evaluate("() => window._exportVisible()"))

        # ── 2. Markdown really downloads ──────────────────────────────────
        print("\n[2] Markdown downloads as a file")
        name, md = download("md")
        check("filename is the server's convention",
              name.startswith("argus-recon-") and name.endswith(".md"), name)
        check("document names the target", "# Argus recon — 10.0.0.0/24" in md,
              md.splitlines()[0] if md else "<empty>")
        check("both devices are in the inventory",
              "10.0.0.20" in md and "10.0.0.21" in md)
        check("ports carry service names", "22/ssh" in md, md[:400])
        check("the fingerprint caveat travels with the file",
              "not a full port scan" in md)
        check("tags are exported", "**Tags:** prod" in md)

        # ── 3. The note→report loop ───────────────────────────────────────
        print("\n[3] A finding written in the panel comes out in the report")
        pg.evaluate("""async () => {
          await window._write(window._A, 'Default creds on admin panel', 'critical',
                              'admin/admin works on :8080');
        }""")
        pg.wait_for_timeout(400)
        _, md = download("md")
        check("the finding's title is in the document",
              "Default creds on admin panel" in md)
        check("the finding's body is in the document",
              "admin/admin works on :8080" in md)
        check("severity is rendered", "[CRITICAL]" in md, )
        check("it is filed under its own device",
              "Default creds" in md.split("### 10.0.0.20")[1].split("### 10.0.0.21")[0])
        check("the summary counts it", "| Findings | 1 |" in md)

        # ── 4. CSV ────────────────────────────────────────────────────────
        print("\n[4] CSV downloads and parses as a table")
        name, text = download("csv")
        check("filename ends .csv", name.endswith(".csv"), name)
        rows = list(csv.DictReader(io.StringIO(text)))
        check("one row per device", len(rows) == 2, str(len(rows)))
        check("rows are IP-ordered",
              [r["ip"] for r in rows] == ["10.0.0.20", "10.0.0.21"],
              str([r["ip"] for r in rows]))
        check("the finding is summarised on its row",
              rows[0]["findings"] == "[critical] Default creds on admin panel",
              rows[0]["findings"])
        check("the other device carries none", rows[1]["findings"] == "",
              rows[1]["findings"])
        check("bodies stay out of the spreadsheet", "admin/admin" not in text)

        # ── 5. JSON ───────────────────────────────────────────────────────
        print("\n[5] JSON downloads and parses")
        name, text = download("json")
        check("filename ends .json", name.endswith(".json"), name)
        doc = json.loads(text)
        check("envelope identifies the document",
              doc["kind"] == "network-discovery-recon", str(doc.get("kind")))
        by_ip = {d["ip"]: d for d in doc["devices"]}
        check("findings nest under their device",
              [f["title"] for f in by_ip["10.0.0.20"]["findings"]]
              == ["Default creds on admin panel"],
              str(by_ip["10.0.0.20"]["findings"]))
        check("and not under the other one",
              by_ip["10.0.0.21"]["findings"] == [],
              str(by_ip["10.0.0.21"]["findings"]))
        check("bodies survive into JSON",
              by_ip["10.0.0.20"]["findings"][0]["body"] == "admin/admin works on :8080")

        # ── 6. Hostile free text is inert in the file ─────────────────────
        print("\n[6] Operator free text is inert in every format")
        pg.evaluate("""async () => {
          await window._write(window._B, '=cmd|\\'/c calc\\'!A1', 'high',
                              '<script>alert(1)</script>\\n---\\n# Injected heading');
        }""")
        pg.wait_for_timeout(400)
        _, md = download("md")
        check("no live HTML in the Markdown", "<script>" not in md)
        check("the hostile string is still readable as text",
              "&lt;script&gt;" in md, md[-400:])
        check("a pasted heading cannot restructure the document",
              "\n# Injected heading" not in md and "> # Injected heading" in md)
        check("a pasted rule cannot end a section",
              "\n---\n" not in md and "> ---" in md)

        _, text = download("csv")
        row_b = [r for r in csv.DictReader(io.StringIO(text)) if r["ip"] == "10.0.0.21"][0]
        # A spreadsheet evaluates a cell only when the *cell* starts with a
        # trigger. The `[high] ` severity prefix already means this one cannot,
        # so the property to check is that the cell does not lead with one —
        # not that an apostrophe was added, which would be a guard firing
        # where it is not needed.
        check("the findings cell cannot be read as a formula",
              row_b["findings"][:1] not in ("=", "+", "-", "@"),
              row_b["findings"])
        check("the payload is still recorded verbatim",
              "=cmd|'/c calc'!A1" in row_b["findings"], row_b["findings"])
        # The guard itself is proven on a cell the payload actually leads.
        pg.evaluate("() => { window._A.device_name = '=1+1'; tableSetNodes([window._A, window._B]); }")
        pg.wait_for_timeout(200)
        _, text = download("csv")
        row_a = [r for r in csv.DictReader(io.StringIO(text)) if r["ip"] == "10.0.0.20"][0]
        check("a formula leading a cell is defused", row_a["name"] == "'=1+1",
              row_a["name"])

        # ── 7. Clearing disarms the export ────────────────────────────────
        print("\n[7] Clearing the map disarms the export")
        # S7 P2 (#9b): the wipe is `clearDiscoveryMapNow` now that Clear
        # confirms first. This section is about the export disarming.
        pg.evaluate("() => clearDiscoveryMapNow()")
        pg.wait_for_timeout(250)
        check("nothing to export again after a clear",
              not pg.evaluate("() => window._exportVisible()"))
        # Reachable only by calling it directly now — which must refuse rather
        # than download the scan that was just cleared.
        pg.evaluate("async () => { await exportRecon('md'); }")
        pg.wait_for_timeout(250)
        hint = pg.evaluate("() => window._hint()")
        check("it says there is nothing to export", "Nothing to export" in hint, hint)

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
print("Phase 6.2 recon-export browser checks OK")
