"""Session 3 Phase 3 verification: detail-panel honesty, driven in a real browser.

Phases E and 2 both shipped bugs that every headless check passed and only a
painted page exposed, so a rendering change to this panel gets a browser audit
rather than a logic test. pytest proves the *backend* decides the right OS label
and tier (`tests/test_os_provenance.py`); this proves the panel renders that
decision, and — the whole point of job 8 — that it hides what it has nothing to
say about.

What it checks, none of which pytest can see:

  1. A rich host shows its optional rows and no "nothing found" note.
  2. A silent host hides every empty row instead of printing ~15 bare dashes,
     and explains itself in one line rather than going short with no reason.
  3. The randomized-MAC case keeps its Brand row (the empty brand IS the
     finding) and keeps its own note, without stacking a second one on top.
  4. The inferred-gateway node — which the backend builds with almost every
     field blank — gets the gateway-specific explanation, not the generic one.
  5. An OS from a banner and an OS from a TTL are visibly different claims.
  6. This machine's OS reads as fact (no "inferred" wording at all).
  7. TTL-64 + mobile renders the narrowed label, not the raw three-way string.
  8. Rows re-appear when a rich host is shown after a bare one — hiding must be
     recomputed per host, not latched (the classic bug in a shared panel).
  9. Hostile strings in network-supplied fields stay text, never markup.

Nodes are passed straight to `showDetail()` rather than discovered: the point is
the rendering contract, and a live network would make the result depend on
whatever happens to be on the segment today.

Run:  python tests/audit_detail_panel.py
"""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

from playwright.sync_api import sync_playwright

BASE = "http://127.0.0.1:8815"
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


# Isolated from the tracked backend.db — a real server subprocess that
# monkeypatch cannot reach; see Settings.ARGUS_DATA_DIR (Session 5 Phase 7).
_SCRATCH = tempfile.mkdtemp(prefix="argus-audit-")
srv = subprocess.Popen(
    [sys.executable, "-m", "uvicorn", "backend.app:app", "--port", "8815",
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
        pg = browser.new_context(viewport={"width": 1400, "height": 900}).new_page()
        errors = []
        pg.on("pageerror", lambda e: errors.append(str(e)))
        pg.goto(f"{BASE}/network-discovery", wait_until="load")
        pg.wait_for_timeout(400)

        # A helper that shows a host and reports which optional rows survived.
        pg.evaluate("""() => {
          window._probe = (d) => {
            showDetail(d);
            const vis = id => {
              const el = document.getElementById(id);
              return el && el.style.display !== 'none';
            };
            return {
              custom:   vis('d-custom-row'),
              vendor:   vis('d-vendor-row'),
              model:    vis('d-model-row'),
              os:       vis('d-os-row'),
              latency:  vis('d-latency-row'),
              hostname: vis('d-hostname-row'),
              mac:      vis('d-mac-row'),
              ttl:      vis('d-ttl-row'),
              typesrc:  vis('d-typesrc-row'),
              recon:    vis('d-recon-section'),
              quietNote: vis('d-quiet-note'),
              privNote:  vis('d-private-note'),
              osText:   document.getElementById('d-os').textContent,
              osHtml:   document.getElementById('d-os').innerHTML,
              quietText: document.getElementById('d-quiet-detail').textContent,
              vendorText: document.getElementById('d-vendor').textContent,
              // Every dash still painted anywhere in the body. Job 8 exists to
              // drive this to zero for a host that answered nothing.
              dashes: (document.querySelector('.detail-body').innerText
                        .match(/(^|\\n)\\s*—\\s*(\\n|$)/g) || []).length,
              bodyText: document.querySelector('.detail-body').innerText,
            };
          };
        }""")

        RICH = {
            "id": "10.0.0.20", "ip": "10.0.0.20", "label": "nas",
            "device_type": "server", "device_name": "nas", "hostname": "nas.local",
            "mac": "aa:bb:cc:dd:ee:ff", "vendor": "Synology",
            "model_hint": "DS220+", "custom_name": "Backup NAS",
            "confidence": "high", "risk_level": "low", "open_ports": [22, 80],
            "latency_ms": 3, "is_self": False, "tags": [],
            "discovery_method": "arp_table", "os_hint": "Ubuntu",
            "os_source": "banner", "ttl_initial": 64, "ttl_hops": 0,
            "mdns_name": "nas", "mdns_services": ["_smb"], "http_tech": ["nginx"],
        }
        BARE = {
            "id": "10.0.0.44", "ip": "10.0.0.44", "label": "10.0.0.44",
            "device_type": "unknown", "device_name": "", "hostname": "",
            "mac": "", "vendor": "", "model_hint": "", "custom_name": "",
            "confidence": "unknown", "risk_level": "none", "open_ports": [],
            "latency_ms": 0, "is_self": False, "tags": [],
            "discovery_method": "ping", "os_hint": "", "os_source": "",
        }

        # ── 1. A rich host still shows everything it has ──────────────────
        print("\n[1] Rich host keeps its rows")
        r = pg.evaluate("d => window._probe(d)", RICH)
        check("custom name shown", r["custom"])
        check("brand shown", r["vendor"])
        check("model shown", r["model"])
        check("hostname shown", r["hostname"])
        check("MAC shown", r["mac"])
        check("latency shown", r["latency"])
        check("recon section shown", r["recon"])
        check("no 'nothing found' note on a rich host", not r["quietNote"])

        # ── 2. A silent host hides rows instead of printing dashes ────────
        print("\n[2] Silent host: hidden rows, one explanation")
        b = pg.evaluate("d => window._probe(d)", BARE)
        check("custom name row hidden", not b["custom"])
        check("brand row hidden", not b["vendor"])
        check("model row hidden", not b["model"])
        check("hostname row hidden", not b["hostname"])
        check("MAC row hidden", not b["mac"])
        check("latency row hidden (0 is 'not measured', not 0 ms)", not b["latency"])
        check("OS row hidden when nothing named an OS", not b["os"])
        check("recon section hidden", not b["recon"])
        check("no wall of dashes remains", b["dashes"] == 0, f'{b["dashes"]} dashes')
        check("explains itself in one line", b["quietNote"])
        check("explanation says nothing was found",
              "did not answer" in b["quietText"], b["quietText"][:60])

        # ── 3. Randomized MAC keeps the row that IS the finding ───────────
        print("\n[3] Randomized MAC: the empty brand is the finding")
        PRIV = dict(BARE, id="10.0.0.55", ip="10.0.0.55", mac_randomized=True,
                    device_type="mobile", confidence="low",
                    identity_note="Private device · randomized MAC")
        v = pg.evaluate("d => window._probe(d)", PRIV)
        check("brand row kept (its emptiness is the finding)", v["vendor"])
        check("brand reads 'concealed', not blank",
              "concealed" in v["vendorText"], v["vendorText"])
        check("private-MAC note shown", v["privNote"])
        check("generic note NOT stacked on top of it", not v["quietNote"])

        # ── 4. The inferred gateway gets its own explanation ──────────────
        print("\n[4] Inferred gateway node")
        GW = dict(BARE, id="10.0.0.1", ip="10.0.0.1", device_type="router",
                  device_name="Gateway", discovery_method="route",
                  is_gateway=True, gateway_inferred=True)
        g = pg.evaluate("d => window._probe(d)", GW)
        check("gateway note shown", g["quietNote"])
        check("says it came from the routing table",
              "routing table" in g["quietText"], g["quietText"][:60])
        check("not the generic silent-host line",
              "did not answer any of our probes" not in g["quietText"])

        # ── 5-7. OS provenance is visible and tier-dependent ──────────────
        print("\n[5] OS provenance")
        # Visible text throughout — tooltips explain the tier in prose and would
        # make a markup search match words it only mentions to deny them.
        check("banner-sourced OS is not called an inference",
              "inferred" not in r["osText"].lower(), r["osText"])
        check("banner-sourced OS still names its source",
              "service banner" in r["osText"], r["osText"])

        ttl = pg.evaluate("d => window._probe(d)", dict(
            BARE, os_hint="Linux / Android / macOS", os_source="ttl",
            ttl_initial=64, ttl_hops=1))
        check("TTL-sourced OS is marked as an inference",
              "inferred from TTL" in ttl["osText"], ttl["osText"])
        check("TTL inference is visually distinct from a banner fact",
              ttl["osHtml"] != r["osHtml"])

        print("\n[6] This machine is asked, not inferred")
        me = pg.evaluate("d => window._probe(d)", dict(
            RICH, id="10.0.0.9", ip="10.0.0.9", is_self=True,
            os_hint="Windows 11", os_source="self",
            type_source="chassis", type_evidence="chassis 10"))
        check("self OS shows the real name", "Windows 11" in me["osText"])
        # Assert on the *visible* text, not the HTML: the tooltip legitimately
        # contains the phrase "not inferred from the network", so searching the
        # markup would match the word inside its own negation.
        check("self OS carries no inference caption",
              "inferred" not in me["osText"].lower(), me["osText"])
        check("self OS carries no '·' provenance caption at all",
              "·" not in me["osText"], me["osText"])
        check("type source row still shown for this machine", me["typesrc"])

        print("\n[7] TTL-64 narrowed by device type (job 7)")
        mob = pg.evaluate("d => window._probe(d)", dict(
            BARE, device_type="mobile", confidence="medium",
            os_hint="Android (likely)", os_source="ttl+type",
            ttl_initial=64, ttl_hops=0))
        check("narrowed label rendered", "Android (likely)" in mob["osText"],
              mob["osText"])
        check("raw three-way string is gone",
              "Linux / Android / macOS" not in mob["bodyText"])
        check("still marked as an inference",
              "inferred from TTL + device type" in mob["osText"], mob["osText"])
        check("TTL evidence row still shown beside it", mob["ttl"])

        # ── 8. Hiding is recomputed per host, never latched ───────────────
        print("\n[8] Rows return when a rich host follows a bare one")
        pg.evaluate("d => window._probe(d)", BARE)
        again = pg.evaluate("d => window._probe(d)", RICH)
        check("brand row restored", again["vendor"])
        check("hostname row restored", again["hostname"])
        check("MAC row restored", again["mac"])
        check("OS row restored", again["os"])
        check("recon section restored", again["recon"])
        check("stale 'nothing found' note cleared", not again["quietNote"])

        # ── 9. Network-supplied strings stay text ─────────────────────────
        print("\n[9] Hostile strings are escaped")
        xss = pg.evaluate("""() => {
          showDetail({
            id: '10.0.0.66', ip: '10.0.0.66', label: 'x',
            device_type: 'unknown', confidence: 'low', risk_level: 'none',
            open_ports: [], tags: [], latency_ms: 0,
            os_hint: '<img src=x onerror=window.__pwned=1>',
            os_source: 'banner',
            discovery_method: '<img src=x onerror=window.__pwned=1>',
          });
          return {
            pwned: !!window.__pwned,
            imgs: document.querySelector('.detail-body').querySelectorAll('img').length,
            osText: document.getElementById('d-os').textContent,
          };
        }""")
        pg.wait_for_timeout(150)
        check("no injected script ran", not xss["pwned"])
        check("no element created from a network string", xss["imgs"] == 0,
              str(xss["imgs"]))
        check("hostile OS string rendered as text",
              "<img" in xss["osText"], xss["osText"][:50])

        check("no uncaught page errors", not errors, errors)
        browser.close()
finally:
    srv.terminate()
    srv.wait(timeout=10)
    shutil.rmtree(_SCRATCH, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed")
if fails:
    print("FAILED: " + ", ".join(fails))
    sys.exit(1)
print("Phase 3 detail-panel browser checks OK")
