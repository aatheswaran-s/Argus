"""Phase G verification: scan modes, driven in a real browser.

Phase E's lesson was that rendering defects are invisible to headless logic
checks — five real bugs there survived every unit test and only surfaced when a
browser actually painted the page. Monitor Mode is a *live* rendering feature,
so the same rule applies harder: the pytest suite proves the task lifetime and
the event plumbing, and this proves the page reacts to them.

What it checks, none of which pytest can see:

  1. The mode switch flips state, help text and the button label.
  2. Quick Scan shows a Listen step; Monitor Mode hides it (a step the run will
     never reach leaves the stepper permanently one short of finished).
  3. A `listen` progress event drives the bar into the 85-100 band and counts
     down, instead of sitting at 100% looking frozen.
  4. A monitor's first snapshot builds the map, drops the overlay and raises the
     live indicator.
  5. A second snapshot is applied as a *diff*: existing nodes keep their exact
     positions, a new node fades in, and a node no longer heard goes `.stale`
     rather than vanishing.
  6. A `?` resolving to a real name flashes `.just-resolved` — the demo moment.
  7. A monitor's terminal `done` keeps the map on screen and lowers the
     indicator, rather than re-rendering and throwing away every position.
  8. Stop calls the stop endpoint with the right task id.

Events are injected straight into the page's handlers rather than run against a
real scan: the point is the rendering contract, and a live network would make
the result depend on whatever happens to be on the segment today.

Run:  python tests/audit_scan_modes.py
"""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

from playwright.sync_api import sync_playwright

BASE = "http://127.0.0.1:8814"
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


def node(ip, label, dtype="computer", name="", risk="none"):
    return {
        "id": ip, "ip": ip, "label": label, "device_type": dtype,
        "device_name": name, "mdns_name": "", "hostname": "", "mac": "",
        "vendor": "", "confidence": "medium", "risk_level": risk,
        "open_ports": [], "latency_ms": 1, "is_self": False, "tags": [],
        "discovery_method": "passive",
    }


def stats(total, **kw):
    return {"total": total, "risky": 0, "ports": 0, "subnet": "10.0.0.0/24",
            "mode": "arp_table", "scan_scope": "local", **kw}


# Isolated from the tracked backend.db — a real server subprocess that
# monkeypatch cannot reach; see Settings.ARGUS_DATA_DIR (Session 5 Phase 7).
_SCRATCH = tempfile.mkdtemp(prefix="argus-audit-")
srv = subprocess.Popen(
    [sys.executable, "-m", "uvicorn", "backend.app:app", "--port", "8814",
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
        pg = browser.new_context(viewport={"width": 1400, "height": 800}).new_page()
        errors = []
        pg.on("pageerror", lambda e: errors.append(str(e)))
        pg.goto(f"{BASE}/network-discovery", wait_until="load")
        pg.wait_for_timeout(400)

        # ── 1. Mode switch ────────────────────────────────────────────────
        print("\n[1] Mode switch")
        state = pg.evaluate("""() => {
          setScanMode('monitor');
          const m = {
            mode: scanMode,
            active: document.querySelector('.topo-mode-btn.is-active').dataset.mode,
            help: document.getElementById('mode-help').textContent,
            btn: document.getElementById('btn-discover').textContent.trim(),
          };
          setScanMode('quick');
          m.backToQuick = scanMode;
          m.quickBtn = document.getElementById('btn-discover').textContent.trim();
          return m;
        }""")
        check("monitor selected sets scanMode", state["mode"] == "monitor", state["mode"])
        check("active chip follows the mode", state["active"] == "monitor")
        check("help text describes monitoring", "updates live" in state["help"])
        check("button reads 'Start monitoring'", "Start monitoring" in state["btn"],
              state["btn"])
        check("switching back restores quick", state["backToQuick"] == "quick")
        check("button reverts to 'Discover Network'",
              "Discover Network" in state["quickBtn"], state["quickBtn"])

        # ── 2. Listen step visibility ─────────────────────────────────────
        print("\n[2] Listen step in the stepper")
        vis = pg.evaluate("""() => {
          setScanMode('quick'); _enterDiscoveryView();
          const q = document.getElementById('prog-step-listen').style.display;
          document.getElementById('btn-discover').disabled = false;
          setScanMode('monitor'); _enterDiscoveryView();
          const m = document.getElementById('prog-step-listen').style.display;
          const line = document.getElementById('prog-line-listen').style.display;
          document.getElementById('btn-discover').disabled = false;
          setScanMode('quick');
          return { q, m, line };
        }""")
        check("Quick Scan shows the Listen step", vis["q"] != "none", vis["q"])
        check("Monitor Mode hides the Listen step", vis["m"] == "none", vis["m"])
        check("Monitor Mode hides its connector line too", vis["line"] == "none")

        # ── 3. Listen progress drives the bar ─────────────────────────────
        print("\n[3] Listen window progress")
        bar = pg.evaluate("""() => {
          setScanMode('quick'); _enterDiscoveryView();
          progSet('scan', 10, 10);
          const afterScan = parseFloat(document.getElementById('prog-bar').style.width);
          progSet('listen', 0, 75);
          const atStart = parseFloat(document.getElementById('prog-bar').style.width);
          progSet('listen', 74, 75);
          const nearEnd = parseFloat(document.getElementById('prog-bar').style.width);
          document.getElementById('btn-discover').disabled = false;
          document.getElementById('topo-overlay').style.display = 'none';
          return { afterScan, atStart, nearEnd };
        }""")
        check("active phases stop at 85%", bar["afterScan"] == 85, bar["afterScan"])
        check("listening does not restart the bar", bar["atStart"] >= 85, bar["atStart"])
        check("listening advances towards 100%", bar["nearEnd"] > 95, bar["nearEnd"])

        # ── 4-7. Monitor Mode rendering ───────────────────────────────────
        print("\n[4] First snapshot builds the map")
        pg.evaluate(
            """([n1, n2, s]) => {
              // Drive the page's real handler path: attachToDiscovery wires the
              // SSE listeners, and we dispatch onto the same EventSource it
              // opened, so nothing here bypasses the code a live run uses.
              window.__evts = {};
              const OrigES = window.EventSource;
              window.EventSource = function (url) {
                const t = new EventTarget();
                t.url = url; t.close = () => { t.closed = true; };
                t.addEventListener = EventTarget.prototype.addEventListener.bind(t);
                window.__es = t;
                return t;
              };
              window.__stopCalls = [];
              const origFetch = window.fetch;
              window.fetch = function (u, o) {
                if (String(u).includes('/api/network-discovery/stop/')) {
                  window.__stopCalls.push(String(u));
                  return Promise.resolve({ ok: true, json: () => Promise.resolve({}) });
                }
                return origFetch(u, o);
              };
              setScanMode('monitor');
              _enterDiscoveryView();
              attachToDiscovery('task-abc', 'monitor');
              const ev = new Event('snapshot');
              ev.data = JSON.stringify({ nodes: [n1, n2], edges: [], stats: s });
              window.__es.dispatchEvent(ev);
            }""",
            [node("10.0.0.1", "gateway", "router"),
             node("10.0.0.2", "10.0.0.2"), stats(2)],
        )
        pg.wait_for_timeout(700)

        # S3 P7: these were `cy.nodes()` / `cy.$('[id = ...]')` reads. Cytoscape
        # is gone; React Flow renders one `.react-flow__node[data-id=ip]` per
        # device, with the state classes on the `.argus-node` inside it. The
        # positions read below come from the node's CSS transform, which is
        # where React Flow puts them.
        first = pg.evaluate("""() => ({
          nodes: document.querySelectorAll('.react-flow__node').length,
          overlay: document.getElementById('topo-overlay').style.display,
          indicator: document.getElementById('monitor-status').style.display,
          stopBtn: document.getElementById('btn-stop-scan').style.display,
          statusText: document.getElementById('monitor-status-text').textContent,
          total: document.getElementById('stat-total').textContent,
          modeBtnsDisabled: [...document.querySelectorAll('.topo-mode-btn')]
            .every(b => b.disabled),
          pos: (document.querySelector('.react-flow__node[data-id="10.0.0.2"]')
                || {}).style.transform,
        })""")
        check("map built from the first snapshot", first["nodes"] == 2, first["nodes"])
        check("progress overlay dismissed", first["overlay"] == "none", first["overlay"])
        check("live indicator raised", first["indicator"] == "flex", first["indicator"])
        check("stop control shown", first["stopBtn"] == "block", first["stopBtn"])
        check("indicator says it is monitoring",
              "Monitoring" in first["statusText"], first["statusText"])
        check("stats painted from the snapshot", first["total"] == "2", first["total"])
        check("mode switch locked while running", first["modeBtnsDisabled"])

        print("\n[5] Second snapshot is applied as a diff")
        pg.evaluate(
            """([n1, n3, s]) => {
              const ev = new Event('snapshot');
              // 10.0.0.2 is absent → it went quiet. 10.0.0.3 is new.
              ev.data = JSON.stringify({ nodes: [n1, n3], edges: [], stats: s });
              window.__es.dispatchEvent(ev);
            }""",
            [node("10.0.0.1", "gateway", "router"),
             node("10.0.0.3", "new-phone", "phone"),
             stats(2, changed=1, quiet=1)],
        )
        pg.wait_for_timeout(400)

        diff = pg.evaluate("""() => {
          const at = ip => document.querySelector(
            `.react-flow__node[data-id="${ip}"]`);
          const stale = ip => {
            const el = at(ip);
            return !!(el && el.querySelector('.argus-node--stale'));
          };
          return {
            nodes: document.querySelectorAll('.react-flow__node').length,
            pos: (at('10.0.0.2') || {}).style.transform,
            quietStillThere: !!at('10.0.0.2'),
            quietIsStale: stale('10.0.0.2'),
            newExists: !!at('10.0.0.3'),
            gatewayNotStale: !stale('10.0.0.1'),
            statusText: document.getElementById('monitor-status-text').textContent,
          };
        }""")
        check("new device added to the live map", diff["newExists"])
        check("quiet device kept, not removed", diff["quietStillThere"])
        check("quiet device dimmed via .stale", diff["quietIsStale"])
        check("still-present device not marked stale", diff["gatewayNotStale"])
        # S3 P7: this check was flaky on the Cytoscape path and known to be so
        # before the cutover (recorded in `build` under Phase 4) — it sampled a
        # position mid-animation, so identical code passed, failed, then passed
        # again. React Flow positions come from `computeLayout`, a pure function
        # of the node list, so the comparison is now exact rather than
        # tolerance-based: the same device in the same map is at the same
        # transform, byte for byte, or the diff moved something it should not.
        check("existing node kept its exact position",
              diff["pos"] == first["pos"],
              f'{first["pos"]} -> {diff["pos"]}')
        check("indicator reports what changed",
              "just heard" in diff["statusText"], diff["statusText"])
        # S5 P4 (job 3): `stats.quiet` was computed every tick and read by
        # nothing. The dimmed node above says *which* device went quiet, but
        # only on the graph — Table view has no dimming at all, so without this
        # the state is invisible to anyone watching from the table.
        check("indicator reports how many went quiet",
              "1 quiet" in diff["statusText"], diff["statusText"])

        print("\n[6] A '?' resolving to a name flashes")
        pg.evaluate(
            """([n, s]) => {
              const ev = new Event('snapshot');
              ev.data = JSON.stringify({ nodes: [n], edges: [], stats: s });
              window.__es.dispatchEvent(ev);
            }""",
            [dict(node("10.0.0.3", "living-room-tv", "tv", name="living-room-tv")),
             stats(1, changed=1)],
        )
        pg.wait_for_timeout(200)
        resolved = pg.evaluate("""() => {
          const el = document.querySelector('.react-flow__node[data-id="10.0.0.3"]');
          return {
            flashed: !!(el && el.querySelector('.argus-node--just-resolved')),
            label: el ? el.querySelector('.argus-node__label').textContent : null,
          };
        }""")
        check("resolved device flashes .just-resolved", resolved["flashed"])
        check("resolved device shows its new name",
              resolved["label"] == "living-room-tv", resolved["label"])

        print("\n[7] Stop keeps the map")
        before_stop = pg.evaluate(
            "() => document.querySelectorAll('.react-flow__node').length")
        pg.evaluate("() => stopActiveScan()")
        pg.wait_for_timeout(200)
        stop_calls = pg.evaluate("() => window.__stopCalls")
        check("stop hits the right task id",
              any("task-abc" in c for c in stop_calls), stop_calls)

        pg.evaluate(
            """(s) => {
              const ev = new Event('done');
              ev.data = JSON.stringify({ nodes: [], edges: [], stats: s });
              window.__es.dispatchEvent(ev);
            }""",
            stats(3, monitor=True, stopped=True, stop_reason="stopped",
                  message="Monitoring stopped."),
        )
        pg.wait_for_timeout(300)
        after = pg.evaluate("""() => ({
          nodes: document.querySelectorAll('.react-flow__node').length,
          indicator: document.getElementById('monitor-status').style.display,
          stopBtn: document.getElementById('btn-stop-scan').style.display,
          discoverEnabled: !document.getElementById('btn-discover').disabled,
          modeBtnsEnabled: [...document.querySelectorAll('.topo-mode-btn')]
            .every(b => !b.disabled),
          banner: document.getElementById('scope-banner').textContent,
        })""")
        check("stopped monitor keeps its map on screen",
              after["nodes"] == before_stop, f'{before_stop} -> {after["nodes"]}')
        check("live indicator lowered", after["indicator"] == "none", after["indicator"])
        check("stop control hidden", after["stopBtn"] == "none", after["stopBtn"])
        check("discover re-enabled", after["discoverEnabled"])
        check("mode switch unlocked", after["modeBtnsEnabled"])
        check("banner states it stopped",
              "stopped" in after["banner"].lower(), after["banner"])

        # ── 9. S5 P4 (job 3): the listen window's evidence ────────────────
        # A Quick Scan pauses for over a minute on purpose. `listened_for` and
        # `heard_while_listening` were the only record of what that bought, and
        # both were computed and rendered nowhere — the wait looked like a hang
        # with nothing to show for it.
        print("\n[9] Listen-window stats are rendered")
        listen = pg.evaluate(
            """() => {
              const read = () => ({
                shown: document.getElementById('stat-listen').style.display,
                text: document.getElementById('stat-listen-rows').innerText,
              });
              const base = { total: 2, risky: 0, ports: 0, subnet: '10.0.0.0/24' };
              _paintStats({ ...base, listened_for: 75, heard_while_listening: 2 });
              const heard = read();
              _paintStats({ ...base, listened_for: 20, heard_while_listening: 0 });
              const silent = read();
              // Monitor Mode and remote scans run no window at all.
              _paintStats({ ...base, listened_for: 0, heard_while_listening: 0 });
              const none = read();
              return { heard, silent, none };
            }""",
        )
        check("listen block shown after a window",
              listen["heard"]["shown"] == "block", listen["heard"]["shown"])
        check("listen duration rendered",
              "75s" in listen["heard"]["text"], listen["heard"]["text"])
        check("devices heard rendered",
              "2 devices" in listen["heard"]["text"], listen["heard"]["text"])
        check("silent window says so rather than showing a bare 0",
              "sporadic" in listen["silent"]["text"], listen["silent"]["text"])
        # ASCII only in check names: this script's stdout is a cp1252 console
        # on Windows, and a non-ASCII glyph raises inside `check` itself.
        check("no window at all leaves the block hidden",
              listen["none"]["shown"] == "none", listen["none"]["shown"])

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
print("Phase G browser checks OK")
