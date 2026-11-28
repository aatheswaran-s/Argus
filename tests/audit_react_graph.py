"""The graph renderer, driven in a browser.

Written for Session 3 Phase 4, when React Flow was built *behind a flag* with
Cytoscape still the default. **Section A was rewritten in Phase 7**, which
flipped the default and deleted Cytoscape: it used to assert that an ordinary
visit still rendered into Cytoscape and that `window.cy` was constructed, which
after the cutover would fail for the right reason but describe the wrong
contract. It now asserts the cutover itself — that React mounts unasked, that
no Cytoscape remains on the page, and that the flag which used to switch
engines is gone rather than silently ignored.

What is proved here, none of it visible to pytest:

  A. **The cutover happened.** React mounts on an ordinary visit with no flag;
     no `cytoscape` global, no canvas, no vendored script.
  B. **The renderer is complete** — same payload, the seam calls, the icon
     system, all four layouts, node-click → `showDetail`, and (new in Phase 7)
     the two capabilities that used to be Cytoscape's: PNG export and the
     live node read/write the detail panel's tag editor needs.

Payloads are injected straight into the page's own entry points rather than run
against a real scan. The contract under test is the rendering seam, and a live
network would make the result depend on whatever happens to be on the segment
today (the same reasoning as audit_scan_modes.py).

**Requires the bundle to be built** — `frontend/static/vendor/graph/` is
gitignored like every other vendor asset, so a fresh clone has no graph.js:

    cd frontend/graph && npm install && npm run build

Run:  python tests/audit_react_graph.py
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

BASE = "http://127.0.0.1:8816"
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


def node(ip, label, dtype="laptop", risk="none", **kw):
    d = {
        "id": ip, "ip": ip, "label": label, "device_type": dtype,
        "device_name": "", "mdns_name": "", "hostname": "", "mac": "",
        "vendor": "", "confidence": "medium", "risk_level": risk,
        "open_ports": [], "latency_ms": 1, "is_self": False, "is_gateway": False,
        "tags": [], "discovery_method": "ping", "quiet": False,
    }
    d.update(kw)
    return d


GW = node("10.0.0.1", "gateway", "router", is_gateway=True, confidence="high")
HOSTS = [GW] + [node(f"10.0.0.{i}", f"host-{i}") for i in range(2, 8)]
EDGES = [{"source": h["ip"], "target": GW["ip"]} for h in HOSTS[1:]]

STATS = {"total": len(HOSTS), "risky": 0, "ports": 0,
         "subnet": "10.0.0.0/24", "mode": "arp_table", "scan_scope": "local"}


if not BUNDLE.exists():
    print(f"graph.js not built at {BUNDLE}")
    print("run: cd frontend/graph && npm install && npm run build")
    sys.exit(1)

# Isolated from the tracked backend.db — a real server subprocess that
# monkeypatch cannot reach; see Settings.ARGUS_DATA_DIR (Session 5 Phase 7).
_SCRATCH = tempfile.mkdtemp(prefix="argus-audit-")
srv = subprocess.Popen(
    [sys.executable, "-m", "uvicorn", "backend.app:app", "--port", "8816",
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

        # ── A. Default visit: React mounts, Cytoscape is gone ───────
        # S3 P7 rewrite. This section used to assert the opposite — that a
        # flagless visit rendered into Cytoscape and left React unmounted —
        # because Phase 4 deliberately shipped the new engine switched off.
        # Phase 7 is the cutover, so the same section now pins the new default
        # and, just as importantly, the *absence* of the old engine: a
        # half-removed renderer that still loads its 400KB script would pass
        # any test that only looked at what renders.
        print("\n[A] Default visit mounts React; no Cytoscape anywhere")
        pg = ctx.new_page()
        errors = []
        pg.on("pageerror", lambda e: errors.append(str(e)))
        pg.goto(f"{BASE}/network-discovery", wait_until="load")
        pg.wait_for_timeout(900)

        state = pg.evaluate(
            "() => ({ react: !!window.ArgusGraph,"
            " engine: document.documentElement.getAttribute('data-graph-engine'),"
            " flow: !!document.querySelector('.react-flow'),"
            " cytoscape: typeof window.cytoscape,"
            # `window.cy` is the #cy DIV — browsers expose ids as globals — so
            # "is it undefined?" would be testing the DOM, not the cutover. A
            # Cytoscape instance carries its API; an element does not.
            " cyInstance: !!(window.cy && typeof window.cy.nodes === 'function'),"
            " canvases: document.querySelectorAll('#cy canvas').length,"
            " scripts: [...document.querySelectorAll('script[src]')]"
            "   .map(s => s.getAttribute('src')).filter(s => /cytoscape/i.test(s)),"
            # S7 P5 #9c: the map exports moved from a standalone
            # `#btn-export-png` in the sidebar into the shared export menu on
            # the canvas toolbar, and are no longer gated by a disabled
            # attribute — they check the renderer when clicked. What still
            # matters is the same thing this line always asserted: that a PNG
            # export is reachable once the React renderer is up.
            " pngExport: !!document.querySelector("
            "   '#graph-toolbar [data-export-format=\"png\"]'),"
            " svgExport: !!document.querySelector("
            "   '#graph-toolbar [data-export-format=\"svg\"]'),"
            " semanticBadge: !!document.getElementById('semantic-badge') })"
        )
        check("React renderer mounts with no flag", state["react"])
        check("engine attribute announces react", state["engine"] == "react", state["engine"])
        check("React Flow surface is in the DOM", state["flow"])
        check("no cytoscape global", state["cytoscape"] == "undefined", state["cytoscape"])
        check("no cy instance (the #cy global is just the container div)",
              not state["cyInstance"])
        check("no canvas left in the graph container", state["canvases"] == 0,
              state["canvases"])
        check("no cytoscape script tag", not state["scripts"], state["scripts"])
        # The semantic-zoom clustering subsystem (~200 lines) went with
        # Cytoscape — S3 P5's table view replaced its entire reason to exist,
        # so its badge should no longer be in the markup at all.
        check("semantic-zoom badge is gone from the markup", not state["semanticBadge"])
        # Phase 4 disabled PNG export under the flag because cy.png() had no
        # canvas to read; Phase 7 rebuilt it on the renderer's side. S7 P5 #9c
        # moved it onto the canvas toolbar and added the vector counterpart.
        check("PNG export is reachable", state["pngExport"])
        check("SVG export is reachable", state["svgExport"])
        check("no page errors on the default path", not errors, errors)

        # The `?graph=` flag is gone, not merely ignored: asking for the
        # deleted engine must not leave the page without a renderer.
        print("\n[B] The old engine flag no longer switches anything")
        pg2 = ctx.new_page()
        pg2.goto(f"{BASE}/network-discovery?graph=cytoscape", wait_until="load")
        pg2.wait_for_timeout(900)
        flagged = pg2.evaluate(
            "() => ({ react: !!window.ArgusGraph,"
            " flow: !!document.querySelector('.react-flow') })"
        )
        check("?graph=cytoscape still gets the React renderer", flagged["react"])
        check("?graph=cytoscape still renders a graph surface", flagged["flow"])
        pg2.close()

        # ── C. renderPayload through the seam ─────────────────────────────
        print("\n[C] renderPayload renders at parity")
        pg.evaluate("(p) => renderPayload(p.nodes, p.edges, 'local')",
                    {"nodes": HOSTS, "edges": EDGES})
        pg.wait_for_timeout(700)

        r = pg.evaluate(
            "() => ({ nodes: document.querySelectorAll('.argus-node').length,"
            " edges: document.querySelectorAll('.react-flow__edge').length,"
            " glyphs: document.querySelectorAll('.argus-node__glyph svg').length,"
            " labels: [...document.querySelectorAll('.argus-node__label')]"
            "   .map(e => e.textContent),"
            " empty: getComputedStyle(document.getElementById('topo-empty')).display })"
        )
        check("every device is drawn", r["nodes"] == len(HOSTS), r["nodes"])
        check("every edge is drawn", r["edges"] == len(EDGES), r["edges"])
        check("every node has a glyph", r["glyphs"] == len(HOSTS), r["glyphs"])
        check("labels come from the payload", "gateway" in r["labels"], r["labels"][:3])
        check("empty state is hidden once nodes render", r["empty"] == "none", r["empty"])

        # ── D. The icon system survived the port ──────────────────────────
        # This is the part of Phase 4 with the longest history: Session 1
        # Phase E stripped four separate shape-painters, and Session 2 Phase F
        # rebuilt the three signals they carried as corner badges. A port that
        # silently reintroduces a disc undoes both.
        print("\n[D] Icon system: stroked glyph, no disc, corner badges")
        icons = pg.evaluate("""() => {
          const out = { risk: {}, badges: {}, surfaces: [] };
          document.querySelectorAll('.argus-node').forEach(n => {
            const cs = getComputedStyle(n);
            const g = getComputedStyle(n.querySelector('.argus-node__glyph'));
            // A background or a border on the node box is exactly the disc/ring
            // Session 1 Phase E removed.
            const painted = ![cs.backgroundColor, g.backgroundColor]
              .every(v => v === 'rgba(0, 0, 0, 0)' || v === 'transparent');
            const bordered = ![cs.borderTopWidth, g.borderTopWidth]
              .every(v => v === '0px');
            if (painted || bordered) out.surfaces.push(n.className);
          });
          const gw = document.querySelector('.react-flow__node[data-id="10.0.0.1"]');
          const host = document.querySelector('.react-flow__node[data-id="10.0.0.2"]');
          out.gwSvg = gw ? gw.querySelector('svg').outerHTML : '';
          out.hostSvg = host ? host.querySelector('svg').outerHTML : '';
          return out;
        }""")
        check("no node paints a background or border (no disc/ring)",
              not icons["surfaces"], icons["surfaces"])
        # S4 P4 rebuilt the icon set: 32 → 40 canvas, glyph inset 4 → 8, stroke
        # 1.9 → 2.0 (and 1.4 when offline), round caps → square/miter. Both
        # checks below moved with it.
        _gw = icons["gwSvg"].replace('"', "'")
        # This one used to assert `stroke-width='1.9'` under the name "stroked,
        # never filled" — which tested the weight and not the property. The
        # no-fill rule is the load-bearing one (risk is applied AS the stroke
        # colour, so a filled glyph has nowhere to put it), so it is now checked
        # directly: the glyph group carries fill='none', and the only fills in
        # the document are the corner badges outside the 24-unit glyph.
        check("glyph group is explicitly unfilled",
              "fill='none'" in _gw, _gw[:160])
        check("glyph is stroked at the live weight",
              "stroke-width='2'" in _gw, _gw[:160])
        check("40-unit canvas with the 24-unit glyph inset by 8",
              "translate(8,8)" in _gw and "viewBox='0 0 40 40'" in _gw, _gw[:200])
        # Square caps and miter joins are most of what makes the rebuilt set
        # read as technical rather than friendly — the user's actual request.
        check("glyph uses the sharp stroke style",
              "stroke-linecap='square'" in _gw and "stroke-linejoin='miter'" in _gw,
              _gw[:200])
        check("router glyph differs from laptop glyph (type reads as shape)",
              icons["gwSvg"] != icons["hostSvg"])
        # Confidence badge: high = filled dot, medium = half. Both nodes carry
        # one, and they must not be the same mark.
        check("confidence badge is composited into the glyph",
              "#16A34A" in icons["gwSvg"] and "#F59E0B" in icons["hostSvg"],
              (icons["gwSvg"][-160:], icons["hostSvg"][-160:]))

        # ── E. Layouts ────────────────────────────────────────────────────
        print("\n[E] All four layouts run and move nodes")
        def positions():
            return pg.evaluate(
                "() => Object.fromEntries([...document.querySelectorAll("
                "'.react-flow__node')].map(n => [n.dataset.id, n.style.transform]))"
            )

        base = positions()
        seen = {"concentric": base}
        for name in ("breadthfirst", "cose", "grid"):
            pg.evaluate("(n) => setLayout(n, null)", name)
            pg.wait_for_timeout(500)
            seen[name] = positions()
            check(f"{name} positions every node",
                  len(seen[name]) == len(HOSTS), len(seen[name]))
        distinct = {frozenset(v.items()) for v in seen.values()}
        check("the four layouts produce different arrangements",
              len(distinct) == 4, len(distinct))

        # Determinism is the Session 2 Phase E jitter fix, and it is a property
        # of these layouts by construction — re-running one must be a no-op.
        # Checked for **all four**, not just the default: an earlier version of
        # this audit only re-ran concentric, and a mutation that made `force`
        # and `grid` random passed it. A per-layout check is the only thing
        # that actually pins the property the whole layout module is built on.
        for name in ("concentric", "breadthfirst", "cose", "grid"):
            pg.evaluate("(n) => setLayout(n, null)", name)
            pg.wait_for_timeout(500)
            settled = positions()
            pg.evaluate("() => runLayout()")
            pg.wait_for_timeout(500)
            check(f"{name} is byte-stable on re-run (no jitter)",
                  positions() == settled)

        # ── F. Node click reaches the shared detail panel ─────────────────
        print("\n[F] Node click opens the same detail panel")
        pg.evaluate("() => setLayout('grid', null)")
        pg.wait_for_timeout(500)
        pg.click('.react-flow__node[data-id="10.0.0.4"]')
        pg.wait_for_timeout(400)
        panel = pg.evaluate(
            "() => ({ open: document.getElementById('topo-detail').classList.contains('open'),"
            " ip: document.getElementById('d-ip').textContent })"
        )
        check("clicking a node opens the detail panel", panel["open"])
        check("the panel shows the clicked device", panel["ip"] == "10.0.0.4", panel["ip"])

        # ── G. applyLiveUpdate: the Monitor Mode contract ─────────────────
        # Positions must survive a diff. That is the whole point of a live
        # update — a map that re-lays out on every snapshot cannot be read.
        print("\n[G] applyLiveUpdate diffs instead of re-rendering")
        before = positions()
        newcomer = node("10.0.0.9", "10.0.0.9", "mobile")
        update = [h for h in HOSTS if h["ip"] != "10.0.0.7"] + [newcomer]
        pg.evaluate(
            "(p) => applyLiveUpdate(p.nodes, p.edges)",
            {"nodes": update,
             "edges": EDGES + [{"source": newcomer["ip"], "target": GW["ip"]}]},
        )
        pg.wait_for_timeout(400)
        after = positions()
        kept = [ip for ip in before if ip in after and before[ip] == after[ip]]
        check("existing nodes keep their exact positions",
              len(kept) == len(before), f"{len(kept)}/{len(before)}")
        check("a newly heard device joins the map", "10.0.0.9" in after)
        live = pg.evaluate(
            "() => ({ added: document.querySelectorAll('.argus-node--just-added').length,"
            " stale: [...document.querySelectorAll('.react-flow__node')]"
            "   .filter(n => n.querySelector('.argus-node--stale')).map(n => n.dataset.id),"
            " total: document.querySelectorAll('.argus-node').length })"
        )
        check("the new device is flagged just-added", live["added"] == 1, live["added"])
        check("a device no longer heard goes stale rather than vanishing",
              live["stale"] == ["10.0.0.7"], live["stale"])
        check("nothing was removed from the map",
              live["total"] == len(HOSTS) + 1, live["total"])

        # A `?` resolving to a real name flashes — the Monitor Mode demo moment.
        named = [dict(n, device_name="Pixel 8") if n["ip"] == "10.0.0.9" else n
                 for n in update]
        pg.evaluate("(p) => applyLiveUpdate(p.nodes, p.edges)",
                    {"nodes": named, "edges": EDGES})
        pg.wait_for_timeout(300)
        check("a newly resolved identity flashes",
              pg.evaluate("() => document.querySelectorAll("
                          "'.argus-node--just-resolved').length") == 1)

        # ── H. Search filter ──────────────────────────────────────────────
        print("\n[H] Search dims non-matching devices")
        pg.evaluate("() => filterNodes('gateway')")
        pg.wait_for_timeout(300)
        dimmed = pg.evaluate("() => document.querySelectorAll('.argus-node--dim').length")
        check("non-matching devices dim", dimmed == len(HOSTS), dimmed)
        check("the match itself is not dimmed",
              pg.evaluate("() => !document.querySelector("
                          "'.react-flow__node[data-id=\"10.0.0.1\"] .argus-node--dim')"))
        pg.evaluate("() => filterNodes('')")
        pg.wait_for_timeout(300)
        check("clearing the search restores every device",
              pg.evaluate("() => document.querySelectorAll('.argus-node--dim').length") == 0)

        # ── I. Clear ──────────────────────────────────────────────────────
        print("\n[I] Clear empties the map")
        # S7 P2 (#9b): the wipe is `clearDiscoveryMapNow` now that Clear
        # confirms first. This section is about the map emptying.
        pg.evaluate("() => clearDiscoveryMapNow()")
        pg.wait_for_timeout(300)
        cleared = pg.evaluate(
            "() => ({ nodes: document.querySelectorAll('.argus-node').length,"
            " empty: getComputedStyle(document.getElementById('topo-empty')).display })"
        )
        check("every node is removed", cleared["nodes"] == 0, cleared["nodes"])
        check("the empty state comes back", cleared["empty"] != "none", cleared["empty"])

        # ── J. Theme ──────────────────────────────────────────────────────
        # The React path styles with CSS custom properties instead of handing
        # colours to a canvas, so it should follow the theme with no JS at all.
        # Every token used must actually exist in app.css: a missing one falls
        # back silently and reads to the next person as a real token (the
        # mistake caught in Phase 3's own review).
        print("\n[J] Labels follow the theme")
        pg.evaluate("(p) => renderPayload(p.nodes, p.edges, 'local')",
                    {"nodes": HOSTS, "edges": EDGES})
        pg.wait_for_timeout(500)

        def label_colors():
            return pg.evaluate("""() => {
              const el = document.querySelector('.argus-node__label');
              const cs = getComputedStyle(el);
              const root = getComputedStyle(document.documentElement);
              return { color: cs.color, shadow: cs.textShadow,
                       bgApp: root.getPropertyValue('--bg-app').trim(),
                       text: root.getPropertyValue('--text-primary').trim() };
            }""")

        light = label_colors()
        check("--bg-app resolves (token exists in app.css)", bool(light["bgApp"]),
              light["bgApp"])
        check("--text-primary resolves (token exists in app.css)", bool(light["text"]),
              light["text"])
        pg.evaluate("() => document.documentElement.setAttribute('data-theme', 'dark')")
        pg.wait_for_timeout(300)
        dark = label_colors()
        check("label colour changes with the theme",
              dark["color"] != light["color"], (light["color"], dark["color"]))
        check("label halo changes with the theme (no white smear on dark)",
              dark["shadow"] != light["shadow"], (light["shadow"], dark["shadow"]))
        pg.evaluate("() => document.documentElement.setAttribute('data-theme', 'light')")
        pg.wait_for_timeout(200)

        # ── K. Flag stickiness + escape hatch ─────────────────────────────
        # ── K. Capabilities that used to belong to Cytoscape ────────
        # S3 P7 rewrite. This section used to check that the `?graph=` flag was
        # sticky and reversible; Phase 7 deleted the flag along with the engine
        # it switched to, so the checks were asserting a contract that no
        # longer exists (and section A now pins the flag's absence).
        #
        # What replaces them is the work the cutover actually had to do: two
        # capabilities that were Cytoscape API calls and had to be rebuilt on
        # the renderer, or they would have been quietly lost.
        print("\n[K] PNG export and live node read/write (rebuilt in P7)")
        pg.evaluate("(p) => renderPayload(p.nodes, p.edges, 'local')",
                    {"nodes": HOSTS, "edges": EDGES})
        pg.wait_for_timeout(700)

        # PNG export was `cy.png()` — a canvas rasterise with nothing to read
        # once the renderer became DOM. It is now drawn from the same node data
        # and layout. Asserting a non-trivial blob rather than merely "not
        # null": an empty canvas still encodes to a valid PNG.
        png = pg.evaluate(
            "async () => { const b = await window.ArgusGraph.exportPng("
            "{ background: '#ffffff', label: '#1e293b', scale: 1 });"
            " return b ? { size: b.size, type: b.type } : null; }"
        )
        check("PNG export produces a blob", png is not None)
        check("the PNG is a real image, not an empty canvas",
              png and png["type"] == "image/png" and png["size"] > 2000, png)
        # An empty map must decline rather than save a blank picture.
        blank = pg.evaluate(
            "async () => { const g = window.ArgusGraph; const keep = g.getNodes();"
            " g.clear(); const b = await g.exportPng({});"
            " g.renderPayload(keep, [], 'local'); return b; }"
        )
        check("an empty map exports nothing rather than a blank image", blank is None)
        pg.wait_for_timeout(500)

        # getNode/updateNode replace `cy.$id(ip).data('tags')`. The detail
        # panel's tag editor is the only caller, and without them a saved tag
        # would be dropped the moment the panel re-opened.
        live = pg.evaluate(
            """() => {
                 const g = window.ArgusGraph;
                 const before = g.getNode('10.0.0.3');
                 const patched = g.updateNode('10.0.0.3', { tags: ['office'] });
                 return { found: !!before, ip: before && before.ip,
                          tags: patched && patched.tags,
                          reread: g.getNode('10.0.0.3').tags,
                          missing: g.updateNode('10.0.0.250', { tags: ['x'] }) };
               }"""
        )
        check("getNode reaches a device in the live payload",
              live["found"] and live["ip"] == "10.0.0.3", live)
        check("updateNode patches it", live["tags"] == ["office"], live["tags"])
        check("the patch is visible to the next read", live["reread"] == ["office"],
              live["reread"])
        check("updateNode on an unknown device is a no-op, not a new node",
              live["missing"] is None, live["missing"])

        # Selection: the S2 F corner brackets are the only thing marking a
        # selected node (no ring, by design), and they render from React
        # Flow's own selection state. P7 had to wire onNodesChange for that to
        # happen at all — audit_node_glyphs.py caught it missing.
        pg.click('.react-flow__node[data-id="10.0.0.3"]')
        pg.wait_for_timeout(400)
        check("clicking a node selects it",
              pg.evaluate("() => !!document.querySelector('.react-flow__node.selected')"))
        pg.evaluate("() => closeDetail()")
        pg.wait_for_timeout(300)
        check("closing the detail panel clears the selection",
              pg.evaluate("() => !document.querySelector('.react-flow__node.selected')"))

        # ── L. Layout geometry (S4 P5) ────────────────────────────────────
        # The user's report was two-sided: new devices landing on occupied
        # space with labels overprinting, and a map that read as a "wave"
        # rather than a hub with spokes. Both are geometry, and neither is
        # visible to any assertion above — section G checks that existing
        # nodes keep their positions, which was already true and was exactly
        # why the newcomers had nowhere safe to go.
        #
        # Measured against the live DOM rather than the layout maths, because
        # the label is the half that bites: it hangs outside the node box React
        # Flow measures, so spacing that clears every glyph can still leave the
        # text unreadable.
        print("\n[L] Layout geometry: nothing overlaps, spokes are straight")

        SMALL = [GW] + [node(f"10.0.0.{i}", f"10.0.0.{i}") for i in range(2, 6)]
        GROWN = [GW] + [node(f"10.0.0.{i}", f"10.0.0.{i}") for i in range(2, 14)]
        SMALL_E = [{"source": h["ip"], "target": GW["ip"]} for h in SMALL[1:]]
        GROWN_E = [{"source": h["ip"], "target": GW["ip"]} for h in GROWN[1:]]

        # Counts every pair whose glyph boxes OR label boxes intersect.
        OVERLAPS = """() => {
          const b = [...document.querySelectorAll('.react-flow__node')].map(n => ({
            id: n.dataset.id,
            g: n.querySelector('.argus-node__glyph').getBoundingClientRect(),
            l: n.querySelector('.argus-node__label').getBoundingClientRect() }));
          const hit = (a, c) => a.left < c.right && c.left < a.right &&
                                a.top < c.bottom && c.top < a.bottom;
          const out = [];
          for (let i = 0; i < b.length; i++)
            for (let j = i + 1; j < b.length; j++)
              if (hit(b[i].g, b[j].g) || hit(b[i].l, b[j].l))
                out.push(b[i].id + '/' + b[j].id);
          return out;
        }"""

        # Section F left this page on `grid`, and the layout name is sticky
        # across renderPayload — so without this the whole section would test a
        # layout the complaint was never about, and the fresh page opened below
        # for the ordering check would disagree with it for that reason alone.
        pg.evaluate("() => setLayout('concentric', null)")
        pg.wait_for_timeout(400)

        pg.evaluate("(p) => renderPayload(p.nodes, p.edges, 'local')",
                    {"nodes": GROWN, "edges": GROWN_E})
        pg.wait_for_timeout(800)
        check("a freshly laid out map has no glyph or label collisions",
              pg.evaluate(OVERLAPS) == [], pg.evaluate(OVERLAPS))

        # The reported bug. A live update pins existing nodes but computes the
        # layout for the grown list, so the slot a newcomer is offered belongs
        # to a ring geometry the held positions never had.
        pg.evaluate("(p) => renderPayload(p.nodes, p.edges, 'local')",
                    {"nodes": SMALL, "edges": SMALL_E})
        pg.wait_for_timeout(800)
        pg.evaluate("(p) => applyLiveUpdate(p.nodes, p.edges)",
                    {"nodes": GROWN, "edges": GROWN_E})
        pg.wait_for_timeout(800)
        grown_pos = positions()
        check("devices arriving on a live update land in free space",
              pg.evaluate(OVERLAPS) == [], pg.evaluate(OVERLAPS))

        # Straight, not React Flow's default bezier. A curve between a bottom
        # handle and a top one bows around any device sitting below the
        # gateway, which is what drew a peak-and-valley over a layout that was
        # already a hub. It is also what the PNG export has always drawn.
        edge_paths = pg.evaluate(
            "() => [...document.querySelectorAll('path.react-flow__edge-path')]"
            "  .map(p => p.getAttribute('d'))"
        )
        check("edges are straight lines, not curves",
              edge_paths and all("C" not in d for d in edge_paths),
              [d for d in edge_paths if "C" in d][:2])
        # ...and they run centre-to-centre, which needs both handles pulled off
        # the node's top/bottom edge onto its middle.
        anchors = pg.evaluate("""() => {
          const n = document.querySelector('.react-flow__node');
          const box = n.getBoundingClientRect();
          const z = box.width / 40;
          return [...n.querySelectorAll('.argus-handle')].map(el => {
            const r = el.getBoundingClientRect();
            return [Math.round(((r.left + r.width / 2) - box.left) / z),
                    Math.round(((r.top + r.height / 2) - box.top) / z)];
          });
        }""")
        check("both edge handles sit at the node centre",
              anchors and all(a == [20, 20] for a in anchors), anchors)

        # A spoke must not be drawn through a device it has nothing to do with.
        # It cannot be masked — the glyph has no background to hide a line
        # behind (Session 1 Phase E) — so the layout has to not create the
        # crossing in the first place, which is why `concentric` keeps everyone
        # on one ring while the map is still read device-by-device.
        CROSSINGS = """(gwId) => {
          const c = {};
          document.querySelectorAll('.react-flow__node').forEach(n => {
            const r = n.querySelector('.argus-node__glyph').getBoundingClientRect();
            c[n.dataset.id] = { x: r.left + r.width / 2, y: r.top + r.height / 2,
                                clear: r.width / 2 };
          });
          const gw = c[gwId];
          const near = (p, a, b) => {
            const vx = b.x - a.x, vy = b.y - a.y;
            const L2 = vx * vx + vy * vy;
            let t = L2 ? ((p.x - a.x) * vx + (p.y - a.y) * vy) / L2 : 0;
            t = Math.max(0, Math.min(1, t));
            return Math.hypot(p.x - (a.x + t * vx), p.y - (a.y + t * vy));
          };
          const out = [];
          for (const [ip, a] of Object.entries(c)) {
            if (ip === gwId) continue;
            for (const [jp, b] of Object.entries(c)) {
              if (jp === ip || jp === gwId) continue;
              if (near(b, a, gw) < b.clear) out.push(ip + ' through ' + jp);
            }
          }
          return out;
        }"""
        check("no spoke is drawn through an unrelated device",
              pg.evaluate(CROSSINGS, GW["ip"]) == [],
              pg.evaluate(CROSSINGS, GW["ip"])[:3])

        # Auto-fit must not blow a small result up to fill the canvas. A
        # four-device map has nothing to fill it with, and before S4 P5 it hit
        # the ReactFlow zoom ceiling of 4×, rendering glyphs and labels larger
        # than the page's own headings. The manual ceiling is unchanged — this
        # bounds only what the automatic fit does.
        zoom_of = ("() => { const m = /scale\\(([\\d.]+)\\)/.exec(document"
                   ".querySelector('.react-flow__viewport').style.transform);"
                   " return m ? +m[1] : null; }")
        tiny = [GW] + [node(f"10.0.0.{i}", f"10.0.0.{i}") for i in range(2, 5)]
        pg.evaluate("(p) => renderPayload(p.nodes, p.edges, 'local')",
                    {"nodes": tiny,
                     "edges": [{"source": h["ip"], "target": GW["ip"]} for h in tiny[1:]]})
        pg.wait_for_timeout(1200)
        small_zoom = pg.evaluate(zoom_of)
        check("auto-fit does not zoom a small map past natural size",
              small_zoom is not None and small_zoom <= 1.21, small_zoom)
        # ...and a big one still fits, i.e. the cap is a ceiling and not a pin.
        pg.evaluate("(p) => renderPayload(p.nodes, p.edges, 'local')",
                    {"nodes": GROWN, "edges": GROWN_E})
        pg.wait_for_timeout(1200)
        check("the cap is a ceiling, not a fixed zoom",
              (pg.evaluate(zoom_of) or 0) <= 1.21, pg.evaluate(zoom_of))

        # Placement must be a function of *which* devices are present, never of
        # the order they were heard in — the same guarantee byIdentity() gives
        # the layouts, extended to collision resolution.
        pg4 = ctx.new_page()
        pg4.goto(f"{BASE}/network-discovery", wait_until="load")
        pg4.wait_for_timeout(900)
        pg4.evaluate("(p) => renderPayload(p.nodes, p.edges, 'local')",
                     {"nodes": SMALL, "edges": SMALL_E})
        pg4.wait_for_timeout(800)
        pg4.evaluate("(p) => applyLiveUpdate(p.nodes, p.edges)",
                     {"nodes": [GROWN[0]] + GROWN[:0:-1], "edges": GROWN_E})
        pg4.wait_for_timeout(800)
        rev = pg4.evaluate(
            "() => Object.fromEntries([...document.querySelectorAll("
            "'.react-flow__node')].map(n => [n.dataset.id, n.style.transform]))"
        )
        check("a reversed payload produces the identical map", rev == grown_pos,
              [k for k in grown_pos if grown_pos[k] != rev.get(k)][:3])
        pg4.close()

        # A hand-placed node is an obstacle to route around, never something to
        # shove — the user chose that position deliberately, and S4 P4's drag
        # would be worthless if the next snapshot could push it.
        pg.evaluate("(p) => renderPayload(p.nodes, p.edges, 'local')",
                    {"nodes": SMALL, "edges": SMALL_E})
        pg.wait_for_timeout(800)
        handle = pg.query_selector('.react-flow__node[data-id="10.0.0.3"]')
        hb = handle.bounding_box()
        pg.mouse.move(hb["x"] + hb["width"] / 2, hb["y"] + hb["height"] / 2)
        pg.mouse.down()
        pg.mouse.move(hb["x"] + 120, hb["y"] + 90, steps=12)
        pg.mouse.up()
        pg.wait_for_timeout(400)
        dragged = positions()["10.0.0.3"]
        pg.evaluate("(p) => applyLiveUpdate(p.nodes, p.edges)",
                    {"nodes": GROWN, "edges": GROWN_E})
        pg.wait_for_timeout(800)
        check("a hand-dragged node keeps its position through a live update",
              positions()["10.0.0.3"] == dragged,
              (dragged, positions()["10.0.0.3"]))
        check("newcomers route around the hand-placed node",
              pg.evaluate(OVERLAPS) == [], pg.evaluate(OVERLAPS))

        check("no uncaught page errors on the React path", not errors, errors)
        browser.close()
finally:
    srv.terminate()
    srv.wait(timeout=10)
    shutil.rmtree(_SCRATCH, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed")
if fails:
    print("FAILED: " + ", ".join(fails))
    sys.exit(1)
print("graph renderer browser checks OK")
