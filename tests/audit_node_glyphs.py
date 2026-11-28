"""Node glyphs must render as pure line-art — no disc, box, ring or halo.

The constraint comes from Session 1 Phase E, where four separate shape-painters
were removed on the user's instruction: the node IS the glyph, stroked in the
risk colour, and nothing is painted behind or around it. Session 2 Phase F then
added the three corner badges (confidence / is-self / selected) *composited into
the glyph's own SVG*, deliberately not as a second shape layered behind it.

**Rewritten in Session 3 Phase 7.** The original version sampled pixels off the
Cytoscape canvas with getImageData over the composited layers. Cytoscape is
gone; React Flow renders DOM, so every canvas-pixel assertion in that version
would have passed while testing nothing — which is worse than failing. Two
things replace it, and together they are stronger than the pixel arc alone:

  1. **Computed style**, which the canvas version could not ask at all: the
     node box and its glyph span must carry no background, no border, no
     border-radius, no box-shadow, no outline. That is the shape rule stated
     directly rather than inferred from paint.
  2. **Rendered pixels**, kept because a rule can be satisfied while a child
     element still paints a shape. One node is screenshotted and sampled on a
     ring just outside its glyph box; anything differing from the background
     there is a shape the style check did not catch.

The old audit's third assertion — that the glyph renders at all, so "no shape"
cannot be satisfied by a node that draws nothing — is kept, as both an
SVG-presence check and an ink count.

Requires the bundle: cd frontend/graph && npm install && npm run build
Run:  python tests/audit_node_glyphs.py
"""
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

BASE = "http://127.0.0.1:8812"
BUNDLE = Path(__file__).parent.parent / "frontend" / "static" / "vendor" / "graph" / "graph.js"
# Screenshots are diagnostic output, not fixtures — keep them out of the repo.
OUT = Path(os.environ.get("ARGUS_AUDIT_OUT") or tempfile.gettempdir()) / "argus-node-glyphs"
OUT.mkdir(parents=True, exist_ok=True)
fails = []
checks = 0


def check(name, ok, detail=""):
    global checks
    checks += 1
    if ok:
        print(f"  PASS  {name}")
    else:
        print(f"  FAIL  {name} {detail}")
        fails.append(f"{name} {detail}")


def node(ip, label, dtype, confidence, is_self=False, **kw):
    d = {
        "id": ip, "ip": ip, "label": label, "device_type": dtype,
        "device_name": "", "mdns_name": "", "hostname": "", "mac": "",
        "vendor": "", "confidence": confidence, "risk_level": "none",
        "open_ports": [], "latency_ms": 1, "is_self": is_self,
        "is_gateway": False, "tags": [], "discovery_method": "ping",
        "quiet": False,
    }
    d.update(kw)
    return d


# One node per state that used to paint a shape, plus a control. The device
# types are the canonical post-R2 set — the pre-rebuild names the original
# audit used (iot_cam, computer) now normalise to 'unknown', which would have
# quietly tested the same glyph three times over.
HOSTS = [
    node("10.0.0.1", "conf-high", "router", "high"),
    node("10.0.0.2", "conf-med", "printer", "medium"),            # was an amber box
    node("10.0.0.3", "conf-low", "iot", "low"),                   # was a grey disc
    node("10.0.0.4", "conf-unk", "unknown", "unknown"),           # was a grey disc
    node("10.0.0.5", "is-self", "desktop", "high", is_self=True),  # was a blue box
]

# S4 P4 — the 11-type set. Labelled with the type name so the audit can map a
# rendered glyph back to the type that asked for it.
ICON_TYPES = [
    "router", "laptop", "desktop", "mobile", "tv", "printer",
    "server", "iot", "camera", "ap", "unknown",
]
TYPE_HOSTS = [
    node(f"10.1.0.{i + 1}", t, t, "high") for i, t in enumerate(ICON_TYPES)
]

# S4 P4 — one live host and one that has gone quiet, plus the gateway edge
# between them, so the online/offline treatment can be compared side by side
# in a single render.
LIVE_HOSTS = [
    node("10.2.0.1", "alive", "desktop", "high", is_gateway=True),
    node("10.2.0.2", "gone", "desktop", "high", quiet=True, latency_ms=0),
]
LIVE_EDGES = [{"source": "10.2.0.2", "target": "10.2.0.1"}]


# ── Colour maths, for the "coloured vs faded" rule ────────────────────
# The rule cannot be checked as "is it grey" or "is it dark" — that is exactly
# the mistake it exists to prevent. It is checked as contrast against the page,
# which is the same assertion in both themes.
def parse_rgb(s):
    nums = [float(x) for x in re.findall(r"[\d.]+", s or "")]
    return tuple(int(round(v)) for v in nums[:3]) if len(nums) >= 3 else (0, 0, 0)


def _lin(c):
    c /= 255
    return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4


def luminance(rgb):
    r, g, b = (_lin(v) for v in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(a, b):
    la, lb = luminance(a), luminance(b)
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)

if not BUNDLE.exists():
    print(f"graph.js not built at {BUNDLE}")
    print("run: cd frontend/graph && npm install && npm run build")
    sys.exit(1)

try:
    from PIL import Image
except ImportError:
    print("Pillow is required for the pixel half of this audit: pip install pillow")
    sys.exit(1)


def transparent(c):
    return c in ("rgba(0, 0, 0, 0)", "transparent")


# Isolated from the tracked backend.db — a real server subprocess that
# monkeypatch cannot reach; see Settings.ARGUS_DATA_DIR (Session 5 Phase 7).
_SCRATCH = tempfile.mkdtemp(prefix="argus-audit-")
srv = subprocess.Popen(
    [sys.executable, "-m", "uvicorn", "backend.app:app", "--port", "8812",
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
        for theme in ("light", "dark"):
            print(f"\n[{theme}]")
            ctx = browser.new_context(viewport={"width": 1280, "height": 720})
            ctx.add_cookies([{"name": "argus_theme", "value": theme, "url": BASE}])
            pg = ctx.new_page()
            errors = []
            pg.on("pageerror", lambda e: errors.append(str(e)))
            pg.goto(f"{BASE}/network-discovery", wait_until="load")
            pg.wait_for_timeout(900)

            pg.evaluate("(p) => renderPayload(p.nodes, [], 'local')", {"nodes": HOSTS})
            pg.wait_for_timeout(800)

            rendered = pg.evaluate("() => document.querySelectorAll('.argus-node').length")
            check("every injected node rendered", rendered == len(HOSTS),
                  f"{rendered}/{len(HOSTS)}")

            # ── 1. The shape rule, read off computed style ────────────────
            # Cytoscape could not be asked this: its nodes were canvas paint,
            # not elements. Both the node box and the glyph span are checked —
            # a background on either is the shape the rule forbids.
            styles = pg.evaluate(
                """() => [...document.querySelectorAll('.argus-node')].map(el => {
                     const glyph = el.querySelector('.argus-node__glyph');
                     const read = n => {
                       const s = getComputedStyle(n);
                       return {
                         bg: s.backgroundColor, bgImage: s.backgroundImage,
                         border: s.borderStyle, borderWidth: s.borderTopWidth,
                         radius: s.borderTopLeftRadius, shadow: s.boxShadow,
                         outline: s.outlineStyle,
                       };
                     };
                     return {
                       label: el.querySelector('.argus-node__label').textContent,
                       box: read(el),
                       glyph: glyph ? read(glyph) : null,
                       svg: !!(glyph && glyph.querySelector('svg')),
                       // A filled shape inside the SVG would be a disc drawn by
                       // the icon generator rather than by CSS — the exact thing
                       // Session 1 Phase E removed. The glyph paths are stroked
                       // with fill='none'; the only legitimate fills are the
                       // corner badges, which sit outside the 24-unit glyph.
                       fills: glyph ? [...glyph.querySelectorAll('[fill]')]
                         .map(n => n.getAttribute('fill'))
                         .filter(f => f && f !== 'none').length : -1,
                     };
                   })"""
            )

            for s in styles:
                lab = s["label"]
                for where in ("box", "glyph"):
                    d = s[where]
                    if d is None:
                        check(f"{lab}: {where} element exists", False)
                        continue
                    check(f"{lab}: no {where} background", transparent(d["bg"]), d["bg"])
                    check(f"{lab}: no {where} background-image",
                          d["bgImage"] == "none", d["bgImage"])
                    check(f"{lab}: no {where} border",
                          d["border"] == "none" or d["borderWidth"] == "0px",
                          f"{d['border']} {d['borderWidth']}")
                    check(f"{lab}: no {where} border-radius",
                          d["radius"] in ("0px", "auto"), d["radius"])
                    check(f"{lab}: no {where} box-shadow",
                          d["shadow"] == "none", d["shadow"])
                    check(f"{lab}: no {where} outline",
                          d["outline"] == "none", d["outline"])
                check(f"{lab}: glyph SVG renders", s["svg"])
                # At most 2: the confidence dot and the is-self star, both
                # corner badges. More means something filled is painted where
                # the glyph itself should be stroked-only.
                check(f"{lab}: no filled shape behind the glyph", 0 <= s["fills"] <= 2,
                      f"{s['fills']} filled elements")

            # ── 2. Rendered pixels around one node ───────────────────────
            # The style check cannot see a child element painting its own
            # shape, so one node is screenshotted and sampled on a ring just
            # outside the glyph box — the same property the canvas version
            # asserted, against DOM paint instead of canvas paint.
            #
            # Upper hemisphere only, exactly as before: the label is
            # bottom-anchored with a halo and legitimately paints below the
            # glyph. A disc/box/ring is radially symmetric, so the top half is
            # sufficient to detect one.
            #
            # The arc needs more care than the Cytoscape version's did. The S2 F
            # corner badges are painted at the extreme corners of the icon
            # canvas by design — the confidence dot is a circle at (4,4) r=3 in
            # a 32-unit viewBox, so it reaches the box edge — and React Flow
            # scales the whole node with the viewport, badge included. A ring at
            # r+6 therefore clips the badge on the diagonals at any zoom
            # (measured: 215°–235° land inside it), which would report a
            # legitimate Phase F mark as a forbidden shape.
            #
            # So the arc is confined to the top EDGE rather than the top
            # hemisphere. A disc, box, ring or halo is radially symmetric and
            # must paint there; a corner badge never does.
            #
            # And the offset scales with the node. A fixed "+6px" is wrong for
            # the same reason the diagonal was: React Flow zooms the node, so
            # six device pixels is a different distance in glyph terms at every
            # viewport — at the fitted zoom it landed *inside* a halo painted 6
            # CSS px out, and the check passed a mutation that was plainly
            # visible in the screenshot. Several offsets are swept instead, out
            # to half the box again, so a shape anywhere in the margin is hit
            # regardless of zoom.
            box = pg.locator(".argus-node").first.bounding_box()
            shot = OUT / f"node-{theme}.png"
            pg.screenshot(path=str(shot), clip={
                "x": box["x"] - 24, "y": box["y"] - 24,
                "width": box["width"] + 48, "height": box["height"] + 48,
            })
            img = Image.open(shot).convert("RGB")
            # Page background, read from the padded corner rather than assumed
            # — the graph surface is themed.
            bg = img.getpixel((2, 2))
            cx, cy = img.width / 2, img.height / 2
            r = box["width"] / 2

            def differs(px):
                # Tolerance covers React Flow's dotted background pattern and
                # sub-pixel anti-aliasing; a real disc/box/halo is a solid fill
                # and lands far outside it.
                return max(abs(px[i] - bg[i]) for i in range(3)) > 40

            ring_hits = []
            for a in range(250, 291, 5):
                rad = math.radians(a)
                for frac in (0.10, 0.20, 0.30, 0.40, 0.50):
                    x = int(cx + math.cos(rad) * (r + r * frac))
                    y = int(cy + math.sin(rad) * (r + r * frac))
                    if 0 <= x < img.width and 0 <= y < img.height and differs(img.getpixel((x, y))):
                        ring_hits.append((a, round(frac, 2), img.getpixel((x, y))))
            check("no shape painted outside the glyph box", not ring_hits,
                  f"{len(ring_hits)} ring pixels differ, e.g. {ring_hits[:2]}")

            # The glyph must still be painted — otherwise "no shape" is
            # trivially satisfied by a node that renders nothing.
            inked = 0
            for dx in range(int(-r), int(r), 2):
                for dy in range(int(-r), int(r), 2):
                    x, y = int(cx + dx), int(cy + dy)
                    if 0 <= x < img.width and 0 <= y < img.height and differs(img.getpixel((x, y))):
                        inked += 1
            check("glyph is actually painted", inked >= 20, f"{inked} inked samples")

            # ── 3. Selection adds a badge, not a ring ────────────────────
            # The old Cytoscape rule painted a blue overlay box; S2 F replaced
            # it with corner brackets composited into the glyph SVG. Selecting
            # must therefore change the SVG and still add no CSS shape.
            before = pg.evaluate(
                "() => document.querySelector('.argus-node__glyph').innerHTML.length")
            pg.locator(".argus-node").first.click()
            pg.wait_for_timeout(500)
            after = pg.evaluate(
                """() => {
                     const sel = document.querySelector('.react-flow__node.selected');
                     const box = (sel || document).querySelector('.argus-node');
                     const g = box.querySelector('.argus-node__glyph');
                     const s = getComputedStyle(box);
                     return { len: g.innerHTML.length, selected: !!sel,
                              bg: s.backgroundColor, border: s.borderStyle,
                              radius: s.borderTopLeftRadius, shadow: s.boxShadow };
                   }"""
            )
            check("clicking a node selects it", after["selected"])
            check("selection changes the glyph SVG (corner brackets)",
                  after["len"] != before, f"{before} -> {after['len']}")
            check("selection paints no background", transparent(after["bg"]), after["bg"])
            check("selection paints no border", after["border"] == "none", after["border"])
            check("selection paints no ring (border-radius)",
                  after["radius"] in ("0px", "auto"), after["radius"])
            check("selection paints no box-shadow", after["shadow"] == "none", after["shadow"])

            # ── 4. Every type renders its own glyph (S4 P4) ──────────────
            # The set went 9 → 11 (camera, ap). A type with no entry in
            # ICON_GLYPHS silently falls back to `unknown`, which looks like a
            # working icon and is the failure mode this catches: identical
            # markup across two types means one of them is not really there.
            pg.evaluate("(p) => renderPayload(p.nodes, [], 'local')",
                        {"nodes": TYPE_HOSTS})
            pg.wait_for_timeout(700)
            markup = pg.evaluate(
                """() => Object.fromEntries(
                     [...document.querySelectorAll('.argus-node')].map(el => [
                       el.querySelector('.argus-node__label').textContent,
                       el.querySelector('.argus-node__glyph svg').innerHTML,
                     ]))"""
            )
            check(f"all {len(ICON_TYPES)} types rendered",
                  len(markup) == len(ICON_TYPES), f"{len(markup)}")
            distinct = {t: m for t, m in markup.items()}
            unk = distinct.get("unknown")
            for t in ICON_TYPES:
                if t == "unknown":
                    continue
                check(f"{t}: has its own glyph (not the unknown fallback)",
                      distinct.get(t) is not None and distinct.get(t) != unk)
            check("no two types share a glyph",
                  len(set(distinct.values())) == len(distinct),
                  f"{len(set(distinct.values()))} distinct of {len(distinct)}")

            # ── 5. Online vs offline: "coloured vs faded" (S4 P4) ────────
            # THE regression guard for this phase. The online/offline treatment
            # was designed and approved against a dark-only preview; the user
            # asked whether it survives light mode, and it did not — "offline =
            # dark grey" makes an offline node the HIGHEST-contrast mark on a
            # near-white page, i.e. reads as more alive than a live device.
            #
            # So the rule is stated against the background, not against
            # lightness: offline must FADE TOWARD THE PAGE, whatever the page
            # is. That is a property this audit can actually measure, in both
            # themes, which is the whole reason it is asserted here rather than
            # left to a visual review that already missed it once.
            pg.evaluate("(p) => renderPayload(p.nodes, p.edges, 'local')",
                        {"nodes": LIVE_HOSTS, "edges": LIVE_EDGES})
            pg.wait_for_timeout(700)
            live = pg.evaluate(
                """() => {
                     const out = {};
                     for (const el of document.querySelectorAll('.argus-node')) {
                       const g = el.querySelector('.argus-node__glyph svg g');
                       out[el.querySelector('.argus-node__label').textContent] = {
                         colour: getComputedStyle(el).color,
                         width: g.getAttribute('stroke-width'),
                         dash: g.getAttribute('stroke-dasharray'),
                         opacity: getComputedStyle(el).opacity,
                       };
                     }
                     const page = getComputedStyle(
                       document.querySelector('.argus-graph-root').parentElement);
                     return { nodes: out, pageBg: page.backgroundColor,
                              token: getComputedStyle(document.documentElement)
                                .getPropertyValue('--graph-offline').trim() };
                   }"""
            )
            on, off = live["nodes"]["alive"], live["nodes"]["gone"]

            check("offline token is defined for this theme", bool(live["token"]),
                  "--graph-offline resolved empty — a missing token falls back "
                  "silently and reads to the next person as real")

            # Cue 1 — colour. Measured as contrast against the page, so the
            # assertion is identical in both themes and cannot be satisfied by
            # "just make it darker".
            bgpx = bg  # sampled from the padded corner, section 2
            c_on = contrast(parse_rgb(on["colour"]), bgpx)
            c_off = contrast(parse_rgb(off["colour"]), bgpx)
            check("offline recedes: lower contrast against the page than online",
                  c_off < c_on,
                  f"offline {c_off:.2f}:1 vs online {c_on:.2f}:1 on rgb{bgpx} "
                  f"— offline must fade TOWARD the background, not away from it")
            check("online stays clearly visible", c_on > 1.35, f"{c_on:.2f}:1")

            # Cues 2 and 3 — weight and dash. Background-independent by
            # construction, so they are the fallback that keeps the two states
            # distinguishable even if the colour half ever regresses. Do not
            # let the distinction come to rest on colour alone.
            check("offline stroke is thinner", float(off["width"]) < float(on["width"]),
                  f'{off["width"]} vs {on["width"]}')
            check("offline stroke is dashed", bool(off["dash"]), str(off["dash"]))
            check("online stroke is solid", not on["dash"], str(on["dash"]))
            check("offline is dimmed but still legible",
                  0.4 <= float(off["opacity"]) <= 0.7, off["opacity"])

            # The stale edge follows the same rule as the node it belongs to.
            edge = pg.evaluate(
                """() => {
                     const p = document.querySelector('.react-flow__edge path');
                     const s = getComputedStyle(p);
                     return { stroke: s.stroke, dash: s.strokeDasharray };
                   }"""
            )
            check("stale edge fades toward the page too",
                  contrast(parse_rgb(edge["stroke"]), bgpx) < c_on,
                  f'{edge["stroke"]} vs online {c_on:.2f}:1')
            check("stale edge is dotted", edge["dash"] not in ("none", "", None),
                  str(edge["dash"]))

            # ── 6. Dragging (S4 P4) ──────────────────────────────────────
            # nodesDraggable was false; the user's "the graph has no life,
            # nothing responds" was largely this. A drag must move the node AND
            # survive the next live update — the objection that kept dragging
            # switched off was that a snapshot would silently undo it.
            first = pg.locator(".argus-node").first
            b0 = first.bounding_box()
            pg.mouse.move(b0["x"] + b0["width"] / 2, b0["y"] + b0["height"] / 2)
            pg.mouse.down()
            pg.mouse.move(b0["x"] + b0["width"] / 2 + 90,
                          b0["y"] + b0["height"] / 2 + 60, steps=12)
            pg.mouse.up()
            pg.wait_for_timeout(400)
            b1 = pg.locator(".argus-node").first.bounding_box()
            moved = abs(b1["x"] - b0["x"]) > 40 or abs(b1["y"] - b0["y"]) > 30
            check("a node can be dragged", moved,
                  f'({b0["x"]:.0f},{b0["y"]:.0f}) -> ({b1["x"]:.0f},{b1["y"]:.0f})')

            pg.evaluate("(p) => applyLiveUpdate(p.nodes, p.edges)",
                        {"nodes": LIVE_HOSTS, "edges": LIVE_EDGES})
            pg.wait_for_timeout(500)
            b2 = pg.locator(".argus-node").first.bounding_box()
            check("a dragged node survives a live update",
                  abs(b2["x"] - b1["x"]) < 6 and abs(b2["y"] - b1["y"]) < 6,
                  f'({b1["x"]:.0f},{b1["y"]:.0f}) -> ({b2["x"]:.0f},{b2["y"]:.0f})')

            check("no page errors", not errors, str(errors[:2]))
            ctx.close()
        browser.close()
finally:
    srv.terminate()
    srv.wait(timeout=10)
    shutil.rmtree(_SCRATCH, ignore_errors=True)

print()
if fails:
    print(f"FAIL ({len(fails)} of {checks})")
    for f in fails:
        print("  -", f)
    sys.exit(1)
print(f"PASS ({checks}) — nodes render as pure line-art glyphs, no shapes, both themes")
print(f"screenshots: {OUT}")
