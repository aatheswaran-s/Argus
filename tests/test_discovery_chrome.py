"""S7 Phase 5 (#16, #9c): the discovery canvas keeps its truth but not its bulk.

Two changes to the same screen, tested together because they share the canvas
and were previously in each other's way.

**#16 — banners became chips.** `#mode-banner` (which discovery tier ran) and
`#scope-banner` (what was actually scanned) were full-width bars pinned to the
top of the canvas: roughly 64px of permanent chrome, with the nodes pushed
underneath it. Both carry honesty-critical text — the tier decides what the
sweep *could* have seen, so an operator misreading it draws false conclusions
from an incomplete map. So nothing was cut: the short label and the tier colour
stay on the canvas, the full sentence moved behind the `i`.

**#9c — the toolbar moved onto the canvas.** Fit / re-run / export / clear used
to sit at the bottom of the *collapsible* sidebar, so collapsing the panel to
see more of the map took every control for the map with it.

These are server-render assertions: the markup, the mount points and the copy.
The interactive half — popover opens, Escape closes it, chips do not overlap the
toolbar — is covered by the browser audits, which can measure geometry.
"""
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

TEMPLATE = Path(__file__).parent.parent / "frontend" / "templates" / "network_discovery.html"
APP_CSS = Path(__file__).parent.parent / "frontend" / "static" / "css" / "app.css"
APP_JS = Path(__file__).parent.parent / "frontend" / "static" / "js" / "app.js"


@pytest.fixture(scope="module")
def page_source():
    return TEMPLATE.read_text(encoding="utf-8")


@pytest.fixture
def client(tmp_db):
    from backend.app import create_app
    return TestClient(create_app())


# ── #16: the banners are gone, the meaning is not ──────────────────────────

def test_full_width_banner_markup_is_gone(page_source):
    """`.topo-mode-banner` was the full-width bar. Nothing may still build one."""
    assert "topo-mode-banner" not in page_source
    for stale in ("mode-banner-green", "mode-banner-blue", "mode-banner-yellow"):
        assert stale not in page_source


def test_both_chips_still_mount(client, tmp_db):
    """The ids stay: the scope chip is written on `done`, the mode chip on load."""
    body = client.get("/network-discovery").text
    assert 'id="mode-banner"' in body
    assert 'id="scope-banner"' in body
    assert "topo-chip-rail" in body


def test_every_tier_keeps_its_full_explanation(page_source):
    """The chip is a summary; the popover must still carry the real sentence.

    Each tier needs a `text` long enough to actually explain the limitation —
    a chip label alone ("Tier 3 · Ping/TCP") tells an operator nothing about
    what the sweep could not see.
    """
    cfg = page_source[page_source.index("const MODE_CFG"):page_source.index("function renderChip")]
    for tier in ("arp_scapy", "arp_table", "ping"):
        assert tier in cfg

    texts = re.findall(r"text:\s*'([^']+)'", cfg)
    assert len(texts) == 3
    for t in texts:
        assert len(t) > 60, f"tier explanation too short to be honest: {t!r}"


def test_degraded_tiers_still_say_how_to_get_better_coverage(page_source):
    """Tiers 2 and 3 are partial views; the remedy travels with the warning."""
    cfg = page_source[page_source.index("const MODE_CFG"):page_source.index("function renderChip")]
    assert cfg.count("Administrator") >= 2
    assert "will not appear" in cfg or "will be missed" in cfg


def test_popover_title_does_not_repeat_the_body(page_source):
    """They render stacked. Restating the tier name wastes the explaining line."""
    cfg = page_source[page_source.index("const MODE_CFG"):page_source.index("function renderChip")]
    entries = re.findall(r"title:\s*'([^']+)',\s*\n\s*text:\s*'([^']+)'", cfg)
    assert entries, "expected title/text pairs"
    for title, text in entries:
        assert not text.startswith(title), f"body repeats its heading: {title!r}"


def test_chip_content_is_escaped(page_source):
    """The scope chip's message comes from the server and is interpolated."""
    render = page_source[page_source.index("function renderChip"):]
    render = render[:render.index("document.addEventListener")]
    assert "esc(cfg.label)" in render
    assert "esc(cfg.text)" in render


def test_synthetic_warning_is_not_hidden_behind_the_popover(page_source):
    """Every other chip summarises a real scan; this one says the map is fake.

    That claim has to be readable without opening anything, so it keeps the
    full sentence on the canvas (`is-loud`) rather than collapsing to a label.
    """
    demo = page_source[page_source.index("async function loadSyntheticDemo"):]
    demo = demo[:demo.index("document.getElementById('stat-total')")]
    assert "is-loud" in demo
    assert "SYNTHETIC DATA" in demo
    assert "nothing here is real" in demo.lower()


def test_loud_chip_wraps_instead_of_truncating(page_source):
    """A one-line clamp on the synthetic warning would cut the warning in half."""
    css = APP_CSS.read_text(encoding="utf-8")
    block = css[css.index(".topo-mode-chip.is-loud"):]
    block = block[:block.index(".chip-info")]
    assert "white-space: normal" in block


# ── #9c: the toolbar acts on the canvas, so it lives on the canvas ─────────

def test_toolbar_is_on_the_canvas_not_in_the_collapsible_sidebar(client, tmp_db, page_source):
    body = client.get("/network-discovery").text
    assert 'id="graph-toolbar"' in body
    assert "topo-graph-toolbar" in body

    # It must sit inside the canvas wrapper, which the collapsible sidebar
    # cannot take with it.
    canvas_at = page_source.index("topo-canvas-wrap")
    toolbar_at = page_source.index('id="graph-toolbar"')
    sidebar_end = page_source.index("</aside>")
    assert canvas_at < toolbar_at
    assert toolbar_at > sidebar_end, "toolbar is still inside the sidebar"


def test_old_sidebar_export_buttons_are_gone(page_source):
    """Three inline format buttons became items in the shared export menu."""
    for stale in ("btn-export-md", "btn-export-csv", "btn-export-json", "btn-export-png"):
        assert stale not in page_source


def test_toolbar_offers_both_map_formats(client, tmp_db):
    """SVG alongside PNG — a raster map is the wrong artefact for print."""
    body = client.get("/network-discovery").text
    assert 'data-export-format="png"' in body
    assert 'data-export-format="svg"' in body


def test_toolbar_keeps_the_destructive_action_separated(page_source):
    """"Clear the map" must not sit flush against "fit the map"."""
    toolbar = page_source[page_source.index('id="graph-toolbar"'):]
    toolbar = toolbar[:toolbar.index("</div>", toolbar.index("btn-clear-map"))]
    assert toolbar.count("topo-toolbar-sep") >= 2


def test_clear_still_routes_through_the_save_first_confirmation(page_source):
    """#9c only moved the button — #9b's confirmation is unchanged."""
    assert "clearDiscoveryMap()" in page_source


# ── The two overlays are placed so they cannot collide ─────────────────────

def test_chips_and_toolbar_take_opposite_corners():
    css = APP_CSS.read_text(encoding="utf-8")
    rail = css[css.index(".topo-chip-rail"):]
    rail = rail[:rail.index("}")]
    toolbar = css[css.index(".topo-graph-toolbar"):]
    toolbar = toolbar[:toolbar.index("}")]

    assert "left: 10px" in rail
    assert "right: 10px" in toolbar
    # …and the rail is bounded so a long chip cannot slide under the toolbar.
    assert "max-width" in rail


def test_table_view_padding_shrank_with_the_banners():
    """The table reserved 76px for two stacked bars; one chip rail needs less.

    Left at 76px the table would keep paying for chrome that no longer exists.
    """
    css = APP_CSS.read_text(encoding="utf-8")
    block = css[css.index(".topo-table-wrap {"):]
    block = block[:block.index("}")]
    pad = re.search(r"padding:\s*(\d+)px", block)
    assert pad and int(pad.group(1)) < 76


# ── The shared export component drives all of it ──────────────────────────

def test_export_menu_is_the_shared_component(client, tmp_db):
    """Same markup contract as the Scan History row menu and Scan Detail."""
    body = client.get("/network-discovery").text
    assert "export-menu" in body
    assert "data-export-toggle" in body
    assert "export-menu-panel" in body


def test_page_routes_export_events_rather_than_app_js_knowing_about_maps():
    """app.js owns menu behaviour; the page owns what a discovery map is."""
    js = APP_JS.read_text(encoding="utf-8")
    assert "argus:export" in js
    # The shared file must not learn about this page's data.
    assert "exportRecon" not in js
    assert "nodes" not in js.split("Export menu")[1].split("})();")[0]

    page = TEMPLATE.read_text(encoding="utf-8")
    assert "addEventListener('argus:export'" in page
