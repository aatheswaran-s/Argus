"""S7 Phase 5 (#15): the topbar says where you are and what you can do.

It carried the running-task pill, the theme toggle and New Scan — all pushed
hard right, with two thirds of the bar empty and nothing on it indicating
depth. A scan detail page looked identical to the index it came from.

Three additions, each tested for the property that made it worth adding:

  * **Breadcrumbs.** Pages declare their own trail; the default is the current
    nav item, so a page that declares nothing still gets a correct crumb rather
    than an empty bar.
  * **Search.** A plain GET form to /scans — no new endpoint and no JS, so it
    survives with scripting off. Previously only the Scans page had a search
    box, buried in the body.
  * **Privilege badge.** It reads the SAME gate the scan modes read. This is
    the honesty-critical one: a badge claiming "Administrator" while the
    scanner refuses an ARP scan would be the app lying about its own
    capabilities, so the test asserts they cannot disagree.
"""
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

BASE_HTML = Path(__file__).parent.parent / "frontend" / "templates" / "base.html"
APP_JS = Path(__file__).parent.parent / "frontend" / "static" / "js" / "app.js"

# Every server-rendered page that extends base.html.
PAGES = ["/", "/scan", "/scans", "/network-discovery", "/help"]


@pytest.fixture
def client(tmp_db):
    from backend.app import create_app
    return TestClient(create_app())


@pytest.fixture
def client_with_scan(tmp_db):
    """A client whose DB holds one scan, so detail/report pages resolve."""
    from datetime import datetime

    from backend.app import create_app
    from backend.core.models import PortResult, ScanMeta, ScanResult
    from backend.database.db import save_scan

    meta = ScanMeta(target="192.168.1.14", start_port=1, end_port=100,
                    start_time=datetime(2024, 1, 1, 12, 0, 0), duration=1.0,
                    total_ports=100, open_count=1)
    scan_id = save_scan(ScanResult(meta=meta, ports=[PortResult(port=80, service="http")]))
    return TestClient(create_app()), scan_id


# ── Breadcrumbs ────────────────────────────────────────────────────────────

@pytest.mark.parametrize("path,expected", [
    ("/", "Overview"),
    ("/scan", "New Scan"),
    ("/scans", "Scans"),
    ("/network-discovery", "Network Discovery"),
    ("/help", "Help"),
])
def test_every_page_names_itself(client, path, expected):
    body = client.get(path).text
    nav = body[body.index('aria-label="Breadcrumb"'):body.index("topbar-search")]
    assert expected in nav


def test_detail_page_shows_the_trail_it_came_from(client_with_scan):
    """The case the feature exists for: three levels deep, previously mute."""
    client, scan_id = client_with_scan
    body = client.get(f"/scans/{scan_id}").text
    nav = body[body.index('aria-label="Breadcrumb"'):body.index("topbar-search")]

    assert 'href="/scans"' in nav      # the parent is reachable, not just named
    assert "192.168.1.14" in nav       # …and the leaf is the actual target
    assert nav.index("Scans") < nav.index("192.168.1.14")


def test_detail_page_does_not_show_the_breadcrumb_twice(client_with_scan):
    """It had an in-body breadcrumb; that moved rather than being duplicated."""
    client, scan_id = client_with_scan
    body = client.get(f"/scans/{scan_id}").text
    assert 'class="breadcrumb' not in body


def test_report_keeps_its_in_body_breadcrumb(client_with_scan):
    """The print stylesheet hides the topbar, so this one is NOT redundant.

    A printed report with no trail loses all trace of which scan produced it.
    """
    client, scan_id = client_with_scan
    body = client.get(f"/reports/{scan_id}").text
    assert "topbar-crumbs" in body       # on screen
    assert 'class="breadcrumb' in body   # …and on paper


# ── Search ─────────────────────────────────────────────────────────────────

def test_search_is_a_plain_form_not_a_script(client):
    """Works with JS disabled, and the browser can autocomplete it."""
    body = client.get("/").text
    form = body[body.index("topbar-search"):body.index("topbar-spacer")]
    assert 'action="/scans"' in form
    assert 'method="get"' in form
    assert 'name="q"' in form


def test_search_reaches_the_existing_endpoint(client, tmp_db):
    assert client.get("/scans", params={"q": "192.168"}).status_code == 200


def test_search_box_echoes_the_active_query(client, tmp_db):
    """Landing on filtered results shows what is filtering them."""
    body = client.get("/scans", params={"q": "10.0.0.5"}).text
    assert 'value="10.0.0.5"' in body


def test_search_box_is_empty_off_the_scans_page(client):
    """A stale term in the box would imply a filter that is not applied."""
    assert 'value=""' in client.get("/").text


def test_reflected_query_is_escaped(client, tmp_db):
    """`q` is user input landing in an HTML attribute."""
    body = client.get("/scans", params={"q": '"><script>alert(1)</script>'}).text
    assert "<script>alert(1)</script>" not in body


def test_search_shortcut_does_not_steal_keystrokes():
    """`/` is in CIDR notation — typing 10.0.0.0/24 must not jump focus.

    The guard is what makes the shortcut safe to have at all; without it the
    slash key becomes unusable in the target field, which is the single most
    typed-in control in the app.
    """
    js = APP_JS.read_text(encoding="utf-8")
    block = js[js.index("Topbar search shortcut"):js.index("Export menu")]
    assert "isTyping" in block
    assert "TEXTAREA" in block and "INPUT" in block
    assert "isContentEditable" in block
    # And modified slashes belong to the browser.
    assert "ctrlKey" in block and "metaKey" in block


def test_search_shortcut_releases_focus_on_escape():
    """A search box that traps focus is worse than no shortcut."""
    js = APP_JS.read_text(encoding="utf-8")
    block = js[js.index("Topbar search shortcut"):js.index("Export menu")]
    assert "Escape" in block and "blur()" in block


# ── Privilege badge ────────────────────────────────────────────────────────

def test_badge_reports_limited_when_raw_sockets_are_unavailable(client):
    with patch("backend.core.privileges.raw_socket_refusal",
               return_value="Requires administrator privileges — relaunch Argus elevated."):
        body = client.get("/").text
    assert "is-limited" in body
    assert "Limited" in body


def test_badge_reports_administrator_when_they_are(client):
    with patch("backend.core.privileges.raw_socket_refusal", return_value=""):
        body = client.get("/").text
    assert "is-privileged" in body
    assert "Administrator" in body


def test_badge_cannot_disagree_with_the_scanner(client):
    """The honesty rule: one gate, read by both.

    If the badge had its own privilege check, the two could drift and the UI
    would promise a capability the scanner then refuses. Asserted by moving
    the gate and watching the badge follow.
    """
    from backend.core import privileges

    with patch.object(privileges, "raw_socket_refusal", return_value=""):
        assert "is-privileged" in client.get("/").text
    with patch.object(privileges, "raw_socket_refusal", return_value="nope"):
        assert "is-limited" in client.get("/").text


def test_badge_explains_which_fix_is_needed(client):
    """"Run as admin" and "install Npcap" are unrelated remedies.

    The refusal text distinguishes them, so it is what the tooltip carries —
    a generic "unavailable" would leave the operator guessing.
    """
    with patch("backend.core.privileges.raw_socket_refusal",
               return_value="Requires Npcap — install it from npcap.com, then restart Argus."):
        body = client.get("/").text
    assert "npcap.com" in body


def test_badge_is_not_offered_as_a_button(client):
    """A running process cannot elevate itself; a button would imply it can."""
    body = client.get("/").text
    badge = body[body.index("topbar-priv"):body.index("topbar-divider")]
    assert "<button" not in badge
    assert "href=" not in badge
    # Still reachable from the keyboard, since it carries an explanation.
    assert "tabindex" in badge


def test_privilege_state_is_read_per_request_not_cached():
    """Relaunching elevated must change the badge on the next page load."""
    app_py = (Path(__file__).parent.parent / "backend" / "app.py").read_text(encoding="utf-8")
    ctx = app_py[app_py.index("def _ui_state"):app_py.index("tmpl = Jinja2Templates")]
    assert "raw_socket_refusal()" in ctx


# ── The bar still holds what it held before ────────────────────────────────

@pytest.mark.parametrize("path", PAGES)
def test_existing_topbar_controls_survive(client, path):
    body = client.get(path).text
    assert 'id="taskPill"' in body
    assert 'id="themeToggle"' in body
    assert "topbar-action" in body


def test_narrow_screens_drop_the_additions_in_priority_order():
    """The badge keeps its icon: a capability is not less true on a phone."""
    css = (Path(__file__).parent.parent / "frontend" / "static" / "css" / "app.css").read_text(encoding="utf-8")
    mobile = css[css.index(".topbar-brand-mobile { display: flex; }"):]
    mobile = mobile[:mobile.index("@media (max-width: 1080px)")]
    assert ".topbar-crumbs { display: none; }" in mobile
    assert ".topbar-search { display: none; }" in mobile
    # The label goes, the badge itself stays.
    assert ".topbar-priv .priv-label { display: none; }" in mobile
    assert ".topbar-priv { display: none" not in mobile
