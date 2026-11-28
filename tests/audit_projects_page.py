"""Automated audit for the projects page and switcher (S8 Phase 2).

`test_projects_page.py` proves the routes answer correctly and the cookie round
trips. It cannot prove the page is *styled*: markup can be present, correct, and
return 200 while resolving to nothing, which is exactly how help.html shipped
~40 classes with no CSS for its whole life (S7 P6 #18). So this audit opens a
real browser against real stylesheets and asserts the structural classes
actually compute to something — a bordered table, a positioned dropdown, a pill
with a background.

Then the behaviour the page promises: the picker opens and closes, the status
segments and text box filter, the columns sort on their DATA rather than their
rendered text, and Unassigned stays pinned to the bottom instead of sorting
into the middle of the list as though it were a project.

Both themes, because the palette is theme-split and a pill that reads in light
mode can vanish in dark.

Requires playwright (`pip install playwright && playwright install chromium`).

Run:  python tests/audit_projects_page.py
"""
import os
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from playwright.sync_api import sync_playwright
except ImportError:  # pragma: no cover - audit is opt-in tooling
    print("SKIP: playwright not installed (pip install playwright)")
    sys.exit(0)

import uvicorn

HOST = "127.0.0.1"
PORT = 8901
BASE = "http://%s:%d" % (HOST, PORT)

_passed = 0
_failed = 0


def check(label, ok, detail=""):
    global _passed, _failed
    if ok:
        _passed += 1
        print("  PASS  %s" % label)
    else:
        _failed += 1
        print("  FAIL  %s%s" % (label, ("  -- " + detail) if detail else ""))


# ---------------------------------------------------------------------------
# A throwaway database, so the audit never touches the operator's own data
# ---------------------------------------------------------------------------

_tmpdir = tempfile.mkdtemp(prefix="argus-audit-projects-")


def _seed():
    """Four projects with distinct statuses and counts, plus loose scans.

    Seeded before the app is imported anywhere else, so `Settings` is already
    pointing at the temp directory when `init_db` first runs.
    """
    from datetime import datetime
    from pathlib import Path

    # Paths, not strings: `Settings.ensure_dirs` calls `.mkdir()` on these.
    root = Path(_tmpdir)
    from backend.config import settings as s
    s.Settings.DB_DIR = root
    s.Settings.DB_PATH = root / "audit_backend.db"
    s.Settings.RECORDS_DIR = root / "records"
    s.Settings.EXPORTS_DIR = root / "exports"
    s.Settings.LOGS_DIR = root / "logs"

    from backend.core.models import ScanMeta, ScanResult
    from backend.database.db import _conn, create_project, init_db, save_scan

    init_db()

    projects = [
        ("Acme Q3 External", "Acme Corp", "active", "#2563EB"),
        ("Home Lab", "internal", "active", "#16A34A"),
        ("Northwind VPN", "Northwind", "paused", "#EA580C"),
        ("Contoso Migration", "Contoso Ltd", "done", ""),
    ]
    made = [create_project(n, client=c, status=st, colour=col)
            for n, c, st, col in projects]

    def scan(target, project_id=None):
        meta = ScanMeta(
            target=target, start_port=1, end_port=100,
            start_time=datetime(2026, 8, 9, 10, 0, 0),
            end_time=datetime(2026, 8, 9, 10, 1, 0),
            duration=60.0, total_ports=100, open_count=0,
        )
        sid = save_scan(ScanResult(meta=meta, ports=[]))
        if project_id is not None:
            with _conn() as con:
                con.execute("UPDATE scans SET project_id = ? WHERE id = ?",
                            (project_id, sid))
        return sid

    # Deliberately uneven, so a sort that silently does nothing is visible.
    for i in range(3):
        scan("10.0.0.%d" % (i + 1), made[0]["id"])
    scan("192.168.1.1", made[1]["id"])
    # Two loose scans, so the Unassigned row has something real to report.
    scan("172.16.0.1")
    scan("172.16.0.2")

    return made


def _serve():
    from backend.app import create_app
    uvicorn.run(create_app(), host=HOST, port=PORT, log_level="error")


def start_server():
    threading.Thread(target=_serve, daemon=True).start()
    for _ in range(60):
        try:
            import urllib.request
            urllib.request.urlopen(BASE + "/projects", timeout=1)
            return
        except Exception:
            time.sleep(0.25)
    raise RuntimeError("server did not start")


# ---------------------------------------------------------------------------
# Structure — does the CSS actually resolve?
# ---------------------------------------------------------------------------

def audit_structure(page):
    print("\nStructure (every class must resolve to real CSS)")

    # The failure this whole audit exists to catch: markup present, styling
    # absent. A table with no border-bottom on its header is unstyled markup.
    header_border = page.evaluate(
        "getComputedStyle(document.querySelector('.projects-table thead th'))"
        ".borderBottomWidth"
    )
    check("table header has a real border", header_border not in ("", "0px"),
          "border-bottom-width=%s" % header_border)

    wrap_radius = page.evaluate(
        "getComputedStyle(document.querySelector('.table-wrap')).borderRadius")
    check(".table-wrap is a rounded surface", wrap_radius not in ("", "0px"),
          "border-radius=%s" % wrap_radius)

    # Wide content must scroll inside its own container, never the page body.
    overflow = page.evaluate(
        "getComputedStyle(document.querySelector('.table-wrap')).overflowX")
    check(".table-wrap scrolls internally", overflow == "auto",
          "overflow-x=%s" % overflow)

    pill_bg = page.evaluate(
        "getComputedStyle(document.querySelector('.pill-active')).backgroundColor")
    check("status pill has a background",
          pill_bg not in ("", "rgba(0, 0, 0, 0)"), "background=%s" % pill_bg)

    # tabular-nums is what keeps the count columns lining up as columns.
    numeric = page.evaluate(
        "getComputedStyle(document.querySelector('.projects-table td.num'))"
        ".fontVariantNumeric")
    check("count columns use tabular figures", "tabular-nums" in numeric,
          "font-variant-numeric=%s" % numeric)

    dot_radius = page.evaluate(
        "getComputedStyle(document.querySelector('.p-dot')).borderRadius")
    check("project dot is round", dot_radius not in ("", "0px"),
          "border-radius=%s" % dot_radius)

    check("all four projects render",
          page.locator(".projects-table tbody tr:not(.unassigned)").count() == 4)
    check("the Unassigned row is present",
          page.locator(".projects-table tr.unassigned").count() == 1)


def audit_picker(page):
    print("\nProject switcher")

    picker = page.locator("#projectPicker")
    check("the picker renders in the topbar", picker.count() == 1)

    # Left of the breadcrumbs: it is the scope everything to its right is read
    # under, so its x must be smaller than the trail's.
    boxes = page.evaluate("""() => {
      const p = document.querySelector('#projectPicker');
      const c = document.querySelector('.topbar-crumbs');
      if (!p || !c) return null;
      return {p: p.getBoundingClientRect().x, c: c.getBoundingClientRect().x};
    }""")
    check("the picker sits left of the breadcrumbs",
          bool(boxes) and boxes["p"] < boxes["c"],
          "picker.x=%s crumbs.x=%s" % (boxes["p"], boxes["c"]) if boxes else "missing")

    # The default disclosure triangle would sit beside our own caret.
    marker = page.evaluate(
        "getComputedStyle(document.querySelector('#projectPicker > summary'))"
        ".listStyleType")
    check("the native disclosure marker is suppressed", marker == "none",
          "list-style-type=%s" % marker)

    check("the menu is closed initially",
          not page.locator("#projectPicker").evaluate("el => el.open"))

    page.locator("#projectPicker > summary").click()
    check("clicking opens the menu",
          page.locator("#projectPicker").evaluate("el => el.open"))

    # Positioned, not shoved inline into the topbar.
    pos = page.evaluate(
        "getComputedStyle(document.querySelector('.picker-menu')).position")
    check("the menu is absolutely positioned", pos == "absolute",
          "position=%s" % pos)

    check("recents are capped at four",
          page.locator(".picker-menu .picker-item").count() == 5,
          "4 recents + All projects")
    check("'See all projects' hands over to the page",
          page.locator(".picker-all").count() == 1)

    # Escape and click-outside are the two behaviours <details> does not give
    # for free; app.js adds them, and both must work.
    page.keyboard.press("Escape")
    check("Escape closes the menu",
          not page.locator("#projectPicker").evaluate("el => el.open"))

    page.locator("#projectPicker > summary").click()
    page.locator("h1.page-title").click()
    check("clicking outside closes the menu",
          not page.locator("#projectPicker").evaluate("el => el.open"))


def audit_switching(page):
    print("\nSwitching persists")

    page.locator("#projectPicker > summary").click()
    page.locator(".picker-menu .picker-item").first.click()
    page.wait_for_load_state("networkidle")

    name = page.locator(".picker-btn .picker-name").inner_text().strip()
    check("the switcher shows the chosen project", name != "All projects",
          "showing %r" % name)

    # The whole point of the cookie: the server knows the state up front, so a
    # reload paints it correctly with no JS correction.
    page.reload()
    page.wait_for_selector(".projects-table")
    after = page.locator(".picker-btn .picker-name").inner_text().strip()
    check("the choice survives a reload", after == name,
          "before=%r after=%r" % (name, after))

    # A cookie naming a project that does not exist must fall back, not 500.
    page.context.add_cookies([{
        "name": "argus_project", "value": "999999",
        "url": BASE,
    }])
    page.goto(BASE + "/projects")
    check("a missing project falls back to All projects",
          page.locator(".picker-btn .picker-name").inner_text().strip()
          == "All projects")
    check("...and the page still renders",
          page.locator(".projects-table").count() == 1)


def audit_filtering(page):
    print("\nFilter")

    page.goto(BASE + "/projects")
    page.wait_for_selector(".projects-table")

    def visible_rows():
        return page.locator(
            ".projects-table tbody tr:not(.unassigned):not(.d-none)").count()

    check("all four are visible initially", visible_rows() == 4)

    page.locator('.seg button[data-status="active"]').click()
    check("the Active segment filters to two", visible_rows() == 2)

    # Unassigned has no status to match, so a status filter must not hide it —
    # it is not a project, and it is not "not active" either.
    check("Unassigned survives a status filter",
          page.locator(".projects-table tr.unassigned:not(.d-none)").count() == 1)

    page.locator('.seg button[data-status="all"]').click()
    check("All restores every row", visible_rows() == 4)

    page.fill("#projectFilter", "northwind")
    check("the text filter matches on name", visible_rows() == 1)

    page.fill("#projectFilter", "acme corp")
    check("the text filter matches on client too", visible_rows() == 1)

    page.fill("#projectFilter", "zzzz-no-such-project")
    check("no matches hides every row", visible_rows() == 0)
    # An empty table with no explanation reads as "you have no projects".
    check("...and says the filter is why",
          page.locator("#filterEmpty:not(.d-none)").count() == 1)

    page.locator("#projectFilter").press("Escape")
    check("Escape clears the filter", visible_rows() == 4)


def audit_sorting(page):
    print("\nSort")

    page.goto(BASE + "/projects")
    page.wait_for_selector(".projects-table")

    def scan_column():
        return [int(x) for x in page.locator(
            ".projects-table tbody tr:not(.unassigned) td:nth-child(5)"
        ).all_inner_texts()]

    page.locator('.th-sort[data-sort="scans"]').click()
    desc = scan_column()
    check("first click sorts descending", desc == sorted(desc, reverse=True),
          "got %s" % desc)

    page.locator('.th-sort[data-sort="scans"]').click()
    asc = scan_column()
    check("second click reverses it", asc == sorted(asc), "got %s" % asc)

    # The bug S7 P2 #5 fixed on the scans page: a formatted date sorts
    # alphabetically into nonsense. Sorting must read the ISO data attribute.
    #
    # A never-scanned project has an empty `data-activity`. That is a MISSING
    # value, not a small one, so it belongs last in either direction — an
    # empty string sorts above every real timestamp once the comparison is
    # negated, which would put the untouched projects at the top of "most
    # recent first".
    page.locator('.th-sort[data-sort="activity"]').click()
    keys = page.locator(
        ".projects-table tbody tr:not(.unassigned)"
    ).evaluate_all("rows => rows.map(r => r.dataset.activity)")
    dated = [k for k in keys if k]
    check("activity sorts on the raw timestamp, not the formatted text",
          dated == sorted(dated, reverse=True), "got %s" % keys)
    check("never-scanned projects sort last, not first",
          keys[:len(dated)] == dated, "got %s" % keys)

    # Unassigned is not a project; letting it sort into the middle would imply
    # it is one.
    last_class = page.locator(
        ".projects-table tbody tr"
    ).last.get_attribute("class") or ""
    check("Unassigned stays pinned last after sorting",
          "unassigned" in last_class, "last row class=%r" % last_class)

    check("the sorted column is marked",
          page.locator(".projects-table thead th.is-sorted").count() == 1)


def _close_modal(page):
    """Dismiss the modal and wait for Bootstrap's fade-out to finish.

    Via the Cancel button rather than Escape: Bootstrap's Escape handler is
    unreliable while a <select> or colour input holds focus, and Cancel is what
    an operator actually clicks. `.show` is removed at the START of the
    transition, so waiting on `.modal-backdrop` instead is what tells us the
    dialog is really gone and the next click will not hit a backdrop.
    """
    page.click("#projectModal .btn[data-bs-dismiss='modal']")
    page.wait_for_selector(".modal-backdrop", state="detached")


def audit_modal(page):
    print("\nCreate / edit modal")

    page.goto(BASE + "/projects")
    page.wait_for_selector(".projects-table")

    page.click("#newProjectBtn")
    page.wait_for_selector("#projectModal.show")
    check("New opens in create mode",
          page.locator("#projectForm").get_attribute("action").endswith("/projects/create"))
    check("...with an empty name", page.input_value("#projectName") == "")
    check("...and the create label",
          "Create" in page.locator("#projectSubmit").inner_text())

    _close_modal(page)

    page.locator(".js-edit-project").first.click()
    page.wait_for_selector("#projectModal.show")
    action = page.locator("#projectForm").get_attribute("action")
    check("Edit rewrites the form action", action.endswith("/edit"),
          "action=%s" % action)
    check("...and fills in the project", page.input_value("#projectName") != "")
    check("...and the save label",
          "Save" in page.locator("#projectSubmit").inner_text())

    # Without the reset, opening Edit then New would show the previous
    # project's values under a "New project" heading — and submitting would
    # create a duplicate of something the operator was editing.
    _close_modal(page)
    page.click("#newProjectBtn")
    page.wait_for_selector("#projectModal.show")
    check("closing resets create mode",
          page.input_value("#projectName") == ""
          and page.locator("#projectForm").get_attribute("action").endswith("/create"))
    _close_modal(page)


def audit_cards(page):
    print("\nCard view")

    page.goto(BASE + "/projects?view=cards")
    page.wait_for_selector(".card-grid")

    check("cards render for every project",
          page.locator(".p-card").count() == 4)

    cols = page.evaluate(
        "getComputedStyle(document.querySelector('.card-grid')).gridTemplateColumns")
    check("the grid is a real grid", "px" in cols, "columns=%s" % cols)

    stat = page.evaluate(
        "getComputedStyle(document.querySelector('.p-stat .v')).fontVariantNumeric")
    check("card figures use tabular figures", "tabular-nums" in stat,
          "font-variant-numeric=%s" % stat)


def audit_theme(page, theme):
    print("\nTheme: %s" % theme)

    page.context.add_cookies([{"name": "argus_theme", "value": theme, "url": BASE}])
    page.goto(BASE + "/projects")
    page.wait_for_selector(".projects-table")

    stamped = page.evaluate("document.documentElement.getAttribute('data-theme')")
    check("the theme is server-rendered onto <html>", stamped == theme,
          "data-theme=%s" % stamped)

    def rgb(selector, prop):
        return page.evaluate(
            "getComputedStyle(document.querySelector('%s')).%s" % (selector, prop))

    # A pill that reads in light mode can vanish in dark: assert the text and
    # its own background are not the same colour.
    fg = rgb(".pill-active", "color")
    bg = rgb(".pill-active", "backgroundColor")
    check("the status pill is legible", fg != bg, "fg=%s bg=%s" % (fg, bg))

    surface = rgb(".table-wrap", "backgroundColor")
    text = rgb(".projects-table tbody td", "color")
    check("table text contrasts its surface", surface != text,
          "surface=%s text=%s" % (surface, text))

    # The muted zero must still differ from the surface it sits on — "0" that
    # is invisible is worse than no number at all.
    check("muted zeroes are still visible",
          rgb(".projects-table td.num", "color") != surface)


def audit_no_js(browser):
    print("\nWith JavaScript disabled")

    ctx = browser.new_context(java_script_enabled=False)
    page = ctx.new_page()
    page.goto(BASE + "/projects")

    # The table is server-rendered and complete, so the page must still list
    # every project. That is the whole reason it is not a Tabulator mount.
    check("every project still lists",
          page.locator(".projects-table tbody tr:not(.unassigned)").count() == 4)
    check("the Unassigned row still lists",
          page.locator(".projects-table tr.unassigned").count() == 1)

    # <details> opens with no script at all.
    page.locator("#projectPicker > summary").click()
    check("the switcher still opens",
          page.locator("#projectPicker").evaluate("el => el.open"))

    # Each entry is its own POST form, so switching works without JS too.
    check("switching is a real form post",
          page.locator('.picker-menu form[action="/projects/select"]').count() >= 1)

    # The view toggle is anchors, not JS buttons.
    page.goto(BASE + "/projects?view=cards")
    check("the card view still renders", page.locator(".p-card").count() == 4)

    ctx.close()


def main():
    print("=" * 62)
    print("Projects page audit (S8 P2)")
    print("=" * 62)

    _seed()
    start_server()

    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.goto(BASE + "/projects")
        page.wait_for_selector(".projects-table")

        audit_structure(page)
        audit_picker(page)
        audit_switching(page)
        audit_filtering(page)
        audit_sorting(page)
        audit_modal(page)
        audit_cards(page)
        audit_theme(page, "light")
        audit_theme(page, "dark")
        audit_no_js(browser)

        browser.close()

    print("\n" + "=" * 62)
    print("%d passed, %d failed" % (_passed, _failed))
    print("=" * 62)
    return 1 if _failed else 0


if __name__ == "__main__":
    sys.exit(main())
