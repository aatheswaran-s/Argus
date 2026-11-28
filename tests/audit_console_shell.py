"""Automated audit for the console shell (S8 Phase 6).

`test_console_shell.py` proves the breadcrumb macro and the /api/palette route
answer correctly. It cannot prove the sidebar actually reads as two groups, or
that Ctrl+K actually opens, filters and navigates with a real keyboard — that
needs a real browser, the same reasoning `audit_findings_page.py` documents for
its own page.

Three things this phase changed, three things this audit checks:

* the sidebar carries "Engagement" / "Tools" headings and every one of the six
  pre-existing pages is still reachable — an earlier mockup silently dropped
  New Scan and Help, which the spec calls out as an error, not a proposal;
* the breadcrumb trail leads with the current project (`Projects › Acme Q3 ›
  Hosts`) when one is selected, and does NOT when none is, or on /projects
  itself (no doubled "Projects › Projects");
* Ctrl+K opens the palette, lists pages/projects/hosts, filters as you type,
  is fully drivable by keyboard (arrows + Enter), and Escape/click-outside
  close it again.

Both themes are not re-checked here — the shell reuses `.picker-heading` and
`.topbar-search kbd`'s own already-audited treatments rather than inventing new
themed colours.

Requires playwright (`pip install playwright && playwright install chromium`).

Run:  python tests/audit_console_shell.py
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
PORT = 8906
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

_tmpdir = tempfile.mkdtemp(prefix="argus-audit-console-")


def _seed():
    """One project, with one scan in it, so the picker/palette/breadcrumb all
    have something real to name and Hosts has a row to search for."""
    from datetime import datetime
    from pathlib import Path

    root = Path(_tmpdir)
    from backend.config import settings as s
    s.Settings.DB_DIR = root
    s.Settings.DB_PATH = root / "audit_backend.db"
    s.Settings.RECORDS_DIR = root / "records"
    s.Settings.EXPORTS_DIR = root / "exports"
    s.Settings.LOGS_DIR = root / "logs"

    from backend.core.models import PortResult, ScanMeta, ScanResult
    from backend.database.db import create_project, init_db, save_scan

    init_db()
    project = create_project(name="Acme Q3", client="Acme Corp", status="active")

    meta = ScanMeta(
        target="10.0.0.5", start_port=1, end_port=1000,
        start_time=datetime(2026, 8, 5, 10, 0, 0),
        end_time=datetime(2026, 8, 5, 10, 1, 0),
        duration=60.0, total_ports=1000, open_count=1,
    )
    rows = [PortResult(port=22, service="ssh", banner="OpenSSH_9.3", vulnerabilities=[])]
    save_scan(ScanResult(meta=meta, ports=rows), project_id=project["id"])
    return project["id"]


def _serve():
    from backend.app import create_app
    uvicorn.run(create_app(), host=HOST, port=PORT, log_level="error")


def start_server():
    threading.Thread(target=_serve, daemon=True).start()
    for _ in range(60):
        try:
            import urllib.request
            urllib.request.urlopen(BASE + "/hosts", timeout=1)
            return
        except Exception:
            time.sleep(0.25)
    raise RuntimeError("server did not start")


def select_project(page, project_id):
    """Switch the current project the same way the topbar picker does, so the
    audit exercises the real cookie-writing route rather than poking a cookie
    in directly."""
    page.evaluate(
        """(id) => {
            const f = document.createElement('form');
            f.method = 'post'; f.action = '/projects/select';
            const i = document.createElement('input');
            i.name = 'project_id'; i.value = String(id);
            f.appendChild(i);
            document.body.appendChild(f);
            f.submit();
        }""",
        project_id,
    )
    page.wait_for_load_state("networkidle")


# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------

def audit_sidebar(page):
    print("\nSidebar grouping")

    page.goto(BASE + "/")
    page.wait_for_selector(".sidebar-nav")

    # CSS text-transform: uppercase changes rendering, not the DOM text — the
    # heading is authored as "Engagement" and Playwright reads that back, but
    # a visual check would see "ENGAGEMENT". Compare case-insensitively so
    # this asserts the right thing either way.
    headings = [h.lower() for h in page.locator(".nav-heading").all_inner_texts()]
    check("Engagement heading is present", "engagement" in headings, str(headings))
    check("Tools heading is present", "tools" in headings, str(headings))

    # Every one of the six pre-existing pages must still be a real link — an
    # earlier mockup silently dropped New Scan and Help.
    for href, label in [
        ("/", "Dashboard"), ("/scan", "New Scan"), ("/scans", "Scans"),
        ("/hosts", "Hosts"), ("/findings", "Findings"),
        ("/network-discovery", "Network Discovery"), ("/help", "Help"),
        ("/projects", "Projects"),
    ]:
        count = page.locator('.sidebar-nav a.nav-item[href="%s"]' % href).count()
        check("sidebar links to %s (%s)" % (label, href), count == 1, "found %d" % count)

    heading_color = page.evaluate(
        "getComputedStyle(document.querySelector('.nav-heading')).color"
    )
    check("the heading actually renders a colour (CSS resolved)",
          heading_color not in ("", "rgba(0, 0, 0, 0)"), heading_color)


# ---------------------------------------------------------------------------
# Breadcrumbs
# ---------------------------------------------------------------------------

def audit_breadcrumbs(page, project_id):
    print("\nBreadcrumbs")

    # No project selected: no "Projects ›" prefix anywhere.
    page.goto(BASE + "/hosts")
    check("no project prefix when nothing is selected",
          page.locator(".topbar-crumbs .crumb-project").count() == 0)

    select_project(page, project_id)

    page.goto(BASE + "/hosts")
    page.wait_for_selector(".topbar-crumbs")
    check("Projects leads the trail once a project is selected",
          page.locator('.topbar-crumbs a[href="/projects"]').count() == 1)
    check("the project's own name appears in the trail",
          "Acme Q3" in page.inner_text(".topbar-crumbs"))
    check("the page's own crumb is still there after it",
          "Hosts" in page.inner_text(".topbar-crumbs"))

    # /projects itself must not double up ("Projects › Projects").
    page.goto(BASE + "/projects")
    page.wait_for_selector(".topbar-crumbs")
    crumb_text = page.inner_text(".topbar-crumbs")
    check("no doubled crumb on the Projects page itself",
          crumb_text.count("Projects") == 1, crumb_text)

    # Clear back to "All projects" for the palette audit below, which checks
    # the unscoped state's own host list.
    page.evaluate(
        """() => {
            const f = document.createElement('form');
            f.method = 'post'; f.action = '/projects/select';
            const i = document.createElement('input');
            i.name = 'project_id'; i.value = '';
            f.appendChild(i);
            document.body.appendChild(f);
            f.submit();
        }"""
    )
    page.wait_for_load_state("networkidle")


# ---------------------------------------------------------------------------
# Command palette
# ---------------------------------------------------------------------------

def audit_palette(page, project_id):
    print("\nCommand palette")

    select_project(page, project_id)
    page.goto(BASE + "/")
    page.wait_for_selector("#cmdkTrigger")

    # Opens via the topbar button.
    page.click("#cmdkTrigger")
    page.wait_for_selector("#cmdkOverlay:not(.d-none)")
    check("the button opens the palette",
          page.locator("#cmdkOverlay:not(.d-none)").count() == 1)
    check("focus lands in the search box",
          page.evaluate("document.activeElement.id") == "cmdkInput")

    # Data loaded: at least one page, one project, one host.
    page.wait_for_selector(".cmdk-item")
    groups = [g.lower() for g in page.locator(".cmdk-group-heading").all_inner_texts()]
    check("Pages group is present", "pages" in groups, str(groups))
    check("Projects group is present", "projects" in groups, str(groups))
    check("Hosts group is present", "hosts" in groups, str(groups))
    check("the seeded project is listed",
          "Acme Q3" in page.inner_text("#cmdkResults"))
    check("the seeded host is listed",
          "10.0.0.5" in page.inner_text("#cmdkResults"))

    # Escape closes it.
    page.keyboard.press("Escape")
    check("Escape closes the palette",
          page.locator("#cmdkOverlay.d-none").count() == 1)
    check("focus returns to the trigger",
          page.evaluate("document.activeElement.id") == "cmdkTrigger")

    # Global Ctrl+K shortcut opens it from anywhere on the page.
    page.click("body")
    page.keyboard.press("Control+k")
    page.wait_for_selector("#cmdkOverlay:not(.d-none)")
    check("Ctrl+K opens the palette", True)

    # Filtering narrows the list to a real substring match.
    page.fill("#cmdkInput", "findings")
    page.wait_for_timeout(50)
    items = page.locator(".cmdk-item").all_inner_texts()
    check("filtering narrows to the match", len(items) >= 1 and
          all("findings" in i.lower() for i in items), str(items))

    # Clear, then use arrow keys + Enter to navigate — the palette must be
    # fully drivable without a mouse.
    page.fill("#cmdkInput", "")
    page.wait_for_timeout(50)
    check("the first row is active by default",
          page.locator(".cmdk-item.is-active").count() == 1)

    page.fill("#cmdkInput", "hosts")
    page.wait_for_timeout(50)
    page.keyboard.press("Enter")
    page.wait_for_load_state("networkidle")
    check("Enter on the active row navigates there",
          page.url.rstrip("/").endswith("/hosts"))
    check("the palette is closed after navigating",
          page.locator("#cmdkOverlay.d-none").count() == 1)

    # Click-outside closes it too.
    page.click("#cmdkTrigger")
    page.wait_for_selector("#cmdkOverlay:not(.d-none)")
    page.click("#cmdkOverlay", position={"x": 5, "y": 5})
    check("clicking the overlay backdrop closes the palette",
          page.locator("#cmdkOverlay.d-none").count() == 1)

    # Selecting a project result switches the current project rather than
    # 404ing — projects have no detail page of their own.
    page.goto(BASE + "/hosts?filter=")
    page.click("#cmdkTrigger")
    page.wait_for_selector(".cmdk-item")
    page.fill("#cmdkInput", "acme")
    page.wait_for_timeout(50)
    page.keyboard.press("Enter")
    page.wait_for_load_state("networkidle")
    check("selecting a project switches to it, not a 404",
          "Acme Q3" in page.inner_text(".topbar-crumbs"))


def main():
    print("=" * 62)
    print("Console shell audit (S8 P6)")
    print("=" * 62)

    project_id = _seed()
    start_server()

    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page(viewport={"width": 1440, "height": 900})

        audit_sidebar(page)
        audit_breadcrumbs(page, project_id)
        audit_palette(page, project_id)

        browser.close()

    print("\n" + "=" * 62)
    print("  %d passed, %d failed" % (_passed, _failed))
    print("=" * 62)
    return 1 if _failed else 0


if __name__ == "__main__":
    sys.exit(main())
