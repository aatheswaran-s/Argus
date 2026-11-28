"""Automated audit for the hosts page (S8 Phase 4).

`test_hosts.py` proves the aggregation is right and the routes answer
correctly. It cannot prove the page is *styled*: markup can be present, correct
and return 200 while resolving to nothing, which is exactly how help.html
shipped ~40 classes with no CSS for its whole life (S7 P6 #18). So this audit
opens a real browser against real stylesheets and asserts the structural
classes compute to something — a bordered table, a coloured risk dot, a
sparkline with real geometry, a timeline with a rule down its side.

Then the behaviour the page promises: the segmented filter and text box hide
rows, the columns sort on their DATA rather than their rendered text, the
detail page renders its ports and timeline, and — the honesty check — a host
scanned once shows no sparkline rather than a flat line implying a trend.

Both themes, because the palette is theme-split and a risk pill that reads in
light mode can vanish in dark.

Requires playwright (`pip install playwright && playwright install chromium`).

Run:  python tests/audit_hosts_page.py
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
PORT = 8903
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

_tmpdir = tempfile.mkdtemp(prefix="argus-audit-hosts-")


def _seed():
    """Four hosts with deliberately different shapes.

    Each one exists to make a specific failure visible:

    * `10.0.0.1` — scanned three times, ports and findings change every time,
      so the timeline has real deltas and the sparkline has a real slope.
    * `10.0.0.2` — clean, so the "Clean" filter has something to select and the
      risk dot has a non-danger colour to render.
    * `10.0.0.3` — scanned ONCE, so the no-sparkline case is on the page.
    * `10.0.0.4` — a flat non-zero trend, the case that used to draw along the
      top and read as "at its worst" when it means "unchanged".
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

    from backend.core.models import PortResult, ScanMeta, ScanResult, Vulnerability
    from backend.database.db import init_db, save_scan

    init_db()

    def scan(target, ports, day):
        meta = ScanMeta(
            target=target, start_port=1, end_port=1000,
            start_time=datetime(2026, 8, day, 10, 0, 0),
            end_time=datetime(2026, 8, day, 10, 1, 0),
            duration=60.0, total_ports=1000, open_count=len(ports),
        )
        rows = [
            PortResult(
                port=p, service=svc, banner="OpenSSH_9.3 Ubuntu",
                vulnerabilities=[
                    Vulnerability(name=n, cve="CVE-2024-0001",
                                  description="Audit fixture finding.",
                                  confirmed=True)
                    for n in names
                ],
            )
            for p, svc, names in ports
        ]
        return save_scan(ScanResult(meta=meta, ports=rows))

    scan("10.0.0.1", [(22, "ssh", []), (23, "telnet", ["Cleartext creds"])], 5)
    scan("10.0.0.1", [(22, "ssh", []), (23, "telnet", ["Cleartext creds"])], 6)
    scan("10.0.0.1", [(22, "ssh", []), (80, "http", ["XSS", "Stale version"])], 8)

    scan("10.0.0.2", [(443, "https", [])], 7)

    scan("10.0.0.3", [(3306, "mysql", ["Weak auth"])], 9)

    scan("10.0.0.4", [(22, "ssh", ["Flat one"])], 4)
    scan("10.0.0.4", [(22, "ssh", ["Flat one"])], 5)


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


# ---------------------------------------------------------------------------
# Structure — does the CSS actually resolve?
# ---------------------------------------------------------------------------

def audit_structure(page):
    print("\nStructure (every class must resolve to real CSS)")

    # The failure this whole audit exists to catch: markup present, styling
    # absent. An unstyled table has no border under its header.
    border = page.evaluate(
        "getComputedStyle(document.querySelector('.hosts-table thead th'))"
        ".borderBottomWidth"
    )
    check("the table header has a real border", border not in ("", "0px"), border)

    # The risk dot is the row's lead indicator. Unstyled, it is a zero-sized
    # inline span — present in the DOM and invisible on screen.
    dot = page.evaluate(
        "(() => { const s = getComputedStyle(document.querySelector('.risk-dot'));"
        " return [s.width, s.height, s.borderRadius, s.backgroundColor].join('|'); })()"
    )
    w = dot.split("|")[0]
    check("the risk dot has real size", w not in ("", "auto", "0px"), dot)
    check("the risk dot is round", dot.split("|")[2] not in ("", "0px"), dot)

    # A sparkline with no CSS box collapses and draws nothing, even though the
    # polyline geometry is correct.
    spark = page.evaluate(
        "(() => { const el = document.querySelector('.spark'); if (!el) return 'none';"
        " const s = getComputedStyle(el); return [s.width, s.height].join('|'); })()"
    )
    check("the sparkline has a real box", spark not in ("none", "0px|0px"), spark)

    # And it must have actual coordinates, not an empty points attribute.
    points = page.evaluate(
        "(document.querySelector('.spark polyline') || {}).getAttribute"
        " ? document.querySelector('.spark polyline').getAttribute('points') : ''"
    )
    check("the sparkline has real geometry", bool(points and "," in points), points)

    pill = page.evaluate(
        "getComputedStyle(document.querySelector('.pill')).backgroundColor"
    )
    check("the status pill has a background",
          pill not in ("", "rgba(0, 0, 0, 0)"), pill)

    seg = page.evaluate(
        "getComputedStyle(document.querySelector('#hostsToolbar .seg')).borderTopWidth"
    )
    check("the filter segment is bordered", seg not in ("", "0px"), seg)


def audit_no_sparkline_for_a_single_scan(page):
    """The honesty check. One point is not a trend, and a flat line through it
    would claim a history that does not exist."""
    print("\nHonesty: a host scanned once draws no trend")

    single = page.locator('tr[data-host="10.0.0.3"]')
    check("the single-scan host is on the page", single.count() == 1)
    check("it has no sparkline",
          single.locator(".spark").count() == 0)
    check("it says so instead of drawing a flat line",
          single.locator(".spark-none").count() == 1)

    # And the host with real history does have one, so the check above is not
    # passing because sparklines are broken everywhere.
    check("a multi-scan host does have one",
          page.locator('tr[data-host="10.0.0.1"] .spark').count() == 1)


def audit_flat_trend_sits_on_the_baseline(page):
    """A flat non-zero series must not draw along the top — that reads as "at
    its worst" when it means "unchanged". Regression pin: it did exactly that
    until its own unit test caught it."""
    print("\nHonesty: a flat trend reads as unchanged, not as worst")

    points = page.locator('tr[data-host="10.0.0.4"] .spark polyline').get_attribute(
        "points"
    )
    ys = [float(p.split(",")[1]) for p in (points or "").split(" ") if "," in p]
    check("the flat trend has points", len(ys) == 2, points)
    check("they are all at the same height", len(set(ys)) == 1, str(ys))
    # SVG y grows downward and the viewBox is 18 tall, so the baseline is the
    # LARGER value. Anything near 2 would be the top.
    check("and that height is the baseline", ys and ys[0] > 9, str(ys))


def audit_filtering(page):
    print("\nFiltering")

    page.goto(BASE + "/hosts")
    page.wait_for_selector(".hosts-table")
    total = page.locator("tbody tr").count()

    def visible():
        return page.locator("tbody tr:not(.d-none)").count()

    page.locator('#hostsToolbar .seg button[data-bucket="clean"]').click()
    clean = visible()
    check("the Clean filter hides rows", clean < total, "%d of %d" % (clean, total))
    check("and 10.0.0.2 survives it",
          page.locator('tr[data-host="10.0.0.2"]:not(.d-none)').count() == 1)

    page.locator('#hostsToolbar .seg button[data-bucket="findings"]').click()
    check("the Has findings filter selects the others",
          page.locator('tr[data-host="10.0.0.2"]:not(.d-none)').count() == 0)

    page.locator('#hostsToolbar .seg button[data-bucket="all"]').click()
    check("All restores every row", visible() == total)

    page.fill("#hostFilter", "10.0.0.3")
    check("the text box filters", visible() == 1)

    page.fill("#hostFilter", "nothing-matches-this")
    check("an empty result explains itself rather than looking empty",
          page.locator("#hostsFilterEmpty:not(.d-none)").count() == 1)

    page.fill("#hostFilter", "")
    check("clearing it restores every row", visible() == total)


def audit_sorting(page):
    """Sorting must read data-* attributes, never rendered text. A formatted
    date sorts alphabetically into nonsense — the bug S7 P2 #5 fixed."""
    print("\nSorting")

    page.goto(BASE + "/hosts")
    page.wait_for_selector(".hosts-table")

    page.locator('.hosts-table th .th-sort[data-sort="findings"]').click()
    first = page.locator("tbody tr").first.get_attribute("data-findings")
    page.locator('.hosts-table th .th-sort[data-sort="findings"]').click()
    flipped = page.locator("tbody tr").first.get_attribute("data-findings")
    check("findings sorts and reverses", first != flipped,
          "%s then %s" % (first, flipped))

    page.locator('.hosts-table th .th-sort[data-sort="seen"]').click()
    order = page.locator("tbody tr").evaluate_all(
        "rows => rows.map(r => r.dataset.seen)"
    )
    check("last seen sorts on the ISO timestamp, not the rendered date",
          order == sorted(order, reverse=True), str(order))


def audit_detail(page):
    print("\nDetail page")

    page.goto(BASE + "/hosts/10.0.0.1")
    page.wait_for_selector(".host-grid")

    check("open ports are listed", page.locator(".port-row").count() == 2)
    check("the port list is service-risk coloured",
          page.evaluate(
              "getComputedStyle(document.querySelector('.port-row'))"
              ".borderLeftWidth"
          ) not in ("", "0px"))

    check("findings are listed", page.locator(".finding-row").count() == 2)
    check("the banner-inference caveat is present",
          page.locator(".panel-caveat").count() == 1)

    # The timeline is the reason this page exists rather than being a filtered
    # /scans. Three scans in, one of them the first.
    check("the timeline lists every scan",
          page.locator(".timeline-entry").count() == 3)
    check("it reports what changed",
          page.locator(".timeline-changes .change").count() >= 1)
    check("the first scan reports no change instead of 'everything new'",
          "First scan" in page.locator(".timeline").inner_text())

    rule = page.evaluate(
        "getComputedStyle(document.querySelector('.timeline-entry')).borderLeftWidth"
    )
    check("the timeline has its rule", rule not in ("", "0px"), rule)

    check("the breadcrumb leads back to Hosts",
          page.locator('.topbar-crumbs a[href="/hosts"]').count() == 1)


def audit_theme(page, theme):
    print("\nTheme: %s" % theme)

    page.context.add_cookies([
        {"name": "argus_theme", "value": theme, "url": BASE}
    ])
    page.goto(BASE + "/hosts")
    page.wait_for_selector(".hosts-table")

    # A pill whose text matches its background is invisible — the specific way
    # a theme-split palette fails when only one half was checked.
    colours = page.evaluate(
        "(() => { const s = getComputedStyle(document.querySelector('.pill'));"
        " return [s.color, s.backgroundColor].join('|'); })()"
    )
    fg, bg = colours.split("|")
    check("the risk pill is readable", fg != bg, colours)

    dot = page.evaluate(
        "getComputedStyle(document.querySelector('.risk-dot')).backgroundColor"
    )
    check("the risk dot has a colour", dot not in ("", "rgba(0, 0, 0, 0)"), dot)

    spark = page.evaluate(
        "getComputedStyle(document.querySelector('.spark')).color"
    )
    check("the sparkline has a stroke colour",
          spark not in ("", "rgba(0, 0, 0, 0)"), spark)

    page.goto(BASE + "/hosts/10.0.0.1")
    page.wait_for_selector(".host-grid")
    body = page.evaluate(
        "getComputedStyle(document.querySelector('.host-panel')).backgroundColor"
    )
    check("the detail panels have a surface", body not in ("", "rgba(0, 0, 0, 0)"),
          body)


def audit_no_js(browser):
    """The page is server-rendered and complete, so it must list every host
    with JS off — it only stops re-ordering them."""
    print("\nWith JavaScript disabled")

    ctx = browser.new_context(java_script_enabled=False)
    page = ctx.new_page()
    page.goto(BASE + "/hosts")

    check("every host still renders", page.locator("tbody tr").count() == 4)
    check("the sparklines still draw (inline SVG, no library)",
          page.locator(".spark polyline").count() >= 1)

    # The server-side filter is a real query parameter, so it works with no JS
    # at all — the segmented control is an enhancement over it, not the only
    # way to reach a filtered view.
    page.goto(BASE + "/hosts?filter=clean")
    check("the server-side filter works without JS",
          page.locator("tbody tr:not(.d-none)").count() == 1)

    page.goto(BASE + "/hosts/10.0.0.1")
    check("the detail page renders", page.locator(".port-row").count() == 2)
    check("and so does its timeline", page.locator(".timeline-entry").count() == 3)

    ctx.close()


def main():
    print("=" * 62)
    print("Hosts page audit (S8 P4)")
    print("=" * 62)

    _seed()
    start_server()

    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.goto(BASE + "/hosts")
        page.wait_for_selector(".hosts-table")

        audit_structure(page)
        audit_no_sparkline_for_a_single_scan(page)
        audit_flat_trend_sits_on_the_baseline(page)
        audit_filtering(page)
        audit_sorting(page)
        audit_detail(page)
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
