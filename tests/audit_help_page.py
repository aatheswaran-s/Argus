"""Automated audit for the redesigned help page (S7 Phase 6 #18).

The old page shipped ~40 custom classes (`.help-nav`, `.help-panel`,
`.help-tip-box`, `.help-table`, `.help-grid` …) that had **no CSS anywhere in
`frontend/`**, so it rendered as unstyled HTML for its whole life. A
server-render test cannot catch that: the markup was present and correct, and
the page returned 200. Only a real browser resolving real stylesheets can tell
"styled" from "the browser's default stylesheet".

So the first thing this audit asserts is that every structural class actually
resolves to something — a card with a border, a sticky search box, a grid with
two columns. Then the behaviour the redesign promises: search filters and opens
topics, the chips filter by area, the keyboard bindings work, and the empty
state appears instead of a blank page.

Both themes, because the palette is theme-split and a callout that reads in
light mode can vanish in dark.

Requires playwright (`pip install playwright && playwright install chromium`).

Run:  python tests/audit_help_page.py
"""
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from playwright.sync_api import sync_playwright
except ImportError:  # pragma: no cover - audit is opt-in tooling
    print("SKIP: playwright not installed (pip install playwright)")
    sys.exit(0)

import uvicorn

from backend.app import create_app

HOST = "127.0.0.1"
PORT = 8899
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


def _serve():
    uvicorn.run(create_app(), host=HOST, port=PORT, log_level="error")


def start_server():
    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    import urllib.request
    for _ in range(80):
        try:
            urllib.request.urlopen(BASE + "/help", timeout=1)
            return
        except Exception:
            time.sleep(0.25)
    raise RuntimeError("server did not start")


def audit_structure(page):
    """The failure that shipped: classes with no CSS behind them."""
    print("\n1. Structural CSS actually resolves")

    card = page.locator(".help-topic").first
    border = card.evaluate("el => getComputedStyle(el).borderBottomWidth")
    radius = card.evaluate("el => getComputedStyle(el).borderTopLeftRadius")
    check("topic card has a border", border not in ("", "0px"), "got %r" % border)
    check("topic card has a radius", radius not in ("", "0px"), "got %r" % radius)

    shell = page.locator(".help-search-shell")
    pos = shell.evaluate("el => getComputedStyle(el).position")
    check("search shell is sticky", pos == "sticky", "got %r" % pos)

    rows = page.locator(".help-rows").first
    display = rows.evaluate("el => getComputedStyle(el).display")
    check("reference rows use grid", display == "grid", "got %r" % display)

    # A collapsed <details> has no layout, so grid-template-columns resolves to
    # "" until the topic is open. Open one first or this measures nothing.
    page.locator(".help-topic").nth(1).evaluate("el => el.open = true")
    page.wait_for_timeout(80)
    row = page.locator(".help-topic").nth(1).locator(".help-row").first
    cols = row.evaluate("el => getComputedStyle(el).gridTemplateColumns")
    check("a reference row has two columns", len(cols.split()) == 2, "got %r" % cols)
    page.locator(".help-topic").nth(1).evaluate("el => el.open = false")

    # The marker must be suppressed or the native triangle doubles the caret.
    marker = page.locator(".help-topic-head").first.evaluate(
        "el => getComputedStyle(el).listStyleType"
    )
    check("summary marker suppressed", marker == "none", "got %r" % marker)

    # Every icon resolves. An unmapped bi-* name renders as an empty gap —
    # exactly the Retry-button bug Phase 8 caught.
    unmapped = page.evaluate(
        """() => Array.from(document.querySelectorAll('.help-topic i.bi'))
              .filter(i => {
                const s = getComputedStyle(i);
                const m = s.maskImage || s.webkitMaskImage;
                return !m || m === 'none';
              })
              .map(i => i.className)"""
    )
    check("every bi-* icon is mapped", not unmapped, "unmapped: %s" % unmapped)


def audit_search(page):
    print("\n2. Search filters and opens")

    total = page.locator(".help-topic").count()
    check("seven topics present", total == 7, "got %d" % total)

    box = page.locator("#helpSearch")

    box.fill("syn")
    page.wait_for_timeout(120)
    shown = page.locator(".help-topic:not(.help-hidden)").count()
    check("'syn' narrows the list", 0 < shown < total, "shown %d of %d" % (shown, total))

    opened = page.locator(".help-topic:not(.help-hidden)[open]").count()
    check("matching topics open themselves", opened == shown,
          "%d open of %d shown" % (opened, shown))

    status = page.locator("#helpStatus").inner_text()
    check("status reports the match count", "matching" in status, "got %r" % status)

    # A word only in the body copy, not in data-keywords.
    box.fill("firewall")
    page.wait_for_timeout(120)
    check("body copy is searchable",
          page.locator(".help-topic:not(.help-hidden)").count() > 0)

    box.fill("zzzznotathing")
    page.wait_for_timeout(120)
    check("no matches shows the empty state",
          page.locator("#helpEmpty").is_visible())
    check("empty state quotes the query",
          "zzzznotathing" in page.locator("#helpEmptyQ").inner_text())

    box.fill("")
    page.wait_for_timeout(120)
    check("clearing restores every topic",
          page.locator(".help-topic:not(.help-hidden)").count() == total)
    check("clearing collapses topics again",
          page.locator(".help-topic[open]").count() == 0)


def audit_chips(page):
    print("\n3. Area filters")

    page.locator("#helpSearch").fill("")
    page.locator('.help-chip[data-filter="reference"]').click()
    page.wait_for_timeout(120)

    shown = page.locator(".help-topic:not(.help-hidden)").count()
    check("reference filter narrows", 0 < shown < 7, "shown %d" % shown)
    check("pressed chip is marked",
          page.locator('.help-chip[data-filter="reference"]')
              .get_attribute("aria-pressed") == "true")
    check("previous chip is unmarked",
          page.locator('.help-chip[data-filter="all"]')
              .get_attribute("aria-pressed") == "false")

    bg = page.locator('.help-chip[data-filter="reference"]').evaluate(
        "el => getComputedStyle(el).backgroundColor"
    )
    check("pressed chip is visually distinct", bg not in ("rgba(0, 0, 0, 0)", ""),
          "got %r" % bg)

    page.locator('.help-chip[data-filter="all"]').click()
    page.wait_for_timeout(120)
    check("All restores every topic",
          page.locator(".help-topic:not(.help-hidden)").count() == 7)


def audit_keyboard(page):
    print("\n4. Keyboard")

    page.locator("#helpSearch").fill("")
    page.locator("body").click()
    page.keyboard.press("/")
    page.wait_for_timeout(80)
    focused = page.evaluate("() => document.activeElement.id")
    check("'/' focuses search", focused == "helpSearch", "focus on %r" % focused)

    page.keyboard.press("ArrowDown")
    page.wait_for_timeout(80)
    check("ArrowDown targets a topic",
          page.locator(".help-topic.is-target").count() == 1)

    page.keyboard.press("Enter")
    page.wait_for_timeout(80)
    check("Enter opens the targeted topic",
          page.locator(".help-topic.is-target[open]").count() == 1)

    # Escape must reach the page handler, not only app.js's topbar blur.
    page.locator("#helpSearch").click()
    page.locator("#helpSearch").fill("syn")
    page.wait_for_timeout(80)
    page.keyboard.press("Escape")
    page.wait_for_timeout(120)
    check("Escape clears the query",
          page.locator("#helpSearch").input_value() == "")

    # "/" inside a text field must type a slash, not steal focus.
    page.locator("#helpSearch").fill("a/b")
    check("'/' types normally inside the field",
          page.locator("#helpSearch").input_value() == "a/b")
    page.locator("#helpSearch").fill("")


def _contrast(page, selector):
    """Contrast ratio of an element's text against its own background."""
    return page.evaluate(
        """(sel) => {
            const el = document.querySelector(sel);
            if (!el) { return null; }
            const lum = (c) => {
              const [r, g, b] = c.match(/\\d+(\\.\\d+)?/g).slice(0, 3).map(Number);
              const f = (v) => { v /= 255;
                return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
              return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
            };
            let bgEl = el, bg = getComputedStyle(el).backgroundColor;
            while (bg === 'rgba(0, 0, 0, 0)' && bgEl.parentElement) {
              bgEl = bgEl.parentElement;
              bg = getComputedStyle(bgEl).backgroundColor;
            }
            const a = lum(getComputedStyle(el).color), b = lum(bg);
            const hi = Math.max(a, b), lo = Math.min(a, b);
            return (hi + 0.05) / (lo + 0.05);
        }""",
        selector,
    )


def audit_theme(page, theme):
    print("\n5. Palette resolves in %s mode" % theme)

    page.evaluate("(t) => document.documentElement.setAttribute('data-theme', t)", theme)
    page.wait_for_timeout(150)

    body_bg = page.evaluate("() => getComputedStyle(document.body).backgroundColor")
    check("body has an explicit background", body_bg != "rgba(0, 0, 0, 0)",
          "got %r" % body_bg)

    for sel, label in (
        (".help-topic-name", "topic title"),
        (".help-topic-sub", "topic subtitle"),
        (".help-row dd", "row description"),
    ):
        ratio = _contrast(page, sel)
        check("%s clears 4.5:1 (%s)" % (label, theme),
              ratio is not None and ratio >= 4.5,
              "ratio %.2f" % ratio if ratio else "not found")

    # Callouts are the risk: soft/text token pairs that only work on one ground.
    page.locator("#helpSearch").fill("")
    page.locator(".help-topic").nth(1).evaluate("el => el.open = true")
    page.wait_for_timeout(120)
    for cls, label in (("is-warn", "warning"), ("is-stop", "danger")):
        ratio = _contrast(page, ".help-note.%s" % cls)
        check("%s callout clears 4.5:1 (%s)" % (label, theme),
              ratio is not None and ratio >= 4.5,
              "ratio %.2f" % ratio if ratio else "not found")


def audit_no_js(browser):
    """Search is progressive enhancement, not a dependency."""
    print("\n6. Works without JavaScript")

    ctx = browser.new_context(java_script_enabled=False)
    page = ctx.new_page()
    page.goto(BASE + "/help")

    check("topics still render", page.locator(".help-topic").count() == 7)
    check("no topic is hidden", page.locator(".help-topic.help-hidden").count() == 0)
    check("empty state stays hidden",
          not page.locator("#helpEmpty").is_visible())

    # <details> is native: a click still opens it with no JS at all.
    page.locator(".help-topic-head").first.click()
    page.wait_for_timeout(80)
    check("a topic still opens on click",
          page.locator(".help-topic[open]").count() == 1)

    ctx.close()


def main():
    print("=" * 62)
    print("Help page audit (S7 P6 #18)")
    print("=" * 62)

    start_server()

    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page(viewport={"width": 1280, "height": 900})
        page.goto(BASE + "/help")
        page.wait_for_selector(".help-topic")

        audit_structure(page)
        audit_search(page)
        audit_chips(page)
        audit_keyboard(page)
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
