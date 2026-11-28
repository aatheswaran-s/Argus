"""S7 Phase 2 #11 — the scan-mode cards, driven in a real browser.

`tests/test_scan_mode_gate.py` pins the server side: what `POST /api/scan`
accepts, refuses, and clamps. None of that says whether the *page* is usable, and
the page is where this item's bug actually lived — three cards greyed out with
one vague badge, on a host that may well have been able to run all three.

What only a browser can answer, and is therefore checked here:

* **Both privilege states render, in the same build.** The server is started
  twice — once forced unprivileged, once forced privileged — because the state
  is server-rendered (the user's decision: no endpoint, no flash of wrong state
  on load). A test that only ever sees one of them would have passed against the
  hardcoded `adv-mode-disabled` this item removed.
* **The disabled card says which half is missing.** Asserted as two *different*
  sentences for no-admin vs no-Npcap, since one message for two unrelated causes
  is the precise defect being fixed.
* **Disabled means disabled.** Playwright clicks the card the way a user would —
  on the card, not the 13px switch — and the checkbox must not flip.
* **SYN and decoy are mutually exclusive in the UI**, matching the server's 422,
  so the form cannot compose a request the API will reject.
* **A refusal lands on the form, not the progress screen.** The submit now
  awaits the POST before switching views; the old order showed a refusal on a
  progress bar for a scan that was never started, with the form the user has to
  correct hidden behind it.
* **The CLI preview stays honest** — it is the page's claim about what it is
  about to do, and it gained `-S`, `-D N` and `-m VENDOR -r`.

Forcing the privilege state
---------------------------
The server runs as a subprocess, so `monkeypatch` cannot reach it, and there is
deliberately no `ARGUS_FAKE_ADMIN` env var — a production switch that makes the
app believe it is elevated is a footgun that would outlive this test. Instead a
`sitecustomize.py` is written into a scratch directory placed on that
subprocess's `PYTHONPATH`. Python imports it automatically at interpreter start,
it patches `backend.core.privileges`, and it exists only inside that one process.

Run:  python tests/audit_scan_mode_ui.py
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

PORT = 8841
BASE = f"http://127.0.0.1:{PORT}"
ROOT = Path(__file__).parent.parent

fails = []
checks = 0


def click(pg, selector, name):
    """Click, but turn an un-clickable element into a *named failure*.

    Playwright's default is to retry for 30s and then raise, which aborts the
    run. That matters here because the state this audit exists to catch —
    permanently-disabled cards — makes these very clicks impossible, so an
    uncaught raise would report one 30s stall instead of the checks that follow
    it. Mutation-tested: reverting to the hardcoded `adv-mode-disabled` now
    fails loudly on every dependent check rather than timing out on the first.
    """
    global checks
    try:
        pg.click(selector, timeout=4000)
        return True
    except Exception as exc:
        checks += 1
        head = str(exc).split("\n")[0]
        print(f"  FAIL  {name} (could not click {selector}: {head})")
        fails.append(name)
        return False


def check(name, ok, detail=""):
    global checks
    checks += 1
    if ok:
        print(f"  PASS  {name}")
    else:
        print(f"  FAIL  {name} {detail}")
        fails.append(name)


_SITECUSTOMIZE = '''\
"""Written by tests/audit_scan_mode_ui.py. Patches the privilege gate inside the
audit's server subprocess only — never installed into the project."""
import backend.core.privileges as p
p.is_admin = lambda: {admin}
p.has_raw_socket_layer = lambda: {raw}
'''


class Server:
    """A uvicorn subprocess with `privileges` forced to a chosen answer."""

    def __init__(self, admin: bool, raw: bool):
        self.dir = tempfile.mkdtemp(prefix="argus-modeaudit-")
        (Path(self.dir) / "sitecustomize.py").write_text(
            _SITECUSTOMIZE.format(admin=admin, raw=raw), encoding="utf-8")
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "backend.app:app", "--port", str(PORT),
             "--log-level", "error"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            cwd=str(ROOT),
            env={**os.environ,
                 "ARGUS_DATA_DIR": self.dir,
                 # The scratch dir first so its sitecustomize wins; the project
                 # root so `backend` still imports.
                 "PYTHONPATH": self.dir + os.pathsep + str(ROOT)},
        )
        for _ in range(60):
            try:
                urllib.request.urlopen(BASE, timeout=1)
                return
            except Exception:
                time.sleep(0.5)
        self.stop()
        raise SystemExit(f"server did not start (admin={admin}, raw={raw})")

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except Exception:
            self.proc.kill()
        shutil.rmtree(self.dir, ignore_errors=True)
        # The port must be free before the next Server binds it.
        time.sleep(1.0)


def mode_state(pg):
    """Card + input state for all three modes, as the user sees it."""
    return pg.evaluate("""() => {
      const one = (card, input) => {
        const c = document.getElementById(card), i = document.getElementById(input);
        return {
          exists: !!c && !!i,
          dimmed: !!c && c.classList.contains('adv-mode-disabled'),
          disabled: !!i && i.disabled,
          checked: !!i && i.checked,
          badge: c ? (c.querySelector('.adv-mode-badge') || {}).textContent || '' : '',
          title: c ? c.title : '',
        };
      };
      return {
        syn: one('mode-card-syn', 'syn'),
        decoy: one('mode-card-decoy', 'decoy'),
        mac: one('mode-card-mac', 'mac_spoof'),
        hint: (document.getElementById('modeHint') || {}).innerText || '',
      };
    }""")


with sync_playwright() as p:
    browser = p.chromium.launch()

    # ══ A. Unprivileged: not admin ════════════════════════════════════════
    print("\n[A] No admin — cards disabled, and they say so")
    srv = Server(admin=False, raw=True)
    no_admin_badge = ""
    try:
        ctx = browser.new_context(viewport={"width": 1400, "height": 950})
        pg = ctx.new_page()
        errs = []
        pg.on("pageerror", lambda e: errs.append(str(e)))
        pg.goto(f"{BASE}/scan", wait_until="load")
        pg.click(".advanced-toggle")
        pg.wait_for_timeout(600)

        st = mode_state(pg)
        check("all three mode cards render", all(m["exists"] for m in
              (st["syn"], st["decoy"], st["mac"])), str(st))
        check("all three are dimmed", all(m["dimmed"] for m in
              (st["syn"], st["decoy"], st["mac"])), str(st))
        check("all three inputs are actually disabled", all(m["disabled"] for m in
              (st["syn"], st["decoy"], st["mac"])), str(st))

        no_admin_badge = st["syn"]["badge"].strip()
        # The whole point of raw_socket_refusal(): name the missing half.
        check("the badge names administrator, not a vague 'unavailable'",
              "administrator" in no_admin_badge.lower() or "root" in no_admin_badge.lower(),
              no_admin_badge)
        check("the badge does not blame Npcap when admin is what is missing",
              "npcap" not in no_admin_badge.lower(), no_admin_badge)
        check("the hint under the grid explains it too",
              "administrator" in st["hint"].lower() or "root" in st["hint"].lower(),
              st["hint"])
        check("the card's tooltip carries the reason too",
              no_admin_badge[:20] in st["syn"]["title"], st["syn"]["title"])

        # Clicking the CARD is how a user toggles this (the switch is 13px).
        # A disabled input must not flip from it.
        pg.click("#mode-card-syn", force=True)
        pg.wait_for_timeout(300)
        check("clicking a disabled card does not turn the mode on",
              not mode_state(pg)["syn"]["checked"])

        # The mode must not reach the wire either — the form cannot send what is
        # disabled, which is the browser half of the two-layer guarantee.
        submitted = pg.evaluate(
            "() => [...new FormData(document.getElementById('scanForm')).keys()]")
        check("a disabled mode is not submitted with the form",
              "syn" not in submitted and "decoy" not in submitted
              and "mac_spoof" not in submitted, str(submitted))

        # Per-mode settings belong to modes that cannot run.
        check("decoy options stay hidden",
              pg.evaluate("() => document.getElementById('decoyOptions').hidden"))
        check("mac options stay hidden",
              pg.evaluate("() => document.getElementById('macOptions').hidden"))

        # The plain scan is untouched by any of this — the regression that would
        # matter most, since it is what almost every scan actually is.
        pg.fill("#target", "127.0.0.1")
        pg.fill("#port_range", "1-2")
        pg.click("#scanBtn")
        pg.wait_for_selector("#scanView:not([hidden])", timeout=15000)
        check("a normal connect scan still starts on an unprivileged host", True)
        pg.wait_for_timeout(2500)
        check("no page errors (A)", not errs, str(errs))
        ctx.close()
    finally:
        srv.stop()

    # ══ B. Unprivileged: admin but no raw layer ═══════════════════════════
    print("\n[B] Admin but no Npcap — a different message, not the same one")
    srv = Server(admin=True, raw=False)
    try:
        ctx = browser.new_context(viewport={"width": 1400, "height": 950})
        pg = ctx.new_page()
        errs = []
        pg.on("pageerror", lambda e: errs.append(str(e)))
        pg.goto(f"{BASE}/scan", wait_until="load")
        pg.click(".advanced-toggle")
        pg.wait_for_timeout(600)

        st = mode_state(pg)
        badge = st["syn"]["badge"].strip()
        check("still disabled when the raw layer is missing", st["syn"]["disabled"])
        check("the badge names the packet layer, not privileges",
              "npcap" in badge.lower() or "scapy" in badge.lower(), badge)
        # THE point of the item: two causes, two messages. One greyed card for
        # both is what was there before.
        check("no-admin and no-Npcap produce different messages",
              badge and no_admin_badge and badge != no_admin_badge,
              f"{no_admin_badge!r} vs {badge!r}")
        check("no page errors (B)", not errs, str(errs))
        ctx.close()
    finally:
        srv.stop()

    # ══ C. Privileged: the modes are real controls ════════════════════════
    print("\n[C] Admin + raw layer — the cards work")
    srv = Server(admin=True, raw=True)
    try:
        ctx = browser.new_context(viewport={"width": 1400, "height": 950})
        pg = ctx.new_page()
        errs = []
        pg.on("pageerror", lambda e: errs.append(str(e)))
        pg.goto(f"{BASE}/scan", wait_until="load")
        pg.click(".advanced-toggle")
        pg.wait_for_timeout(600)

        st = mode_state(pg)
        check("no card is dimmed on a capable host", not any(
            m["dimmed"] for m in (st["syn"], st["decoy"], st["mac"])), str(st))
        check("no input is disabled on a capable host", not any(
            m["disabled"] for m in (st["syn"], st["decoy"], st["mac"])), str(st))
        check("no 'requires' badge is shown when nothing is required",
              not any(m["badge"].strip() for m in
                      (st["syn"], st["decoy"], st["mac"])), str(st))
        check("the hint says the modes are available",
              "available" in st["hint"].lower(), st["hint"])

        # Clicking the card body toggles the switch — the reason the card is a
        # <label>. Before this item it was a <div> with nothing to click.
        if click(pg, "#mode-card-syn", "clicking the card turns the mode on"):
            pg.wait_for_timeout(250)
            check("clicking the card turns the mode on", mode_state(pg)["syn"]["checked"])
            check("the CLI preview gains -S", " -S" in pg.inner_text("#cliPreview"),
                  pg.inner_text("#cliPreview"))

        # Mutually exclusive: they are alternative engines, and the server
        # returns 422 for the pair, so the form must not be able to compose it.
        if click(pg, "#mode-card-decoy", "turning on decoy turns off SYN"):
            pg.wait_for_timeout(250)
            st = mode_state(pg)
            check("turning on decoy turns off SYN",
                  st["decoy"]["checked"] and not st["syn"]["checked"], str(st))
            check("decoy's own settings appear with it",
                  not pg.evaluate("() => document.getElementById('decoyOptions').hidden"))
            check("the preview switches to -D", " -D " in pg.inner_text("#cliPreview")
                  and " -S" not in pg.inner_text("#cliPreview"),
                  pg.inner_text("#cliPreview"))

        if click(pg, "#mode-card-syn", "and back the other way"):
            pg.wait_for_timeout(250)
            st = mode_state(pg)
            check("and back the other way",
                  st["syn"]["checked"] and not st["decoy"]["checked"], str(st))
            check("decoy's settings hide again with it",
                  pg.evaluate("() => document.getElementById('decoyOptions').hidden"))

        # MAC spoof is orthogonal — it rides along with an engine rather than
        # replacing it, exactly as the CLI does.
        if click(pg, "#mode-card-mac", "MAC spoof coexists with an engine"):
            pg.wait_for_timeout(250)
            st = mode_state(pg)
            check("MAC spoof coexists with an engine, it does not replace it",
                  st["mac"]["checked"] and st["syn"]["checked"], str(st))
            check("mac options appear",
                  not pg.evaluate("() => document.getElementById('macOptions').hidden"))

            # The vendor select only exists on screen once MAC spoof is on, so
            # it stays inside this guard — reaching it with the mode off would
            # raise rather than report.
            pg.select_option("#mac_vendor", "Apple")
            pg.wait_for_timeout(250)
            preview = pg.inner_text("#cliPreview")
            check("the preview shows the vendor", "-m Apple" in preview, preview)
            # -r rides with -m because this form always restores; printing -m
            # alone would describe a command that leaves the adapter spoofed.
            check("the preview promises the restore (-r)", " -r" in preview, preview)

            # The explain box has to name the cost, not just the capability.
            explain = pg.inner_text("#cmdExplainList")
            check("the explain box warns that SYN skips banners/CVEs",
                  "vulnerability matching is skipped" in explain.lower(), explain[:200])
            check("the explain box warns MAC spoofing hits the whole machine",
                  "whole machine" in explain.lower(), explain[:400])

        check("no page errors (C)", not errs, str(errs))

        # ── The refusal lands on the FORM, not the progress screen ────────
        # Driven by asking for both engines, which the server rejects with 422
        # — the cheap way to exercise the rejection path without a real
        # privileged scan going out on the network.
        print("\n[C2] A refused scan keeps the user on the form")
        pg.evaluate("() => { document.getElementById('syn').checked = true;"
                    " document.getElementById('decoy').checked = true; }")
        pg.fill("#target", "127.0.0.1")
        pg.fill("#port_range", "1-2")
        pg.click("#scanBtn")
        pg.wait_for_timeout(2500)

        check("the live view was never entered for a scan that never started",
              pg.evaluate("() => document.getElementById('scanView').hidden"))
        check("the form is still on screen",
              not pg.evaluate("() => document.getElementById('configView').hidden"))
        err_text = pg.inner_text("#formError")
        check("the error appears on the form, where the mode can be switched off",
              "pick one" in err_text.lower(), err_text)
        check("the launch button is usable again",
              not pg.evaluate("() => document.getElementById('scanBtn').disabled"))
        check("no page errors (C2)", not errs, str(errs))
        ctx.close()
    finally:
        srv.stop()

    browser.close()

print(f"\n{checks - len(fails)}/{checks} checks passed")
if fails:
    print("FAILED: " + ", ".join(fails))
    sys.exit(1)
