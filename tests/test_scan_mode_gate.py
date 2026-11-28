"""S7 Phase 2 #11 — the scan-mode gate, on the server side.

The three raw-socket modes (SYN, decoy, MAC spoof) reached the web form in this
item. The form disables the cards it cannot offer, but *that is UI*: the page is
rendered once and can be stale by the time it is submitted, and a POST does not
have to come from the page at all. So the gate that matters is the one in
`POST /api/scan`, and this file is what pins it.

What is actually being protected here:

* **A disabled button is not a control.** Every test that posts `syn=on` to an
  unprivileged host is asserting that the *server* said no, with no help from
  the browser.
* **The refusal has to name which half is missing.** "Unavailable" sends the
  operator hunting; "run as administrator" and "install Npcap" are two different
  fixes, and `privileges.raw_socket_refusal()` is the one place either is
  decided — so the API's message is asserted to be that string, not a copy of it
  that can drift.
* **SYN and decoy are alternatives, not layers.** Accepting both and silently
  picking one would run a scan the operator did not ask for.
* **The page tells the truth about the host it is on.** The privilege state is
  server-rendered (no endpoint, no flash of wrong state), so the template is
  driven from `privileges` and asserted in both directions.
* **No mode means nothing changed.** The overwhelmingly common request is a
  plain connect scan, and it must not have acquired a privilege check.

Nothing here sends a packet: `privileges` is patched at the module the code
under test reads, and the scan thread is never allowed to run a real engine.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from backend.app import create_app
from backend.api import scan_api, scans as scans_routes


@pytest.fixture
def client():
    return TestClient(create_app())


@pytest.fixture
def no_scan(monkeypatch):
    """Accept a scan but never run one.

    Every test here is about the decision made *before* the thread starts.
    Letting the real `_run_scan` through would put a live connect/SYN/decoy scan
    on the network from a unit test, which is exactly what these modes do.
    """
    started = []
    monkeypatch.setattr(scan_api.threading, "Thread",
                        lambda **kw: _FakeThread(started, **kw))
    return started


class _FakeThread:
    def __init__(self, started, target=None, args=(), daemon=False):
        self._started, self._args = started, args

    def start(self):
        self._started.append(self._args)


def _privileged(monkeypatch, *, admin=True, raw=True):
    """Patch the shared gate as the modules under test read it.

    `scan_api` and `scans` both `from backend.core import privileges`, so they
    hold a reference to the module object and read attributes off it at call
    time — patching the module's own attributes reaches both. `raw_socket_refusal`
    is patched through to the real implementation deliberately, so the message
    the API returns is the real one and cannot drift from the card's.
    """
    from backend.core import privileges
    monkeypatch.setattr(privileges, "is_admin", lambda: admin)
    monkeypatch.setattr(privileges, "has_raw_socket_layer", lambda: raw)


def _post(client, **extra):
    body = {"target": "127.0.0.1", "port_range": "1-10"}
    body.update(extra)
    return client.post("/api/scan", data=body)


# ── The gate refuses ─────────────────────────────────────────────────────

@pytest.mark.parametrize("mode", ["syn", "decoy", "mac_spoof"])
def test_every_raw_mode_is_refused_without_privileges(client, no_scan, monkeypatch, mode):
    """The core promise. A disabled card is a courtesy; this is the control."""
    _privileged(monkeypatch, admin=False, raw=True)
    res = _post(client, **{mode: "on"})
    assert res.status_code == 403
    assert no_scan == []          # nothing was started, not merely downgraded


@pytest.mark.parametrize("mode", ["syn", "decoy", "mac_spoof"])
def test_refusal_names_the_missing_half_admin(client, no_scan, monkeypatch, mode):
    """Not "unavailable" — *which* half. Asserted against the shared function's
    own output so the API cannot drift from what the card shows."""
    from backend.core import privileges
    _privileged(monkeypatch, admin=False, raw=True)
    res = _post(client, **{mode: "on"})
    assert privileges.raw_socket_refusal() in res.json()["error"]


@pytest.mark.parametrize("mode", ["syn", "decoy", "mac_spoof"])
def test_refusal_names_the_missing_half_npcap(client, no_scan, monkeypatch, mode):
    """Admin but no raw layer is a *different* fix from no admin, and the whole
    reason `raw_socket_refusal` exists rather than a bare boolean."""
    from backend.core import privileges
    _privileged(monkeypatch, admin=True, raw=False)
    res = _post(client, **{mode: "on"})
    assert res.status_code == 403
    reason = privileges.raw_socket_refusal()
    assert reason in res.json()["error"]
    # The two causes must not produce the same sentence.
    monkeypatch.setattr(privileges, "is_admin", lambda: False)
    assert privileges.raw_socket_refusal() != reason


def test_the_refusal_says_which_mode_was_refused(client, no_scan, monkeypatch):
    """A user who ticked two boxes needs to know both were rejected, not that
    "a scan mode" was."""
    _privileged(monkeypatch, admin=False, raw=False)
    body = _post(client, syn="on", mac_spoof="on").json()
    assert "Stealth SYN scan" in body["error"]
    assert "MAC spoofing" in body["error"]


# ── The gate allows ──────────────────────────────────────────────────────

@pytest.mark.parametrize("mode,expected", [("syn", "syn"), ("decoy", "decoy")])
def test_a_privileged_host_starts_the_mode_it_asked_for(
        client, no_scan, monkeypatch, mode, expected):
    _privileged(monkeypatch, admin=True, raw=True)
    res = _post(client, **{mode: "on"})
    assert res.status_code == 200
    # args: (task, timeout, threads, probe_delay, run_vulns, ping, mode, decoys, mac)
    assert no_scan[0][6] == expected


def test_mac_spoof_is_orthogonal_to_the_engine(client, no_scan, monkeypatch):
    """MAC spoofing is a host-level side effect, not an engine — it must ride
    along with whichever scan was chosen rather than replacing it."""
    _privileged(monkeypatch, admin=True, raw=True)
    _post(client, syn="on", mac_spoof="on", mac_vendor="Apple")
    args = no_scan[0]
    assert args[6] == "syn"       # engine unchanged
    assert args[8] == "Apple"     # and the spoof still applied


def test_mac_vendor_defaults_to_random(client, no_scan, monkeypatch):
    _privileged(monkeypatch, admin=True, raw=True)
    _post(client, mac_spoof="on")
    assert no_scan[0][8] == "random"


def test_mac_arg_is_empty_when_the_mode_is_off(client, no_scan, monkeypatch):
    """A vendor left in the select from an earlier toggle must not spoof the
    adapter of someone who switched the mode back off."""
    _privileged(monkeypatch, admin=True, raw=True)
    _post(client, mac_spoof="off", mac_vendor="Apple")
    assert no_scan[0][8] == ""


# ── SYN and decoy are alternatives ───────────────────────────────────────

def test_syn_and_decoy_together_are_rejected(client, no_scan, monkeypatch):
    """Decoy hides *connect* probes among spoofed SYNs, so "both" describes no
    real scan. Silently picking one would run something the operator did not
    ask for while the form claimed otherwise."""
    _privileged(monkeypatch, admin=True, raw=True)
    res = _post(client, syn="on", decoy="on")
    assert res.status_code == 422
    assert "pick one" in res.json()["error"]
    assert no_scan == []


def test_the_engine_conflict_is_caught_before_the_privilege_check(
        client, no_scan, monkeypatch):
    """An unprivileged host asking for both should hear the *actionable* thing.
    Order matters: reporting "install Npcap" first would send the operator to
    fix their host for a request that is malformed either way."""
    _privileged(monkeypatch, admin=False, raw=False)
    res = _post(client, syn="on", decoy="on")
    assert res.status_code == 422


# ── The default path is untouched ────────────────────────────────────────

def test_a_plain_connect_scan_never_consults_privileges(client, no_scan, monkeypatch):
    """The common case must not have acquired a privilege check. Enforced by
    making the gate *explode* if it is read at all."""
    from backend.core import privileges

    def _boom():
        raise AssertionError("privileges checked for a plain connect scan")

    monkeypatch.setattr(privileges, "is_admin", _boom)
    monkeypatch.setattr(privileges, "has_raw_socket_layer", _boom)
    monkeypatch.setattr(privileges, "raw_socket_refusal", _boom)

    res = _post(client)
    assert res.status_code == 200
    assert no_scan[0][6] == "connect"


def test_an_unprivileged_host_can_still_run_a_normal_scan(client, no_scan, monkeypatch):
    _privileged(monkeypatch, admin=False, raw=False)
    assert _post(client).status_code == 200


# ── Decoy count is clamped ───────────────────────────────────────────────

@pytest.mark.parametrize("sent,expected", [(0, 1), (-5, 1), (5, 5), (999, 20)])
def test_decoy_count_is_clamped(client, no_scan, monkeypatch, sent, expected):
    """Unclamped, this is a traffic multiplier chosen by whoever sends the POST:
    every port probed once per decoy, so 999 turns a 1024-port scan into a
    million spoofed packets."""
    _privileged(monkeypatch, admin=True, raw=True)
    _post(client, decoy="on", num_decoys=sent)
    assert no_scan[0][7] == expected


# ── The page renders the state it will be judged by ──────────────────────

def test_the_scan_page_renders_modes_enabled_when_privileged(client, monkeypatch):
    _privileged(monkeypatch, admin=True, raw=True)
    html = client.get("/scan").text
    assert 'id="syn"' in html
    assert "adv-mode-disabled" not in html
    assert "Raw-socket modes are available" in html


def test_the_scan_page_disables_and_explains_when_unprivileged(client, monkeypatch):
    """The disabled card must say *which* half is missing — the specific thing
    the hardcoded `adv-mode-disabled` this item removed could never do."""
    from backend.core import privileges
    _privileged(monkeypatch, admin=False, raw=True)
    html = client.get("/scan").text
    assert "adv-mode-disabled" in html
    assert privileges.raw_socket_refusal() in html
    assert html.count("disabled") >= 3       # all three inputs, not just one


def test_the_page_distinguishes_no_admin_from_no_npcap(client, monkeypatch):
    """Two unrelated causes, two messages. One greyed card for both is exactly
    what #11 set out to fix."""
    _privileged(monkeypatch, admin=False, raw=True)
    no_admin = client.get("/scan").text
    _privileged(monkeypatch, admin=True, raw=False)
    no_npcap = client.get("/scan").text
    assert no_admin != no_npcap


def test_the_page_never_hardcodes_the_disabled_state(client, monkeypatch):
    """The original bug: the cards were disabled in the template regardless of
    the host, so an elevated user was told to elevate."""
    _privileged(monkeypatch, admin=True, raw=True)
    assert "adv-mode-disabled" not in client.get("/scan").text


def test_privileges_are_not_cached_between_page_loads(client, monkeypatch):
    """A user who relaunches elevated and reloads must see the cards open. A
    cached "no" would survive the single most likely thing to happen between two
    loads — see the note in privileges.py."""
    _privileged(monkeypatch, admin=False, raw=True)
    assert "adv-mode-disabled" in client.get("/scan").text
    _privileged(monkeypatch, admin=True, raw=True)
    assert "adv-mode-disabled" not in client.get("/scan").text
