"""Async API: POST /api/scan (start) + GET /api/scan/{id}/stream (SSE).

Scan modes (S7 P2 #11)
----------------------
The web form used to offer three permanently-greyed cards — SYN, decoy, MAC
spoof — while the CLI had driven all three for its whole life. They are wired in
here now, and the shape each one takes is dictated by what it actually is:

* **SYN** is a different *engine*. It replaces the connect scan rather than
  modifying it, and it is the only mode that reports a third state (`filtered`),
  so it gets its own runner and its own event fields.
* **Decoy** is also a different engine (it sprays spoofed SYNs from decoy
  sources before probing), but it returns a finished list rather than streaming,
  so its results arrive in one batch instead of port-by-port.
* **MAC spoof** is neither — it is a *host-level side effect* applied before the
  scan and undone after it, independent of which engine runs.

Every one of them needs a raw packet layer, and the gate is re-checked here on
submit. The disabled card in the form is a courtesy, not a control: a POST
crafted by hand, or a page left open across a privilege change, reaches this
code with `syn=on` regardless. `backend.core.privileges` is the single answer
both surfaces read, so the card and the refusal can never disagree about why.
"""
from __future__ import annotations

import asyncio
import json
import queue
import threading
import time
from datetime import datetime

from fastapi import APIRouter, Form, Request
from fastapi.responses import JSONResponse, StreamingResponse

from backend.cli.output import save_scan_txt
from backend.core import privileges
from backend.core import scanner as core_scanner
from backend.core.scanner import ping_host, fingerprint_os
from backend.core.models import PortResult, ScanMeta, ScanResult
from backend.core.services import get_service_name
from backend.api.projects import scope_project_id
from backend.database.db import get_project, save_scan
from backend.scan_tasks import ScanTask, create_task, get_task

router = APIRouter(prefix="/api")

# The three modes that need admin/root plus a raw packet layer. Named here so
# the submit-time re-check and the page's card state are driven by one list.
RAW_SOCKET_MODES = ("syn", "decoy", "mac_spoof")


# ---------------------------------------------------------------------------
# Background scan thread
# ---------------------------------------------------------------------------

def _run_scan(
    task: ScanTask,
    timeout: float,
    threads: int,
    probe_delay: float = 0.0,
    run_vulns: bool = True,
    do_ping_check: bool = False,
    mode: str = "connect",
    num_decoys: int = 5,
    mac_spoof: str = "",
) -> None:
    start_ts = time.time()

    # ── MAC spoof (optional, wraps everything) ────────────────────────────
    # Applied before the scan and undone after it, in a `finally`, so an engine
    # that raises cannot leave the operator's interface on a spoofed address.
    # It is orthogonal to the engine choice: the CLI applies it around a SYN,
    # decoy or regular scan alike, and so does this.
    spoofed, original_mac, interface = False, None, None
    if mac_spoof:
        spoofed, original_mac, interface = _apply_mac_spoof(task, mac_spoof)

    try:
        # ── Optional ping/liveness check ──────────────────────────────────
        if do_ping_check:
            alive, latency_ms = ping_host(task.target, timeout=2.0)
            _put(task, {"type": "ping_result", "alive": alive, "latency_ms": latency_ms})
            if not alive:
                _put(task, {
                    "type": "error",
                    "message": (
                        f"Host {task.target!r} did not respond to ping or TCP probe. "
                        "It may be offline or blocking ICMP. Disable 'Host alive check' to force-scan anyway."
                    ),
                })
                return

        def _on_progress(completed: int, total: int) -> None:
            elapsed = round(time.time() - start_ts, 1)
            pct = round(completed / total * 100, 1) if total else 100.0
            _put(task, {"type": "progress", "scanned": completed, "total": total,
                        "pct": pct, "elapsed": elapsed})

        try:
            if mode == "syn":
                open_ports, extra = _scan_syn(task, timeout, threads, start_ts, _on_progress)
            elif mode == "decoy":
                open_ports, extra = _scan_decoy(
                    task, timeout, threads, num_decoys, start_ts, _on_progress)
            else:
                open_ports, extra = _scan_connect(
                    task, timeout, threads, probe_delay, run_vulns, start_ts, _on_progress)

            # ── OS fingerprint from found ports ───────────────────────────
            os_hint = fingerprint_os(open_ports)

            # Persist result
            end_dt = datetime.now()
            duration = time.time() - start_ts
            meta = ScanMeta(
                target=task.target,
                start_port=task.start_port,
                end_port=task.end_port,
                start_time=datetime.fromtimestamp(start_ts),
                end_time=end_dt,
                duration=round(duration, 2),
                total_ports=task.end_port - task.start_port + 1,
                open_count=len(open_ports),
            )
            result = ScanResult(
                meta=meta,
                ports=sorted(open_ports, key=lambda p: p.port),
            )
            # The project comes off the task, not from the request context —
            # this runs on a background thread minutes after the POST returned,
            # and by then the operator may have switched projects entirely.
            db_id = save_scan(result, project_id=task.project_id)
            save_scan_txt(result)
            task.db_id = db_id

            _put(task, {
                "type": "done",
                "db_id": db_id,
                "open_count": len(open_ports),
                "duration": round(duration, 1),
                "os_hint": os_hint,
                "mode": mode,
                **extra,
            })

        except Exception as exc:
            _put(task, {"type": "error", "message": str(exc)})
    finally:
        # Restore before the task is marked done, so a client that reacts to the
        # terminal event by navigating away cannot outrun the restore.
        if spoofed and original_mac and interface:
            _restore_mac(task, interface, original_mac)
        task.done = True


# ── Engines ────────────────────────────────────────────────────────────────
# Each returns (open_ports, extra_done_fields). `extra` is how a mode reports
# what only it can know — the connect scan has nothing to add, a SYN scan has a
# filtered count, a decoy scan has the number of decoys it hid behind.

def _scan_connect(task, timeout, threads, probe_delay, run_vulns, start_ts, on_progress):
    """The default engine — unchanged from before scan modes existed."""
    open_ports = []
    for pr in core_scanner.scan_iter(
        task.target, task.start_port, task.end_port,
        timeout, threads, on_progress=on_progress,
        probe_delay=probe_delay, run_vulns=run_vulns,
    ):
        open_ports.append(pr)
        _put(task, {
            "type": "open_port",
            "port": pr.port,
            "service": pr.service or "unknown",
            "banner": (pr.banner or "")[:80],
            "vuln_count": len(pr.vulnerabilities),
            "elapsed": round(time.time() - start_ts, 1),
        })
    return open_ports, {}


def _scan_syn(task, timeout, threads, start_ts, on_progress):
    """Half-open SYN scan. Refuses rather than downgrading to a connect scan.

    `SynScanUnavailable` is deliberately *not* caught here: it carries the
    actionable message from `privileges.raw_socket_refusal()`, and the caller's
    `except` turns that into the SSE `error` event verbatim. Catching it to run
    a connect scan instead would hand back a weaker answer under the SYN scan's
    name — the exact failure `backend.core.syn` exists to prevent.

    No banner is read and no CVE matching runs, and that is a property of the
    engine rather than an omission: a half-open probe never completes the
    handshake, so there is no connection to read a banner from. Saying so in the
    result is more honest than showing empty banner cells that look like a bug.
    """
    from backend.core.syn import run_syn_scan

    ports = list(range(task.start_port, task.end_port + 1))
    total = len(ports)

    # run_syn_scan has no progress callback — it hands back the whole map at
    # once. Report the two ends rather than inventing intermediate percentages
    # that would be fiction.
    on_progress(0, total)
    states = run_syn_scan(task.target, ports, timeout=timeout, threads=threads)
    on_progress(total, total)

    open_ports = []
    for port in sorted(p for p, s in states.items() if s == "open"):
        pr = PortResult(port=port, service=get_service_name(port), banner="")
        open_ports.append(pr)
        _put(task, {
            "type": "open_port",
            "port": port,
            "service": pr.service or "unknown",
            "banner": "",
            "vuln_count": 0,
            "elapsed": round(time.time() - start_ts, 1),
        })

    filtered = sorted(p for p, s in states.items() if s == "filtered")
    # The finding a SYN scan exists to surface: a firewall dropping probes, kept
    # distinct from "nothing is listening". Capped because a firewalled /24 sweep
    # can filter tens of thousands of ports and the count is the real signal.
    return open_ports, {
        "filtered_count": len(filtered),
        "filtered_sample": filtered[:20],
    }


def _scan_decoy(task, timeout, threads, num_decoys, start_ts, on_progress):
    """Decoy scan — real probes hidden among spoofed SYNs from decoy sources.

    `run_decoy_scan` runs to completion and returns a finished list, with no
    progress or per-port callback to hook. Rather than fake a streaming scan,
    the bar is driven at the two ends and the ports arrive in one batch. The
    alternative — rewriting the decoy engine for callbacks — is a change to
    working, CLI-shared code that this item did not ask for.
    """
    from backend.core.decoy import run_decoy_scan

    total = task.end_port - task.start_port + 1
    on_progress(0, total)
    found = run_decoy_scan(
        task.target, f"{task.start_port}-{task.end_port}",
        num_decoys, threads, timeout,
    )
    on_progress(total, total)

    open_ports = []
    for port in sorted(found):
        pr = PortResult(port=port, service=get_service_name(port), banner="")
        open_ports.append(pr)
        _put(task, {
            "type": "open_port",
            "port": port,
            "service": pr.service or "unknown",
            "banner": "",
            "vuln_count": 0,
            "elapsed": round(time.time() - start_ts, 1),
        })

    return open_ports, {"decoy_count": num_decoys}


# ── MAC spoofing ───────────────────────────────────────────────────────────

def _apply_mac_spoof(task: ScanTask, vendor_arg: str):
    """Spoof the interface MAC before scanning. Returns (spoofed, original, iface).

    Failure is reported and the scan continues, matching the CLI: the operator
    asked for a scan, and refusing to run it because the disguise failed would
    trade a working scan for no scan. What must not happen is *silence* — a
    scan the operator believes is anonymised while it is not — so both the
    success and the failure are pushed to the client as their own event.
    """
    from backend.core.mac import get_interface_name, spoof_mac

    try:
        interface = get_interface_name()
        if not interface:
            _put(task, {"type": "mac_spoof", "ok": False,
                        "message": "Could not determine a network interface to spoof — "
                                   "scanning with the real MAC address."})
            return False, None, None

        vendor = None if vendor_arg == "random" else vendor_arg
        ok, original = spoof_mac(interface, vendor=vendor)
        if ok:
            _put(task, {"type": "mac_spoof", "ok": True, "interface": interface,
                        "message": f"MAC address spoofed on {interface} "
                                   f"({vendor or 'random'}) — restored when the scan ends."})
            return True, original, interface

        _put(task, {"type": "mac_spoof", "ok": False,
                    "message": f"MAC spoofing failed on {interface} — "
                               "scanning with the real MAC address."})
    except Exception as exc:
        _put(task, {"type": "mac_spoof", "ok": False,
                    "message": f"MAC spoofing error: {exc} — "
                               "scanning with the real MAC address."})
    return False, None, None


def _restore_mac(task: ScanTask, interface: str, original_mac: str) -> None:
    """Put the interface back. Never raises — this runs in a `finally`, and an
    exception here would replace the scan's real outcome with a restore error."""
    from backend.core.mac import restore_mac

    try:
        ok = restore_mac(interface, original_mac)
        _put(task, {
            "type": "mac_spoof", "ok": ok,
            "message": (f"MAC address restored to {original_mac} on {interface}."
                        if ok else
                        f"Could not restore the MAC address on {interface}. "
                        f"The original was {original_mac} — reset it manually or "
                        "disable/re-enable the adapter."),
        })
    except Exception as exc:
        _put(task, {"type": "mac_spoof", "ok": False,
                    "message": f"Could not restore the MAC address on {interface}: {exc}. "
                               f"The original was {original_mac}."})


def _put(task: ScanTask, event: dict) -> None:
    """Emit an event: recorded in the replay buffer, then queued for live listeners.

    The drop-when-full behaviour lives in ScanTask.emit now. A dropped enqueue no
    longer loses the event — the replay copy is written first.
    """
    task.emit(event)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

# Distinguishes "the client did not send a project field at all" from "the
# client sent an empty one". They mean opposite things — see `_resolve_project`
# — and `""` cannot express both.
_PROJECT_UNSET = "\x00unset"


def _resolve_project(raw: str, request: Request) -> int | None:
    """The project a submitted scan should be filed under (S8 P3).

    *raw* is the form's project field: an id, `""` for Unassigned, or
    `_PROJECT_UNSET` when the client sent no such field.

    The id is **validated against this operator's own projects**, not trusted.
    It arrives in a POST body, so an id belonging to another account would
    otherwise let a hand-crafted request file a scan into an engagement the
    submitter cannot even read — and, once Phases 4 and 5 aggregate by project,
    quietly contribute rows to someone else's counts. An id that does not
    resolve becomes None (Unassigned) rather than an error: the scan the
    operator asked for still runs and is still saved.

    The three cases:

    * **absent** — an API client written before this phase, which cannot have an
      opinion about projects. Falls back to the current project, so a scan
      started by an older client still lands where the operator is working
      rather than silently in Unassigned.
    * **empty** — the form's "Unassigned" option, an explicit choice. Returns
      None, and must *not* consult the cookie: that would override the operator
      with the very value they just declined.
    * **an id** — that project, if they own it.
    """
    if raw == _PROJECT_UNSET:
        # Already validated, so a stale cookie files the scan as Unassigned
        # rather than against a project that no longer exists.
        return scope_project_id(request)

    value = (raw or "").strip()
    if not value:
        return None

    try:
        pid = int(value)
    except ValueError:
        return None
    if pid <= 0:
        return None

    # `get_project` is owner-scoped, which is what makes this an ownership check
    # and not merely an existence one.
    return pid if get_project(pid) is not None else None


@router.post("/scan")
async def api_start_scan(
    request: Request,
    target: str = Form(...),
    port_range: str = Form("1-1024"),
    timeout: float = Form(1.0),
    threads: int = Form(100),
    probe_delay: float = Form(0.0),
    run_vulns: str = Form("on"),
    ping_check: str = Form("off"),
    syn: str = Form("off"),
    decoy: str = Form("off"),
    num_decoys: int = Form(5),
    mac_spoof: str = Form("off"),
    mac_vendor: str = Form("random"),
    project_id: str = Form(_PROJECT_UNSET),
):
    target = target.strip()
    if not target:
        return JSONResponse({"error": "Target is required"}, status_code=422)

    try:
        start_str, _, end_str = port_range.partition("-")
        start_port = int(start_str.strip())
        end_port = int(end_str.strip()) if end_str.strip() else start_port
        start_port, end_port = min(start_port, end_port), max(start_port, end_port)
        if not (1 <= start_port <= 65535 and 1 <= end_port <= 65535):
            raise ValueError
    except (ValueError, TypeError):
        return JSONResponse({"error": "Invalid port range (e.g. 1-1024)"}, status_code=422)

    threads = max(1, min(int(threads), 500))
    timeout = max(0.1, min(float(timeout), 10.0))
    probe_delay = max(0.0, min(float(probe_delay), 5.0))
    vuln_scan_enabled = run_vulns == "on"
    do_ping_check = ping_check == "on"

    # ── Scan modes ────────────────────────────────────────────────────────
    want_syn = syn == "on"
    want_decoy = decoy == "on"
    want_mac = mac_spoof == "on"

    # SYN and decoy are two engines, not a combination — decoy hides real
    # connect probes among spoofed SYNs, so "both" has no meaning. Rejecting is
    # better than silently picking one, which would run a scan the operator did
    # not ask for while the UI said otherwise.
    if want_syn and want_decoy:
        return JSONResponse(
            {"error": "Stealth SYN and decoy are alternative scan engines — pick one."},
            status_code=422,
        )

    # The server's own check, not the browser's. The disabled card is UI; this
    # is the control. A page loaded while elevated and submitted after a
    # restart, or a hand-crafted POST, both arrive here — and both are refused
    # with the message that names *which* half is missing, the same string the
    # card shows, because both read privileges.raw_socket_refusal().
    if want_syn or want_decoy or want_mac:
        refusal = privileges.raw_socket_refusal()
        if refusal:
            asked = [n for n, w in (("Stealth SYN scan", want_syn),
                                    ("Decoy scan", want_decoy),
                                    ("MAC spoofing", want_mac)) if w]
            return JSONResponse(
                {"error": f"{' and '.join(asked)} unavailable: {refusal}"},
                status_code=403,
            )

    mode = "syn" if want_syn else "decoy" if want_decoy else "connect"
    num_decoys = max(1, min(int(num_decoys), 20))
    mac_arg = (mac_vendor.strip() or "random") if want_mac else ""

    task = create_task(target, start_port, end_port,
                       project_id=_resolve_project(project_id, request))
    threading.Thread(
        target=_run_scan,
        args=(task, timeout, threads, probe_delay, vuln_scan_enabled, do_ping_check,
              mode, num_decoys, mac_arg),
        daemon=True,
    ).start()

    return JSONResponse({"task_id": task.task_id})


@router.get("/scan/{task_id}/stream")
async def api_scan_stream(task_id: str, request: Request):
    """Stream a scan's events, replaying anything the client missed first.

    Connecting mid-scan (or after it finished) replays the recorded history and
    then follows live, so navigating away and back no longer loses results — and
    a scan that completed while nobody was listening can still be collected.
    """
    task = get_task(task_id)
    if task is None:
        return JSONResponse({"error": "Task not found"}, status_code=404)

    async def _generate():
        # Everything emitted so far is already in the replay buffer, and the
        # queue holds a subset of exactly those events. Drain it before
        # replaying so nothing is delivered twice; from here the queue carries
        # only genuinely new events. The drain and the snapshot are taken
        # together under the task's emit lock (S5 P4) — done separately, an
        # event emitted between them lands in both and is delivered twice.
        terminal_seen = False
        for event in task.drain_and_replay():
            yield f"data: {json.dumps(event)}\n\n"
            if event.get("type") in ("done", "error"):
                terminal_seen = True
        if terminal_seen:
            return

        while True:
            if await request.is_disconnected():
                break
            try:
                event = await asyncio.to_thread(task.events.get, True, 1.0)
                yield f"data: {json.dumps(event)}\n\n"
                if event.get("type") in ("done", "error"):
                    break
            except queue.Empty:
                if task.done and task.events.empty():
                    # The task finished during the gap. Its terminal event was
                    # drained or dropped from the queue, but the buffer kept it.
                    terminal = task.replay.terminal
                    if terminal is not None:
                        yield f"data: {json.dumps(terminal)}\n\n"
                    break
                yield 'data: {"type":"ping"}\n\n'

    return StreamingResponse(
        _generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
