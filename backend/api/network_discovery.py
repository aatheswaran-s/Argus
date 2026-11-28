"""Network discovery routes."""
from __future__ import annotations

import asyncio
import json
import queue
import threading
import time

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse

from backend.core import passive
from backend.core.recon_export import EXPORT_FORMATS, build_export
from backend.core.network import (
    discover_network, get_local_subnet,
    can_arp_scan, get_discovery_mode,
    is_local_target, scan_remote_target,
)
from backend.database.db import (
    record_sighting, get_device_tags, set_device_tags, _device_identity_key,
    get_findings, count_findings, add_finding, update_finding, delete_finding,
)
from backend.network_discovery_tasks import create_network_discovery_task, get_network_discovery_task

# ── S2 G — scan modes ─────────────────────────────────────────────────────
#
# The two lifetimes the session promised, over one sensor that is already
# running for the whole app lifetime. Neither mode starts or stops that sensor;
# what differs is how long a *scan* watches it.
#
#   Quick Scan   active sweep, then a deliberate listen window before the
#                result is finalised — so a device that announces itself while
#                we wait is caught, instead of the scan reading whatever
#                happened to have accumulated and finishing.
#   Monitor Mode the same sensor, watched until stopped, re-rendering the map
#                as things change.
#
# LISTEN_WINDOW is the 60–90s the session's finding argues for: the one device
# that defeated all five active techniques announced itself unprompted within
# thirty seconds, and a second listen heard nothing for sixty. Announcements are
# sporadic, so the window has to be long enough to catch one.
LISTEN_WINDOW = 75.0        # seconds a Quick Scan waits after the active sweep
LISTEN_TICK = 1.0           # how often the listen window reports progress
MONITOR_INTERVAL = 5.0      # seconds between Monitor Mode map refreshes

# S3 P2 — how often the monitor re-evaluates quietness when the network is
# silent. The staleness pass used to be gated behind "did anything change",
# so a fully silent network never timed anyone out: a device that unplugged
# stayed drawn as live indefinitely, because its own disappearance is exactly
# the thing that produces no event. This is the independent timer that fixes
# that, and it must be well under QUIET_WINDOW (40s) for the transition to land
# inside the 30-45s the user asked for.
QUIET_SWEEP_INTERVAL = 15.0

router = APIRouter()


def _is_quiet(h) -> bool:
    """True when a host reads as absent on the map — dims the node.

    This answers a different question than `Observation.is_quiet` (in
    `backend/core/passive.py`), which is purely "is it talking right now" and
    must not be changed here — it is tested independently. This wrapper is the
    one place that turns passive silence into a map-rendering decision, and
    active evidence outranks it:

    1. `is_self` — the host running Argus cannot be absent.
    2. A direct probe answer (`latency_ms` truthy, or any `open_ports`) — it
       responded to us, which outranks not having volunteered anything on its
       own. `latency_ms == 0` is the "not measured" sentinel (S3 P3), not a
       real 0ms reading, so plain truthiness is correct here.
    3. Otherwise, fall back to `last_seen` / `QUIET_WINDOW`. `last_seen == 0`
       means the passive sensor never heard this host at all (found by ARP or
       ping) — that is not quietness, so it reports False and such hosts never
       dim.

    Without this, a router (never announces over mDNS) and the user's own
    laptop (`is_self`, sporadic broadcaster) dimmed while chatty phones with
    no real connectivity stayed lit — the rule was measuring chatter, not
    presence.
    """
    if h.is_self:
        return False
    if h.latency_ms or h.open_ports:
        return False
    if not h.last_seen:
        return False
    return (time.time() - h.last_seen) > passive.QUIET_WINDOW


@router.get("/network-discovery", response_class=HTMLResponse)
async def network_discovery_page(request: Request):
    local_ip, subnet = get_local_subnet()
    from backend.core.network import FINGERPRINT_PORTS
    return request.app.state.templates.TemplateResponse(
        request,
        "network_discovery.html",
        {
            "active": "network_discovery", "local_ip": local_ip, "subnet": subnet,
            # S6 6.1: the panel tells the user this port list came from a quick
            # fixed-set check rather than the full scan on the Scan page. The
            # number is read from the list itself so the sentence cannot go
            # stale the next time a port is added to the fingerprint set —
            # which 6.3 plans to do.
            "fingerprint_port_count": len(FINGERPRINT_PORTS),
        },
    )


@router.get("/api/network-discovery/capabilities")
async def network_discovery_capabilities():
    """Tell the frontend what discovery modes are available."""
    arp_ok = can_arp_scan()
    mode   = get_discovery_mode()
    # S2 A: report the passive sensor's real per-protocol state. Multicast is
    # blocked on plenty of networks and UDP/137 is usually owned by Windows'
    # own NetBIOS service — the UI must be able to say which listeners are
    # actually working rather than quietly returning thin results.
    from backend.core.passive import status as passive_status
    return JSONResponse({
        "arp_scapy":   arp_ok,
        "arp_table":   True,          # always attempted
        "mode":        mode,
        "passive":     passive_status(),
        "description": (
            "Full ARP scan — finds every device regardless of firewall"
            if arp_ok
            else "ARP table + ping/TCP sweep — restart as Administrator for full ARP discovery"
        ),
    })


def _host_node(h) -> dict:
    """Serialise a DiscoveredHost into a base node dict (no gateway/edge fields)."""
    return {
        "id":               h.ip,
        "label":            h.device_name or (h.hostname.split(".")[0] if h.hostname else h.ip),
        "ip":               h.ip,
        "hostname":         h.hostname,
        "mac":              h.mac,
        "vendor":           h.vendor,        # brand, from MAC OUI
        "model_hint":       h.model_hint,    # model, from banners/UPnP (R2)
        "custom_name":      h.custom_name,   # owner/device-set name
        "device_type":      h.device_type,
        "confidence":       h.confidence,   # classification confidence (R2)
        "risk_level":       h.risk_level,
        "open_ports":       h.open_ports,
        "latency_ms":       h.latency_ms,
        "is_self":          h.is_self,
        "os_hint":          h.os_hint,
        "discovery_method": h.discovery_method,
        "device_name":      h.device_name,
        # S6 P6.5: the host's IPv6 address when neighbour discovery saw one.
        # On an `ipv6_nd` host this equals `ip` — that row exists only because
        # the IPv6 tier found it, and it was never port-scanned.
        "ipv6":             h.ipv6,
        # R5: deeper recon facts (frontend R5b renders these in the detail panel).
        "http_tech":        h.http_tech,
        "tls_issuer":       h.tls_issuer,
        "tls_self_signed":  h.tls_self_signed,
        "mdns_name":        h.mdns_name,
        "mdns_services":    h.mdns_services,
        # S6 P6.6: the device's own SNMP answers. Present only on a scan the
        # operator opted into, so empty means "not asked" far more often than
        # "no agent" — the panel labels the section rather than showing a blank
        # row that would read as a negative finding.
        "snmp_descr":       h.snmp_descr,
        "snmp_name":        h.snmp_name,
        # S2 A: passive provenance — what this host announced without being
        # asked, and the window over which it was overheard.
        "passive_names":     h.passive_names,
        "passive_protocols": h.passive_protocols,
        "first_seen":        h.first_seen,
        "last_seen":         h.last_seen,
        "sightings":         h.sightings,
        # S3 P2: the dimming tier of presence (see passive.QUIET_WINDOW). True
        # means "heard before, but not lately" — the node dims in place. It is
        # deliberately NOT "absent": a host stays on the map for the full
        # PRESENCE_WINDOW, because silence is not proof of absence.
        #
        # Computed here rather than stored on DiscoveredHost because it is a
        # function of the clock, not of the scan: the same host is quiet or not
        # depending on when you ask, so a value frozen at scan time would be
        # wrong by the time a monitor re-emitted it.
        "quiet":             _is_quiet(h),
        # S2 C: identity from the MAC's own flag bits + the observed TTL. When
        # `mac_randomized` is true an empty `vendor` is the correct answer, not
        # a missing one — the frontend renders `identity_note` in its place.
        "mac_randomized":    h.mac_randomized,
        "mac_kind":          h.mac_kind,
        "identity_note":     h.identity_note,
        "ttl_initial":       h.ttl_initial,
        "ttl_hops":          h.ttl_hops,
        # S2 D: how this host's type was established. Non-empty only for the
        # machine running Argus, whose chassis the OS reports directly — every
        # other host is inferred by the classifier and leaves these blank.
        "type_source":       h.type_source,
        "type_evidence":     h.type_evidence,
        # S3 P3: which evidence tier produced os_hint. Everything except "self"
        # is an inference, and the panel labels it as one — an OS read from a
        # banner and an OS guessed from a TTL are not the same kind of claim.
        "os_source":         h.os_source,
        # S2 F: user-assigned free-text tags, read from device memory (Phase B).
        # Keyed the same way record_sighting() writes them (MAC-first, so tags
        # survive DHCP reassignment) — read here rather than passed in because
        # this is the one place both discovery paths funnel every host through.
        "tags":              get_device_tags(_device_identity_key(h.mac or "", h.ip)),
        # S6 6.1: how many operator findings this device carries. A count, not
        # the findings themselves — the map only needs to mark that a host has
        # been annotated, and shipping every body through a /24 sweep would put
        # the whole findings table in each snapshot. The panel fetches the real
        # list on demand when its Findings tab is opened.
        "findings_count":    count_findings(_device_identity_key(h.mac or "", h.ip)),
    }


@router.get("/api/network-discovery/synthetic")
async def network_discovery_synthetic(size: int = 50, seed: int = 1):
    """S2 E: invented devices for testing the graph at scale. Never a real scan.

    The graph work in this phase claims to hold up at 100+ nodes, and the only
    network available to develop against has about seven devices on it. Rather
    than assert that claim untested, this hands the frontend a payload shaped
    exactly like a real `done` event so the renderer runs under real load.

    Deliberately *not* linked from the UI: reachable only by typing
    `/network-discovery?demo=200`. Fake devices sitting in the shipping product would be
    read as real discoveries, which is precisely the overclaiming PREREQUISITE
    forbids — so every synthetic payload is flagged `synthetic: true` and the
    frontend renders a permanent banner saying so.
    """
    from backend.core.synthetic import build_payload
    # Capped: 2000 nodes is already far past the point where the answer is
    # "the graph does not cope", and an uncapped size is a trivial way to hang
    # the server from a URL bar.
    size = max(1, min(int(size), 2000))
    return JSONResponse(build_payload(size, seed=int(seed)))


def _ip_sort_key(ip: str) -> tuple:
    """Numeric per octet, so .9 sorts before .10.

    A plain string sort puts "192.168.0.20" ahead of "192.168.0.5", which
    scatters a host list into an order that looks arbitrary to anyone reading
    it. Non-IP strings (never produced today) fall back to a form that still
    orders totally, so the sort can never raise on unexpected input.
    """
    parts = str(ip).split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return (0, tuple(int(p) for p in parts), "")
    return (1, (), str(ip))


def _build_local_map(hosts, subnet: str, ui_mode: str,
                     gateway: tuple[str, bool]) -> dict:
    """Turn a host list into the ``{nodes, edges, stats}`` payload the map renders.

    Split out of `start_discovery` in S2 G because Monitor Mode needs to build
    exactly this, repeatedly, from a fresh host list — and a monitor snapshot
    that differed in shape from a scan result would mean two renderers to keep
    in step. One builder, one shape, both modes.

    ``gateway`` is the ``(ip, detected)`` pair `discover_network` classified
    against, and is **passed in rather than detected here** (S5 P4). This used
    to call `get_default_gateway` itself while the sweep behind it assumed the
    `.1` address, so on a network whose gateway is not `.1` the map and the
    classifier named two different hosts. A required argument, not an optional
    one with a fallback, so the two can never drift apart again.
    """
    gateway_ip, gw_detected = gateway
    alive_ips = {h.ip for h in hosts}
    gw_alive  = gateway_ip in alive_ips

    nodes = []
    for h in hosts:
        node = _host_node(h)
        # Gateway is the detected default route, not a .1 guess.
        node["is_gateway"]       = (h.ip == gateway_ip)
        node["gateway_detected"] = gw_detected
        nodes.append(node)
        record_sighting(h)

    # Bug fix: if the real gateway didn't answer the scan, still render it
    # as an anchor node so devices aren't left floating. Marked inferred.
    if gateway_ip and not gw_alive:
        nodes.append({
            "id": gateway_ip, "label": gateway_ip, "ip": gateway_ip,
            "hostname": "", "mac": "", "vendor": "", "model_hint": "",
            "custom_name": "", "device_type": "router",
            "confidence": "unknown", "risk_level": "none",
            "open_ports": [], "latency_ms": 0,
            "is_gateway": True, "gateway_detected": gw_detected,
            "gateway_inferred": True, "is_self": False, "os_hint": "",
            "discovery_method": "route", "device_name": "Gateway",
            # No sighting was ever recorded for a gateway that did not answer,
            # so it has no device-memory row and therefore can carry neither
            # tags nor findings. Stated explicitly so the panel renders an empty
            # Findings tab rather than reading `undefined`.
            "tags": [], "findings_count": 0,
        })

    # Every device's default route is the gateway — the one real edge a
    # host scan can justify. Not device-to-device wiring (needs switch admin).
    edges = [
        {"source": h.ip, "target": gateway_ip}
        for h in hosts
        if h.ip != gateway_ip and gateway_ip
    ]
    # S3 P7 (job 6) — count what is actually on the map, not what the scanner
    # returned. `len(hosts)` excluded the inferred-gateway node, which IS
    # appended to `nodes` above: a scan where the gateway did not answer drew
    # six devices and reported five. Combined with an open-ports figure that
    # named no device (see `ports_by_host` below), that was the whole of the
    # user's "5 hosts but 6 open ports, from where?" report — the count was
    # right and the attribution was missing, but a Total that disagreed with
    # the visible map made the entire stats block read as untrustworthy.
    #
    # `by_method` and `risky` deliberately stay over `hosts`: the inferred
    # gateway was never probed, so it has no discovery method to attribute and
    # no risk that was actually assessed. Counting it in either would be
    # inventing a finding, which is the opposite of the fix.
    stats = {
        "total":      len(nodes),
        "risky":      sum(1 for h in hosts if h.risk_level in ("medium", "high")),
        "ports":      sum(len(h.open_ports) for h in hosts),
        # Which devices those ports actually belong to. The aggregate alone is
        # unfalsifiable from the sidebar — with three of five hosts showing
        # zero ports, "6 open ports" reads as a stale count carried over from
        # a previous scan rather than a real sum. Sorted by count so the
        # sidebar can show the top contributors without re-sorting.
        "ports_by_host": sorted(
            ({"ip": h.ip, "count": len(h.open_ports)} for h in hosts
             if h.open_ports),
            key=lambda e: (-e["count"], _ip_sort_key(e["ip"])),
        ),
        "subnet":     subnet,
        "mode":       ui_mode,
        # R4: local segment — hub-and-spoke is genuinely true here.
        "scan_scope": "local",
        "by_method": {
            "arp_scapy": sum(1 for h in hosts if h.discovery_method == "arp_scapy"),
            "arp_table": sum(1 for h in hosts if h.discovery_method == "arp_table"),
            "ping":      sum(1 for h in hosts if h.discovery_method == "ping"),
            "tcp":       sum(1 for h in hosts if h.discovery_method == "tcp"),
            # S2 A: found only because they announced themselves — no
            # active technique reached these at all.
            "passive":   sum(1 for h in hosts if h.discovery_method == "passive"),
            # S6 P6.5: reached over IPv6 only — invisible to every IPv4 tier.
            "ipv6_nd":   sum(1 for h in hosts if h.discovery_method == "ipv6_nd"),
        },
    }
    return {"nodes": nodes, "edges": edges, "stats": stats}


def _listen_window(task, seconds: float = LISTEN_WINDOW) -> int:
    """Wait, listening, before finalising a Quick Scan (S2 G).

    **Why a scan deliberately does nothing for over a minute.** The session's
    central finding is that a phone which refuses ICMP, twelve TCP ports,
    reverse DNS, NetBIOS and unicast mDNS will still announce itself on
    multicast — but only *when it feels like it*. Discovery that reads the
    sensor and returns immediately therefore reports whatever happened to have
    accumulated before the user pressed the button, which is a matter of luck.
    Waiting turns luck into a technique.

    Nothing is transmitted during the window: the sensor has been listening
    since the app started and keeps doing exactly what it was already doing.
    This is a wait, not a probe.

    Emits a `listen` progress event every tick so the bar keeps moving —
    without one the UI sat at its last percentage for the whole window and
    looked frozen at the end of every scan. Returns the number of hosts heard
    during the window, so the caller can say what waiting actually bought.
    """
    from backend.core import passive

    started = time.time()
    before = set(passive.observations().keys())
    deadline = time.monotonic() + seconds
    heard = 0

    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or task.stop.is_set():
            break
        # The stop flag is an Event, so a user pressing Stop during the window
        # ends it immediately rather than after the current tick.
        task.stop.wait(min(LISTEN_TICK, remaining))
        elapsed = seconds - max(0.0, deadline - time.monotonic())
        # `changed_since` reports anything heard from during the window,
        # including a host we already knew about whose record has only now
        # moved — a name resolving is as much a result as a new device.
        changed = set(passive.changed_since(started).keys())
        heard = len(changed)
        new_hosts = len(changed - before)
        detail = (
            f"heard {heard} device{'' if heard == 1 else 's'}"
            + (f", {new_hosts} new" if new_hosts else "")
        ) if heard else "listening — nothing announced yet"
        task.emit(("progress", {
            "phase": "listen",
            "completed": int(elapsed),
            "total": int(seconds),
            "ip": detail,
            "alive": True,
        }))
    return heard


@router.post("/api/network-discovery/discover")
async def start_discovery(request: Request):
    body = await request.json()
    # Accept `target` (R4: any IP/hostname/range); keep `subnet` as a back-compat
    # alias so existing callers/tests keep working.
    target = body.get("target") or body.get("subnet") or None
    if not target:
        _, target = get_local_subnet()

    # S2 G: "quick" (default, and what every pre-G caller gets) or "monitor".
    mode = "monitor" if body.get("mode") == "monitor" else "quick"
    # A listen window is the point of Quick Scan, but a caller that genuinely
    # wants the old finish-immediately behaviour (the CLI, tests, an impatient
    # user) can ask for it rather than being made to wait.
    listen = body.get("listen")
    listen_for = LISTEN_WINDOW if listen is None else max(0.0, float(listen))

    # S6 6.6: the SNMP tier's entire consent mechanism. Absent, false, or any
    # non-true value means off — the tier transmits queries to a port nothing
    # else here touches, so it takes an explicit `true` and nothing weaker.
    snmp = body.get("snmp") is True

    task = create_network_discovery_task(target, mode=mode)

    def _run() -> None:
        def on_progress(phase: str, completed: int, total: int,
                        ip: str, alive: bool) -> None:
            task.emit(("progress", {
                "phase": phase, "completed": completed,
                "total": total, "ip": ip, "alive": alive,
            }))

        try:
            # R4: remote (off-segment) targets get honest, reachability-gated
            # standalone cards — no MAC, no fabricated gateway/edges.
            if not is_local_target(task.subnet):
                # A remote target is off-segment, and multicast does not route:
                # there is nothing for a listen window or a monitor to overhear,
                # so both modes collapse to the plain remote scan rather than
                # pretending to watch a segment we cannot hear.
                _run_remote(task, on_progress)
                return

            hosts, ui_mode, gateway = discover_network(
                subnet=task.subnet, on_progress=on_progress,
                should_stop=task.should_stop, snmp=snmp,
            )

            # S4 P3 (job 8): Quick Scan now honours Stop through its active
            # sweep, not just the listen window below. A scan abandoned
            # mid-flight returns a partial host list — emitting it as the
            # result would show an incomplete map as if it were finished, so
            # report the stop honestly instead, mirroring `_run_monitor`.
            if task.should_stop():
                task.emit(("done", {
                    "nodes": [], "edges": [],
                    "stats": {
                        "total": 0, "stopped": True,
                        "stop_reason": task.stop_reason or "stopped",
                        "message": "Scan stopped before it finished.",
                    },
                }))
                return

            # S2 G: the deliberate wait. Monitor Mode skips it — it is about to
            # watch continuously, so pausing first would only delay the map.
            heard = 0
            listened = 0
            if task.mode == "quick" and listen_for > 0 and not task.stop.is_set():
                # S5 P4 (job 3): measured, not requested. The window ends early
                # when Stop is pressed, and this figure is now rendered in the
                # sidebar — reporting the full 75s for a window cut off at 12
                # would be putting a wrong number on screen.
                _listen_started = time.monotonic()
                heard = _listen_window(task, listen_for)
                listened = int(round(time.monotonic() - _listen_started))
                if heard:
                    # Something announced itself while we waited, so the host
                    # list taken before the window is already out of date.
                    #
                    # S6 6.6: `snmp` rides along, or this re-scan would quietly
                    # discard the SNMP facts of the scan it replaces — an
                    # operator who ticked the box would get them only on the
                    # runs where nothing happened to announce itself.
                    hosts, ui_mode, gateway = discover_network(
                        subnet=task.subnet, on_progress=None, snmp=snmp
                    )

            payload = _build_local_map(hosts, task.subnet, ui_mode, gateway)
            payload["stats"]["listened_for"] = listened
            payload["stats"]["heard_while_listening"] = heard
            task.seen = payload["stats"]["total"]

            if task.mode == "monitor":
                # The first map is a `snapshot`, not a `done` — a monitor has
                # not finished, it has started. `done` fires only when it stops.
                task.emit(("snapshot", payload))
                _run_monitor(task, ui_mode)
                return

            task.emit(("done", payload))
        except Exception as exc:
            task.emit(("error", {"message": str(exc)}))
        finally:
            task.done = True

    threading.Thread(target=_run, daemon=True).start()
    return {"task_id": task.task_id, "subnet": task.subnet, "mode": task.mode}


def _run_monitor(task, ui_mode: str) -> None:
    """Watch the segment until stopped, re-emitting the map as it changes (S2 G).

    **What this loop is and is not.** It does not run a fresh port scan every
    five seconds — that would be an active sweep on a timer, loud on the network
    and slow enough that the map would lag behind reality anyway. It watches the
    sensor that is *already* listening, and only rebuilds the map when the
    sensor reports that something actually moved: a new host announced itself,
    or a known one's name finally resolved.

    A quiet network therefore costs one cheap dictionary comparison per tick and
    emits nothing, which is what lets this run for hours.

    Every exit is explicit and reported. The task ends with a `done` carrying
    the final map and the reason it stopped, so a monitor that hit its idle
    timeout says so rather than silently going quiet.
    """
    last_check = time.time()
    last_quiet_sweep = time.monotonic()

    while not task.should_stop():
        # An Event wait, so Stop is honoured immediately rather than up to a
        # full interval later.
        task.stop.wait(MONITOR_INTERVAL)
        if task.should_stop():
            break

        changed = passive.changed_since(last_check)
        last_check = time.time()

        # S3 P2 — two independent reasons to redraw, not one.
        #
        # This used to be `if not changed: continue`, which gated *everything*
        # on new activity. But a device going quiet produces no activity — its
        # silence is the event — so on a settled network nobody was ever marked
        # quiet and an unplugged device stayed drawn as live indefinitely.
        #
        # A redraw now also fires on a timer, so quietness is re-evaluated
        # whether or not anything announced itself.
        now = time.monotonic()
        due_quiet_sweep = (now - last_quiet_sweep) >= QUIET_SWEEP_INTERVAL
        if not changed and not due_quiet_sweep:
            continue
        if due_quiet_sweep:
            last_quiet_sweep = now

        try:
            # `should_stop` makes this interruptible (S3 P2 job 1). Without it
            # Stop had to wait out a full sweep — 37-47s measured on a real /24
            # — because the loop was blocked inside this call and could not
            # reach its own stop check until the scan returned.
            # S6 6.6: **no `snmp=` here, deliberately.** Consent was given for a
            # scan, and this loop is not a scan — it re-runs on a timer for as
            # long as the tab stays open, up to six hours. Passing the flag
            # through would turn one authorised query into an unattended one
            # every few minutes against the same managed gear, which is a
            # different act from the one the operator agreed to. The initial
            # sweep above already ran with the flag and its answers are in the
            # first snapshot; this loop watches the passive sensor, which is
            # what Monitor Mode is for.
            hosts, ui_mode, gateway = discover_network(
                subnet=task.subnet,
                on_progress=None,
                should_stop=task.should_stop,
            )
            # A scan abandoned mid-flight returns a partial host list. Emitting
            # it would blank half the map on the way out, so drop it: the wind-up
            # code below re-emits the last good snapshot instead.
            if task.should_stop():
                break
            payload = _build_local_map(hosts, task.subnet, ui_mode, gateway)
        except Exception:
            # A failed refresh must not end a monitor session. The previous map
            # stays on screen — stale for one tick is better than a live view
            # that dies on a transient error.
            continue

        payload["stats"]["monitor"] = True
        payload["stats"]["changed"] = len(changed)
        payload["stats"]["quiet"] = sum(
            1 for n in payload.get("nodes", []) if n.get("quiet")
        )
        task.seen = payload["stats"]["total"]
        task.emit(("snapshot", payload))

    # Wound up. Say why, and hand back the last map so the canvas keeps what it
    # was showing instead of blanking on stop.
    reasons = {
        "stopped":  "Monitoring stopped.",
        "idle":     "Monitoring stopped — no viewer for 2 minutes.",
        "runtime":  "Monitoring stopped — 6-hour session limit reached.",
        "shutdown": "Monitoring stopped — server shutting down.",
    }
    last = task.replay.snapshot
    final = dict(last[1]) if last else {"nodes": [], "edges": [], "stats": {}}
    final["stats"] = {
        **final.get("stats", {}),
        "monitor": True,
        "stopped": True,
        "stop_reason": task.stop_reason or "stopped",
        "message": reasons.get(task.stop_reason, "Monitoring stopped."),
    }
    task.emit(("done", final))


def _run_remote(task, on_progress) -> None:
    """R4 remote path: reachability-gated standalone cards, no fabricated structure.

    A remote target can't yield a MAC or a real device-to-device topology across
    a router, so every reachable host is a standalone card marked
    "remote host — no MAC, limited info", and unreachable targets produce an
    honest "no route / no reply" result rather than a phantom node.
    """
    hosts, unreachable = scan_remote_target(task.subnet, on_progress=on_progress)

    nodes = []
    for h in hosts:
        node = _host_node(h)
        node["is_gateway"] = False
        node["remote"]     = True   # frontend renders these as standalone cards
        nodes.append(node)
        record_sighting(h)

    reachable = len(nodes)
    stats = {
        "total":       reachable,
        "risky":       sum(1 for h in hosts if h.risk_level in ("medium", "high")),
        "ports":       sum(len(h.open_ports) for h in hosts),
        # S3 P7 (job 6) — same attribution as the local path. A remote scan
        # has no inferred-gateway node, so `total` was already honest here;
        # only the "which device?" half was missing.
        "ports_by_host": sorted(
            ({"ip": h.ip, "count": len(h.open_ports)} for h in hosts
             if h.open_ports),
            key=lambda e: (-e["count"], _ip_sort_key(e["ip"])),
        ),
        "subnet":      task.subnet,
        "mode":        "remote",
        "scan_scope":  "remote",
        "reachable":   reachable,
        "unreachable": len(unreachable),
        # Honest headline the UI shows so it never overclaims.
        "message": (
            f"Remote target — {reachable} reachable host"
            f"{'' if reachable == 1 else 's'} (no MAC, limited info)"
            if reachable
            else "No route / no reply — target unreachable, nothing to map"
        ),
    }
    # Remote hosts are standalone by design: no edges, ever.
    task.emit(("done", {"nodes": nodes, "edges": [], "stats": stats}))


@router.post("/api/network-discovery/stop/{task_id}")
async def stop_discovery(task_id: str):
    """Ask a running discovery (usually a monitor) to wind up (S2 G).

    Monitor Mode has no natural end, so this is the control that gives it one.
    It is cooperative — the loop notices the flag at its next tick and emits a
    final `done` — rather than killing the thread, so the last map and an honest
    "why it stopped" still reach the client.

    The server does not *depend* on this being called: a closed tab cannot press
    Stop, which is exactly why `MONITOR_IDLE_TIMEOUT` exists as well. This makes
    the polite path immediate; the timeout makes the impolite one survivable.
    """
    task = get_network_discovery_task(task_id)
    if task is None:
        return JSONResponse({"error": "Task not found", "expired": True}, status_code=404)
    if task.done:
        return JSONResponse({"task_id": task_id, "stopped": True, "already_done": True})
    task.request_stop("stopped")
    return JSONResponse({"task_id": task_id, "stopped": True, "mode": task.mode})


@router.get("/api/network-discovery/stream/{task_id}")
async def network_discovery_stream(task_id: str):
    """Stream a discovery, replaying anything the client missed first.

    Discovery's whole result arrives as one `done` event, so a client that was
    away when it fired used to lose the entire scan. The replay buffer retains
    it, and this endpoint hands it over on reconnect.
    """
    task = get_network_discovery_task(task_id)
    if task is None:
        async def _err():
            # `expired: true` tells the frontend this id is dead (server
            # restarted, or pruned past its TTL) so it can clear the stored
            # handle instead of retrying a task that will never exist.
            payload = {"message": "Task not found", "expired": True}
            yield f"event: error\ndata: {json.dumps(payload)}\n\n"
        return StreamingResponse(_err(), media_type="text/event-stream")

    async def _generate():
        # S2 G: a reader has arrived. Monitor Mode's idle brake is armed by the
        # *absence* of one, so this must be recorded before anything else — a
        # reattaching client that spent longer than the timeout away would
        # otherwise be reaped in the moment it came back.
        task.touch()

        # Drain first, then replay — the queue holds a subset of the buffer, so
        # replaying without draining would deliver those events twice. Both
        # steps happen under the task's emit lock (S5 P4), because an event
        # emitted *between* a separate drain and snapshot lands in both.
        terminal_seen = False
        for event_type, data in task.drain_and_replay():
            yield f"event: {event_type}\ndata: {json.dumps(data)}\n\n"
            if event_type in ("done", "error"):
                terminal_seen = True
        if terminal_seen:
            return

        while True:
            try:
                event_type, data = await asyncio.to_thread(task.events.get, True, 1.0)
                task.touch()
                yield f"event: {event_type}\ndata: {json.dumps(data)}\n\n"
                if event_type in ("done", "error"):
                    break
            except queue.Empty:
                if task.done:
                    # Finished during the gap — the buffer still holds the
                    # terminal event the queue no longer has.
                    terminal = task.replay.terminal
                    if terminal is not None:
                        etype, edata = terminal
                        yield f"event: {etype}\ndata: {json.dumps(edata)}\n\n"
                    break
                # A quiet monitor is still being watched. The keepalive is the
                # only signal there is when nothing is announcing itself, so it
                # has to count as a read — otherwise a monitor on a silent
                # network reaps itself for lack of traffic to report.
                task.touch()
                yield "event: ping\ndata: {}\n\n"

    return StreamingResponse(
        _generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.post("/api/network-discovery/device/tags")
async def save_device_tags(request: Request):
    """S2 Phase F: replace the tag set for one device.

    Keyed the same way as everywhere else in device memory — MAC-first so tags
    survive DHCP reassignment, IP as the fallback for hosts never ARP-resolved.
    A device that hasn't been sighted yet (no `devices` row) has nothing to
    attach a tag to, so this 404s rather than silently creating an orphan row.
    """
    body = await request.json()
    mac = (body.get("mac") or "").strip()
    ip = (body.get("ip") or "").strip()
    tags = body.get("tags") or []
    if not ip and not mac:
        return JSONResponse({"error": "mac or ip required"}, status_code=400)
    if not isinstance(tags, list):
        return JSONResponse({"error": "tags must be a list of strings"}, status_code=400)

    key = _device_identity_key(mac, ip)
    ok = set_device_tags(key, [str(t) for t in tags])
    if not ok:
        return JSONResponse({"error": "device not yet known — scan it first"}, status_code=404)
    return JSONResponse({"tags": get_device_tags(key)})


# ── S6 6.1 — findings ─────────────────────────────────────────────────────
#
# Findings are the operator's own conclusions about a host, which is what makes
# them different in kind from everything else this API serves: every other field
# on a node is something a probe observed, and these are something a person
# decided. They are keyed into device memory exactly like tags (MAC-first, so a
# note survives DHCP reassignment) and, like tags, require the device to have
# been sighted first — there is no device row to attach a conclusion to
# otherwise, and inventing one would put a host on the map no scan ever found.


def _device_key_from(body: dict) -> tuple[str, JSONResponse | None]:
    """Resolve the device identity key from a request body's mac/ip pair.

    Returns ``(key, None)`` or ``("", error_response)``. Shared by the three
    write endpoints below so all of them key devices identically — the failure
    mode being guarded against is two endpoints deriving different keys for the
    same host, which would file a note against a device nothing else can find.
    """
    mac = (body.get("mac") or "").strip()
    ip = (body.get("ip") or "").strip()
    if not ip and not mac:
        return "", JSONResponse({"error": "mac or ip required"}, status_code=400)
    return _device_identity_key(mac, ip), None


@router.get("/api/network-discovery/device/findings")
async def list_device_findings(mac: str = "", ip: str = ""):
    """Every finding recorded against one device, newest first.

    Fetched on demand when the panel's Findings tab is opened rather than
    bundled into each node, because a scan payload carries one line per host and
    findings carry paragraphs.
    """
    if not (mac or "").strip() and not (ip or "").strip():
        return JSONResponse({"error": "mac or ip required"}, status_code=400)
    key = _device_identity_key((mac or "").strip(), (ip or "").strip())
    return JSONResponse({"findings": get_findings(key)})


@router.post("/api/network-discovery/device/findings")
async def create_device_finding(request: Request):
    """Attach a new finding to a device. 404s when the device isn't remembered."""
    body = await request.json()
    key, err = _device_key_from(body)
    if err:
        return err

    title = str(body.get("title") or "")
    if not title.strip():
        return JSONResponse({"error": "title required"}, status_code=400)

    finding = add_finding(
        key,
        title=title,
        severity=str(body.get("severity") or "info"),
        body=str(body.get("body") or ""),
    )
    if finding is None:
        # Two ways to land here, and the caller can tell them apart from the
        # count: an unknown device, or a device already at the per-device cap.
        return JSONResponse(
            {"error": "device not yet known — scan it first, or finding limit reached"},
            status_code=404,
        )
    return JSONResponse({"finding": finding, "findings": get_findings(key)})


@router.post("/api/network-discovery/device/findings/{finding_id}")
async def edit_device_finding(finding_id: int, request: Request):
    """Edit one finding. Only the fields present in the body are written.

    POST rather than PUT to match the rest of this API's write surface (the
    tags endpoint is a POST too) — consistency inside one router beats REST
    purity that nothing else here observes.
    """
    body = await request.json()
    key, err = _device_key_from(body)
    if err:
        return err

    updated = update_finding(
        finding_id,
        title=body["title"] if "title" in body else None,
        severity=body["severity"] if "severity" in body else None,
        body=body["body"] if "body" in body else None,
    )
    if updated is None:
        return JSONResponse({"error": "no such finding"}, status_code=404)
    return JSONResponse({"finding": updated, "findings": get_findings(key)})


@router.delete("/api/network-discovery/device/findings/{finding_id}")
async def remove_device_finding(finding_id: int, mac: str = "", ip: str = ""):
    """Delete one finding. The mac/ip pair is only used to re-read the list."""
    if not delete_finding(finding_id):
        return JSONResponse({"error": "no such finding"}, status_code=404)
    key = _device_identity_key((mac or "").strip(), (ip or "").strip())
    return JSONResponse({"findings": get_findings(key)})


# ── S6 6.2 — recon export ─────────────────────────────────────────────────

# A /24 sweep is ~254 nodes and the synthetic demo caps at 2000, so this is
# roughly double the largest payload the app can itself produce. It exists
# because the node list arrives in a request body: without a bound, one POST
# can ask the server to build a document out of an arbitrary amount of text.
_EXPORT_MAX_NODES = 5000


@router.post("/api/network-discovery/export")
async def export_recon(request: Request):
    """Turn the map currently on screen, plus its findings, into a report file.

    **Why the client posts the nodes back rather than the server re-reading
    them.** The thing worth exporting is the map the operator is looking at —
    which is the result of a task that may have expired, may have been a
    synthetic demo, and in Monitor Mode is a live snapshot that exists nowhere
    but the browser. Re-running discovery to build a document would produce a
    *different* network than the one on screen, and re-reading device memory
    would export every host ever seen instead of the ones in this scan. So the
    view is the input, and this route's job is the one part the browser cannot
    do: joining each device to its findings by the identity key, and rendering
    text that is safe in the format it claims to be.

    Findings are read here rather than trusted from the body for the same
    reason — the browser holds a *count* per node (see `_host_node`), never the
    notes themselves.
    """
    body = await request.json()
    fmt = str(body.get("format") or "").strip().lower()
    if fmt not in EXPORT_FORMATS:
        return JSONResponse(
            {"error": f"format must be one of: {', '.join(EXPORT_FORMATS)}"},
            status_code=400,
        )

    nodes = body.get("nodes")
    if not isinstance(nodes, list):
        return JSONResponse({"error": "nodes must be a list"}, status_code=400)
    nodes = [n for n in nodes if isinstance(n, dict)]
    if not nodes:
        return JSONResponse({"error": "nothing to export — run a discovery first"},
                            status_code=400)
    if len(nodes) > _EXPORT_MAX_NODES:
        return JSONResponse(
            {"error": f"too many devices to export (max {_EXPORT_MAX_NODES})"},
            status_code=413,
        )

    stats = body.get("stats")
    if not isinstance(stats, dict):
        stats = {}

    devices = []
    for n in nodes:
        key = _device_identity_key(
            str(n.get("mac") or "").strip(), str(n.get("ip") or "").strip()
        )
        # The inferred-gateway node has neither a MAC nor a sighting, so it has
        # no device row and therefore no findings — `get_findings` returns `[]`
        # for an unknown key, which is the honest answer, not an error.
        devices.append({**n, "findings": get_findings(key)})

    content, media_type, filename = build_export(devices, stats, fmt)
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            # The document is built from a posted snapshot; a cached copy would
            # be a different scan than the one the operator just asked for.
            "Cache-Control": "no-store",
        },
    )


@router.post("/api/network-discovery/session/save")
async def session_save(request: Request):
    """Save the map on screen to a downloadable `.argus` session file (S7 #20).

    Same input contract as /export and for the same reason: the thing worth
    saving is the map the operator is looking at, which after a task expires
    exists nowhere but the browser — so the client posts its nodes + stats back
    rather than the server re-deriving a *different* network. Findings are joined
    here from the DB by identity key (build_session does this), never trusted
    from the body, because the browser holds only a per-node count.

    Unlike /export this returns the round-trippable capture, not a report: the
    file this hands back is exactly what /session/load reads.
    """
    body = await request.json()

    nodes = body.get("nodes")
    if not isinstance(nodes, list):
        return JSONResponse({"error": "nodes must be a list"}, status_code=400)
    nodes = [n for n in nodes if isinstance(n, dict)]
    if not nodes:
        return JSONResponse({"error": "nothing to save — run a discovery first"},
                            status_code=400)
    if len(nodes) > _EXPORT_MAX_NODES:
        return JSONResponse(
            {"error": f"too many devices to save (max {_EXPORT_MAX_NODES})"},
            status_code=413,
        )

    stats = body.get("stats")
    stats = stats if isinstance(stats, dict) else {}
    meta = body.get("meta")
    meta = meta if isinstance(meta, dict) else {}
    meta.setdefault("host_count", len(nodes))

    from backend.core.discovery.session import build_session, SESSION_SUFFIX

    doc = build_session(nodes, stats=stats, meta=meta)
    content = json.dumps(doc, indent=2, ensure_ascii=False)
    ts = time.strftime("%Y%m%d_%H%M%S")
    filename = f"argus_session_{ts}{SESSION_SUFFIX}"
    return Response(
        content=content,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )


@router.post("/api/network-discovery/session/load")
async def session_load(request: Request):
    """Load an uploaded `.argus` file and return its nodes + stats to render.

    The body is the raw file content. Parsing and validation live in the session
    core (`load_session`), so a malformed or future-version file is refused there
    with an actionable message that this route passes straight through as a 400
    — the same message the CLI prints. On success the caller gets the same node
    shape a live discovery produces, ready to draw onto the graph. Findings that
    were embedded at save time ride along on each node; this route does not write
    them back into device memory — a loaded session is a past view, not a merge.
    """
    raw = (await request.body()).decode("utf-8", errors="replace")

    from pathlib import Path
    import tempfile

    from backend.core.discovery.session import (
        load_session, SessionError, SESSION_SUFFIX,
    )

    # load_session reads a path (it owns the JSON-decode + validation), so the
    # uploaded bytes are staged to a temp file and removed immediately after.
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", suffix=SESSION_SUFFIX, delete=False, encoding="utf-8"
        ) as fh:
            fh.write(raw)
            tmp = Path(fh.name)
        session = load_session(tmp)
    except SessionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)

    return JSONResponse({
        "saved_at": session["saved_at"],
        "meta": session["meta"],
        "stats": session["stats"],
        "nodes": session["nodes"],
    })
