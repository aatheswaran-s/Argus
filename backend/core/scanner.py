"""Core port-scanning engine.

Exports
-------
scan_iter        — yields PortResult objects as each open port is found (SSE)
scan             — full scan returning ScanResult
ping_host        — ICMP/TCP ping to check host liveness
fingerprint_os   — rough OS guess from open port list
"""
from __future__ import annotations

import platform
import re
import socket
import ssl
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from concurrent.futures import TimeoutError as FuturesTimeoutError
from datetime import datetime
from typing import Callable, Iterator, Optional

from backend.core.models import PortResult, ScanMeta, ScanResult
from backend.core.services import get_service_name
from backend.core.vuln import check_vulnerabilities

_IS_WIN = platform.system().lower() == "windows"


# ---------------------------------------------------------------------------
# Connectivity primitives — single source of truth (see docs 03 §C)
#
# Every "is this host/port reachable?" check in the codebase routes through
# these two helpers: network discovery, decoy scan, and the host-liveness
# check below. Keep the socket/subprocess boilerplate in one place.
# ---------------------------------------------------------------------------

def tcp_connect(host: str, port: int, timeout: float = 1.0) -> tuple[bool, float]:
    """Attempt a TCP connect to host:port. Returns (is_open, latency_ms)."""
    try:
        t0 = time.monotonic()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((host, port)) == 0:
                return True, round((time.monotonic() - t0) * 1000, 1)
    except OSError:
        pass
    return False, 0.0


# Text that marks a `ping` line as something other than an echo reply. The exit
# status cannot be trusted to tell us this: Windows `ping.exe` exits **0** for
# "Destination host unreachable" and "TTL expired in transit", because from its
# point of view it did receive an ICMP message. Checked only against the line
# that carries the TTL (see ping_reply_ttl) so that pinging a host whose *name*
# contains one of these words is not mistaken for an error.
_PING_NOT_A_REPLY = (
    "unreachable",          # "Reply from 10.0.0.1: Destination host unreachable."
    "expired in transit",   # a router answered on the target's behalf, not the target
    "timed out",
    "transmit failed",
    "general failure",
    "hardware error",
    "no resources",
    "needs to be fragmented",
    "bad route",
)

# The TTL field of an echo reply — Windows prints "TTL=64", Linux/macOS "ttl=64".
_PING_TTL_RE = re.compile(r"\bttl\s*=\s*(\d+)", re.IGNORECASE)


def ping_reply_ttl(output: str) -> Optional[int]:
    """TTL of a genuine echo reply in `ping` output, or ``None`` if there is none.

    **Why a pure function.** This is the check that decides whether a host
    exists, so it must be testable against real captured `ping` output rather
    than only against a live network — the same reasoning that keeps the
    wire-format decoders in ``core/passive.py``, ``core/mdns.py`` and
    ``core/netbios.py`` pure. It never raises, on any input.

    **Why the TTL is the evidence.** Every genuine IPv4 echo reply carries one,
    on all three platforms, and no error form does: "TTL expired in transit"
    has no ``TTL=<n>``, and "Destination host unreachable" has no TTL at all.
    It is also the half of the check that survives a non-English Windows, where
    the error text is translated but ``TTL=`` is not.

    Scanning per line, rather than over the whole blob, is deliberate: it keeps
    both tests on the reply line itself, so ``ping unreachable.example.com``
    cannot be rejected because of the word in its header line.
    """
    for line in (output or "").splitlines():
        m = _PING_TTL_RE.search(line)
        if not m:
            continue
        if any(bad in line.lower() for bad in _PING_NOT_A_REPLY):
            continue
        ttl = int(m.group(1))
        if 0 < ttl <= 255:
            return ttl
    return None


def icmp_ping(host: str, timeout: float = 2.0) -> tuple[bool, float, int]:
    """ICMP-ping host. Returns (is_alive, latency_ms, ttl).

    **"Alive" means a reply was seen — not that `ping` exited cleanly.** Those
    are different claims, and conflating them made the discovery sweep invent
    devices: this function used to return True on ``returncode == 0`` alone,
    parsing the TTL only opportunistically and reporting the host alive with
    ``ttl = 0`` when there was none. Windows exits 0 for several outcomes that
    are not an echo reply, and under the 150-thread discovery sweep it did so
    for addresses that simply were not there — measured on a real /24, a dead
    address came back ``ttl=0`` and was drawn on the map as a device.

    ``ttl`` is therefore always a real received TTL (1-255) when alive; it is no
    longer a "0 means unknown" sentinel on the alive path.
    """
    timeout_ms = max(1, int(timeout * 1000))
    cmd = (
        ["ping", "-n", "1", "-w", str(timeout_ms), host]
        if _IS_WIN
        else ["ping", "-c", "1", "-W", str(max(1, int(timeout))), host]
    )
    try:
        t0 = time.monotonic()
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 1)
        ms = round((time.monotonic() - t0) * 1000, 1)
        if r.returncode == 0:
            ttl = ping_reply_ttl(r.stdout or "")
            if ttl is not None:
                return True, ms, ttl
    except Exception:
        pass
    return False, 0.0, 0


# ---------------------------------------------------------------------------
# Host liveness check
# ---------------------------------------------------------------------------

def ping_host(target: str, timeout: float = 2.0) -> tuple[bool, float]:
    """ICMP ping the target. Returns (is_alive, latency_ms).
    Falls back to TCP connect on common ports if ping is blocked.
    """
    alive, ms, _ttl = icmp_ping(target, timeout)
    if alive:
        return True, ms

    for port in (80, 443, 22, 8080):
        ok, latency = tcp_connect(target, port, timeout)
        if ok:
            return True, latency

    return False, 0.0


# ---------------------------------------------------------------------------
# OS fingerprinting (port-based heuristic)
# ---------------------------------------------------------------------------

def os_from_ports(ports) -> str:
    """Canonical port-based OS guess — the single heuristic shared across the
    codebase (scan results + network discovery). Returns a label or ''.

    *ports* may be a set/list of int port numbers or PortResult objects.
    """
    p = {x if isinstance(x, int) else x.port for x in ports}

    if 3389 in p or (135 in p and 445 in p) or 139 in p:
        return "Windows"
    if 22 in p and 548 in p:
        return "macOS"
    if 631 in p or 9100 in p or 515 in p:
        return "Printer"
    if 1433 in p or 3306 in p or 5432 in p:
        return "Database Server"
    if 22 in p and (80 in p or 443 in p or 8080 in p):
        return "Linux"
    if 80 in p or 443 in p or 8080 in p:
        return "Web Server"
    if 22 in p:
        return "Linux"
    return ""


def fingerprint_os(open_ports: list) -> str:
    """Rough OS guess from a list of scanned ports (PortResult or int)."""
    return os_from_ports(open_ports)


# ---------------------------------------------------------------------------
# Banner grabbing
# ---------------------------------------------------------------------------

# Max banner bytes to accumulate. Enough to capture a full HTTP response head
# (Server:/X-Powered-By: lines can trail the first packet) without letting a
# chatty service stream unbounded data into a "banner".
_BANNER_CAP = 4096


def _recv_banner(sock: socket.socket, cap: int = _BANNER_CAP,
                 deadline: float = 1.0) -> str:
    """Read up to *cap* bytes from *sock* until it goes quiet or *deadline*
    (seconds) elapses. Loops so multi-packet responses (e.g. HTTP headers split
    across segments) aren't truncated at the first 1024-byte read.
    """
    chunks: list[bytes] = []
    got = 0
    end = time.monotonic() + deadline
    while got < cap:
        remaining = end - time.monotonic()
        if remaining <= 0:
            break
        try:
            sock.settimeout(remaining)
            data = sock.recv(min(cap - got, 2048))
        except (socket.timeout, OSError):
            break
        if not data:
            break  # peer closed / no more data
        chunks.append(data)
        got += len(data)
    return b"".join(chunks).decode("utf-8", errors="ignore").strip()


def _grab_banner(target: str, sock: socket.socket, port: int, service: str) -> str:
    """Attempt to grab a service banner. Returns empty string on any failure.

    For HTTP(S) ports an HTTP request is sent first; other services (FTP/SSH)
    speak first, so we just read. HTTPS ports are TLS-wrapped before any bytes
    are written — we never send a plaintext probe over a TLS port. The wrapped
    socket is owned locally and closed here; the caller keeps and closes only
    the original raw socket it passed in.
    """
    tls_sock: Optional[ssl.SSLSocket] = None
    try:
        is_http = service in ("http", "https") or port in (80, 443, 8080, 8443)
        is_tls = service == "https" or port in (443, 8443)

        if is_http:
            probe_sock: socket.socket = sock
            if is_tls:
                try:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    tls_sock = ctx.wrap_socket(sock, server_hostname=target)
                    probe_sock = tls_sock
                except Exception:
                    # TLS handshake failed — do NOT send a plaintext probe over a
                    # TLS port (it returns garbage). Give up on this banner.
                    return ""
            try:
                probe_sock.sendall(
                    b"GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n"
                    % target.encode()
                )
                return _recv_banner(probe_sock)
            except Exception:
                return ""

        if service == "ftp" or port == 21:
            return _recv_banner(sock)

        if service == "ssh" or port == 22:
            return _recv_banner(sock)

        # Generic probe — nudge the service, then read whatever it says.
        try:
            sock.sendall(b"\r\n")
        except Exception:
            return ""
        return _recv_banner(sock)

    except Exception:
        return ""
    finally:
        if tls_sock is not None:
            try:
                tls_sock.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Service-info grab (Phase R2, opt-in) — parses banners into structured facts.
#
# This is *additive*: `_grab_banner` above is unchanged (the CLI scan path uses
# it byte-for-byte). Network discovery calls `grab_service_info` when it wants
# a structured fingerprint (product/title/ssh string/TLS CN) rather than a raw
# banner dump.
# ---------------------------------------------------------------------------

# S6 6.3: banner-probe ports, ranked by how often the answer *names the device*
# rather than by port number. `grab_service_info` walks this order and stops at
# its budget, so the ranking is what the cap actually spends. HTTP admin ports on
# embedded gear lead because that is where a router's model lives; SSH/FTP come
# late because their banners name a daemon, not a device.
_BANNER_PORTS: tuple[int, ...] = (
    80, 443,                       # the two that answer on nearly everything
    8080, 8443, 8000, 8888,        # alternate admin/web UIs
    7547, 5500, 8008, 8181, 5000,  # TR-069 CPE, UPnP description, casting, misc
    8081, 49152,
    22, 21, 25,                    # daemons: real, but they name software
)

# Ceiling on probe connections per host, across banner + protocol probes
# combined. Ten is the point where the ranked list above stops adding identity
# on real hosts and starts spending time on duplicate web servers.
_PROBE_CAP = 10

# Wall-clock ceiling for the whole per-host probe phase. The probes run in
# parallel, so this is the real cost added to a discovery sweep — not the sum of
# the individual timeouts. Without it a single tarpitted port (a host that
# accepts a connection and then never speaks) would hold the sweep for
# cap x timeout, and the discovery UI has no way to explain that pause.
_PROBE_BUDGET = 4.0

# Concurrency within one host. Six is enough that the cap of 10 completes in two
# waves inside the budget, and small enough that scanning a /24 does not open
# hundreds of sockets at once.
_PROBE_WORKERS = 6


def _probeable_ports() -> frozenset:
    from backend.core.probes import PROBE_PORTS
    return frozenset(_BANNER_PORTS) | PROBE_PORTS


# Every port `grab_service_info` knows how to ask a question of. Callers gate on
# this rather than repeating a port list of their own — network discovery used to
# carry its own copy, which silently went stale the moment this set grew.
PROBEABLE_PORTS: frozenset = _probeable_ports()


# Redirect hops followed per HTTP port. The phase was planned around a single
# hop, on the assumption that a router's `302 -> /login` lands on the login page.
# Probing the real device showed it does not: the user's router answers `GET /`
# with `302 -> /main.html`, and /main.html with a *second* `302 -> /login.html`,
# so a one-hop follow ends on another redirect and still has no title. Two hops
# reaches the page on the hardware this was measured against; the cost is one
# more request on one port, inside the same per-host time budget.
#
# It stays a small fixed number rather than "follow until 200". An unbounded
# chain is a redirect loop waiting to happen, and a host that wants to can send
# one deliberately.
_MAX_REDIRECT_HOPS = 2


def _banner_probe(target: str, port: int, timeout: float) -> tuple[int, str, str]:
    """Connect, grab a banner, and follow a short HTTP redirect chain.

    Returns ``(port, service, raw)``; *raw* is '' when nothing was read.

    The redirect follow is the reason this exists rather than the caller just
    calling ``_grab_banner``. A great many embedded web UIs answer ``GET /``
    with a bare ``302 -> /login`` whose body is empty, so the page title — the
    single most useful HTTP fact for naming a device — was always blank on
    exactly the devices hardest to identify.

    At most ``_MAX_REDIRECT_HOPS`` hops, same host, and a path is never
    requested twice, so a self-referential redirect terminates instead of
    spinning.
    """
    from backend.core import fingerprint, probes

    service = get_service_name(port)
    raw = ""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        if s.connect_ex((target, port)) != 0:
            s.close()
            return port, "", ""
        raw = _grab_banner(target, s, port, service)
        try:
            s.close()
        except Exception:
            pass
    except OSError:
        return port, "", ""

    if port not in fingerprint.HTTP_PORTS:
        return port, service, raw

    # Every response is kept, in order. The 302s carry the `Server:` and
    # `WWW-Authenticate:` headers; the final page carries the `<title>`.
    # Parsing them as one document is what turns "302, no title" into a name —
    # `parse_http` fills each field once from the first match, so the original
    # headers survive the later hops.
    parts = [raw]
    seen = set()
    current = raw
    for _ in range(_MAX_REDIRECT_HOPS):
        next_path = probes.redirect_target(current)
        if not next_path or next_path in seen:
            break
        seen.add(next_path)
        current = _http_get(target, port, next_path, timeout)
        if not current:
            break
        parts.append(current)
    return port, service, "\r\n\r\n".join(parts)


def _http_get(target: str, port: int, path: str, timeout: float) -> str:
    """One plain GET (TLS-wrapped on HTTPS ports) for *path*. '' on any failure."""
    tls_sock = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        if s.connect_ex((target, port)) != 0:
            s.close()
            return ""
        probe_sock: socket.socket = s
        if port in (443, 8443):
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                tls_sock = ctx.wrap_socket(s, server_hostname=target)
                probe_sock = tls_sock
            except Exception:
                s.close()
                return ""
        try:
            probe_sock.sendall(
                b"GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n"
                % (path.encode(), target.encode())
            )
            return _recv_banner(probe_sock)
        finally:
            for sock in (tls_sock, s):
                if sock is not None:
                    try:
                        sock.close()
                    except Exception:
                        pass
    except Exception:
        return ""


def grab_service_info(target: str, ports: list, timeout: float = 1.0,
                      tls: bool = True):
    """Probe a host's open ports and return a parsed fingerprint.ServiceInfo.

    Reuses the same banner-grab primitive as the scanner, then parses each
    banner. If *tls* is True, one extra TLS connection is opened for HTTPS ports
    to read the certificate CN (the approved R2 probe depth).

    S6 6.3 widened this three ways, under one budget:

    * the banner set grew from six hardcoded ports to the ranked ``_BANNER_PORTS``
      list intersected with what the scan actually found open;
    * HTTP ports follow one redirect, so a ``302 -> /login`` yields a title;
    * ports with a protocol-aware probe (IPP, JetDirect, SMB2, RDP, RTSP, telnet)
      are asked in their own protocol instead of being read passively.

    Depth is bounded, not unbounded: at most ``_PROBE_CAP`` connections and
    ``_PROBE_BUDGET`` seconds of wall clock per host, run ``_PROBE_WORKERS`` at a
    time. Probes still running when the budget expires are dropped and the host
    reports what it has — a partial fingerprint is the honest result, and it is
    strictly better than the six-port answer this replaced.

    Results are merged in the ranked probe order, never in completion order, so
    the same host produces the same fingerprint on every run.
    """
    from backend.core import fingerprint, probes

    info = fingerprint.ServiceInfo()
    open_ports = set(ports or [])

    # Build the work list in rank order: protocol probes first (they answer with
    # a model or a machine name), then banners.
    plan: list[tuple[int, str]] = []
    for port, _kind, _fn in probes.PROBES:
        if port in open_ports:
            plan.append((port, "probe"))
    for port in _BANNER_PORTS:
        if port in open_ports:
            plan.append((port, "banner"))
    plan = plan[:_PROBE_CAP]
    if not plan:
        return info

    probe_by_port = {port: fn for port, _kind, fn in probes.PROBES}
    results: dict[tuple[int, str], object] = {}

    def _run(item):
        port, kind = item
        if kind == "probe":
            fn = probe_by_port.get(port)
            return fn(target, port, timeout) if fn else {}
        return _banner_probe(target, port, timeout)

    # Deliberately not a `with` block. ThreadPoolExecutor.__exit__ calls
    # shutdown(wait=True), which would block until every probe finished and make
    # the budget below decorative — the exact stall it exists to prevent. The
    # pool is shut down without waiting instead; stragglers are already bounded
    # by their own socket timeouts and simply have their results discarded.
    ex = ThreadPoolExecutor(max_workers=min(_PROBE_WORKERS, len(plan)))
    try:
        futures = {ex.submit(_run, item): item for item in plan}
        try:
            for future in as_completed(futures, timeout=_PROBE_BUDGET):
                try:
                    results[futures[future]] = future.result()
                except Exception:
                    # A probe that fails or raises on a hostile response costs
                    # this host that one fact and nothing else.
                    continue
        except FuturesTimeoutError:
            pass    # budget spent — report what came back in time
    finally:
        ex.shutdown(wait=False, cancel_futures=True)

    # Merge in plan order (rank), not completion order — see docstring.
    for item in plan:
        outcome = results.get(item)
        if outcome is None:
            continue
        port, kind = item
        if kind == "probe":
            fingerprint.merge_probe_facts(info, outcome)          # type: ignore[arg-type]
        else:
            _, service, raw = outcome                             # type: ignore[misc]
            if raw:
                fingerprint.parse_banner(raw, port, service, info)

    # Opt-in: one TLS connect per host to read structured certificate detail
    # (CN, issuer, SANs, self-signed flag) — R5 enriches the old CN-only probe
    # without adding any extra connections.
    if tls and not info.tls_cn:
        tls_port = 443 if 443 in ports else (8443 if 8443 in ports else 0)
        if tls_port:
            cert = fingerprint.grab_tls_info(target, tls_port, timeout)
            if cert.cn:
                info.tls_cn = cert.cn
                info.add_token(cert.cn)
            if cert.issuer:
                info.tls_issuer = cert.issuer
                info.add_token(cert.issuer)
            if cert.sans:
                info.tls_sans = cert.sans
                for san in cert.sans:
                    info.add_token(san)
            info.tls_self_signed = cert.self_signed

    return info


# ---------------------------------------------------------------------------
# Single-port probe
# ---------------------------------------------------------------------------

def _recon_service_info(target: str, port: int, service: str, banner: str,
                        timeout: float):
    """S2 recon: parse the already-grabbed *banner* into structured facts and,
    for HTTPS ports, read the TLS certificate (one opt-in connect).

    Returns a ``fingerprint.ServiceInfo`` or ``None`` when nothing was extracted,
    so callers can leave ``PortResult.service_info`` unset on empty hosts. This
    reuses the banner the scanner already read — no extra probe on plain ports.

    S6 6.3: this path gains the *parsers* the discovery prober gained — auth
    realm, redirect target, RTSP/telnet banners, product signatures — because
    they read bytes the scan already paid for. It deliberately does **not** gain
    the protocol probes (IPP, JetDirect, SMB2, RDP): those are extra connections
    per port, and a `--recon` scan of 1-65535 would multiply them by the whole
    open-port count. Discovery probes one host at a time and can afford that; a
    full-range CLI scan cannot.

    The single exception is one HTTP redirect hop, which is one extra connection
    on a redirecting HTTP port only — the same trade the discovery path makes,
    and the one that turns a bare `302` into a page title.
    """
    from backend.core import fingerprint, probes

    info = fingerprint.ServiceInfo()
    if banner:
        fingerprint.parse_banner(banner, port, service, info)
        # Follow the redirect chain only while it is still buying something.
        # The loop stops the moment a title is read, so the common case costs
        # one extra request and the two-hop case only happens on hosts that
        # actually chain — unlike the discovery prober, which is probing one
        # host and can afford to walk the chain out.
        if port in fingerprint.HTTP_PORTS:
            current = banner
            seen: set[str] = set()
            for _ in range(_MAX_REDIRECT_HOPS):
                if info.page_title:
                    break
                path = probes.redirect_target(current)
                if not path or path in seen:
                    break
                seen.add(path)
                current = _http_get(target, port, path, timeout)
                if not current:
                    break
                fingerprint.parse_banner(current, port, service, info)

    # HTTPS: one extra TLS connect to read cert subject/issuer/SANs/self-signed.
    if (service == "https" or port in (443, 8443)) and not info.tls_cn:
        cert = fingerprint.grab_tls_info(target, port, timeout)
        if cert.cn:
            info.tls_cn = cert.cn
            info.add_token(cert.cn)
        if cert.issuer:
            info.tls_issuer = cert.issuer
            info.add_token(cert.issuer)
        if cert.sans:
            info.tls_sans = cert.sans
            for san in cert.sans:
                info.add_token(san)
        info.tls_self_signed = cert.self_signed

    # Only attach if we actually learned something.
    if info.model_hint or info.tokens or info.tls_sans or info.tls_self_signed:
        return info
    return None


def _scan_port(
    target: str,
    port: int,
    timeout: float,
    probe_delay: float = 0.0,
    run_vulns: bool = True,
    recon: bool = False,
) -> Optional[PortResult]:
    """Connect-scan one port. Returns PortResult if open, None if closed/error."""
    if probe_delay > 0:
        time.sleep(probe_delay)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        if s.connect_ex((target, port)) == 0:
            service = get_service_name(port)
            banner = _grab_banner(target, s, port, service)
            s.close()
            vulns = check_vulnerabilities(service, port, banner) if run_vulns else []
            info = _recon_service_info(target, port, service, banner, timeout) if recon else None
            return PortResult(
                port=port,
                protocol="tcp",
                state="open",
                service=service,
                banner=banner,
                vulnerabilities=vulns,
                service_info=info,
            )
        s.close()
    except (socket.error, socket.timeout):
        pass
    return None


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def reverse_dns(target: str, timeout: float = 1.0) -> str:
    """Resolve the PTR (reverse-DNS) record for *target*. Returns '' on failure.

    S2 recon: the main scan path calls this once per scan when recon is enabled,
    so an operator sees naming schemes (``db-prod-01``, ``dc01``) alongside ports.
    Bounded by a temporary default socket timeout so a slow resolver can't stall
    the whole scan.
    """
    old = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        return socket.gethostbyaddr(target)[0]
    except Exception:
        return ""
    finally:
        socket.setdefaulttimeout(old)


def scan_iter(
    target: str,
    start_port: int = 1,
    end_port: int = 1024,
    timeout: float = 1.0,
    threads: int = 100,
    on_progress: Optional[Callable[[int, int], None]] = None,
    probe_delay: float = 0.0,
    run_vulns: bool = True,
    recon: bool = False,
) -> Iterator[PortResult]:
    """Yield PortResult for each open port as it is discovered (completion order).

    on_progress(completed, total) is called at most ~5/s so SSE clients get
    smooth progress without being flooded.

    When *recon* is True each open port is enriched with parsed banner facts
    (HTTP server/title, TLS cert detail) in ``PortResult.service_info``.
    """
    ports = list(range(start_port, end_port + 1))
    total = len(ports)
    completed = 0
    _INTERVAL = 0.2  # seconds between progress calls
    _last_progress = time.monotonic() - _INTERVAL  # fire immediately on first call

    with ThreadPoolExecutor(max_workers=min(threads, total or 1)) as executor:
        futures = {
            executor.submit(_scan_port, target, port, timeout, probe_delay, run_vulns, recon): port
            for port in ports
        }
        for future in as_completed(futures):
            completed += 1
            try:
                result = future.result()
                if result is not None:
                    yield result
            except (socket.error, socket.timeout):
                # A single port failing to connect is routine — this is the
                # same exception pair _scan_port already catches internally;
                # it only reaches here for the rare case that slips past that.
                # Anything else (e.g. a missing dependency inside
                # check_vulnerabilities) is a real bug, not a closed port, and
                # must not be reported as one — let it propagate.
                pass
            if on_progress is not None:
                now = time.monotonic()
                if now - _last_progress >= _INTERVAL or completed == total:
                    _last_progress = now
                    on_progress(completed, total)


def scan(
    target: str,
    start_port: int = 1,
    end_port: int = 1024,
    timeout: float = 1.0,
    threads: int = 100,
    recon: bool = False,
    probe_delay: float = 0.0,
) -> ScanResult:
    """Run a full port scan and return a structured ScanResult (ports sorted by number).

    When *recon* is True, each open port carries parsed banner/TLS facts in
    ``PortResult.service_info`` and ``meta.hostname`` holds the target's PTR.

    *probe_delay* is forwarded to ``scan_iter`` unclamped — the web form clamps
    it to 0-5s at the API boundary (``scan_api.py``); the CLI takes whatever the
    operator asks for, same as ``--timeout``/``--threads`` already do.
    """
    start_time = datetime.now()
    meta = ScanMeta(
        target=target,
        start_port=start_port,
        end_port=end_port,
        start_time=start_time,
        total_ports=end_port - start_port + 1,
    )
    if recon:
        meta.hostname = reverse_dns(target, timeout)

    open_ports = sorted(
        scan_iter(target, start_port, end_port, timeout, threads,
                  probe_delay=probe_delay, recon=recon),
        key=lambda p: p.port,
    )

    end_time = datetime.now()
    meta.end_time = end_time
    meta.duration = (end_time - start_time).total_seconds()
    meta.open_count = len(open_ports)

    return ScanResult(meta=meta, ports=open_ports)
