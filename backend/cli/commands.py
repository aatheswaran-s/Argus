"""CLI command implementations — in-process dispatch (no subprocess calls).

Each cmd_* function maps to one CLI subcommand/mode.
"""
from __future__ import annotations

import sys
import time
from argparse import Namespace
from datetime import datetime

from backend.core import scanner as core_scanner
from backend.cli.output import print_scan_results, print_scan_json, save_scan_txt
from backend.utils.validators import validate_ip, resolve_hostname, parse_port_range


# ---------------------------------------------------------------------------
# argus gui
# ---------------------------------------------------------------------------

def cmd_gui() -> None:
    """Launch the web dashboard and open it in the default browser."""
    try:
        import uvicorn
    except ImportError:
        print("[!] Web dashboard requires optional dependencies.")
        print("[!] Install them with:  pip install argus[web]")
        print("[!] Or:                 pip install fastapi uvicorn[standard] jinja2 python-multipart")
        return

    from backend.config.settings import Settings

    host = Settings.WEB_HOST
    port = Settings.WEB_PORT
    url = f"http://{host}:{port}"

    print(f"[*] Starting Argus dashboard at {url}")
    print("[*] Press Ctrl+C to stop\n")

    import threading
    import time
    import webbrowser

    def _open():
        time.sleep(1.5)
        webbrowser.open(url)

    threading.Thread(target=_open, daemon=True).start()

    uvicorn.run(
        "backend.app:app",
        host=host,
        port=port,
        reload=False,
        log_level="warning",
    )


# ---------------------------------------------------------------------------
# argus sync-vulns
# ---------------------------------------------------------------------------

def cmd_sync_vulns() -> None:
    """Download/refresh the offline vulnerability feed (NVD + CISA KEV).

    This is the ONLY command that hits the network for vuln data — scans read
    the local feed only. On failure any existing feed is left intact.
    """
    from backend.core import vuln_feed

    print("[*] Syncing Argus vulnerability feed (NVD + CISA KEV)...")
    print("[*] This is the only step that uses the network. Ctrl+C to abort.\n")
    try:
        summary = vuln_feed.sync_feed(log=print)
    except KeyboardInterrupt:
        print("\n[!] Sync aborted — existing feed left unchanged.")
        sys.exit(1)
    except Exception as exc:  # noqa: BLE001
        print(f"\n[!] Sync failed: {exc}")
        print("[!] Existing feed (if any) left unchanged.")
        sys.exit(1)

    print("\n[+] Vulnerability feed synced.")
    print(f"    Products with CVEs : {summary['products']}")
    print(f"    Total CVEs         : {summary['total_cves']}")
    print(f"    KEV entries        : {summary['kev']}")
    if summary["failures"]:
        print(f"    Products skipped   : {', '.join(summary['failures'])}")
    print(f"    Saved to           : {summary['path']}")


# ---------------------------------------------------------------------------
# argus session save|load
# ---------------------------------------------------------------------------

def cmd_session(argv: list) -> None:
    """Save or load a `.argus` discovery capture (S7 #20).

      argus session save <file> [--subnet CIDR] [--snmp]
      argus session load <file>

    `save` runs a discovery and writes the resulting map — hosts, stats and each
    host's DB findings — to a self-contained `.argus` file. `load` reads one back
    and prints its summary, so a capture can be inspected headless without the
    web UI. The two live behind one subcommand because they are one feature: the
    file `save` writes is exactly the file `load` reads.
    """
    import argparse

    p = argparse.ArgumentParser(prog="argus session")
    sub = p.add_subparsers(dest="action", required=True)

    p_save = sub.add_parser("save", help="run a discovery and save it to a .argus file")
    p_save.add_argument("file", help="path to write (.argus appended if missing)")
    p_save.add_argument("--subnet", default=None, help="CIDR to scan [default: auto-detect]")
    p_save.add_argument("--snmp", action="store_true", help="opt into the SNMP tier")

    p_load = sub.add_parser("load", help="read a .argus file and print its summary")
    p_load.add_argument("file", help="path to a .argus session file")

    args = p.parse_args(argv)
    if args.action == "save":
        _session_save(args.file, args.subnet, args.snmp)
    else:
        _session_load(args.file)


def _session_save(file: str, subnet, snmp: bool) -> None:
    from dataclasses import asdict
    from pathlib import Path

    from backend.core.network import discover_network
    from backend.core.discovery.session import save_session

    print(f"[*] Running discovery{f' on {subnet}' if subnet else ' (auto-detecting subnet)'}...")
    try:
        hosts, mode, gateway = discover_network(subnet, snmp=snmp)
    except Exception as exc:
        print(f"[!] Discovery failed: {exc}")
        sys.exit(1)

    nodes = [asdict(h) for h in hosts]
    gw_ip, gw_detected = gateway
    meta = {
        "subnet": subnet or "auto",
        "discovery_mode": mode,
        "gateway": gw_ip,
        "gateway_detected": gw_detected,
        "host_count": len(nodes),
    }
    stats = {"total": len(nodes)}

    try:
        written = save_session(nodes, Path(file), stats=stats, meta=meta)
    except OSError as exc:
        print(f"[!] Could not write session file: {exc}")
        sys.exit(1)

    print(f"[+] Discovered {len(nodes)} host(s) via {mode}")
    print(f"[+] Session saved to {written}")


def _session_load(file: str) -> None:
    from pathlib import Path

    from backend.core.discovery.session import load_session, SessionError

    try:
        session = load_session(Path(file))
    except SessionError as exc:
        print(f"[!] {exc}")
        sys.exit(1)

    nodes = session["nodes"]
    meta = session["meta"]
    print(f"[+] Loaded session from {file}")
    if session.get("saved_at"):
        print(f"    Saved at    : {session['saved_at']}")
    if meta.get("subnet"):
        print(f"    Subnet      : {meta['subnet']}")
    if meta.get("discovery_mode"):
        print(f"    Discovered  : via {meta['discovery_mode']}")
    print(f"    Hosts       : {len(nodes)}")

    total_findings = sum(len(n.get("findings") or []) for n in nodes)
    if total_findings:
        print(f"    Findings    : {total_findings} across {sum(1 for n in nodes if n.get('findings'))} host(s)")

    for n in nodes:
        ip = n.get("ip") or n.get("ipv6") or "?"
        name = n.get("device_name") or n.get("hostname") or n.get("vendor") or ""
        ports = n.get("open_ports") or []
        label = f" — {name}" if name else ""
        port_str = f"  [{', '.join(str(p) for p in ports)}]" if ports else ""
        print(f"      {ip}{label}{port_str}")


# ---------------------------------------------------------------------------
# argus user
# ---------------------------------------------------------------------------

def cmd_user(argv: list) -> None:
    """Manage operator accounts (S7 Phase 1.75).

      argus user add [name]    create an account
      argus user list          show accounts (never any key material)
      argus user passwd [name] change a password
      argus user split         move a shared database into per-user files

    Each account's scans live in their own whole-file-encrypted database, opened
    by a key only that account's password can derive — so accounts do not merely
    hide each other's data, they cannot decrypt it.
    """
    import argparse

    p = argparse.ArgumentParser(prog="argus user")
    sub = p.add_subparsers(dest="action", required=True)
    p_add = sub.add_parser("add", help="create an operator account")
    p_add.add_argument("name", nargs="?", help="username (prompted if omitted)")
    sub.add_parser("list", help="list accounts")
    p_pw = sub.add_parser("passwd", help="change an account password")
    p_pw.add_argument("name", nargs="?", help="username (prompted if omitted)")
    sub.add_parser(
        "split", help="migrate a shared database into per-user encrypted files"
    )

    args = p.parse_args(argv)
    if args.action == "add":
        _user_add(args.name)
    elif args.action == "list":
        _user_list()
    elif args.action == "split":
        _user_split()
    else:
        _user_passwd(args.name)


def _user_split() -> None:
    """Migrate a pre-1.75 shared database into one encrypted file per operator.

    Every operator with rows in the shared database has to supply their password
    here, because their rows cannot be written into a file only their password
    can open without it. A missing one aborts before anything is written rather
    than dropping that operator's history.
    """
    import getpass
    import sqlite3

    from backend.database.db import init_db
    from backend.security import dbkey, dbsplit
    from backend.security.crypto import InvalidPassphrase

    if not dbkey.SQLCIPHER_AVAILABLE:
        print("[!] SQLCipher is not installed; there is nothing to split into.")
        print("    pip install sqlcipher3")
        sys.exit(1)

    init_db()
    if not dbsplit.needs_split():
        if dbsplit.presplit_path().exists():
            print("[*] Already split. Nothing to do.")
        else:
            print("[*] No shared database found. Nothing to do.")
        return

    con = sqlite3.connect(str(dbsplit.shared_db_path()))
    con.row_factory = sqlite3.Row
    try:
        owners = dbsplit.owners_in(con)
    finally:
        con.close()

    if not owners:
        print("[*] The shared database has no owned rows. Nothing to split.")
        return

    print(f"[*] {len(owners)} operator(s) to migrate: {', '.join(owners)}")
    print("[*] Each needs their password, or their rows cannot be re-encrypted.")
    print(f"[*] The original is kept as {dbsplit.presplit_path().name}.\n")

    credentials: dict[str, str] = {}
    for owner in owners:
        credentials[owner] = getpass.getpass(f"Password for {owner!r}: ")

    try:
        results = dbsplit.split_shared_database(credentials)
    except InvalidPassphrase:
        print("\n[!] A password was incorrect. Nothing was changed.")
        sys.exit(1)
    except dbsplit.SplitError as exc:
        print(f"\n[!] {exc}")
        sys.exit(1)

    print()
    for owner, counts in sorted(results.items()):
        detail = ", ".join(f"{n} {t}" for t, n in sorted(counts.items()) if n)
        print(f"[+] {owner}: {detail or 'nothing to move'}")
    print(f"\n[+] Done. The original is at {dbsplit.presplit_path()}.")
    print("[*] Delete it once you have confirmed the migration.")


def _user_add(name: str | None) -> None:
    """Create an account. The first one also claims the pre-accounts history."""
    import getpass

    from backend.database.db import _conn, init_db
    from backend.security import accounts, dbkey, vault
    from backend.security.migrate import claim_existing_data_for_first_user
    from backend.security.prompt import MIN_PASSPHRASE_LEN, _NO_RECOVERY_NOTICE

    init_db()
    with _conn() as con:
        first = accounts.count_users(con) == 0

    if first:
        print(_NO_RECOVERY_NOTICE)

    username = (name or input("Username: ")).strip().lower()
    password = getpass.getpass("Password: ")
    if len(password) < MIN_PASSPHRASE_LEN:
        print(f"[!] Password must be at least {MIN_PASSPHRASE_LEN} characters.")
        sys.exit(1)
    if password != getpass.getpass("Confirm password: "):
        print("[!] Those do not match. Nothing was created.")
        sys.exit(1)

    try:
        with _conn() as con:
            accounts.create_user(con, username, password)
            key = accounts.authenticate(con, username, password)
    except accounts.AccountError as exc:
        print(f"[!] {exc}")
        sys.exit(1)

    print(f"[+] Created account {username!r}.")

    if first:
        # Rows written before accounts existed belong to nobody. The first
        # account claims them, which is also when they get encrypted under a
        # real per-user key. `old_key` is whatever protected them until now:
        # the 1.5 shared vault key if one was set, else None (plaintext).
        old_key = vault.current_key()
        counts = claim_existing_data_for_first_user(username, key, old_key=old_key)
        if counts:
            detail = ", ".join(f"{n} {t}" for t, n in sorted(counts.items()))
            print(f"[+] Claimed the existing history for {username!r} ({detail}).")
            print("[*] It is now readable only by this account.")

    # S7 1.75: give the account its own encrypted database. No-op without
    # SQLCipher, which keeps `argus account create` working on an install that
    # never got the wheel.
    file_key, db_path = dbkey.ensure_user_database(username, password)
    if db_path is not None:
        print(f"[+] Created an encrypted database for {username!r}.")
        if first:
            # The claim above stamped ownership in the shared database; move
            # those rows into the encrypted file the account will actually read,
            # or the history it was just told it owns would not appear.
            from backend.security import dbsplit, userindex

            record = userindex.get_user(username)
            moved = dbsplit.adopt_shared_rows(username, record, file_key)
            if any(moved.values()):
                detail = ", ".join(f"{n} {t}" for t, n in sorted(moved.items()) if n)
                print(f"[+] Moved it into the encrypted database ({detail}).")


def _user_list() -> None:
    from backend.database.db import _conn, init_db
    from backend.security import accounts

    init_db()
    with _conn() as con:
        users = accounts.list_users(con)

    if not users:
        print("[*] No accounts yet. Create one with: argus user add")
        return
    print(f"[*] {len(users)} account(s):")
    for u in users:
        tag = "  (owns the pre-accounts history)" if u["is_first"] else ""
        print(f"      {u['username']:<20} created {u['created_at'][:19]}{tag}")


def _user_passwd(name: str | None) -> None:
    """Change a password. Rows are untouched — only the wrapper around the key."""
    import getpass

    from backend.database.db import _conn, init_db
    from backend.security import accounts
    from backend.security.crypto import InvalidPassphrase
    from backend.security.prompt import MIN_PASSPHRASE_LEN

    init_db()
    username = (name or input("Username: ")).strip().lower()
    old = getpass.getpass("Current password: ")
    new = getpass.getpass("New password: ")
    if len(new) < MIN_PASSPHRASE_LEN:
        print(f"[!] Password must be at least {MIN_PASSPHRASE_LEN} characters.")
        sys.exit(1)
    if new != getpass.getpass("Confirm new password: "):
        print("[!] Those do not match. Nothing was changed.")
        sys.exit(1)

    # The database file is re-keyed FIRST, because it is the step that can fail
    # on a file that is missing, locked or mid-write. Changing the account
    # password first and then failing here would leave an account whose new
    # password derives a file key that opens nothing — locked out of its own
    # data. This order fails safe: nothing has changed and the old password
    # still works.
    from backend.security import dbkey

    try:
        dbkey.rekey_user_database(username, old, new)
    except InvalidPassphrase:
        print("[!] incorrect username or password")
        sys.exit(1)
    except Exception as exc:  # noqa: BLE001 - reported, never swallowed
        print(f"[!] could not re-encrypt the database: {exc}")
        print("[*] Nothing was changed. The current password still works.")
        sys.exit(1)

    try:
        with _conn() as con:
            accounts.change_password(con, username, old, new)
    except (InvalidPassphrase, accounts.AccountError) as exc:
        print(f"[!] {exc}")
        sys.exit(1)
    print(f"[+] Password changed for {username!r}.")


# ---------------------------------------------------------------------------
# argus vault
# ---------------------------------------------------------------------------

def cmd_vault(argv: list) -> None:
    """Manage encryption at rest (S7 Phase 1.5).

      argus vault init      set the passphrase and encrypt existing data
      argus vault status    show whether encryption is on, without unlocking
      argus vault change    change the passphrase and re-encrypt

    `init` is the only way data becomes encrypted: Phase 1.5 is opt-in, so an
    install that never runs it keeps behaving exactly as before.
    """
    import argparse

    p = argparse.ArgumentParser(prog="argus vault")
    sub = p.add_subparsers(dest="action", required=True)
    sub.add_parser("init", help="set a passphrase and encrypt existing data")
    sub.add_parser("status", help="report whether encryption at rest is enabled")
    sub.add_parser("change", help="change the passphrase and re-encrypt the data")

    args = p.parse_args(argv)
    if args.action == "init":
        _vault_init()
    elif args.action == "status":
        _vault_status()
    else:
        _vault_change()


def _vault_status() -> None:
    """Report the vault state. Deliberately readable without the passphrase —
    "is my data encrypted?" must be answerable when you cannot get in."""
    from backend.security import vault

    if not vault.is_initialized():
        print("[*] Encryption at rest: OFF")
        print("[*] Scan data is stored in plaintext. Enable with: argus vault init")
        return

    print("[+] Encryption at rest: ON  (AES-256-GCM, Argon2id key derivation)")
    print(f"[*] Vault header: {vault.vault_path()}")


def _vault_init() -> None:
    """First-time setup: take a passphrase, then encrypt whatever is already stored."""
    from backend.security import vault
    from backend.security.migrate import encrypt_existing_database
    from backend.security.prompt import setup_passphrase_interactive

    if vault.is_initialized():
        print("[!] A vault already exists. Use 'argus vault change' to re-key it.")
        sys.exit(1)

    key = setup_passphrase_interactive()
    counts = encrypt_existing_database(key)

    if counts:
        total = sum(counts.values())
        detail = ", ".join(f"{n} {t}" for t, n in sorted(counts.items()))
        print(f"\n[+] Encrypted {total} existing rows ({detail}).")
        print("[*] No plaintext copy was kept. Lose the passphrase, lose the data.")
    else:
        print("\n[+] Encryption enabled. No existing data needed converting.")
    print("\n[*] Argus will ask for this passphrase on every launch.")


def _vault_change() -> None:
    """Re-key: new passphrase, and every stored row re-encrypted under it."""
    import getpass

    from backend.security import vault
    from backend.security.migrate import rekey_database
    from backend.security.prompt import MIN_PASSPHRASE_LEN

    if not vault.is_initialized():
        print("[!] No vault yet. Use 'argus vault init' first.")
        sys.exit(1)

    old = getpass.getpass("Current passphrase: ")
    new = getpass.getpass("New passphrase: ")
    if len(new) < MIN_PASSPHRASE_LEN:
        print(f"[!] Too short — use at least {MIN_PASSPHRASE_LEN} characters.")
        sys.exit(1)
    if new != getpass.getpass("Confirm new passphrase: "):
        print("[!] Those do not match. Nothing was changed.")
        sys.exit(1)

    try:
        # Header first, then rows. change_passphrase hands back the old key
        # precisely so the data can be moved across before it is forgotten.
        new_key, old_key = vault.change_passphrase(old, new)
    except Exception as exc:
        print(f"[!] {exc}")
        sys.exit(1)

    counts = rekey_database(old_key, new_key)
    print(f"[+] Passphrase changed; re-encrypted {sum(counts.values())} rows.")


# ---------------------------------------------------------------------------
# argus <target> [options]
# ---------------------------------------------------------------------------

def cmd_scan(args: Namespace) -> None:
    """Run a port scan (regular or decoy) with optional MAC spoofing and vuln scan."""
    target = _resolve_target(args.target)

    try:
        start_port, end_port = parse_port_range(args.ports)
    except ValueError as exc:
        print(f"[!] {exc}")
        sys.exit(1)

    # ---- MAC spoofing (optional) ----------------------------------------
    spoofed, original_mac, interface = False, None, None
    if getattr(args, "mac", None):
        spoofed, original_mac, interface = _apply_mac_spoof(args.mac)

    # ---- Scan mode: SYN / decoy / regular ---------------------------------
    # SYN and decoy are distinct engines, not modifiers on the regular scan, so
    # they branch here. SYN is checked first: it is the one mode that can refuse
    # outright (no raw layer), and that refusal should happen before any regular
    # scan setup is done.
    if getattr(args, "syn", False):
        _run_syn(target, start_port, end_port, args.timeout, args.threads)
    elif getattr(args, "decoy", None) is not None:
        _run_decoy(target, args.ports, args.decoy, args.threads, args.timeout)
    else:
        _run_regular(target, start_port, end_port, args)

    # ---- Restore MAC ------------------------------------------------------
    if spoofed and original_mac and interface and getattr(args, "restore_mac", False):
        _restore_mac(interface, original_mac)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _resolve_target(raw: str) -> str:
    if validate_ip(raw):
        return raw
    print(f"[*] Resolving hostname {raw}...")
    ip = resolve_hostname(raw)
    if not ip:
        print(f"[!] Could not resolve hostname {raw}")
        sys.exit(1)
    print(f"[*] Hostname resolved to {ip}")
    return ip


def _run_regular(target: str, start_port: int, end_port: int, args: Namespace) -> None:
    # Aggressive preset overrides timeout/threads
    timeout   = 0.3  if getattr(args, "aggressive", False) else getattr(args, "timeout",  1.0)
    threads   = 300  if getattr(args, "aggressive", False) else getattr(args, "threads",  100)
    delay     = getattr(args, "delay",      0.0)
    run_vulns = not getattr(args, "no_vulns", False)
    do_ping   = getattr(args, "ping_check", False)
    json_mode = getattr(args, "json",       False)
    recon     = getattr(args, "recon",      False)

    def log(msg: str) -> None:
        if not json_mode:
            print(msg)

    if getattr(args, "aggressive", False):
        log("[!] Aggressive mode: timeout=0.3s, threads=300")

    # Optional host liveness check
    if do_ping:
        log(f"[*] Pinging {target}...")
        alive, latency = core_scanner.ping_host(target, timeout=2.0)
        if alive:
            log(f"[+] Host is reachable ({latency} ms)")
        else:
            if not json_mode:
                print(f"[!] Host did not respond to ping. Use without --ping-check to force-scan.")
            sys.exit(1)

    log(f"[*] Starting port scan on {target}")
    log(f"[*] Scanning ports {start_port}-{end_port}")
    log(f"[*] Scan started at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    if not run_vulns:
        log("[*] Vulnerability detection disabled")
    if recon:
        log("[*] Recon depth enabled (HTTP/TLS fingerprint + reverse-DNS)")

    result = core_scanner.scan(
        target,
        start_port,
        end_port,
        timeout=timeout,
        threads=threads,
        recon=recon,
        probe_delay=delay,
    )

    if recon and result.meta.hostname:
        log(f"[*] Reverse-DNS (PTR): {result.meta.hostname}")

    # OS fingerprint
    os_hint = core_scanner.fingerprint_os(result.ports)
    if os_hint:
        log(f"[*] OS fingerprint (heuristic): {os_hint}")

    if json_mode:
        print_scan_json(result)
    else:
        print_scan_results(result)
        save_scan_txt(result)

    # Persist to SQLite (non-fatal if DB unavailable)
    try:
        from backend.database.db import save_scan
        scan_id = save_scan(result)
        log(f"[*] Scan persisted to database (id={scan_id})")
    except Exception as exc:
        log(f"[!] Warning: could not persist to database: {exc}")

    # Optional vuln report (skip in json mode — vulns are already embedded in JSON)
    if getattr(args, "vuln_scan", False) and not json_mode:
        from backend.core.vuln import generate_vuln_report
        report = generate_vuln_report(result, getattr(args, "output", None))
        print("\n" + report)


def _run_decoy(target: str, ports: str, num_decoys: int, threads: int, timeout: float) -> None:
    try:
        from backend.core.decoy import run_decoy_scan
        run_decoy_scan(target, ports, num_decoys, threads, timeout)
    except Exception as exc:
        print(f"[!] Decoy scan error: {exc}")
        sys.exit(1)


def _run_syn(target: str, start_port: int, end_port: int, timeout: float, threads: int) -> None:
    """Run a stealth SYN scan, or refuse honestly when the raw layer is missing.

    A SYN scan reports three states a connect scan cannot: `filtered` (dropped by
    a firewall) is kept distinct from `closed` (host up, nothing listening). When
    admin/Npcap is missing the wrapper raises SynScanUnavailable rather than
    downgrading to a connect scan, and we exit non-zero after printing the reason
    it carries — never a silent, weaker scan under the SYN scan's name.
    """
    from backend.core.syn import run_syn_scan, SynScanUnavailable

    ports = list(range(start_port, end_port + 1))
    print(f"[*] Starting stealth SYN scan on {target}")
    print(f"[*] Scanning ports {start_port}-{end_port} (half-open, no handshake)")

    try:
        results = run_syn_scan(target, ports, timeout=timeout, threads=threads)
    except SynScanUnavailable as exc:
        print(f"[!] SYN scan unavailable: {exc}")
        sys.exit(1)
    except Exception as exc:
        print(f"[!] SYN scan error: {exc}")
        sys.exit(1)

    open_ports     = sorted(p for p, s in results.items() if s == "open")
    filtered_ports = sorted(p for p, s in results.items() if s == "filtered")

    print(f"\n[+] Scan complete — {len(open_ports)} open, "
          f"{len(filtered_ports)} filtered, "
          f"{len(results) - len(open_ports) - len(filtered_ports)} closed")

    if open_ports:
        print("\nPORT     STATE   SERVICE")
        print("------------------------")
        from backend.core.services import get_service_name
        for port in open_ports:
            print(f"{port:<8} open    {get_service_name(port)}")

    # Filtered ports are the finding a SYN scan exists to surface (a firewall,
    # not an absent service), so name them rather than folding them into "closed".
    if filtered_ports:
        preview = ", ".join(str(p) for p in filtered_ports[:20])
        more = "" if len(filtered_ports) <= 20 else f" (+{len(filtered_ports) - 20} more)"
        print(f"\n[*] Filtered (no response — likely firewalled): {preview}{more}")


def _apply_mac_spoof(mac_arg: str):
    """Attempt MAC spoofing; returns (spoofed, original_mac, interface)."""
    try:
        from backend.core.mac import get_interface_name, spoof_mac
        interface = get_interface_name()
        vendor = None if mac_arg == "random" else mac_arg
        if interface:
            spoofed, original = spoof_mac(interface, vendor=vendor)
            return spoofed, original, interface
        print("[!] Could not determine network interface for MAC spoofing")
    except Exception as exc:
        print(f"[!] MAC spoofing error: {exc}")
    return False, None, None


def _restore_mac(interface: str, original_mac: str) -> None:
    try:
        from backend.core.mac import restore_mac
        print(f"[*] Restoring original MAC address {original_mac}...")
        restore_mac(interface, original_mac)
        print("[+] MAC address restored")
    except Exception as exc:
        print(f"[!] Could not restore MAC: {exc}")
