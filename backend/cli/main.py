"""Argus CLI entry point.

Same flags as v1 backend.py; adds `argus gui` subcommand.
No subprocess calls — all dispatch is in-process via backend.cli.commands.
"""
from __future__ import annotations

import sys
import argparse

from backend.cli.commands import (
    cmd_scan, cmd_gui, cmd_sync_vulns, cmd_session, cmd_vault, cmd_user,
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="argus",
        description="Argus — Network Scanner & Security Dashboard",
        formatter_class=argparse.RawTextHelpFormatter,
    )

    # Scanning Options
    parser.add_argument("target", nargs="?", help="Target IP address or hostname")
    parser.add_argument(
        "-p", "--ports", default="1-1024",
        help="Port range to scan (e.g. 1-1024 or 80,443,8080)  [default: 1-1024]",
    )

    scan_grp = parser.add_argument_group("Scanning Options")
    scan_grp.add_argument("-t", "--timeout", type=float, default=1.0,
                          help="Connection timeout in seconds  [default: 1.0]")
    scan_grp.add_argument("-T", "--threads", type=int, default=100,
                          help="Number of threads  [default: 100]")
    scan_grp.add_argument("--delay", type=float, default=0.0, metavar="SECS",
                          help="Probe delay per thread in seconds — slows scan, reduces IDS noise  [default: 0]")
    scan_grp.add_argument("--ping-check", action="store_true",
                          help="Ping host before scanning; abort if unreachable")
    scan_grp.add_argument("--aggressive", action="store_true",
                          help="Aggressive preset: timeout=0.3s, threads=300 (noisy, fast)")
    scan_grp.add_argument("--recon", action="store_true",
                          help="Recon depth: parse HTTP server/title + TLS cert detail, resolve reverse-DNS")
    scan_grp.add_argument("-D", "--decoy", nargs="?", type=int, const=5, metavar="NUM",
                          help="Decoy scan — optional number of decoys  [default: 5]")
    scan_grp.add_argument("-S", "--syn", action="store_true",
                          help="Stealth SYN (half-open) scan — reports open/closed/filtered; needs admin + Npcap, refuses if missing")

    mac_grp = parser.add_argument_group("MAC Spoofing Options")
    mac_grp.add_argument("-m", "--mac", nargs="?", const="random", metavar="VENDOR",
                         help="Spoof MAC (optional: Apple, Cisco, Dell … — omit for random)")
    mac_grp.add_argument("-r", "--restore-mac", action="store_true",
                         help="Restore original MAC address after scan")

    vuln_grp = parser.add_argument_group("Vulnerability Scanning Options")
    vuln_grp.add_argument("-v", "--vuln-scan", action="store_true",
                          help="Generate vulnerability report for open ports")
    vuln_grp.add_argument("--no-vulns", action="store_true",
                          help="Disable per-port vulnerability matching (faster scans)")
    vuln_grp.add_argument("-o", "--output", metavar="FILE",
                          help="Custom output path for vulnerability report")

    out_grp = parser.add_argument_group("Output Options")
    out_grp.add_argument("--json", action="store_true",
                         help="Output results as JSON to stdout — suppresses all other output (pipe-friendly)")

    return parser


def main() -> None:
    # Handle subcommands before argparse to avoid positional-arg collision
    if len(sys.argv) > 1 and sys.argv[1] == "gui":
        cmd_gui()
        return
    if len(sys.argv) > 1 and sys.argv[1] == "sync-vulns":
        cmd_sync_vulns()
        return
    if len(sys.argv) > 1 and sys.argv[1] == "session":
        cmd_session(sys.argv[2:])
        return
    if len(sys.argv) > 1 and sys.argv[1] == "vault":
        cmd_vault(sys.argv[2:])
        return
    if len(sys.argv) > 1 and sys.argv[1] == "user":
        cmd_user(sys.argv[2:])
        return

    parser = _build_parser()
    args = parser.parse_args()

    if not args.target:
        parser.print_help()
        sys.exit(1)

    _report_data_migration(args)
    _unlock_or_exit(args)
    cmd_scan(args)


def _unlock_or_exit(args: argparse.Namespace) -> None:
    """Open the encrypted store before scanning, or exit with a clear reason.

    S7 Phase 1.5. Silent and behaviour-preserving on an install with no
    passphrase set: `ensure_unlocked` returns False and the scan proceeds
    exactly as it did before this phase, so `--help` and normal output are
    unchanged for anyone who has not opted in.

    A wrong or missing passphrase exits non-zero rather than scanning into a
    database it cannot read. The message goes to stderr so `--json` stdout stays
    a clean document even on failure.
    """
    quiet = getattr(args, "json", False)
    try:
        # Accounts first (1.75). When any exist, they are the gate and the
        # shared vault is not consulted — a per-user key supersedes it.
        # `ensure_logged_in` returns False on an install with no accounts,
        # which falls through to 1.5's single-passphrase check.
        from backend.security.prompt import ensure_logged_in, ensure_unlocked
        if not ensure_logged_in(quiet=quiet):
            ensure_unlocked(quiet=quiet)
    except Exception as exc:
        print(f"[!] {exc}", file=sys.stderr)
        sys.exit(2)


def _report_data_migration(args: argparse.Namespace) -> None:
    """Tell the user once if their data was moved out of the project tree.

    S7 #4 relocates runtime data to the OS user-data dir. Moving a pentester's
    scan history without saying so would be its own honesty failure — the files
    are simply not where they were, and nothing on screen would explain it.

    Deliberately silent when there was nothing to move (the overwhelmingly
    common case, since the migration runs at most once) and under ``--json``,
    whose contract is that stdout carries nothing but the JSON document.
    """
    if getattr(args, "json", False):
        return
    try:
        from backend.config.settings import Settings
        moved = Settings.migrate_legacy_data()
        if not moved:
            return
        summary = ", ".join(f"{n} {kind}" for kind, n in sorted(moved.items()))
        print(f"[*] Moved existing data ({summary}) to {Settings.USER_DATA_DIR}")
        print(f"[*] The originals are untouched in {Settings.LEGACY_RUNTIME_DIR}\n")
    except Exception:
        # A notice is a courtesy; failing to print it must never stop a scan.
        pass


if __name__ == "__main__":
    main()
