"""Download the self-hosted frontend vendor assets.

`frontend/static/vendor/` is tracked in git (Session 5 Phase 7), so a fresh
clone already has Bootstrap, Bootstrap Icons, Chart.js and Tabulator, and the
dashboard renders fully styled with no setup step. This script is optional —
run it to bump a vendored library to a newer version:

    python scripts/fetch_vendor.py --force

Argus is offline-first at runtime — this script is the *only* thing that reaches
the network for frontend assets, and only when you run it deliberately. Existing
files are skipped unless --force is passed.

Fonts (Inter, JetBrains Mono) and Bootstrap Icons' webfonts are not fetched here;
they ship in the repo layout already (tracked directly) or are downloaded with
their CSS.
"""
from __future__ import annotations

import argparse
import sys
import urllib.request
from pathlib import Path

_VENDOR = Path(__file__).parent.parent / "frontend" / "static" / "vendor"

# rel-path-under-vendor/ → URL
ASSETS: dict[str, str] = {
    "bootstrap/bootstrap.min.css":
        "https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css",
    "bootstrap/bootstrap.bundle.min.js":
        "https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js",
    # Icons are NOT fetched. `vendor/lucide/lucide.css` is generated from the
    # icon map in scripts/build_icons.py — run that instead. Bootstrap Icons
    # (a 384 KB webfont for the 81 glyphs Argus used) was dropped in S7 P4 #13.
    # Chart.js was dropped in S7 P5 #2: the dashboard's two canvases became a
    # ranked, risk-coloured list that needs no charting library, and it was the
    # only consumer. Nothing self-hosted is left to fetch for it.
    "tabulator/tabulator.min.js":
        "https://unpkg.com/tabulator-tables@6.2.5/dist/js/tabulator.min.js",
    "tabulator/tabulator.min.css":
        "https://unpkg.com/tabulator-tables@6.2.5/dist/css/tabulator.min.css",
    "tabulator/tabulator_bootstrap5.min.css":
        "https://unpkg.com/tabulator-tables@6.2.5/dist/css/tabulator_bootstrap5.min.css",
}


def fetch(rel: str, url: str, force: bool) -> str:
    dest = _VENDOR / rel
    if dest.exists() and not force:
        return "skip"
    dest.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(url, timeout=60) as resp:
        data = resp.read()
    if not data:
        raise RuntimeError(f"empty response from {url}")
    dest.write_bytes(data)
    return f"{len(data) // 1024} KB"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--force", action="store_true",
                    help="re-download assets that already exist")
    args = ap.parse_args()

    # The status glyphs below are non-ASCII, and a Windows console defaults to
    # cp1252, which cannot encode them. Without this, a *successful* download
    # dies on its own success message. Guarded because reconfigure() needs
    # 3.7+ and stdout may be replaced by something that lacks it.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, OSError):
            pass

    failed = []
    for rel, url in ASSETS.items():
        # Only the download belongs in the try. Printing used to live here too,
        # so an encoding error on the success line was caught below and
        # reported as a failed asset — the fetch had actually worked.
        try:
            status = fetch(rel, url, args.force)
        except Exception as exc:
            print(f"  x {rel:48} {exc}", file=sys.stderr)
            failed.append(rel)
            continue
        print(f"  {'+' if status != 'skip' else '.'} {rel:48} {status}")

    if failed:
        print(f"\n{len(failed)} asset(s) failed. The dashboard needs all of them "
              f"to render correctly - re-run to retry.", file=sys.stderr)
        return 1
    print(f"\nVendor assets ready in {_VENDOR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
