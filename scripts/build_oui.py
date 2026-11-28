"""Parse the IEEE OUI CSV into a compact offline lookup file for Argus.

Regenerating the bundled vendor database (data/oui/oui.tsv):

    curl -o oui_raw.csv https://standards-oui.ieee.org/oui/oui.csv
    python scripts/build_oui.py            # reads ./oui_raw.csv, writes ./oui.tsv
    mv oui.tsv data/oui/oui.tsv

The output is committed to the repo so runtime lookups are fully offline — the
IEEE fetch is only needed when refreshing the database.

Output format: one entry per line, tab-separated:
    AABBCC<TAB>Vendor Name

- Prefix is the 6-hex-digit OUI, uppercase, no separators (matches how we
  normalize a scanned MAC before lookup in core/oui.py).
- Vendor name is the IEEE "Organization Name", lightly cleaned so it reads like
  a brand ("Apple, Inc." -> "Apple") without losing correctness for the long tail.
"""
from __future__ import annotations

import csv
import re
import sys

SRC = "oui_raw.csv"
OUT = "oui.tsv"

# Common corporate suffixes to strip for readability. Order matters (longest first).
_SUFFIXES = [
    ", inc.", ", inc", " inc.", " inc",
    ", ltd.", ", ltd", " ltd.", " ltd", " limited",
    ", llc", " llc", ", co., ltd.", " co., ltd.", " co.,ltd.", " co., ltd",
    " corporation", " corp.", " corp", " gmbh", " s.a.", " s.a", " a/s",
    " co., ltd", " technologies", " technology", " electronics",
    " international", " incorporated", " company",
]

# A small set of high-value brand normalizations so the most common consumer
# devices show a clean, recognizable name regardless of the IEEE spelling.
_CANON = {
    "apple": "Apple",
    "samsung": "Samsung",
    "google": "Google",
    "amazon": "Amazon",
    "microsoft": "Microsoft",
    "intel": "Intel",
    "cisco": "Cisco",
    "huawei": "Huawei",
    "xiaomi": "Xiaomi",
    "sony": "Sony",
    "lg": "LG",
    "dell": "Dell",
    "hewlett": "HP",
    "hp": "HP",
    "lenovo": "Lenovo",
    "asus": "ASUS",
    "tp-link": "TP-Link",
    "netgear": "NETGEAR",
    "d-link": "D-Link",
    "ubiquiti": "Ubiquiti",
    "raspberry": "Raspberry Pi",
    "espressif": "Espressif (ESP)",
    "nintendo": "Nintendo",
    "roku": "Roku",
    "oneplus": "OnePlus",
    "oppo": "OPPO",
    "vivo": "vivo",
    "motorola": "Motorola",
    "nokia": "Nokia",
    "realme": "realme",
}


def clean(name: str) -> str:
    n = name.strip().strip('"').strip()
    if not n:
        return ""
    low = n.lower()
    for key, canon in _CANON.items():
        if low.startswith(key):
            return canon

    # Cut everything from the first corporate-suffix token onward. This handles
    # both trailing suffixes and mid-string noise like
    # "Tenda Technology Co.,Ltd.Dongguan branch" -> "Tenda Technology".
    # \b won't fire before a comma with no space, so match the token start
    # loosely and allow an optional leading comma.
    cut = re.compile(
        r"[\s,]*\b("
        r"inc|incorporated|corp|corporation|co|company|ltd|limited|llc|"
        r"gmbh|s\.?a|a/s|plc|pty|technologies|technology|electronics|"
        r"international"
        r")\b",
        re.IGNORECASE,
    )
    m = cut.search(n)
    if m and m.start() > 0:
        n = n[: m.start()]

    n = re.sub(r"\s+", " ", n).strip(" ,.")
    return n


def main() -> int:
    seen: dict[str, str] = {}
    with open(SRC, newline="", encoding="utf-8", errors="ignore") as f:
        reader = csv.reader(f)
        header = next(reader, None)
        for row in reader:
            if len(row) < 3:
                continue
            registry, assignment, org = row[0], row[1], row[2]
            prefix = assignment.strip().upper().replace(":", "").replace("-", "")
            if len(prefix) != 6 or not re.fullmatch(r"[0-9A-F]{6}", prefix):
                continue
            vendor = clean(org)
            if not vendor:
                continue
            seen[prefix] = vendor

    with open(OUT, "w", encoding="utf-8") as f:
        for prefix in sorted(seen):
            f.write(f"{prefix}\t{seen[prefix]}\n")

    print(f"parsed {len(seen)} OUI prefixes -> {OUT}")
    # sanity: show a few well-known ones
    for p in ("286FB9", "F0D2F1", "3C5AB4", "B827EB"):
        print(f"  {p} -> {seen.get(p, '(missing)')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
