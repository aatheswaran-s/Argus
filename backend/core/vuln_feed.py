"""Offline-syncable vulnerability feed + fuzzy version matcher.

Design notes
------------
Feed source: **NVD 2.0 REST API**, filtered by CPE (`virtualMatchString`) to the
handful of network-service products Argus actually fingerprints (Apache, nginx,
OpenSSH, vsftpd, ProFTPD, OpenSSL, Samba, MySQL, ...).  This keeps the local feed
small and relevant instead of mirroring all of NVD, and — unlike OSV, which is
package-ecosystem oriented (npm/PyPI/...) — NVD carries native version *ranges*
and CVSS scores for these daemon products, which is exactly what banner matching
needs.  The CISA **Known Exploited Vulnerabilities** catalog is synced alongside
so matched CVEs can be flagged as actively exploited.

Offline-first contract
-----------------------
`sync_feed()` (invoked by `argus sync-vulns`) is the ONLY function here that
touches the network.  Everything else — `load_feed()`, `match_banner()` — reads
only the local `data/vuln_feed/feed.json`.  A scan therefore never calls out.
If no feed has been synced yet, `load_feed()` returns ``None`` and the caller
falls back to the built-in stub, so the tool still works fully offline.

Sync is resilient: the new feed is assembled entirely in memory and only written
via a temp-file + atomic ``os.replace`` once complete, so a network failure
mid-sync never corrupts the existing local feed.
"""
from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

from packaging.version import InvalidVersion, Version

from backend.core.models import Vulnerability


# ---------------------------------------------------------------------------
# Product registry — the network-service software Argus fingerprints.
# `key`      : how the product is keyed inside feed.json
# `title`    : human-readable label used in the Vulnerability name
# `keywords` : lowercase banner substrings that identify the product
# `cpe`      : NVD virtualMatchString prefix (cpe:2.3:a:<vendor>:<product>)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ProductSpec:
    key: str
    title: str
    keywords: tuple
    cpe: str


_PRODUCTS: List[ProductSpec] = [
    ProductSpec("apache:http_server", "Apache HTTP Server", ("apache/", "apache "),
                "cpe:2.3:a:apache:http_server"),
    ProductSpec("nginx:nginx", "nginx", ("nginx",),
                "cpe:2.3:a:nginx:nginx"),
    ProductSpec("openbsd:openssh", "OpenSSH", ("openssh",),
                "cpe:2.3:a:openbsd:openssh"),
    ProductSpec("vsftpd:vsftpd", "vsftpd", ("vsftpd",),
                "cpe:2.3:a:vsftpd_project:vsftpd"),
    ProductSpec("proftpd:proftpd", "ProFTPD", ("proftpd",),
                "cpe:2.3:a:proftpd:proftpd"),
    ProductSpec("openssl:openssl", "OpenSSL", ("openssl",),
                "cpe:2.3:a:openssl:openssl"),
    ProductSpec("samba:samba", "Samba", ("samba",),
                "cpe:2.3:a:samba:samba"),
    ProductSpec("oracle:mysql", "MySQL", ("mysql",),
                "cpe:2.3:a:oracle:mysql"),
    ProductSpec("pureftpd:pure-ftpd", "Pure-FTPd", ("pure-ftpd",),
                "cpe:2.3:a:pureftpd:pure-ftpd"),
    ProductSpec("isc:bind", "ISC BIND", ("bind",),
                "cpe:2.3:a:isc:bind"),
]

# NVD carries products under several vendor CPEs over time; the matcher keys by
# ProductSpec.key so the exact vendor slug used at sync time doesn't matter here.


# ---------------------------------------------------------------------------
# Feed location
# ---------------------------------------------------------------------------

def feed_dir() -> Path:
    from backend.config.settings import Settings
    return Settings.VULN_FEED_DIR


def feed_file() -> Path:
    return feed_dir() / "feed.json"


# ---------------------------------------------------------------------------
# Feed loading (local only — never hits the network)
# ---------------------------------------------------------------------------

_cache: dict = {"path": None, "mtime": None, "data": None}


def clear_cache() -> None:
    _cache.update(path=None, mtime=None, data=None)


def load_feed() -> Optional[dict]:
    """Return the locally-synced feed dict, or ``None`` if none has been synced.

    Cached on (path, mtime) so repeated scans don't re-parse the file.
    """
    path = feed_file()
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return None

    if _cache["path"] == path and _cache["mtime"] == mtime:
        return _cache["data"]

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None

    _cache.update(path=path, mtime=mtime, data=data)
    return data


# ---------------------------------------------------------------------------
# Version handling
# ---------------------------------------------------------------------------

_VER_RE = re.compile(r"\d+(?:\.\d+){0,3}")


def coerce_version(raw: Optional[str]) -> Optional[Version]:
    """Best-effort parse of a possibly-messy version string (e.g. '7.2p2')."""
    if not raw:
        return None
    m = _VER_RE.search(str(raw))
    if not m:
        return None
    try:
        return Version(m.group(0))
    except InvalidVersion:
        return None


def extract_banner_version(banner: str, spec: ProductSpec) -> Optional[str]:
    """Pull the version token that follows a product keyword in *banner*.

    e.g. 'Apache/2.4.49 (Unix)' -> '2.4.49', 'SSH-2.0-OpenSSH_7.2p2' -> '7.2'.
    Requires at least major.minor so a bare '1' never matches.
    """
    low = banner.lower()
    for kw in spec.keywords:
        idx = low.find(kw)
        if idx == -1:
            continue
        window = banner[idx + len(kw): idx + len(kw) + 16]
        m = re.search(r"[ /_v:-]*(\d+(?:\.\d+){1,3})", window)
        if m:
            return m.group(1)
    return None


def _version_in_range(v: Version, r: dict) -> bool:
    """True if *v* satisfies a single normalised range dict.

    Conservative: a range with no bounds and no exact version (i.e. an
    "all versions" wildcard cpeMatch) is treated as a non-match to avoid
    flagging every version of a product.
    """
    exact = r.get("exact")
    if exact:
        ev = coerce_version(exact)
        return ev is not None and v == ev

    start = r.get("start")
    end = r.get("end")
    if not start and not end:
        return False

    if start:
        sv = coerce_version(start)
        if sv is None:
            return False
        if r.get("start_incl"):
            if v < sv:
                return False
        elif v <= sv:
            return False

    if end:
        ev = coerce_version(end)
        if ev is None:
            return False
        if r.get("end_incl"):
            if v > ev:
                return False
        elif v >= ev:
            return False

    return True


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------

def match_banner(banner: str, feed: Optional[dict] = None) -> List[Vulnerability]:
    """Match a service banner against the local feed and return Vulnerabilities.

    Matching is purely product-keyword + version-range based, so a banner like
    'Apache/2.4.49' matches a CVE whose affected range is '2.4.0 <= v < 2.4.51'
    without any literal substring of the CVE data appearing in the banner.
    """
    if feed is None:
        feed = load_feed()
    if not feed:
        return []

    products: Dict[str, list] = feed.get("products", {})
    kev: set = set(feed.get("kev", []))
    out: List[Vulnerability] = []
    seen: set = set()

    for spec in _PRODUCTS:
        entries = products.get(spec.key)
        if not entries:
            continue
        if not any(kw in banner.lower() for kw in spec.keywords):
            continue
        ver_str = extract_banner_version(banner, spec)
        v = coerce_version(ver_str)
        if v is None:
            continue

        for entry in entries:
            cve = entry.get("cve", "")
            if cve in seen:
                continue
            ranges = entry.get("ranges", [])
            if not any(_version_in_range(v, r) for r in ranges):
                continue
            seen.add(cve)
            is_kev = cve in kev
            desc = entry.get("description", "")
            if is_kev:
                desc = f"[KNOWN EXPLOITED] {desc}".strip()
            out.append(
                Vulnerability(
                    name=f"{spec.title} {ver_str} — {cve}",
                    cve=cve,
                    description=desc,
                    confirmed=is_kev,           # exploited-in-wild => high confidence
                    cvss=entry.get("cvss"),
                    severity=entry.get("severity", ""),
                    kev=is_kev,
                )
            )

    return out


# ===========================================================================
# SYNC  — the only code below that touches the network
# ===========================================================================

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

_HTTP_TIMEOUT = 60


def _http_get_json(url: str, params: Optional[dict] = None) -> dict:
    """GET *url* and parse JSON. Uses requests if present, else urllib."""
    try:
        import requests  # type: ignore

        headers = {"User-Agent": "Argus-Scanner/1.0"}
        key = os.environ.get("NVD_API_KEY")
        if key:
            headers["apiKey"] = key
        resp = requests.get(url, params=params, headers=headers, timeout=_HTTP_TIMEOUT)
        resp.raise_for_status()
        return resp.json()
    except ImportError:
        import urllib.parse
        import urllib.request

        full = url
        if params:
            full = f"{url}?{urllib.parse.urlencode(params)}"
        req = urllib.request.Request(full, headers={"User-Agent": "Argus-Scanner/1.0"})
        with urllib.request.urlopen(req, timeout=_HTTP_TIMEOUT) as r:  # noqa: S310
            return json.loads(r.read().decode("utf-8"))


def _severity_from_score(score: float) -> str:
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0.0:
        return "Low"
    return ""


def _extract_cvss(metrics: dict) -> tuple:
    """Return (score, severity) preferring CVSS v3.1 > v3.0 > v2."""
    for key in ("cvssMetricV31", "cvssMetricV30"):
        items = metrics.get(key) or []
        if items:
            data = items[0].get("cvssData", {})
            score = data.get("baseScore")
            sev = (data.get("baseSeverity") or "").title()
            if score is not None:
                return float(score), sev or _severity_from_score(float(score))
    items = metrics.get("cvssMetricV2") or []
    if items:
        data = items[0].get("cvssData", {})
        score = data.get("baseScore")
        if score is not None:
            sev = (items[0].get("baseSeverity") or "").title()
            return float(score), sev or _severity_from_score(float(score))
    return None, ""


def _parse_ranges(configurations: list, cpe_prefix: str) -> List[dict]:
    """Normalise NVD cpeMatch constraints for *cpe_prefix* into range dicts."""
    ranges: List[dict] = []
    prefix = cpe_prefix.lower()
    for cfg in configurations or []:
        for node in cfg.get("nodes", []) or []:
            for cm in node.get("cpeMatch", []) or []:
                if not cm.get("vulnerable"):
                    continue
                criteria = (cm.get("criteria") or "").lower()
                if not criteria.startswith(prefix):
                    continue
                r: dict = {}
                if "versionStartIncluding" in cm:
                    r["start"] = cm["versionStartIncluding"]
                    r["start_incl"] = True
                elif "versionStartExcluding" in cm:
                    r["start"] = cm["versionStartExcluding"]
                    r["start_incl"] = False
                if "versionEndIncluding" in cm:
                    r["end"] = cm["versionEndIncluding"]
                    r["end_incl"] = True
                elif "versionEndExcluding" in cm:
                    r["end"] = cm["versionEndExcluding"]
                    r["end_incl"] = False
                if not r:
                    # No range bounds — maybe an exact pinned version in the CPE.
                    parts = criteria.split(":")
                    # cpe:2.3:a:vendor:product:VERSION:...
                    if len(parts) > 5 and parts[5] not in ("*", "-"):
                        r["exact"] = parts[5]
                if r:
                    ranges.append(r)
    return ranges


def _fetch_product(spec: ProductSpec, log) -> List[dict]:
    """Fetch and normalise all CVEs affecting *spec* from the NVD API."""
    entries: List[dict] = []
    start_index = 0
    total = None
    while total is None or start_index < total:
        params = {
            "virtualMatchString": spec.cpe,
            "resultsPerPage": 2000,
            "startIndex": start_index,
        }
        data = _http_get_json(NVD_API, params)
        total = data.get("totalResults", 0)
        vulns = data.get("vulnerabilities", []) or []
        for item in vulns:
            cve = item.get("cve", {})
            cid = cve.get("id")
            if not cid:
                continue
            ranges = _parse_ranges(cve.get("configurations", []), spec.cpe)
            if not ranges:
                continue  # skip CVEs we can't version-scope (avoids false positives)
            desc = ""
            for d in cve.get("descriptions", []):
                if d.get("lang") == "en":
                    desc = d.get("value", "")
                    break
            score, sev = _extract_cvss(cve.get("metrics", {}))
            entries.append({
                "cve": cid,
                "cvss": score,
                "severity": sev,
                "description": desc[:300],
                "ranges": ranges,
            })
        got = len(vulns)
        start_index += got if got else 2000
        log(f"    {spec.key}: {min(start_index, total or start_index)}/{total} CVEs")
        if got == 0:
            break
        # Respect NVD rate limits (5 req / 30s unpaid; 50 / 30s with key).
        time.sleep(0.8 if os.environ.get("NVD_API_KEY") else 6.5)
    return entries


def _fetch_kev(log) -> List[str]:
    data = _http_get_json(KEV_URL)
    ids = [v.get("cveID") for v in data.get("vulnerabilities", []) if v.get("cveID")]
    log(f"    CISA KEV: {len(ids)} exploited CVEs")
    return ids


def sync_feed(log=print) -> dict:
    """Download a fresh feed from NVD + CISA KEV and write it atomically.

    Returns a summary dict. Raises on total failure (leaving any existing
    local feed untouched, since the new feed is only written once fully built).
    """
    from datetime import datetime, timezone

    log("[*] Syncing CISA Known Exploited Vulnerabilities catalog...")
    kev = _fetch_kev(log)

    log("[*] Syncing NVD CVE data for fingerprinted products...")
    products: Dict[str, list] = {}
    failures: List[str] = []
    for spec in _PRODUCTS:
        try:
            products[spec.key] = _fetch_product(spec, log)
        except Exception as exc:  # noqa: BLE001 — one product failing is non-fatal
            failures.append(spec.key)
            log(f"[!] Failed to fetch {spec.key}: {exc}")

    total_cves = sum(len(v) for v in products.values())
    if total_cves == 0:
        raise RuntimeError("no CVE data fetched — leaving existing feed intact")

    feed = {
        "synced_at": datetime.now(timezone.utc).isoformat(),
        "source": "NVD 2.0 API + CISA KEV",
        "kev": kev,
        "products": products,
    }

    # Atomic write: temp file in the same dir + os.replace.
    d = feed_dir()
    d.mkdir(parents=True, exist_ok=True)
    tmp = d / "feed.json.tmp"
    tmp.write_text(json.dumps(feed, indent=1), encoding="utf-8")
    os.replace(tmp, feed_file())
    clear_cache()

    return {
        "products": len([k for k, v in products.items() if v]),
        "total_cves": total_cves,
        "kev": len(kev),
        "failures": failures,
        "path": str(feed_file()),
    }
