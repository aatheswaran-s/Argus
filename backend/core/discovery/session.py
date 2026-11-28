"""Save and load discovery sessions — the `.argus` capture file (S7 #20).

A discovery run produces a map: the set of hosts on screen, the summary stats,
and the notes/findings an operator attached to individual devices. Until now that
map lived only in the browser (or a one-shot export document) and was gone the
moment the task expired. This module makes it a file — Wireshark-style: save the
current map to a `.argus` file per engagement, reload it later, on this machine
or another.

Format — a single JSON document, chosen so the file is inspectable, diffable and
trivially round-tripped:

    {
      "argus_session": 1,                 # format version; refuse newer
      "kind": "network-discovery",
      "saved_at": "2026-08-05T15:04:05",  # local isoformat
      "meta": { ...subnet, host_count... },# free-form scan context
      "stats": { ... },                   # the summary tiles' numbers
      "nodes": [ { ...DiscoveredHost dict, "findings": [ ... ] }, ... ]
    }

**Findings are embedded, not referenced.** Each node carries its own findings,
joined from the DB at save time by the same identity key the export route uses.
The alternative — storing only a device id and re-reading findings on load —
breaks the instant the file is opened on another machine, whose DB has never seen
these devices. A capture that means something only next to the database that made
it is not a capture. Embedding costs a little size and makes the file
self-contained, which is the whole point of saving one.

Load does the inverse and nothing clever: it validates the header, refuses a
version it does not understand (rather than silently misreading a future format),
and hands back the nodes/stats/meta for the caller to render. It does **not**
write findings back into the DB — a loaded session is a view of a past network,
not a merge into the live device memory.
"""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

# The one format version this module writes and the highest it can read. A file
# whose `argus_session` exceeds this was written by a newer Argus and may use
# fields this version would drop on a resave, so load refuses it outright.
SESSION_VERSION = 1

SESSION_SUFFIX = ".argus"
SESSION_KIND = "network-discovery"


class SessionError(ValueError):
    """A `.argus` file could not be read as a session — malformed, wrong kind,
    or a format version this Argus does not understand. Carries a message fit to
    show the user; the CLI and API both surface `str(exc)` directly."""


def _join_findings(node: Dict[str, Any]) -> List[dict]:
    """Every finding attached to this node's device, by identity key.

    Uses the same `_device_identity_key(mac, ip)` join the export route uses, so
    a node with no device row (e.g. the inferred-gateway placeholder, which has
    neither a MAC nor a sighting) resolves to an unknown key and gets `[]` — the
    honest answer, not an error. Import is local so this module stays importable
    without a database (the tests build sessions from bare dicts).
    """
    from backend.database.db import _device_identity_key, get_findings

    key = _device_identity_key(
        str(node.get("mac") or "").strip(), str(node.get("ip") or "").strip()
    )
    return get_findings(key)


def build_session(
    nodes: List[Dict[str, Any]],
    stats: Optional[Dict[str, Any]] = None,
    meta: Optional[Dict[str, Any]] = None,
    *,
    embed_findings: bool = True,
) -> Dict[str, Any]:
    """Assemble the in-memory session document from a view's nodes + stats.

    `embed_findings` joins each node to its DB findings; set it False only when
    no database is available and the nodes already carry whatever findings they
    should (the round-trip tests do this). A node that already has a `findings`
    list keeps it — we never overwrite present findings with a fresh DB read,
    so re-saving a loaded session does not silently drop notes the DB no longer
    knows about.
    """
    out_nodes: List[Dict[str, Any]] = []
    for node in nodes:
        if not isinstance(node, dict):
            continue
        n = dict(node)
        if "findings" not in n:
            n["findings"] = _join_findings(n) if embed_findings else []
        out_nodes.append(n)

    return {
        "argus_session": SESSION_VERSION,
        "kind": SESSION_KIND,
        "saved_at": datetime.now().isoformat(timespec="seconds"),
        "meta": dict(meta) if isinstance(meta, dict) else {},
        "stats": dict(stats) if isinstance(stats, dict) else {},
        "nodes": out_nodes,
    }


def save_session(
    nodes: List[Dict[str, Any]],
    path: Path,
    stats: Optional[Dict[str, Any]] = None,
    meta: Optional[Dict[str, Any]] = None,
    *,
    embed_findings: bool = True,
) -> Path:
    """Write a `.argus` session file and return the path actually written.

    A path without the `.argus` suffix gets it appended, so the file is always
    recognisable by extension — the extension is the format's only at-rest
    signal. Parent directories are created. Raises the usual OSError on a write
    that genuinely cannot happen (unwritable directory); that is the caller's to
    report, not something to swallow into a half-written file.
    """
    path = Path(path)
    if path.suffix != SESSION_SUFFIX:
        path = path.with_name(path.name + SESSION_SUFFIX)
    path.parent.mkdir(parents=True, exist_ok=True)

    doc = build_session(nodes, stats, meta, embed_findings=embed_findings)
    path.write_text(_serialize_session(doc), encoding="utf-8")
    return path


def _serialize_session(doc: Dict[str, Any]) -> str:
    """Render a session document, encrypting the payload when the vault is open.

    S7 Phase 1.5. A `.argus` capture holds exactly what the database holds — the
    hosts on someone's network and the operator's findings about them — so
    encrypting the DB while writing these in the clear would leave the same data
    unprotected one directory away. It is deliberately the *most* portable file
    Argus produces, which is precisely why it needs this.

    The envelope keeps `argus_session` and `kind` readable in the clear and
    encrypts everything else. That is what lets `load_session` tell "this is an
    Argus capture you cannot open" apart from "this is not an Argus capture",
    and report the difference honestly instead of as a parse error.

    With no vault set up, the plain document is written exactly as before this
    phase — an unencrypted install keeps producing unencrypted, compatible files.
    """
    from backend.security import vault
    from backend.security.crypto import encrypt_field

    key = vault.current_key()
    if key is None:
        return json.dumps(doc, indent=2, ensure_ascii=False)

    payload = json.dumps(doc, ensure_ascii=False)
    return json.dumps(
        {
            "argus_session": doc["argus_session"],
            "kind": doc["kind"],
            "encrypted": True,
            "saved_at": doc.get("saved_at", ""),
            "payload": encrypt_field(payload, key),
        },
        indent=2,
        ensure_ascii=False,
    )


def _decrypt_session(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Unwrap an encrypted `.argus` envelope, or pass a plain document through.

    S7 Phase 1.5. Each failure is reported as the distinct thing it is, because
    "I cannot open this" and "this is broken" call for different responses from
    the operator:

    * locked vault  → the file is fine; unlock and retry.
    * wrong key     → this capture belongs to a different passphrase.
    * bad envelope  → the file itself is damaged.

    A document with no ``encrypted`` marker is a pre-1.5 (or unencrypted-install)
    capture and is returned untouched, so old files keep opening.
    """
    if not doc.get("encrypted"):
        return doc

    from backend.security import vault
    from backend.security.crypto import CipherError, decrypt_field

    key = vault.current_key()
    if key is None:
        raise SessionError(
            "this capture is encrypted — unlock Argus with your passphrase to open it"
        )

    payload = doc.get("payload")
    if not isinstance(payload, str) or not payload:
        raise SessionError("encrypted session is missing its payload")

    try:
        plaintext = decrypt_field(payload, key)
    except CipherError as exc:
        raise SessionError(
            f"could not decrypt this capture — it was saved under a different "
            f"passphrase, or the file has been modified ({exc})"
        ) from exc

    try:
        inner = json.loads(plaintext)
    except json.JSONDecodeError as exc:
        raise SessionError(f"decrypted session is not valid JSON: {exc}") from exc
    if not isinstance(inner, dict):
        raise SessionError("decrypted session is not a JSON object")
    return inner


def load_session(path: Path) -> Dict[str, Any]:
    """Read a `.argus` file into ``{"meta", "stats", "nodes", "saved_at"}``.

    Validates before trusting: the file must parse as a JSON object, name a
    format version this Argus can read, and be the discovery `kind`. A version
    from the future is refused rather than misread — resaving it here could drop
    fields this version never learned about. On success the caller gets the same
    node/stat shape a live discovery produces, ready to render.
    """
    path = Path(path)
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SessionError(f"could not read session file: {exc}") from exc

    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SessionError(f"not a valid .argus session (bad JSON): {exc}") from exc

    if not isinstance(doc, dict):
        raise SessionError("not a valid .argus session (expected a JSON object)")

    doc = _decrypt_session(doc)

    version = doc.get("argus_session")
    if not isinstance(version, int):
        raise SessionError("not an Argus session file (missing 'argus_session' version)")
    if version > SESSION_VERSION:
        raise SessionError(
            f"session was saved by a newer Argus (format v{version}); "
            f"this build reads up to v{SESSION_VERSION} — upgrade Argus to open it"
        )

    kind = doc.get("kind")
    if kind != SESSION_KIND:
        raise SessionError(
            f"unexpected session kind {kind!r} (expected {SESSION_KIND!r})"
        )

    nodes = doc.get("nodes")
    if not isinstance(nodes, list):
        raise SessionError("session has no node list")

    return {
        "saved_at": doc.get("saved_at", ""),
        "meta": doc.get("meta") if isinstance(doc.get("meta"), dict) else {},
        "stats": doc.get("stats") if isinstance(doc.get("stats"), dict) else {},
        "nodes": [n for n in nodes if isinstance(n, dict)],
    }
