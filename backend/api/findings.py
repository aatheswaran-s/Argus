"""Findings **page** — every issue in the project, worst first (S8 P5).

Route map:

    GET  /findings                    the findings index, scoped to the project
    POST /findings/{key}/state        resolve or reopen one finding

Why this page exists
--------------------
A vulnerability has only ever been reachable through the scan that found it.
That makes the obvious question — "what is still wrong in this engagement?" —
answerable only by opening scans one at a time and holding the answer in your
head. The data has been there since Argus' first release; this is the page that
reads it by *problem* rather than by *run*.

One row per finding, not per observation
----------------------------------------
A host scanned eight times with the same open telnet port is one finding seen
eight times, not eight findings. `get_all_findings` groups by identity (host +
port + name) and reports the newest observation of each, because severity and
CVSS can change between scans as the feed updates and the latest reading is the
one to act on.

Resolve state, and why it is not on the vulnerability row
---------------------------------------------------------
"Mark resolved" is only meaningful if it survives the next scan. A
`vulnerabilities` row belongs to one scan, so state stored there would mean
"resolved in scan #541" and the next rescan would resurrect everything the
operator just closed. State therefore hangs off the *identity* in
`finding_state` — see that table's comment in `schema.sql` for why the
alternative (updating the previous row in place) was rejected: it would leave
the newer scan owning no rows and break the Hosts page timeline.

Honesty
-------
Nothing here auto-resolves. A finding the latest scan no longer reports is
marked `stale` and surfaced for the operator to close, because Argus cannot
distinguish "fixed" from "the host was down when we looked". Potential findings
carry the same banner-inference warning the dashboard and host detail already
show, in the same words.
"""
from __future__ import annotations

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from backend.api.projects import _safe_next, scope_project_id
from backend.core.risk import service_risk
from backend.database.db import (
    FINDING_STATES,
    SEVERITY_RANK,
    SEVERITY_UNRATED,
    get_all_findings,
    get_project,
    set_finding_state,
)

router = APIRouter()

# Severity -> the `pill-sev-*` suffix the host detail pane already uses. Mapped
# rather than lowercased straight into a class name so this page cannot emit a
# class no stylesheet defines, and so an unrated finding lands on `unknown`
# instead of silently rendering unstyled.
#
# This is `risk.py`'s vocabulary (`None|Low|Medium|High|Critical`), not a second
# scale: `risk_bucket` turns a *count* into those labels for the hosts page,
# while a finding's own `severity` column already holds one per row. `none`
# maps to `unknown` rather than a green pill — see `severity_class`.
_SEVERITY_CLASS: dict[str, str] = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
}


def severity_class(severity: str) -> str:
    """The `pill-sev-*` suffix for one finding's severity.

    Anything unrecognised — including a missing severity and the literal
    "None" — is `unknown`, never green. A finding the feed could not rate is not
    evidence of low risk, and colouring it as though it were would be the same
    lie `service_risk` refuses to tell about an unrecognised service.
    """
    return _SEVERITY_CLASS.get((severity or "").strip().lower(), "unknown")


def _decorate(finding: dict) -> dict:
    """Add the presentation fields the template must not compute itself.

    Classification lives in one place for the same reason it does on the hosts
    page: three templates deriving their own colours is how the pre-`risk`
    dashboard and reports drifted apart.
    """
    finding["severity_class"] = severity_class(finding.get("severity", ""))
    finding["service_class"] = service_risk(finding.get("service") or "")
    finding["is_open"] = finding.get("state") != "resolved"
    # The sort key for the severity column, as a number. Sorting the *label*
    # puts "Critical" after "High" alphabetically — backwards in the one column
    # this page exists to rank by. Shared with the server-side ordering so the
    # client cannot re-sort into a different answer than the page arrived in.
    finding["sev_rank"] = SEVERITY_RANK.get(
        (finding.get("severity") or "").strip().lower(), SEVERITY_UNRATED
    )
    return finding


@router.get("/findings", response_class=HTMLResponse)
async def findings_index(request: Request, q: str = "", filter: str = ""):
    """Every finding in the current project, worst first.

    Server-rendered complete, like `/hosts` and `/projects`: filtering and
    sorting run over rows already in the page, so with JavaScript off the table
    still lists everything. Resolved findings are fetched too rather than
    filtered in SQL — the counts above the table have to state how many there
    are, and a filter that hides the row it is counting cannot.
    """
    project = scope_project_id(request)
    findings = [_decorate(f) for f in get_all_findings(project=project)]

    counts = {
        "all": len(findings),
        "open": sum(1 for f in findings if f["is_open"]),
        "confirmed": sum(1 for f in findings if f["is_open"] and f["confirmed"]),
        "resolved": sum(1 for f in findings if not f["is_open"]),
        "stale": sum(1 for f in findings if f["is_open"] and f["stale"]),
    }

    return request.app.state.templates.TemplateResponse(
        request,
        "findings.html",
        {
            "active": "findings",
            "findings": findings,
            "counts": counts,
            "query": q,
            "active_filter": (
                filter if filter in ("open", "confirmed", "resolved") else "all"
            ),
            # Named so the empty state can say *which* project is clean, rather
            # than "no findings" — which, on a filtered page, is a claim about
            # the whole database that is not true.
            "scoped_project": get_project(project) if project else None,
        },
    )


@router.post("/findings/{identity_key}/state")
async def update_state(identity_key: str, request: Request,
                       state: str = Form(""), note: str = Form(""),
                       host: str = Form(""), port: str = Form(""),
                       name: str = Form(""), next: str = Form("/findings")):
    """Resolve or reopen one finding.

    The identity key is the finding's own hash, and `set_finding_state` scopes
    every write by owner — so a key belonging to another account writes a row
    that account can never read, rather than modifying theirs.

    `host`/`port`/`name` ride along from the form so the stored row can name
    what was closed even after the scan that found it is deleted. They are
    display copies; the identity is already in the key, so a forged value
    changes what a resolved row *says*, never which finding it resolves.

    Redirects either way, and to the same place. Reporting "no such finding"
    for one key and success for another would confirm which identities exist.
    """
    if state in FINDING_STATES:
        set_finding_state(
            identity_key,
            state,
            host=host,
            # Blank rather than 0 for a host-level finding: `finding_identity`
            # treats None and 0 as different identities, so guessing here would
            # store the wrong one against the key.
            port=int(port) if port.strip().isdigit() else None,
            name=name,
            note=note,
        )

    # `_safe_next` is the switcher's own guard, reused rather than reimplemented:
    # a form field that reaches `Location:` unchecked is an open redirect, and
    # two copies of that check are two chances for one of them to be wrong.
    return RedirectResponse(url=_safe_next(next, default="/findings"), status_code=303)
