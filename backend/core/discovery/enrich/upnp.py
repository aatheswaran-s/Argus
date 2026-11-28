"""UPnP description XML — one fetch, several facts (S6 6.4).

The document was already being pulled in full just to read ``<friendlyName>``;
the manufacturer/modelName beside it were parsed past and dropped.
"""
from __future__ import annotations

import html
import re
import sys

# S6 6.4: UPnP description-XML fields worth reading. The fetch already pulls
# the whole document to find <friendlyName>; these sit beside it in the same
# response, so reading them costs nothing on the wire.
_UPNP_FIELDS = ('friendlyName', 'manufacturer', 'modelName',
                'modelNumber', 'modelDescription')

# Placeholder junk shipped by firmware that never filled the field in. Measured
# on the user's own router (2026-08-04), whose modelName and serial are literal
# templating leftovers. Compared casefolded against the whole trimmed value, so
# a real model that merely *contains* one of these words survives.
_UPNP_PLACEHOLDERS = frozenset({
    '', 'unknown', 'n/a', 'na', 'none', 'null', 'nil', 'default',
    'model name', 'modelname', 'model', 'model number', 'modelnumber',
    'manufacturer', 'friendly name', 'friendlyname', 'device',
    'upnp device', 'generic', 'generic upnp device', 'example',
    'string', 'tbd', 'todo', 'xxx', 'placeholder', 'not specified',
    'insert manufacturer name here', 'insert model name here',
    'insert friendly name here', 'product', 'product name',
    '<manufacturer>', '<modelname>', 'company', 'company name',
})


def _upnp_clean(value: str) -> str:
    """Trim one description-XML field, or '' if it is placeholder junk.

    Firmware very often ships the SDK's own sample text. Returning that would
    be worse than returning nothing: a device would render a confident
    "modelName: Model Name" where the honest answer is that it never said.
    """
    value = html.unescape(value or '').strip()
    # Collapse internal whitespace/newlines the XML may carry.
    value = ' '.join(value.split())
    if len(value) > 120:
        value = value[:120].rstrip()
    if value.casefold() in _UPNP_PLACEHOLDERS:
        return ''
    return value


def parse_upnp_description(xml: str) -> dict:
    """Pull the identity fields out of a UPnP device description document.

    Pure ``str -> dict`` so it is testable against captured XML with no network
    in the loop, exactly like the 6.3 protocol parsers. Only the **first**
    occurrence of each tag is taken: a root description can embed a list of
    child ``<device>`` entries, and the root device is the one that describes
    the box itself.

    Never raises. The input is an untrusted document from a host mid-sweep, so
    this is a bounded regex read rather than an XML tree parse — an XML parser
    would hand a hostile responder entity-expansion and billion-laughs attacks
    against the scanner.
    """
    out: dict = {}
    if not xml:
        return out
    # Bound the work regardless of what the caller passed in.
    xml = xml[:65536]
    for field_name in _UPNP_FIELDS:
        m = re.search(
            rf'<{field_name}\b[^>]*>(.*?)</{field_name}\s*>',
            xml, re.IGNORECASE | re.DOTALL,
        )
        if not m:
            continue
        value = _upnp_clean(m.group(1))
        if value:
            out[field_name] = value
    return out


def _upnp_model(desc: dict) -> str:
    """Build one human model string from parsed description fields.

    ``modelName`` is the model; the manufacturer is prepended only when the
    name does not already carry it, so "Tenda" + "Tenda AC10" does not stutter.
    ``modelDescription`` is a last resort — it is prose, not an identifier, but
    on gear that leaves modelName blank it is the only model-ish string there.
    """
    name = desc.get('modelName', '') or desc.get('modelDescription', '')
    if not name:
        return ''
    make = desc.get('manufacturer', '')
    if make and not name.casefold().startswith(make.casefold()):
        name = f'{make} {name}'
    return name


def fetch_upnp_description(ip: str) -> dict:
    """Fetch and parse a device's UPnP description XML, or ``{}``.

    S6 6.4 widens the candidate list to **port 5500**, which is where the
    user's router actually serves its description — measured 2026-08-04, and
    the reason the previous list found nothing on it. The first endpoint that
    parses to any field wins; failures are silent, exactly as before.
    """
    import urllib.request
    # Resolved off the module so a test patching `network.parse_upnp_description`
    # is still the parser this fetch uses — see the shim note in core/network.py.
    _mod = sys.modules[__name__]
    for port, path in _UPNP_ENDPOINTS:
        try:
            req = urllib.request.Request(
                f'http://{ip}:{port}{path}',
                headers={'User-Agent': 'Argus/2.0'},
            )
            with urllib.request.urlopen(req, timeout=2) as resp:
                xml = resp.read(65536).decode('utf-8', errors='ignore')
        except Exception:
            continue
        desc = _mod.parse_upnp_description(xml)
        if desc:
            return desc
    return {}


# Ordered by how commonly a device serves its description there. 5500 is the
# measured Tenda/Realtek-SDK location (S6 6.4); the rest predate it and keep
# their former relative order so no device changes which endpoint answers it.
_UPNP_ENDPOINTS = (
    (49000, '/rootDesc.xml'), (5000, '/rootDesc.xml'),
    (80, '/rootDesc.xml'), (80, '/description.xml'),
    (5500, '/rootDesc.xml'), (5500, '/description.xml'),
    (5500, '/DeviceDescription.xml'),
)


def _upnp_name(ip: str) -> str:
    """Fetch UPnP friendlyName from router / smart device description XML."""
    return sys.modules[__name__].fetch_upnp_description(ip).get('friendlyName', '')
