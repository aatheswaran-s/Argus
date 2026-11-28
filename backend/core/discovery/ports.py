"""The two port lists, and the invariant that binds them.

Their own module because a tier (liveness) and an enrichment step (the port
scan) both need them, and importing either package from the other to reach a
constant would make the dependency circular.
"""
from __future__ import annotations

FINGERPRINT_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
    443, 445, 515, 631, 902, 993, 995, 1433, 3306, 3389,
    5555, 5900, 6633, 6653, 7547, 8008, 8080, 8181, 8443,
    8888, 9100, 62078,
]

# Extra TCP ports tried during liveness check (not full fingerprint)
_LIVENESS_PORTS = [80, 443, 22, 445, 8080, 21, 23, 3389, 8443, 8888, 8008, 7547]

# FINGERPRINT_PORTS must be a superset of _LIVENESS_PORTS. 7547 (TR-069, common
# on ISP-supplied routers), 8008 and 8888 used to prove a host alive without
# being in the fingerprint set, so a host found only on one of them was then
# port-scanned with a list that could not find it — and rendered as "alive, no
# open ports", contradicting the very evidence that put it on the map. If a port
# is good enough to establish liveness it has to be good enough to report.
# Pinned by tests/test_probe_truth.py so the two lists cannot drift again.
assert set(_LIVENESS_PORTS) <= set(FINGERPRINT_PORTS)
