"""Discovery tiers — each answers "who is there" by exactly one technique.

A tier returns **raw observations** and interprets nothing: an address, maybe a
MAC, maybe a latency. Deciding what a host *is* belongs to ``enrich/``, and
merging the tiers belongs to ``orchestrate``. Every tier is best-effort and
returns empty rather than raising, because a technique being unavailable (no
admin, no multicast, no IPv6) is a normal condition, not an error.
"""
