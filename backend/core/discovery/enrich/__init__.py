"""Enrichment steps — each takes a host and adds facts to it.

Where ``tiers/`` answers "who is there", these answer "what is it". Every step
is best-effort: a probe that finds nothing leaves the field empty rather than
guessing, because a fabricated fact costs more than a blank one (honesty-first).
"""
