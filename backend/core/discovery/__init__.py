"""Discovery pipeline — raw observation tiers, per-host enrichment, orchestration.

Split out of the 1,579-line ``core/network.py`` (S7 Phase 1 item A). The shape
is the one the module already had internally, made explicit:

  ``tiers/``      each returns **raw observations** — who is there, by one
                  technique, with no interpretation layered on
  ``enrich/``     each takes a host and **adds facts** to it
  ``orchestrate`` runs the tiers, merges them, and drives enrichment

``core.network`` remains the public import surface and re-exports everything
here, so nothing outside this package had to change.
"""
