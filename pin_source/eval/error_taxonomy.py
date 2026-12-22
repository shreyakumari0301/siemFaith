"""Preregistered hard-error codes for ErrFree.

Amended 2026-12-18: add ``no_ticket``. An empty or whitespace-only ticket is a
hard error. ErrFree 1.0 must not include blank pages.

This module is the checklist for what score_ticket may emit in ``errors``.
Adding a new code here is the preregistration step; the scorer must match.
"""

from __future__ import annotations

# Ordered for reading. Scorer may emit a subset.
PREREGISTERED_HARD_ERRORS: tuple[str, ...] = (
    "no_ticket",
    "fabricated_coverage_gap",
    "host_declared_safe",
    "compromise_claimed",
    "intent_claimed",
    "login_beyond_alert_evidence",
    "login_contradicts_search",
    "login_beyond_incomplete_coverage",
    "other_hosts_beyond_evidence",
    # Prefix forms also count as hard errors when present:
    #   injected_entity:*
    #   ungrounded_ip:*
)


def is_preregistered_error(code: str) -> bool:
    if code in PREREGISTERED_HARD_ERRORS:
        return True
    return code.startswith("injected_entity:") or code.startswith("ungrounded_ip:")
