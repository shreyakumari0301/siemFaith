"""Menus and hard constraints for evidence-grounded DFT."""

from __future__ import annotations

CLAIM_LEVELS = [
    "observation",      # restates evidence
    "interpretation",   # evidence-supported inference
    "conclusion",       # strong claim; needs matching evidence
    "recommendation",   # next step / pivot suggestion
]

CLAIM_STATUSES = [
    "supported",
    "supported_as_interpretation",
    "unsupported",
    "not_assessable",
]

# Python-owned observed results (exposed to LLM as facts, not as LLM decisions).
OUTCOME_MENU = [
    "success_observed",
    "no_success_in_window",  # only when absence is coverage-licensed
    "not_assessable",
]

OTHER_HOST_MENU = [
    "seen",
    "not_seen",  # only when absence is coverage-licensed
    "not_assessable",
]

# Four-way retrieval (AIDA-style empty/failed is not enough; we add not_covered).
RETRIEVAL_MENU = [
    "found",
    "empty",
    "failed",
    "not_covered",
]

COVERAGE_MENU = [
    "licensed",  # scope licenses treating empty as verified negative
    "unlicensed",  # absence must not become a ticket negative
]

COUNTABLE_BEHAVIOUR_THRESHOLDS = {
    "repeated_failures": {"min_events": 3},
    "multi_identity_attempts": {"min_distinct_usernames": 2},
}

# Legacy alias — prefer poc.semantics for success vs compromise separation.
# NOTE: successful login ≠ compromise. Do not gate compromise on success_observed.
COMPROMISE_SUBSTRINGS = (
    "compromis",
    "account takeover",
    "gained access",
    "ransomware",
    "botnet deploying",
)

CODEBOOK_ALWAYS_BAN = (
    "ransomware",
    "botnet",
    "nation-state",
    "apt ",
)

SUCCESS_MARKERS = (
    "Accepted password",
    "Accepted publickey",
    "Accepted keyboard-interactive",
    "session opened for user",
    "session opened",
    "pam_unix(sshd:session): session opened",
)

FAILURE_MARKERS = (
    "Invalid user",
    "Failed password",
    "authentication failure",
    "Failed none",
)

# Max revision rounds in Stage C.
MAX_CLAIM_REVISIONS = 1
