"""Gap register: actionable next queries for not_covered / failed observations."""

from __future__ import annotations

from typing import Any

from poc.core.ledger import QueryLedger


def build_gap_register(ledger: QueryLedger) -> list[dict[str, Any]]:
    gaps: list[dict[str, Any]] = []
    for e in ledger.all():
        if e.label not in ("not_covered", "failed"):
            continue
        hint = e.next_query_hint or _default_hint(e)
        gaps.append(
            {
                "ledger_entry_id": e.entry_id,
                "observation_id": (e.request_q or {}).get("observation_id"),
                "label": e.label,
                "analyst_next_step": (
                    "Retry/fix tooling"
                    if e.label == "failed"
                    else "Widen scope or restore coverage"
                ),
                "ready_query": hint,
            }
        )
    return gaps


def _default_hint(e) -> dict[str, Any]:
    q = dict(e.request_q or {})
    if e.label == "failed":
        return {**q, "action": "retry_same_query"}
    return {
        **q,
        "action": "widen_window_or_check_ingestion",
        "suggested_window_multiplier": 2,
    }


def loop_controller_stop(
    *,
    mandatory_obs: list[str],
    ledger: QueryLedger,
    queries_used: int,
    query_budget: int,
    rounds_used: int,
    round_budget: int,
) -> dict[str, Any]:
    status = {
        (e.request_q or {}).get("observation_id"): e.label for e in ledger.all()
    }
    unresolved = [
        oid
        for oid in mandatory_obs
        if status.get(oid) in (None, "not_covered", "failed")
    ]
    if not unresolved:
        return {"stop": True, "reason": "all_mandatory_resolved"}
    if queries_used >= query_budget or rounds_used >= round_budget:
        return {
            "stop": True,
            "reason": "budget_exhausted",
            "unresolved": unresolved,
        }
    return {"stop": False, "unresolved": unresolved}
