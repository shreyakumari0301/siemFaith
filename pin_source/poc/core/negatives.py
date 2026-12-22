"""Python-only negatives: authored from licensed ledger entries, never by the LLM."""

from __future__ import annotations

from typing import Any

from poc.core.ledger import LedgerEntry, QueryLedger


def python_negatives_from_ledger(ledger: QueryLedger) -> list[dict[str, Any]]:
    """Emit typed negative observation claims solely from absent_licensed entries."""
    claims: list[dict[str, Any]] = []
    for entry in ledger.by_label("absent_licensed"):
        claims.append(_render_negative_claim(entry))
    return claims


def _render_negative_claim(entry: LedgerEntry) -> dict[str, Any]:
    q = entry.request_q
    scope = entry.scope
    p_exec = entry.p_exec
    return {
        "claim_id": f"py_neg_{entry.entry_id}",
        "claim_level": "observation",
        "polarity": "negative",
        "event_class": q.get("event_class") or p_exec.get("event_class"),
        "quantifier": q.get("quantifier") or "EXISTS",
        "entities": p_exec.get("entities") or scope.get("entities") or {},
        "time_range": {
            "start": scope.get("time_start") or scope.get("window_start"),
            "end": scope.get("time_end") or scope.get("window_end"),
        },
        "match_predicate": p_exec,
        "evidence_ids": [],
        "ledger_entry_ids": [entry.entry_id],
        "self_assessment": "supported",
        "kind": "python_licensed_negative",
        "author": "python",
        "text": None,  # renderer builds from fields only
        "query_time": entry.query_time,
        "verification": {"final": "accepted", "source": "python_ledger_negative"},
    }


def python_positives_from_ledger(ledger: QueryLedger) -> list[dict[str, Any]]:
    claims: list[dict[str, Any]] = []
    for entry in ledger.by_label("found"):
        hit_ids = [str(h.get("event_id") or h.get("id") or "") for h in entry.hits if h]
        claims.append(
            {
                "claim_id": f"py_pos_{entry.entry_id}",
                "claim_level": "observation",
                "polarity": "positive",
                "event_class": entry.request_q.get("event_class")
                or entry.p_exec.get("event_class"),
                "quantifier": "EXISTS",
                "entities": entry.p_exec.get("entities") or {},
                "time_range": {
                    "start": entry.scope.get("time_start"),
                    "end": entry.scope.get("time_end"),
                },
                "match_predicate": entry.p_exec,
                "evidence_ids": [x for x in hit_ids if x],
                "ledger_entry_ids": [entry.entry_id],
                "self_assessment": "supported",
                "kind": "python_positive_observation",
                "author": "python",
                "count_is_lower_bound": bool(entry.scope.get("result_capped")),
                "verification": {"final": "accepted", "source": "python_ledger_positive"},
            }
        )
    return claims
