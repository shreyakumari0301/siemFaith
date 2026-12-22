"""End-to-end generic path. No model calls."""

from __future__ import annotations

from typing import Any

from poc.generic.executor import execute_all
from poc.generic.normalizer import alert_closure, normalize_rows
from poc.generic.planner import plan_from_spec
from poc.generic.verifier import verify_claims
from poc.generic.writer import answer_from_receipts, claims_from_receipts, render_facts


def run_generic(
    *,
    spec: dict[str, Any],
    alert: dict[str, Any],
    rows: list[dict[str, Any]],
    meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    closure = alert_closure(alert)
    plans = plan_from_spec(spec, closure)
    events = normalize_rows(rows)
    receipts = execute_all(plans, events, spec=spec, meta=meta)
    claims = claims_from_receipts(plans, receipts, spec=spec)
    verified = verify_claims(claims, receipts)
    answer = answer_from_receipts(receipts)
    ticket = render_facts(verified["claims"], answer)
    return {
        "alert_closure": closure,
        "plans": [p.to_dict() for p in plans],
        "n_events": len(events),
        "receipts": [r.to_dict() for r in receipts],
        "claims": [c.to_dict() for c in verified["claims"]],
        "verify": {"ok": verified["ok"], "problems": verified["problems"]},
        "answer": answer,
        "ticket": ticket,
    }
