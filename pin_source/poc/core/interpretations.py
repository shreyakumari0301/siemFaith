"""Interpretation preconditions: necessary, not sufficient — render residual risk."""

from __future__ import annotations

from typing import Any

from poc.core.ledger import QueryLedger


def observation_status_map(ledger: QueryLedger) -> dict[str, str]:
    out: dict[str, str] = {}
    for e in ledger.all():
        oid = (e.request_q or {}).get("observation_id")
        if oid:
            out[str(oid)] = e.label
    return out


def check_interpretation(
    hypothesis_id: str,
    playbook: dict[str, Any],
    ledger: QueryLedger,
) -> dict[str, Any]:
    table = (playbook.get("interpretation_preconditions") or {}).get(hypothesis_id)
    if not table:
        return {
            "allowed": False,
            "reason": "unknown_hypothesis",
            "ticket_lines": [
                f"[UNKNOWN] Hypothesis {hypothesis_id} is not in the playbook vocabulary."
            ],
        }
    status = observation_status_map(ledger)
    required = table.get("requires") or {}
    missing: list[str] = []
    satisfied: list[str] = []
    for obs_id, need in required.items():
        got = status.get(obs_id)
        if need == "absent_licensed" and got != "absent_licensed":
            missing.append(obs_id)
        elif need == "found" and got != "found":
            missing.append(obs_id)
        elif need == "assessed" and got in (None, "not_covered", "failed"):
            missing.append(obs_id)
        else:
            satisfied.append(f"{obs_id}={got}")

    # Always prefer rendering the conjunction of bounded facts over a strong conclusion
    conjunction = table.get("render_conjunction_of") or list(required.keys())
    conj_lines = [
        f"[FACT] Precondition ref: {oid} status={status.get(oid, 'missing')}"
        for oid in conjunction
    ]
    residual = table.get("residual_risk") or (
        "Necessary licensed negatives do not entail this conclusion "
        "(other vectors, log tampering, incomplete closure)."
    )

    if missing:
        return {
            "allowed": False,
            "reason": "preconditions_unmet",
            "missing": missing,
            "ticket_lines": [
                f"[UNKNOWN] {table.get('not_assessed_line') or table.get('label')}: not assessed."
            ]
            + conj_lines,
        }

    # Allowed only as labelled interpretation with residual risk — not as hard fact
    return {
        "allowed": True,
        "reason": "preconditions_necessary_not_sufficient",
        "ticket_lines": [
            f"[INFER] {table.get('allowed_line') or table.get('label')} "
            f"(labelled interpretation; residual risk: {residual})",
        ]
        + conj_lines,
        "claim_level": "interpretation",
    }


def unverified_hypothesis_lane(
    hypothesis_id: str,
    confirming_query: dict[str, Any],
) -> dict[str, Any]:
    return {
        "lane": "unverified_hypotheses",
        "hypothesis_id": hypothesis_id,
        "evidence_backed": False,
        "confirming_query": confirming_query,
        "ticket_prefix": "[UNVERIFIED]",
    }


# Typed recommendation vocabulary (preconditions)
RECOMMENDATION_VOCAB = {
    "block_ip": {
        "requires": {"source_external": True},
        "preconditions_obs": [],
        "template": "Consider blocking source IP {ip} if unauthorized.",
    },
    "investigate_login": {
        "requires": {"login_success": "found"},
        "template": "If login unauthorized, treat as compromise for response; if authorized, close as non-incident.",
    },
    "retry_search": {
        "requires": {"label_in": ["failed", "not_covered"]},
        "template": "Retry or widen search per gap register.",
    },
}
