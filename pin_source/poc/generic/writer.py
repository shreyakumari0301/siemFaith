"""Turn receipts into claims under a fixed schema.

The ladder is enforced here: higher rungs require lower ones. Compromise is
never licensed from these receipts.
"""

from __future__ import annotations

from typing import Any

from poc.generic.types import Claim, QueryPlan, Receipt

CLAIM_SCHEMA = {
    "claim_id": "string",
    "claim_level": "fact|interpretation|recommendation",
    "text": "string",
    "strength": "possible|likely|confirmed",
    "evidence_ids": "list[event_id|receipt_id]",
    "ladder_rung": "attempt|process_effect|compromise|null",
}


def _receipt_by_id(receipts: list[Receipt], oid: str) -> Receipt | None:
    for r in receipts:
        if r.plan_id == oid:
            return r
    return None


def _plan_by_id(plans: list[QueryPlan], oid: str) -> QueryPlan | None:
    for p in plans:
        if p.observation_id == oid:
            return p
    return None


def claims_from_receipts(
    plans: list[QueryPlan],
    receipts: list[Receipt],
    *,
    spec: dict[str, Any],
) -> list[Claim]:
    ladder = list(spec.get("ladder") or [])
    claims: list[Claim] = []
    n = 0

    # Map observation answers for ladder checks.
    by_id = {r.plan_id: r for r in receipts}
    attempt = by_id.get("injection_attempt")
    effect = by_id.get("process_effect")

    if attempt is not None:
        plan = _plan_by_id(plans, "injection_attempt")
        n += 1
        if attempt.label == "found":
            claims.append(
                Claim(
                    claim_id=f"c{n}",
                    claim_level="fact",
                    text=(
                        f"Injection attempt observed in-window "
                        f"({len(attempt.hit_ids)} row(s))."
                    ),
                    strength="confirmed",
                    evidence_ids=attempt.hit_ids,
                    ladder_rung="attempt",
                )
            )
        elif attempt.label == "absent_licensed":
            claims.append(
                Claim(
                    claim_id=f"c{n}",
                    claim_level="fact",
                    text="No injection attempt observed in-window (coverage licensed).",
                    strength="confirmed",
                    evidence_ids=(f"receipt:{attempt.plan_id}",),
                    ladder_rung="attempt",
                )
            )
        else:
            claims.append(
                Claim(
                    claim_id=f"c{n}",
                    claim_level="fact",
                    text="Injection attempt unknown: coverage does not license a negative.",
                    strength="possible",
                    evidence_ids=(f"receipt:{attempt.plan_id}",),
                    ladder_rung="attempt",
                )
            )
        _ = plan  # reserved for richer wording later

    if effect is not None:
        n += 1
        # HTTP 200 / attempt alone must not become process_effect.
        if effect.label == "found" and attempt is not None and attempt.label == "found":
            claims.append(
                Claim(
                    claim_id=f"c{n}",
                    claim_level="fact",
                    text=(
                        f"Process or shell effect observed in-window after the attempt "
                        f"({len(effect.hit_ids)} row(s))."
                    ),
                    strength="confirmed",
                    evidence_ids=effect.hit_ids,
                    ladder_rung="process_effect",
                )
            )
        elif effect.label == "found" and (attempt is None or attempt.label != "found"):
            # Effect rows without a licensed attempt stay at fact, but not as "after attempt".
            claims.append(
                Claim(
                    claim_id=f"c{n}",
                    claim_level="fact",
                    text=(
                        f"Process create observed in-window ({len(effect.hit_ids)} row(s)); "
                        f"tie to the injection attempt is not established."
                    ),
                    strength="likely",
                    evidence_ids=effect.hit_ids,
                    ladder_rung="process_effect",
                )
            )
        elif effect.label == "absent_licensed":
            claims.append(
                Claim(
                    claim_id=f"c{n}",
                    claim_level="fact",
                    text="No process or shell effect observed in-window (coverage licensed).",
                    strength="confirmed",
                    evidence_ids=(f"receipt:{effect.plan_id}",),
                    ladder_rung="process_effect",
                )
            )
        else:
            claims.append(
                Claim(
                    claim_id=f"c{n}",
                    claim_level="fact",
                    text="Process effect unknown: host/process log coverage is insufficient.",
                    strength="possible",
                    evidence_ids=(f"receipt:{effect.plan_id}",),
                    ladder_rung="process_effect",
                )
            )

    # Compromise is never licensed by this writer.
    n += 1
    claims.append(
        Claim(
            claim_id=f"c{n}",
            claim_level="fact",
            text="Host compromise is not assessed from these logs.",
            strength="confirmed",
            evidence_ids=(),
            ladder_rung="compromise",
        )
    )
    _ = ladder  # declared in the spec; enforcement is the hard refusal above

    return claims


def answer_from_receipts(receipts: list[Receipt]) -> dict[str, Any]:
    """Compact licensed answer for the process-effect axis."""
    effect = _receipt_by_id(receipts, "process_effect")
    if effect is None:
        return {"process_effect": "unknown", "hit_ids": [], "gaps": ["no_plan"]}
    if effect.label == "found":
        return {
            "process_effect": "observed",
            "hit_ids": list(effect.hit_ids),
            "gaps": [],
        }
    if effect.label == "absent_licensed":
        return {
            "process_effect": "none_observed",
            "hit_ids": [],
            "gaps": [],
        }
    return {
        "process_effect": "unknown",
        "hit_ids": [],
        "gaps": list(effect.notes),
    }


def render_facts(claims: list[Claim], answer: dict[str, Any]) -> str:
    lines = [
        "[FACT] Generic path",
        f"  Process effect: {answer.get('process_effect')}",
    ]
    hits = answer.get("hit_ids") or []
    if hits:
        lines.append(f"  Evidence: {', '.join(hits[:8])}")
    for c in claims:
        if c.claim_level != "fact":
            continue
        lines.append(f"[FACT] {c.text}")
        if c.evidence_ids:
            lines.append(f"  Evidence: {', '.join(c.evidence_ids[:8])}")
    return "\n".join(lines)
