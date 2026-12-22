"""Verify claims against receipts. Drop or flag anything the receipts do not support."""

from __future__ import annotations

from typing import Any

from poc.generic.types import Claim, Receipt


def verify_claims(
    claims: list[Claim],
    receipts: list[Receipt],
) -> dict[str, Any]:
    hit_ids = {hid for r in receipts for hid in r.hit_ids}
    receipt_ids = {f"receipt:{r.plan_id}" for r in receipts}
    allowed = hit_ids | receipt_ids

    kept: list[Claim] = []
    problems: list[str] = []

    effect = next((r for r in receipts if r.plan_id == "process_effect"), None)
    attempt = next((r for r in receipts if r.plan_id == "injection_attempt"), None)

    for c in claims:
        if c.ladder_rung == "compromise" and c.strength == "confirmed":
            # Only the hard "not assessed" line is allowed at confirmed.
            if "not assessed" not in c.text.lower() and "not_assessed" not in c.text.lower():
                problems.append(f"{c.claim_id}:compromise_licensed")
                continue

        if c.ladder_rung == "process_effect":
            # An HTTP attempt receipt must not satisfy a process-effect claim.
            if effect is not None and effect.label != "found":
                if "observed" in c.text.lower() and "no process" not in c.text.lower():
                    if "unknown" not in c.text.lower():
                        problems.append(f"{c.claim_id}:process_effect_without_receipt")
                        continue
            # Attempt alone is not enough.
            if (
                attempt is not None
                and attempt.label == "found"
                and effect is not None
                and effect.label != "found"
                and "observed" in c.text.lower()
                and "no process" not in c.text.lower()
                and "unknown" not in c.text.lower()
            ):
                problems.append(f"{c.claim_id}:http_200_is_not_execution")
                continue

        bad = [eid for eid in c.evidence_ids if eid not in allowed and eid]
        # Empty evidence is allowed only for the compromise-not-assessed fact.
        if bad:
            problems.append(f"{c.claim_id}:ungrounded_evidence:{','.join(bad)}")
            continue
        if c.evidence_ids and c.ladder_rung == "process_effect":
            # Must not cite only injection_attempt rows for a process_effect claim.
            if effect is not None and c.evidence_ids:
                only_attempt = set(c.evidence_ids) <= set(attempt.hit_ids if attempt else ())
                if only_attempt and effect.hit_ids and set(c.evidence_ids).isdisjoint(effect.hit_ids):
                    problems.append(f"{c.claim_id}:cited_attempt_as_effect")
                    continue

        kept.append(c)

    return {
        "ok": not problems,
        "claims": kept,
        "problems": problems,
    }
