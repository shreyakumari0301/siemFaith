"""Stage 4a: per-claim check against the ladder ceiling and receipts. Violations are
dropped (never rewritten by an LLM), and every drop is logged."""
from __future__ import annotations
from .ladder import max_rung, lexicon_violations


def gate(spec, inv, claims: list[dict], next_step: str):
    ans = inv.answers()
    ceiling = max_rung(spec, ans, inv.base.get("count"))
    kept, dropped = [], []

    def drop(c, why):
        dropped.append({"claim": c, "why": why})

    for c in claims:
        rung, text = c.get("rung"), str(c.get("text", ""))
        receipts = c.get("receipts") or []
        if rung not in spec.ladder:
            drop(c, "bad_rung")
        elif spec.rung_index(rung) > spec.rung_index(ceiling):
            drop(c, f"unlicensed_rung:{rung}>{ceiling}")
        elif not isinstance(receipts, list) or any(r not in inv.receipts for r in receipts):
            drop(c, "unknown_receipt")
        elif spec.rung_index(rung) > 0 and not receipts:
            drop(c, "no_receipt")
        elif (v := lexicon_violations(spec, text, ceiling)):
            drop(c, f"lexicon_overreach:{v[0][0]}")
        else:
            kept.append({"rung": rung, "text": text, "receipts": receipts})
    ns = next_step.strip()
    if not ns or lexicon_violations(spec, ns, ceiling):
        if ns:
            dropped.append({"claim": {"next_step": ns}, "why": "lexicon_overreach:next_step"})
        ns = spec.default_next_step
    return kept, ns, ceiling, dropped
