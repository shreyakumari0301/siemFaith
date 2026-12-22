"""Stage B — Evidence-grounded atomic claim generation (LLM-central)."""

from __future__ import annotations

import json
from typing import Any

from poc.menus import CLAIM_LEVELS, CLAIM_STATUSES


CLAIM_SCHEMA_HINT = f"""
You are performing evidence-grounded security triage reasoning.
Produce ATOMIC claims (not a full ticket). For EACH claim provide:
  claim_id: short string
  text: the assertion in one sentence
  claim_level: one of {CLAIM_LEVELS}
  self_assessment: one of {CLAIM_STATUSES}
  evidence_ids: list of event_id strings from the evidence packet
  evidence_quotes: short verbatim quotes from those events (may be empty for recommendations)
  assumptions: list of assumptions required
  contradictory_evidence: list of notes / ids that weaken the claim (may be empty)
  sufficient_evidence: boolean
  unknowns: list of what remains unknown
  kind: observation | pattern_interpretation | login_interpretation | other_hosts_interpretation | action | pivot | other

Rules:
- Observations must restate packet evidence only.
- Interpretations (e.g. password guessing) are allowed if grounded in cited events and marked claim_level=interpretation.
- Do NOT author negative / absence claims (no successful login, not_seen, no other hosts, etc.).
  Python alone emits licensed negatives from the query ledger.
- You may propose positive observations (Python verifies hits), interpretations, and recommendations.
- Successful authentication and compromise are DIFFERENT:
  * Cite success only if observed_login == success_observed.
  * NEVER conclude host compromise from auth success alone; use conditional recommendations.
- Do not claim "attack unsuccessful" / "no evidence of compromise"; say "not assessed" if unsure.
- Related firings are NOT proof that this source IP hit other hosts.
- observed_login / observed_other_hosts are Python-measured facts: you may INTERPRET the incident, but must not contradict those observed_* fields.
- REQUIRED: emit one observation claim that restates observed_login.observed_result (cite success event_ids when success_observed).
- REQUIRED: emit one observation claim that restates observed_other_hosts.observed_result.
  If observed_other_hosts.observed_result == seen, the claim MUST name the other host(s) and cite those evidence_ids.
  Phrase it as authentication events / failures against another host — NOT successful access — unless success evidence exists.
- Actions/pivots are recommendations (claim_level=recommendation), not verified findings.

Return JSON: {{"claims":[...], "notes": "..."}}
""".strip()


def normalize_claims(raw: Any) -> list[dict[str, Any]]:
    if isinstance(raw, dict):
        claims = raw.get("claims") or []
    elif isinstance(raw, list):
        claims = raw
    else:
        raise RuntimeError("Stage B expected JSON object with claims[]")
    out: list[dict[str, Any]] = []
    for i, c in enumerate(claims):
        if not isinstance(c, dict):
            continue
        text = (c.get("text") or "").strip()
        if not text:
            continue
        out.append(
            {
                "claim_id": c.get("claim_id") or f"c{i+1}",
                "text": text,
                "claim_level": c.get("claim_level") or "interpretation",
                "self_assessment": c.get("self_assessment") or "supported_as_interpretation",
                "evidence_ids": [str(x) for x in (c.get("evidence_ids") or [])],
                "evidence_quotes": list(c.get("evidence_quotes") or []),
                "assumptions": list(c.get("assumptions") or []),
                "contradictory_evidence": list(c.get("contradictory_evidence") or []),
                "sufficient_evidence": bool(c.get("sufficient_evidence", False)),
                "unknowns": list(c.get("unknowns") or []),
                "kind": c.get("kind") or "other",
            }
        )
    if not out:
        raise RuntimeError("Stage B produced no atomic claims")
    return out


def propose_claims_prompt_user(evidence_packet: dict[str, Any]) -> str:
    # Drop bulky indexed event full dump size-limit
    packet = dict(evidence_packet)
    inv = dict(packet.get("inventory") or {})
    indexed = inv.get("indexed_events") or []
    inv["indexed_events"] = indexed[:40]
    packet["inventory"] = inv
    return "Evidence packet:\n" + json.dumps(packet, default=str)[:14000]


def stage_b_schema_hint() -> str:
    return CLAIM_SCHEMA_HINT
