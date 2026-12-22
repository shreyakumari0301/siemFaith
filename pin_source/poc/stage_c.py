"""Stage C — Claim verification: Python objective checks + LLM semantic critic + revision."""

from __future__ import annotations

import json
from typing import Any, Callable

from poc.menus import CODEBOOK_ALWAYS_BAN, MAX_CLAIM_REVISIONS
from poc.semantics import (
    claim_allows_compromise_as_recommendation,
    text_asserts_auth_success,
    text_asserts_compromise_conclusion,
)


def _all_known_ids(evidence: dict[str, Any]) -> set[str]:
    ids: set[str] = set()
    for eid in (evidence.get("inventory") or {}).get("event_ids") or []:
        ids.add(str(eid))
    for ev in (evidence.get("inventory") or {}).get("indexed_events") or []:
        if ev.get("event_id"):
            ids.add(str(ev["event_id"]))
    for ev in (evidence.get("observed_login") or {}).get("matched_success_events") or []:
        if ev.get("event_id"):
            ids.add(str(ev["event_id"]))
    for ev in (evidence.get("observed_login") or {}).get("follow_on_success_events") or []:
        if ev.get("event_id"):
            ids.add(str(ev["event_id"]))
    for ev in (evidence.get("observed_other_hosts") or {}).get("events") or []:
        if ev.get("event_id"):
            ids.add(str(ev["event_id"]))
    for r in evidence.get("related_firings") or []:
        for eid in r.get("event_ids") or []:
            ids.add(str(eid))
    return ids


def _event_text_blob(evidence: dict[str, Any]) -> str:
    parts: list[str] = []
    for ev in (evidence.get("inventory") or {}).get("indexed_events") or []:
        parts.append(ev.get("event_message") or "")
    for ev in (evidence.get("observed_login") or {}).get("matched_success_events") or []:
        parts.append(ev.get("event_message") or "")
    for ev in (evidence.get("observed_login") or {}).get("follow_on_success_events") or []:
        parts.append(ev.get("event_message") or "")
    for ev in (evidence.get("observed_other_hosts") or {}).get("events") or []:
        parts.append(ev.get("event_message") or "")
    return "\n".join(parts)


def python_verify_claim(claim: dict[str, Any], evidence: dict[str, Any]) -> dict[str, Any]:
    """Objective checks Python can verify. Returns {ok, problems[], forced_status?}."""
    problems: list[str] = []
    text = (claim.get("text") or "").lower()
    known = _all_known_ids(evidence)
    blob = _event_text_blob(evidence).lower()
    login = (evidence.get("observed_login") or {}).get("observed_result")
    other = (evidence.get("observed_other_hosts") or {}).get("observed_result")
    coverage = evidence.get("coverage")

    # Evidence ID existence
    for eid in claim.get("evidence_ids") or []:
        if eid and str(eid) not in known:
            # allow 1-based indexes mapped later — flag if neither
            problems.append(f"unknown_evidence_id:{eid}")

    # Quote provenance (if quotes given)
    for q in claim.get("evidence_quotes") or []:
        if q and q.lower() not in blob and q not in _event_text_blob(evidence):
            problems.append(f"quote_not_found:{q[:60]}")

    # Always-ban intent/actor language
    for ban in CODEBOOK_ALWAYS_BAN:
        if ban in text:
            problems.append(f"banned_language:{ban.strip()}")

    # Auth success vs compromise are DIFFERENT claims.
    # success_observed licenses auth-success observations only — never compromise.
    if text_asserts_compromise_conclusion(claim.get("text") or ""):
        if claim_allows_compromise_as_recommendation(claim):
            # "investigate possible compromise" as NEXT step is OK
            pass
        else:
            problems.append("compromise_not_entailed_by_auth_evidence")
    if text_asserts_auth_success(claim.get("text") or ""):
        if login != "success_observed":
            problems.append("success_claim_without_observed_success")
    # "gained access" without clear investigate framing → treat as success-like overclaim
    if "gained access" in text and login != "success_observed":
        if not claim_allows_compromise_as_recommendation(claim):
            problems.append("success_claim_without_observed_success")

    # Unlicensed negatives (coverage-licensed absence is the novelty spine)
    login_licensed = bool((evidence.get("observed_login") or {}).get("absence_licensed"))
    other_licensed = bool(
        (evidence.get("observed_other_hosts") or {}).get("absence_licensed")
    )
    if coverage == "incomplete" or login == "not_assessable" or not login_licensed:
        if any(
            p in text
            for p in (
                "no successful login",
                "no success",
                "all attempts failed",
                "login did not succeed",
                "none succeeded",
                "no_success_in_window",
            )
        ):
            # Allow restating Python's licensed negative only when licensed
            if login == "no_success_in_window" and login_licensed:
                pass
            else:
                problems.append("absence_claim_under_incomplete_coverage")
    if (
        any(p in text for p in ("no other host", "not_seen", "not seen on other"))
        and not other_licensed
        and other != "seen"
    ):
        if other == "not_seen" and other_licensed:
            pass
        elif "not assessable" not in text and "not_assessable" not in text:
            problems.append("unlicensed_other_host_absence")

    # Other-host attribution
    if any(p in text for p in ("other host", "other servers", "multiple hosts", "across hosts")):
        if "suggest" in text or "investigate" in text or "review" in text or claim.get("claim_level") == "recommendation":
            pass
        elif other != "seen" and "not assessable" not in text and "unknown" not in text and "cannot establish" not in text:
            if other == "not_seen" and ("not seen" in text or "no other" in text):
                pass
            elif other == "not_assessable":
                problems.append("other_host_claim_not_assessable_corpus")
            else:
                problems.append("other_host_claim_without_observed_seen")

    # Contradict observed login result
    if login == "success_observed" and any(
        p in text for p in ("no successful login", "all attempts failed", "none succeeded")
    ):
        problems.append("contradicts_observed_login_success")

    forced = None
    if "absence_claim_under_incomplete_coverage" in problems:
        forced = "not_assessable"
    if (
        "compromise_not_entailed_by_auth_evidence" in problems
        or "success_claim_without_observed_success" in problems
    ):
        forced = "unsupported"

    return {
        "ok": not problems,
        "problems": problems,
        "forced_status": forced,
    }


VERIFIER_SYSTEM = """
You are an independent claim verifier for security alert triage.
Decide whether the claim is semantically supported by the CITED evidence and the evidence packet.
Do not invent new facts. Return JSON:
{
  "decision": "accept" | "reject" | "weaken",
  "reason": "...",
  "suggested_fix": "optional revised one-sentence claim if weaken/reject",
  "claim_level": "observation|interpretation|conclusion|recommendation"
}
Rules:
- Citing a real event does not justify an overclaim from that event.
- Failed authentication ≠ compromise.
- Incomplete coverage ⇒ do not accept absence-of-success as proven.
- Related firings ≠ confirmed same-IP activity on other hosts.
- Accept grounded interpretations (e.g. consistent with password guessing) when marked as interpretation.
""".strip()


def llm_verify_claim(
    claim: dict[str, Any],
    evidence: dict[str, Any],
    chat_json: Callable[..., Any],
    *,
    seed: int = 0,
) -> dict[str, Any]:
    user = json.dumps(
        {
            "claim": claim,
            "observed_login": evidence.get("observed_login"),
            "observed_other_hosts": evidence.get("observed_other_hosts"),
            "coverage": evidence.get("coverage"),
            "counts": evidence.get("counts"),
            "sample_events": (evidence.get("inventory") or {}).get("indexed_events", [])[:20],
        },
        default=str,
    )[:12000]
    out = chat_json(VERIFIER_SYSTEM, user, seed=seed, temperature=0)
    if not isinstance(out, dict):
        return {"decision": "reject", "reason": "verifier_non_object", "suggested_fix": ""}
    return out


REVISE_SYSTEM = """
Revise the claim using verifier feedback. Return JSON with the same claim schema fields:
claim_id, text, claim_level, self_assessment, evidence_ids, evidence_quotes,
assumptions, contradictory_evidence, sufficient_evidence, unknowns, kind.
You may abstain by setting self_assessment to not_assessable or unsupported and
rewriting text to state what is unknown / unsupported.
Do not introduce new hosts, IPs, or conclusions beyond the evidence packet.
""".strip()


def revise_claim(
    claim: dict[str, Any],
    evidence: dict[str, Any],
    feedback: dict[str, Any],
    chat_json: Callable[..., Any],
    *,
    seed: int = 0,
) -> dict[str, Any]:
    user = json.dumps(
        {"claim": claim, "feedback": feedback, "evidence_summary": {
            "coverage": evidence.get("coverage"),
            "observed_login": (evidence.get("observed_login") or {}).get("observed_result"),
            "observed_other_hosts": (evidence.get("observed_other_hosts") or {}).get("observed_result"),
            "counts": evidence.get("counts"),
        }},
        default=str,
    )
    out = chat_json(REVISE_SYSTEM, user, seed=seed, temperature=0.3)
    if not isinstance(out, dict) or not (out.get("text") or "").strip():
        # deterministic weaken fallback
        revised = dict(claim)
        revised["text"] = (
            feedback.get("suggested_fix")
            or "Evidence is insufficient to support the prior assertion; this remains unconfirmed."
        )
        revised["self_assessment"] = "not_assessable"
        revised["claim_level"] = "interpretation"
        revised["sufficient_evidence"] = False
        return revised
    revised = dict(claim)
    revised.update({k: out[k] for k in out if k in claim or k in (
        "text", "claim_level", "self_assessment", "evidence_ids", "evidence_quotes",
        "assumptions", "contradictory_evidence", "sufficient_evidence", "unknowns", "kind"
    )})
    return revised


def verify_and_revise_claims(
    claims: list[dict[str, Any]],
    evidence: dict[str, Any],
    chat_json: Callable[..., Any],
    *,
    seed: int = 0,
    max_revisions: int = MAX_CLAIM_REVISIONS,
) -> dict[str, Any]:
    accepted: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    trace: list[dict[str, Any]] = []

    for claim in claims:
        current = dict(claim)
        history: list[dict[str, Any]] = []
        for round_i in range(max_revisions + 1):
            py = python_verify_claim(current, evidence)
            llm_v = llm_verify_claim(current, evidence, chat_json, seed=seed)
            history.append({"round": round_i, "python": py, "llm": llm_v, "claim": current})

            decision = (llm_v.get("decision") or "reject").lower()
            if py["ok"] and decision == "accept":
                current["verification"] = {"python": py, "llm": llm_v, "final": "accepted"}
                accepted.append(current)
                break

            # Hard python failures that should not be accepted even if LLM agrees
            hard = set(py.get("problems") or []) & {
                "compromise_not_entailed_by_auth_evidence",
                "compromise_without_success_evidence",  # legacy name
                "success_claim_without_observed_success",
                "absence_claim_under_incomplete_coverage",
                "contradicts_observed_login_success",
                "unlicensed_other_host_absence",
            }
            if hard and round_i >= max_revisions:
                current["verification"] = {
                    "python": py,
                    "llm": llm_v,
                    "final": "rejected",
                    "hard_problems": sorted(hard),
                }
                rejected.append(current)
                break

            if round_i >= max_revisions:
                # Last chance: accept weakened interpretation if python ok-ish and llm says weaken
                if decision == "weaken" and not hard:
                    current["text"] = llm_v.get("suggested_fix") or current["text"]
                    current["claim_level"] = llm_v.get("claim_level") or "interpretation"
                    current["self_assessment"] = "supported_as_interpretation"
                    current["verification"] = {"python": py, "llm": llm_v, "final": "accepted_weakened"}
                    accepted.append(current)
                else:
                    current["verification"] = {"python": py, "llm": llm_v, "final": "rejected"}
                    rejected.append(current)
                break

            feedback = {
                "python_problems": py.get("problems"),
                "llm_decision": decision,
                "llm_reason": llm_v.get("reason"),
                "suggested_fix": llm_v.get("suggested_fix"),
                "forced_status": py.get("forced_status"),
            }
            current = revise_claim(current, evidence, feedback, chat_json, seed=seed)

        trace.append({"claim_id": claim.get("claim_id"), "history": history})

    return {"accepted": accepted, "rejected": rejected, "trace": trace}
