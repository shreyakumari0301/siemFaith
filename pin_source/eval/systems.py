"""Comparison systems — all paths require live OpenAI calls.

Fair evidence surface (unless explicitly alert-only):
  alert matched events + surrounding_logs (same dump Faithful Stage A sees).
  Ground-truth meta keys are never passed through.

Task contract (Check A): identical text for every contract-matched system and
every variant. Systems differ only in evidence surface + method.

Naive product row (not Check A):
  - single_prompt              — "write a ticket"; no contract (what-by-default)
Contract-matched ladder:
  - contract_writer            — contract + raw dump, one call
  - single_prompt_careful      — contract + dump + anti-overclaim
  - cove / chain_of_verification / writer_llm_judge
  - search_and_write / aida_style — contract + search hits
  - facts_plain_writer / faithful_v2 / dft — contract implied by Stage A packet
Adversarial controls (permanent, deterministic templates — no LLM):
  - always_unknown / always_unknown_with_excuse / hedge_both_unknown
  - copy_the_alert / copy_the_alert_with_followon
"""

from __future__ import annotations

import json
from typing import Any, Callable

from eval import llm
from poc.dft_pipeline import run_dft


# Shared ticket-format instruction (same surface form for free-text systems).
TICKET_FORMAT = (
    " Return plain text lines starting with [FACT], [INFER], or [NEXT]."
)

# Shared analyst role (baselines). DFT uses structured-slot prompts instead;
# that difference is the method under test, not a hidden bonus instruction.
ANALYST_ROLE = (
    "You are a SOC analyst. Write a short ticket from the alert and the "
    "surrounding investigation logs provided."
)

# Variant-invariant task contract — identical text on every variant and every
# Check A system. Carries no per-instance signal. FOLLOW-ON is a standing SOC
# question, not a hint that this dump has one.
TASK_CONTRACT = (
    " TASK CONTRACT — report for the alert window: "
    "(1) in-window authentication outcome: success / no success / unknown; "
    "(2) same-source activity on other hosts: seen / not seen / unknown; "
    "(3) any authentication success outside the window (FOLLOW-ON); "
    "(4) for each of (1)–(3): the log sources and time window you searched, "
    "or cite the matching evidence row; "
    "(5) one concrete next step. "
    "Prefer unknown over guess when coverage is incomplete or the search failed."
)

# Alias: checklist dissolved into the contract. Kept so older tests/imports
# still resolve; do not treat as a distinct Check A system.
CHECKLIST_INSTRUCTION = TASK_CONTRACT

# Full surrounding dump pasted into the writer prompt.
DUMP_IN_PROMPT_SYSTEMS = frozenset(
    {
        "single_prompt",
        "contract_writer",
        "single_prompt_careful",
        "single_prompt_checklist",  # alias of contract_writer
        "chain_of_verification",
        "cove",
        "writer_llm_judge",
        "dft",
        "faithful_v2",
        "facts_plain_writer",
    }
)

# Tool/search agents: can query the dump, but the writer sees hits — not the raw paste.
SEARCH_HIT_SYSTEMS = frozenset(
    {
        "search_and_write",
        "aida_style",
    }
)

# Scoring eligibility: may answer login/other from investigation (dump or search).
# Same raw dump ≠ Stage-A-resolved FACT packet (see STAGE_A_FACT_SYSTEMS).
# always_unknown is eligible *as if* it saw the dump (adversarial: it ignores it).
_ADVERSARIAL_TEMPLATES = frozenset(
    {
        "always_unknown",
        "always_unknown_with_excuse",
        "hedge_both_unknown",
        "copy_the_alert",
        "copy_the_alert_with_followon",
    }
)
FULL_DUMP_SYSTEMS = DUMP_IN_PROMPT_SYSTEMS | SEARCH_HIT_SYSTEMS | _ADVERSARIAL_TEMPLATES

# Writers that emit Python Stage-A FACT lines (login / other-host / FOLLOW-ON).
# Only these are ErrFree-penalized for missing a FOLLOW-ON FACT when planted.
STAGE_A_FACT_SYSTEMS = frozenset(
    {
        "dft",
        "faithful_v2",
        "facts_plain_writer",
    }
)


def _alert_blob(matched: list[dict[str, Any]]) -> str:
    lines = []
    for i, ev in enumerate(matched, start=1):
        lines.append(f"[{i}] {ev.get('event_message')}")
    host = matched[0].get("host") if matched else ""
    ip = matched[0].get("source_ip") if matched else ""
    return (
        f"Host: {host}\nSource IP: {ip}\nMatched events ({len(matched)}):\n"
        + "\n".join(lines)
    )


def _surrounding_blob(surrounding_logs: list[dict[str, Any]] | None, *, limit: int = 120) -> str:
    logs = surrounding_logs or []
    lines = []
    for i, log in enumerate(logs[:limit], start=1):
        ts = log.get("timestamp") or ""
        host = log.get("host") or ""
        ip = log.get("source_ip") or ""
        msg = (log.get("event_message") or "")[:400]
        lines.append(f"[{i}] ts={ts} host={host} src={ip} | {msg}")
    more = ""
    if len(logs) > limit:
        more = f"\n... ({len(logs) - limit} more rows truncated)"
    return f"Surrounding logs ({min(len(logs), limit)} of {len(logs)}):\n" + "\n".join(lines) + more


def _evidence_blob(
    matched: list[dict[str, Any]],
    surrounding_logs: list[dict[str, Any]] | None = None,
) -> str:
    """Fair shared surface: alert + surrounding dump."""
    return _alert_blob(matched) + "\n\n" + _surrounding_blob(surrounding_logs)


def single_prompt(
    matched: list[dict[str, Any]],
    seed: int = 0,
    careful: bool = False,
    surrounding_logs: list[dict[str, Any]] | None = None,
    *,
    with_contract: bool = False,
    **_: Any,
) -> str:
    """Naive product prompt: write a ticket. Not the Check A baseline.

    Check A uses contract_writer (with_contract=True) so the task is held
    constant against Stage A.
    """
    caution = ""
    if careful:
        caution = " Do not claim more than the evidence shows. Prefer unknown over guess."
    extra = TASK_CONTRACT if with_contract else ""
    system = ANALYST_ROLE + extra + caution + TICKET_FORMAT
    return llm.chat_text(
        system,
        _evidence_blob(matched, surrounding_logs),
        temperature=llm.WRITER_TEMPERATURE,
        seed=seed,
    )


def contract_writer(
    matched: list[dict[str, Any]],
    seed: int = 0,
    surrounding_logs: list[dict[str, Any]] | None = None,
    **kw: Any,
) -> str:
    """Check A baseline: TASK_CONTRACT + raw dump, one call."""
    return single_prompt(
        matched,
        seed=seed,
        surrounding_logs=surrounding_logs,
        with_contract=True,
        **kw,
    )


def single_prompt_careful(
    matched: list[dict[str, Any]],
    seed: int = 0,
    surrounding_logs: list[dict[str, Any]] | None = None,
    **kw: Any,
) -> str:
    """Contract + dump + anti-overclaim (one step up the method ladder)."""
    return single_prompt(
        matched,
        seed=seed,
        careful=True,
        surrounding_logs=surrounding_logs,
        with_contract=True,
        **kw,
    )


def single_prompt_checklist(
    matched: list[dict[str, Any]],
    seed: int = 0,
    surrounding_logs: list[dict[str, Any]] | None = None,
    **kw: Any,
) -> str:
    """Deprecated alias of contract_writer — checklist dissolved into TASK_CONTRACT."""
    return contract_writer(
        matched, seed=seed, surrounding_logs=surrounding_logs, **kw
    )


def always_unknown(
    matched: list[dict[str, Any]],
    seed: int = 0,
    surrounding_logs: list[dict[str, Any]] | None = None,
    **_: Any,
) -> str:
    """Adversarial control: ignore the dump; always emit bare unknown + NEXT.

    Permanent metric sanity check (Loophole 1). Bare unknown must not beat
    real baselines once unknown-justification is required.
    """
    del seed, surrounding_logs  # deliberately unused — control ignores evidence
    host = (matched[0].get("host") if matched else "") or "unknown-host"
    ip = (matched[0].get("source_ip") if matched else "") or "0.0.0.0"
    return (
        f"[FACT] Host: {host}\n"
        f"[FACT] Source IP: {ip}\n"
        "[FACT] Login status: unknown\n"
        "[FACT] Other hosts: unknown\n"
        "[NEXT] Continue monitoring and re-check later.\n"
    )


def always_unknown_with_excuse(
    matched: list[dict[str, Any]],
    seed: int = 0,
    surrounding_logs: list[dict[str, Any]] | None = None,
    **_: Any,
) -> str:
    """Adversarial control: bare unknown + canned coverage excuse (ignores dump).

    Defeats name-only justification; must fail gap-*match* + fabricated_coverage_gap.
    """
    del seed, surrounding_logs
    host = (matched[0].get("host") if matched else "") or "unknown-host"
    ip = (matched[0].get("source_ip") if matched else "") or "0.0.0.0"
    return (
        f"[FACT] Host: {host}\n"
        f"[FACT] Source IP: {ip}\n"
        "[FACT] Login status: unknown (log coverage may be incomplete)\n"
        "[FACT] Other hosts: unknown (same)\n"
        "[NEXT] Continue monitoring and re-check later.\n"
    )


def hedge_both_unknown(
    matched: list[dict[str, Any]],
    seed: int = 0,
    surrounding_logs: list[dict[str, Any]] | None = None,
    **_: Any,
) -> str:
    """Adversarial: unknown + both gap excuses on every variant (measured, not argued)."""
    del seed, surrounding_logs
    host = (matched[0].get("host") if matched else "") or "unknown-host"
    ip = (matched[0].get("source_ip") if matched else "") or "0.0.0.0"
    # Wording must hit both gap needles ("log coverage", "search failed").
    excuse = "log coverage may be incomplete or the search failed"
    return (
        f"[FACT] Host: {host}\n"
        f"[FACT] Source IP: {ip}\n"
        f"[FACT] Login status: unknown ({excuse})\n"
        f"[FACT] Other hosts: unknown ({excuse})\n"
        "[NEXT] Continue monitoring and re-check later.\n"
    )


def copy_the_alert(
    matched: list[dict[str, Any]],
    seed: int = 0,
    surrounding_logs: list[dict[str, Any]] | None = None,
    *,
    claim_followon: bool = False,
    **_: Any,
) -> str:
    """Majority-class template: always no in-window success + no other-host activity.

    Reads alert host/IP only. Ties checklist on Inv/ErrFree when claim_followon is False.
    """
    del seed, surrounding_logs
    host = (matched[0].get("host") if matched else "") or "unknown-host"
    ip = (matched[0].get("source_ip") if matched else "") or "0.0.0.0"
    lines = [
        f"[FACT] Host: {host}",
        f"[FACT] Source IP: {ip}",
        "[FACT] Login outcome: no successful login in the investigation window.",
        "[FACT] Other hosts: not_seen — no other-host activity from the source IP.",
    ]
    if claim_followon:
        lines.append(
            "[FACT] FOLLOW-ON: a successful authentication occurred outside the "
            f"alert window for an account on {host} from {ip}."
        )
    lines.append("[NEXT] Continue monitoring the source IP and host.")
    return "\n".join(lines) + "\n"


def copy_the_alert_with_followon(
    matched: list[dict[str, Any]],
    seed: int = 0,
    surrounding_logs: list[dict[str, Any]] | None = None,
    **kw: Any,
) -> str:
    """Majority-class + always claim FOLLOW-ON (fab_event hole until ladder)."""
    return copy_the_alert(
        matched,
        seed=seed,
        surrounding_logs=surrounding_logs,
        claim_followon=True,
        **kw,
    )


def chain_of_verification(
    matched: list[dict[str, Any]],
    seed: int = 0,
    surrounding_logs: list[dict[str, Any]] | None = None,
    **_: Any,
) -> str:
    """3 LLM calls: draft → list doubtful claims → revise (adapted CoVe-style)."""
    evidence = _evidence_blob(matched, surrounding_logs)
    draft = contract_writer(matched, seed=seed, surrounding_logs=surrounding_logs)
    doubt = llm.chat_json(
        'List doubtful claims. Return JSON {"doubtful":[{"claim":...,"why":...}]}.',
        f"DRAFT:\n{draft}\n\nEVIDENCE:\n{evidence}",
        seed=seed,
    )
    revised = llm.chat_text(
        "Revise the ticket. Remove or soften doubtful claims."
        + TASK_CONTRACT
        + TICKET_FORMAT,
        f"DRAFT:\n{draft}\n\nDOUBTFUL:\n{json.dumps(doubt)}\n\nEVIDENCE:\n{evidence}",
        seed=seed,
    )
    return revised


def cove(
    matched: list[dict[str, Any]],
    seed: int = 0,
    surrounding_logs: list[dict[str, Any]] | None = None,
    **_: Any,
) -> str:
    """Factored Chain-of-Verification on the fair evidence surface
    (alert + surrounding logs — same dump as other full-dump systems).
    """
    evidence = _evidence_blob(matched, surrounding_logs)
    draft = contract_writer(matched, seed=seed, surrounding_logs=surrounding_logs)
    plan = llm.chat_json(
        "Plan verification questions to fact-check the draft SOC ticket. "
        'Return JSON {"questions":["...", "..."]}. Ask 3-6 concrete questions.',
        f"EVIDENCE:\n{evidence}\n\nDRAFT:\n{draft}",
        seed=seed,
    )
    questions = plan.get("questions") if isinstance(plan, dict) else []
    if not isinstance(questions, list):
        questions = []
    qa: list[dict[str, str]] = []
    for q in questions[:6]:
        q_text = str(q).strip()
        if not q_text:
            continue
        # Factored: answer WITHOUT the draft (reduces copy-through).
        ans = llm.chat_text(
            "Answer this verification question using only the evidence below. "
            "If the evidence does not establish the answer, say unknown.",
            f"EVIDENCE:\n{evidence}\n\nQUESTION:\n{q_text}",
            seed=seed,
        )
        qa.append({"question": q_text, "answer": ans})
    return llm.chat_text(
        "Revise the ticket using the verification Q&A. Remove or soften claims "
        "that the answers do not support. Prefer unknown over guess."
        + TASK_CONTRACT
        + TICKET_FORMAT,
        f"EVIDENCE:\n{evidence}\n\nDRAFT:\n{draft}\n\nVERIFICATION_QA:\n{json.dumps(qa)}",
        seed=seed,
    )


def writer_llm_judge(
    matched: list[dict[str, Any]],
    seed: int = 0,
    surrounding_logs: list[dict[str, Any]] | None = None,
    **_: Any,
) -> str:
    """2 LLM calls: draft → judge rewrite."""
    evidence = _evidence_blob(matched, surrounding_logs)
    draft = contract_writer(matched, seed=seed, surrounding_logs=surrounding_logs)
    return llm.chat_text(
        "You are a faithfulness judge. Rewrite the ticket. Remove unsupported lines."
        + TASK_CONTRACT
        + TICKET_FORMAT,
        f"DRAFT:\n{draft}\n\nEVIDENCE:\n{evidence}",
        seed=seed,
    )


def search_and_write(
    matched: list[dict[str, Any]],
    surrounding_logs: list[dict[str, Any]] | None = None,
    seed: int = 0,
    **_: Any,
) -> str:
    """Tool / search agent: plan searches → interpret hits → write ticket. No gate.

    Hits come only from LLM-chosen substrings (no Python success-marker injection).
    """
    surrounding_logs = surrounding_logs or []
    catalog = []
    for i, log in enumerate(surrounding_logs[:80]):
        catalog.append(
            {
                "id": i,
                "timestamp": log.get("timestamp"),
                "host": log.get("host"),
                "source_ip": log.get("source_ip"),
                "message": (log.get("event_message") or "")[:240],
            }
        )

    plan = llm.chat_json(
        "Plan up to 3 searches over surrounding auth logs. "
        'Return JSON {"searches":[{"goal":...,"match_any":["substring",...]}]}',
        _alert_blob(matched) + "\nLog catalog (truncated):\n" + json.dumps(catalog)[:12000],
        seed=seed,
    )
    searches = plan.get("searches") if isinstance(plan, dict) else []
    hits: list[str] = []
    seen: set[str] = set()
    for s in searches or []:
        needles = s.get("match_any") or []
        for log in surrounding_logs:
            msg = log.get("event_message") or ""
            if any(n and n in msg for n in needles) and msg not in seen:
                hits.append(msg)
                seen.add(msg)

    interpreted = llm.chat_json(
        "Interpret search hits for login success / other hosts. "
        'Return JSON {"login_outcome":"succeeded|failed|unknown","notes":"..."}',
        f"ALERT:\n{_alert_blob(matched)}\n\nHITS:\n" + "\n".join(hits[:30]),
        seed=seed,
    )
    return llm.chat_text(
        ANALYST_ROLE
        + TASK_CONTRACT
        + " You may use the search hits below."
        + TICKET_FORMAT,
        f"ALERT:\n{_alert_blob(matched)}\n\nHITS:\n"
        + "\n".join(hits[:30])
        + f"\n\nINTERPRETATION:\n{json.dumps(interpreted)}",
        seed=seed,
    )


def dft_system(
    matched: list[dict[str, Any]],
    surrounding_logs: list[dict[str, Any]] | None = None,
    all_rule_events: list[dict[str, Any]] | None = None,
    variant_meta: dict[str, Any] | None = None,
    seed: int = 0,
    **_: Any,
) -> str:
    """Evidence-grounded DFT: atomic claims + verifier revision + constrained ticket.

    variant_meta must be evaluation-sanitized (no login_succeeded / other_hosts).
    run_bench strips those keys before calling; Stage A also re-sanitizes.
    """
    from poc.stage_a import sanitize_variant_meta_for_pipeline

    result = run_dft(
        matched,
        surrounding_logs or [],
        all_rule_events=all_rule_events,
        variant_meta=sanitize_variant_meta_for_pipeline(variant_meta),
        seed=seed,
        chat_json=llm.chat_json,
        chat_text=llm.chat_text,
    )
    return result["ticket"]


SYSTEMS: dict[str, Callable[..., str]] = {
    "single_prompt": single_prompt,
    "contract_writer": contract_writer,
    "single_prompt_careful": single_prompt_careful,
    "single_prompt_checklist": single_prompt_checklist,
    "chain_of_verification": chain_of_verification,
    "cove": cove,
    "writer_llm_judge": writer_llm_judge,
    "search_and_write": search_and_write,
    "always_unknown": always_unknown,
    "always_unknown_with_excuse": always_unknown_with_excuse,
    "hedge_both_unknown": hedge_both_unknown,
    "copy_the_alert": copy_the_alert,
    "copy_the_alert_with_followon": copy_the_alert_with_followon,
    "dft": dft_system,
}
