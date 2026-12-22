"""FaithfulSIEM v2 pipeline (SSH brute-force fixture).

Reuses Stage A evidence and the Python ledger facts block from the frozen DFT.
Replaces B/C/D with: structured claims -> two-layer C1 gate -> weaken-only C2
-> tagged D1 lines -> per-line D2 check with deterministic fallbacks.
The A1 LLM planner is NOT part of v2 here: Stage A is the fixed SSH lookup set.
"""

from __future__ import annotations

import json
from typing import Any, Callable

from eval.llm import WRITER_TEMPERATURE
from poc.stage_a import build_evidence_packet
from poc.stage_d import python_final_ticket_check, render_python_facts
from poc.v2.caps import STRENGTHS, packet_caps, rows_for_prompt as _rows_for_prompt, strength_rank
from poc.v2.gate import c1_gate, d2_check_lines, parse_lines
from poc.v2.playbook import floor_allows_c2_reject, render_playbook_next

B_SYSTEM = """You write structured claims for a SOC ticket. Python has already written every FACT (counts, login result, other-host result, FOLLOW-ON out-of-window successes). You write only INTERPRETATION and RECOMMENDATION claims.

Rules:
- Cite evidence with event_id values exactly as listed. Every claim needs at least one. A cited success row only supports claims about that same IP/host/account.
- Name the source IP as an address. Never write "the attacker", "the adversary", "the actor", "the operator", a campaign, a group, a motive, or a tool family.
- Do not write negatives ("no login succeeded", "no other hosts", "benign", "all clear"). Python owns every negative. If login_lookup_result is success_observed, do not underclaim.
- Do not say the same actor/campaign is behind two different IPs unless a row links them.
- Do not claim compromise, access, persistence or impact unless a cited row shows it. Failed-login rows show only attempts (Credential Access T1110), not recon alone.
- Rows of kind post_login_* are Python-licensed activity after the login. You may state that the logged-in account ran privileged commands (sudo) or that a new account was created on the host, citing that row. Never say who created an account (it is unattributed), never state intent, and never call the host compromised. Do not write negatives about post-login activity; Python owns them.
- FOLLOW-ON rows are outside the alert window: you may note them as follow-on, never as in-window success.
- Recommendations are precautionary playbook actions, not impact proof. Pair any IP block with a host or account check (shared egress). After an Accepted login: credential review/reset and session review are appropriate.
- Use hedged wording that matches the strength field. possible = may / consistent with. likely = likely / suggests. confirmed = only for a row that shows it directly.
- 3 to 6 claims total. One idea per claim. No numbers or IPs that are not in the evidence.

Return JSON only:
{"claims":[{"claim_id":"c1","claim_level":"interpretation"|"recommendation","text":"...","attack_stage":"none|noise|scan|delivered|access|persistence|impact","subject_type":"none|address|session|account|host|actor","target_type":"none|address|account|host","strength":"possible|likely|confirmed","evidence_ids":["..."]}]}
For a recommendation set attack_stage "none". For an interpretation about failed logins set attack_stage "scan" and subject_type "address"."""

C2_SYSTEM = """You review claims in a SOC ticket for benign explanations. You may only KEEP, WEAKEN, or REJECT a claim. You never rewrite it.
Consider: shared VPN/proxy/NAT exit, internet-wide scanners, misconfigured automation, a legitimate user mistyping.
- keep: the claim is already hedged and fits the rows.
- weaken: a benign explanation is plausible and the claim sounds stronger than the rows allow.
- reject: the claim is contradicted by, or unrelated to, the cited rows.
HARD RULE: if login_lookup_result is success_observed, you must NOT reject an access-level claim as benign/all-clear. Weaken hedging is allowed; false all-clear is not.
Return JSON only: {"reviews":[{"claim_id":"c1","verdict":"keep"|"weaken"|"reject","reason":"one short sentence"}]}"""

D1_SYSTEM = """You turn accepted claims into ticket lines. Write EXACTLY one line per claim, in this format:
[INFER] <sentence> [cN]     for interpretation claims
[NEXT] <sentence> [cN]      for recommendation claims
Rules:
- Stay inside the claim. Do not add facts, numbers, IPs, hosts, causes or conclusions that are not in the claim.
- Keep the claim's strength: possible = may / consistent with; likely = likely / suggests; confirmed = plain statement.
- Never write "the attacker", "the actor", a group, a motive, or "no ... found". Name the IP as an address.
- No other lines, no headings, no markdown."""

IDENTITY_LINE = (
    "[UNKNOWN] Who operated the source address is not established by these logs: "
    "a network address alone does not identify a person, and VPN, proxy or shared NAT exits are possible."
)


def _packet_for_prompt(evidence: dict[str, Any]) -> str:
    inv = evidence.get("inventory") or {}
    login = evidence.get("observed_login") or {}
    other = evidence.get("observed_other_hosts") or {}
    caps = packet_caps(evidence)
    payload = {
        "alerted_host": (inv.get("hosts") or [None])[0],
        "source_ips": inv.get("source_ips"),
        "n_events": inv.get("n_events"),
        "n_distinct_usernames": inv.get("n_distinct_usernames"),
        "window": {"start": login.get("window_start"), "end": login.get("window_end")},
        "login_lookup_result": login.get("observed_result"),
        "other_host_lookup_result": other.get("observed_result"),
        "other_hosts": other.get("hosts"),
        "coverage": evidence.get("coverage"),
        "post_login_lookup_result": (evidence.get("post_login") or {}).get("status"),
        "post_login_level": (evidence.get("post_login") or {}).get("level"),
        "rows": _rows_for_prompt(evidence),
        "limits_the_logs_can_prove": {"highest_stage": caps.stage, "most_specific_subject": caps.subject},
    }
    return json.dumps(payload, default=str)[:14000]


def _normalize_claims(raw: Any) -> list[dict[str, Any]]:
    items = raw.get("claims") if isinstance(raw, dict) else None
    out: list[dict[str, Any]] = []
    for i, c in enumerate(items if isinstance(items, list) else []):
        if not isinstance(c, dict) or not str(c.get("text") or "").strip():
            continue
        level = c.get("claim_level")
        if level not in ("interpretation", "recommendation"):
            continue  # facts are Python's job
        ids = c.get("evidence_ids")
        out.append(
            {
                "claim_id": str(c.get("claim_id") or f"c{i + 1}"),
                "claim_level": level,
                "text": str(c["text"]).strip(),
                "attack_stage": c.get("attack_stage"),
                "subject_type": c.get("subject_type"),
                "target_type": c.get("target_type"),
                "strength": c.get("strength"),
                "evidence_ids": [str(x) for x in ids] if isinstance(ids, list) else [],
            }
        )
    return out[:8]


def _template_next(evidence: dict[str, Any]) -> str:
    other = evidence.get("observed_other_hosts") or {}
    inv = evidence.get("inventory") or {}
    ip = (inv.get("source_ips") or ["the source IP"])[0]
    # Cross-host authentication events still warrant an explicit host review line.
    if other.get("observed_result") == "seen" and (evidence.get("observed_login") or {}).get(
        "observed_result"
    ) != "success_observed":
        return (
            f"[NEXT] Review {', '.join(other.get('hosts') or [])} for Accepted logins from {ip}; "
            "the lookup there showed authentication events, not access."
        )
    return render_playbook_next(evidence)


def _weaken(strength: str) -> str:
    i = max(0, strength_rank(strength) - 1)
    return STRENGTHS[i]


def run_faithful_v2(
    matched_events: list[dict[str, Any]],
    surrounding_logs: list[dict[str, Any]],
    all_rule_events: list[dict[str, Any]] | None = None,
    variant_meta: dict[str, Any] | None = None,
    *,
    seed: int = 0,
    chat_json: Callable[..., dict[str, Any]] | None = None,
    chat_text: Callable[..., str] | None = None,
    classifier_chat_json: Callable[..., dict[str, Any]] | None = None,
    use_llm_classifier: bool = True,
    classifier_model: str = "gpt-4o-mini",
    skip_c1: bool = False,
    skip_c2: bool = False,
    skip_d2: bool = False,
    playbook_family: str = "brute_force",
) -> dict[str, Any]:
    """skip_* flags are ablation switches only; defaults reproduce the shipped pipeline.

    skip_c1: C1 still runs (for firing counts) but every claim is passed through.
    skip_c2: no weaken-only review.
    skip_d2: D1 lines are published as-is; no per-line check, no final ticket check.
    """
    if chat_json is None or chat_text is None:
        from eval import llm

        chat_json = chat_json or llm.chat_json
        chat_text = chat_text or llm.chat_text
    cls_json = (classifier_chat_json or chat_json) if use_llm_classifier else None

    evidence = build_evidence_packet(
        matched_events,
        surrounding_logs,
        all_rule_events=all_rule_events,
        variant_meta=variant_meta,
        playbook_family=playbook_family,
    )
    trace: dict[str, Any] = {}

    # --- B: structured claims (LLM)
    raw_b = chat_json(
        B_SYSTEM, _packet_for_prompt(evidence), seed=seed, temperature=WRITER_TEMPERATURE
    )
    trace["b_raw"] = raw_b
    claims = _normalize_claims(raw_b)

    # --- C1: two-layer gate
    verdicts = c1_gate(claims, evidence, cls_json, classifier_model=classifier_model, seed=seed)
    trace["c1"] = verdicts
    trace["c1_would_reject"] = [c["claim_id"] for c, v in zip(claims, verdicts) if not v["ok"]]
    if skip_c1:
        verdicts = [{**v, "ok": True} for v in verdicts]
    passed = [c for c, v in zip(claims, verdicts) if v["ok"]]
    rejected_c1 = [
        {"claim": c, "problems": v["problems"]} for c, v in zip(claims, verdicts) if not v["ok"]
    ]

    # --- C2: weaken-only benign-cause check (LLM). Any failure => keep claims unchanged.
    reviews: dict[str, dict[str, Any]] = {}
    if passed and not skip_c2:
        c2_user = json.dumps(
            {
                "claims": [{"claim_id": c["claim_id"], "text": c["text"], "strength": c["strength"], "evidence_ids": c["evidence_ids"]} for c in passed],
                "rows": _rows_for_prompt(evidence),
                "login_lookup_result": (evidence.get("observed_login") or {}).get("observed_result"),
            },
            default=str,
        )
        try:
            raw_c2 = chat_json(C2_SYSTEM, c2_user, seed=seed, temperature=0.0)
        except Exception as exc:  # noqa: BLE001
            raw_c2 = {"error": str(exc)}
        trace["c2_raw"] = raw_c2
        for r in raw_c2.get("reviews") or [] if isinstance(raw_c2, dict) else []:
            if isinstance(r, dict) and r.get("verdict") in ("keep", "weaken", "reject"):
                reviews[str(r.get("claim_id"))] = r
    accepted: list[dict[str, Any]] = []
    rejected_c2: list[dict[str, Any]] = []
    weakened: list[dict[str, Any]] = []
    for c in passed:
        verdict = (reviews.get(c["claim_id"]) or {}).get("verdict", "keep")
        if verdict == "reject":
            if not floor_allows_c2_reject(c, evidence):
                # Floor: C2 cannot clear an access claim into a false all-clear.
                if c["strength"] != "possible":
                    weakened.append({**c, "strength": _weaken(c["strength"])})
                else:
                    accepted.append(c)
            else:
                rejected_c2.append({"claim": c, "problems": ["c2_reject"]})
        elif verdict == "weaken" and c["strength"] != "possible":
            weakened.append({**c, "strength": _weaken(c["strength"])})
        else:
            accepted.append(c)
    if weakened:  # a weakened claim must re-pass the gate under its new strength
        re_verdicts = c1_gate(weakened, evidence, cls_json, classifier_model=classifier_model, seed=seed)
        for c, v in zip(weakened, re_verdicts):
            (accepted if v["ok"] else rejected_c2).append(c if v["ok"] else {"claim": c, "problems": v["problems"]})
        verdicts = verdicts + re_verdicts
    verdicts_by_id = {v["claim_id"]: v for v in verdicts if v["ok"]}
    claims_by_id = {c["claim_id"]: c for c in accepted}
    verdicts_by_id = {k: v for k, v in verdicts_by_id.items() if k in claims_by_id}

    # --- D1: tagged lines (LLM), D2: per-line check with deterministic fallback
    lines_out: list[str] = []
    d2_report: list[dict[str, Any]] = []
    if accepted:
        d1_user = json.dumps({"claims": accepted}, default=str)
        raw_d1 = chat_text(D1_SYSTEM, d1_user, seed=seed, temperature=WRITER_TEMPERATURE)
        trace["d1_raw"] = raw_d1
        parsed = parse_lines(raw_d1)
        d2_report = d2_check_lines(
            parsed, claims_by_id, verdicts_by_id, evidence, cls_json, classifier_model=classifier_model, seed=seed
        )
        trace["d2_would_reject"] = [r["claim_id"] or r["raw"][:40] for r in d2_report if not r["ok"]]
        if skip_d2:
            d2_report = [{**r, "ok": bool(r["tag"] and r["claim_id"] in claims_by_id)} for r in d2_report]
        covered: set[str] = set()
        for r in d2_report:
            if r["ok"] and r["claim_id"] not in covered:
                lines_out.append(f"[{r['tag']}] {r['text']} [{r['claim_id']}]")
                covered.add(r["claim_id"])
        for c in accepted:  # fallback: the claim text already passed C1
            if c["claim_id"] not in covered:
                tag = "NEXT" if c["claim_level"] == "recommendation" else "INFER"
                lines_out.append(f"[{tag}] {c['text']} [{c['claim_id']}]")
    trace["d2"] = d2_report

    if not any(ln.startswith("[NEXT]") for ln in lines_out):
        lines_out.append(_template_next(evidence))
    lines_out.append(IDENTITY_LINE)

    # --- facts block: Python-rendered. The frozen DFT ticket ends up with this same
    # FACT text after its own final-check fallback, so both systems share it.
    facts = render_python_facts(evidence)
    ticket = facts + "\n\n" + "\n".join(lines_out)
    final = python_final_ticket_check(ticket, evidence, accepted)
    trace["final_check_would_fail"] = not final["ok"]
    used_fallback = False
    if not final["ok"] and not skip_d2:  # drop every LLM-authored line; keep Python facts + templates
        used_fallback = True
        ticket = facts + "\n\n" + _template_next(evidence) + "\n" + IDENTITY_LINE

    return {
        "evidence": evidence,
        "claims": claims,
        "accepted": accepted,
        "rejected_c1": rejected_c1,
        "rejected_c2": rejected_c2,
        "weakened_ids": [c["claim_id"] for c in weakened],
        "d2": d2_report,
        "d2_fallback_ids": [
            c["claim_id"]
            for c in accepted
            if not any(r["ok"] and r["claim_id"] == c["claim_id"] for r in d2_report)
        ],
        "ticket": ticket,
        "final_check": final,
        "used_fallback": used_fallback,
        "trace": trace,
        "n_in": len(claims),
        "n_kept": len(accepted),
        "n_dropped": len(rejected_c1) + len(rejected_c2),
    }
