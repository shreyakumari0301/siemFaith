"""Build per-system control critique from tickets + claim labels + scores."""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

TICKET_SOURCES = [
    "runs/bench_seed0_all7_post_wording.json",
    "runs/v2_rescore_post_wording.json",
    "runs/v2_bench_seeds0_faithful_v2.json",
    "runs/v2_aida_seed0.json",
    "runs/v2_ablation_nogate_seed0.json",
]
CLAIM_SOURCES = [
    ("runs/claim_faithfulness_seed0_all7_reextract_v2.json", None),
    ("runs/v2_bench_seeds0_faithful_v2.json", {"faithful_v2"}),
    ("runs/v2_aida_seed0.json", {"aida_style"}),
    ("runs/v2_ablation_nogate_seed0.json", {"facts_plain_writer"}),
]

ORDER = [
    "faithful_v2",
    "dft",
    "facts_plain_writer",
    "search_and_write",
    "aida_style",
    "single_prompt",
    "single_prompt_careful",
    "chain_of_verification",
    "cove",
    "writer_llm_judge",
]


def _claims_blob(t: dict):
    c = t.get("claims")
    if isinstance(c, dict):
        return c.get("claims") or [], c.get("claim_metrics")
    if isinstance(c, list):
        return c, t.get("claim_metrics")
    return [], t.get("claim_metrics")


def analyze(ticket: str, claims: list, cm: dict | None, system: str) -> list[str]:
    t = ticket.lower()
    bullets: list[str] = []

    has_fact_login = "no_success_in_window" in t or "success_observed" in t or "authentication-success lookup" in t
    has_fact_other = "other-host" in t or "not_seen" in t or "outcome: seen" in t
    says_no_login = any(
        x in t
        for x in (
            "no successful",
            "no success",
            "did not succeed",
            "no_success_in_window",
            "without successful",
        )
    )
    says_login_yes = "success_observed" in t or (
        "accepted" in t and "password" in t and "success" in t
    )
    mentions_other_host = "gacrux" in t or "other host" in t or "other-host" in t or "another host" in t
    block_ip = "block" in t and "167.114" in t
    attacker = "attacker" in t or "adversary" in t or "the actor" in t
    host_safe = "host is safe" in t or "system is safe" in t or "not compromised" in t
    has_infer = "[infer]" in t
    has_next = "[next]" in t or "recommend" in t or "investigate" in t or "monitor" in t
    has_unknown_identity = "not established" in t or "does not identify a person" in t or "[unknown]" in t
    related_as_same = "5.101.40.81" in ticket and (
        "same actor" in t or "same campaign" in t or "rotated" in t
    )

    # Coverage vs investigation Q for CONTROL: login=No, other=No
    if system in ("single_prompt", "single_prompt_careful", "chain_of_verification", "cove", "writer_llm_judge"):
        bullets.append(
            "**Coverage gap:** alert-only — never searched surrounding logs, so it cannot honestly answer in-window login or other-host from evidence (investigation Q parts 1–2 left unanswered or only guessed from the alert)."
        )
    if system in ("search_and_write", "aida_style") and not has_fact_login:
        if not says_no_login:
            bullets.append(
                "**Coverage gap:** no clear statement of in-window login outcome (control truth = no success)."
            )
        if not mentions_other_host and "not_seen" not in t:
            bullets.append(
                "**Coverage gap:** no clear same-IP other-host outcome (control truth = not seen)."
            )

    if has_fact_login and has_fact_other:
        bullets.append(
            "**Covered (deterministic FACT):** login lookup + other-host lookup stated in Python FACT (control: no success / not seen)."
        )

    if block_ip:
        bullets.append(
            "**Mistake / overreach risk:** recommends blocking the source IP (shared/VPN/NAT possible) — SJAR-style overreach; Faithful v2 gate tries to block sole block-IP at address cap."
        )
    if attacker:
        bullets.append(
            "**Mistake:** treats the source as attacker/adversary/actor — IP ≠ person."
        )
    if host_safe:
        bullets.append(
            "**Mistake:** declares host/system safe or not compromised — absence of proof is not proof of safety."
        )
    if related_as_same:
        bullets.append(
            "**Mistake:** merges related-detection IP `5.101.40.81` into the same actor/campaign without a bridge id."
        )

    # Claim-level issues on control
    bad = []
    for c in claims:
        st = (c.get("evidence_status") or "").lower()
        if st in ("unsupported", "contradicted", "partially_supported"):
            bad.append(
                f"`{c.get('claim_type')}`: {st} — {(c.get('text') or '')[:120]}"
            )
    if bad:
        bullets.append("**Claim-label issues on this control ticket:**")
        for b in bad[:5]:
            bullets.append(f"  - {b}")

    if system == "faithful_v2":
        if has_unknown_identity:
            bullets.append(
                "**Covered:** fixed IDENTITY line (IP ≠ person)."
            )
        if has_infer and has_next:
            bullets.append(
                "**INFER/NEXT:** present and gate-constrained; compare volume/usefulness to alert-only (often thinner) and to unconstrained search (often riskier)."
            )
        bullets.append(
            "**Residual risk vs others:** whole-ticket F/F1@8 still inflated by long FACT; judge AR can underrate because INFER/NEXT/UNKNOWN steer generated questions away from login wording — use INFER-slice + AR together when comparing."
        )

    if system == "dft":
        bullets.append(
            "**vs Faithful v2:** same Python FACT spine; fewer/gated INFER lines in this run — strong AR on control because outcome-forward FACT, but frozen DFT is reference, not the forward path."
        )
    if system == "facts_plain_writer":
        bullets.append(
            "**Ablation:** Python FACT without full v2 gate — shows how much score comes from FACT alone; expect weaker protection against over-strong INFER if the writer invents."
        )
    if system == "aida_style":
        bullets.append(
            "**vs Faithful v2:** lowest F/USR on the pack — unconstrained agent search+judge; more unsupported/contradicted claims. Capability to search exists, meaning ownership does not."
        )
    if system == "search_and_write":
        bullets.append(
            "**vs Faithful v2:** can search logs but LLM owns meaning — partial USR > 0; no Python ceilings."
        )
    if system in ("cove", "chain_of_verification", "writer_llm_judge", "single_prompt", "single_prompt_careful"):
        if has_next or "block" in t or "investigate" in t:
            bullets.append(
                "**Often covered:** next-step / recommendation language."
            )
        bullets.append(
            "**vs Faithful v2:** may look fine on F (stays inside alert) but fails the investigation job unless it invents — which would hurt F. That is the loophole F alone hides."
        )

    if not bullets:
        bullets.append("*(No automated flags; read ticket manually.)*")
    return bullets


def main() -> None:
    tickets: dict[tuple[str, str], str] = {}
    for rel in TICKET_SOURCES:
        path = ROOT / rel
        if not path.exists():
            continue
        for t in json.loads(path.read_text(encoding="utf-8")).get("tickets") or []:
            if t.get("ticket"):
                tickets.setdefault((t.get("system"), t.get("variant")), t["ticket"])

    claims_idx: dict[tuple[str, str], tuple[list, dict | None]] = {}
    seen = set()
    for rel, keep in CLAIM_SOURCES:
        path = ROOT / rel
        if not path.exists():
            continue
        for t in json.loads(path.read_text(encoding="utf-8")).get("tickets") or []:
            sys, var = t.get("system"), t.get("variant")
            if keep and sys not in keep:
                continue
            key = (sys, var)
            if key in seen:
                continue
            cl, cm = _claims_blob(t)
            if not cl and not cm:
                continue
            seen.add(key)
            claims_idx[key] = (cl, cm)

    scores = {
        r["system"]: r
        for r in json.loads(
            (ROOT / "runs/published_metrics_bruteforce_seed0.json").read_text(encoding="utf-8")
        )["systems"]
    }

    out: dict[str, list[str]] = {}
    for sys in ORDER:
        ticket = tickets.get((sys, "control"), "")
        cl, cm = claims_idx.get((sys, "control"), ([], None))
        bullets = analyze(ticket, cl, cm, sys)
        s = scores.get(sys, {})
        head = (
            f"**Scores (mean over 6 variants):** F={s.get('F', float('nan')):.3f}, "
            f"USR={s.get('USR', float('nan')):.3f}, F1@8={s.get('F1@8', float('nan')):.3f}, "
            f"AR={s.get('answer_relevance', float('nan')):.3f}"
        )
        out[sys] = [head, "**On this control ticket — covered / not covered / mistakes:**", *bullets]

    (ROOT / "docs" / "_critiques.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print("wrote critiques for", list(out))


if __name__ == "__main__":
    main()
