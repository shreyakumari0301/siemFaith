"""Bias audit follow-up (SSH fixture, seed 0).

A. LLM-only lines: re-grade only the lines the LLM wrote, with the frozen claim
   adjudicator. Python-rendered FACT lines and fixed template lines are removed.
B. llm_from_packet: the LLM writes the whole ticket, including FACT lines, from the
   raw Stage-A results as JSON. No Python-rendered text is shown to the model.

Writes runs/v2_llm_only_seed0.json only.
    python -m eval.run_llm_only --seeds 0
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eval import llm
from eval.claim_faithfulness import evaluate_ticket_claims
from eval.llm import require_api_key
from eval.run_bench import VARIANTS, aggregate, evidence_for
from eval.scorer import score_ticket, scorer_id
from eval.systems import ANALYST_ROLE, TICKET_FORMAT, _alert_blob
from poc.dft_pipeline import load_variant
from poc.stage_a import build_evidence_packet, sanitize_variant_meta_for_pipeline

NAME_B = "llm_from_packet"
SURFACE = {
    "single_prompt": "single_prompt",
    "cove": "cove",
    "aida_style": "dft",
    "facts_plain_writer": "dft",
    "faithful_v2": "dft",
}


def llm_only_text(ticket: str, system: str) -> str:
    """Keep only lines the LLM wrote. Baselines and AIDA-style are fully LLM-written."""
    if system in ("single_prompt", "cove", "aida_style"):
        return ticket
    out: list[str] = []
    for ln in ticket.splitlines():
        s = ln.strip()
        if not s:
            continue
        if system == "faithful_v2" and re.search(r"\[c\d+\]$", s):
            out.append(ln)  # tagged LLM claim lines (D1 output or claim-text fallback)
        elif system == "facts_plain_writer" and (s.startswith("[INFER]") or s.startswith("[NEXT]")):
            out.append(ln)
    return "\n".join(out)


def packet_json(bundle: dict) -> dict:
    meta = sanitize_variant_meta_for_pipeline(bundle["meta"])
    p = build_evidence_packet(
        bundle["matched_events"], bundle["surrounding_logs"], all_rule_events=bundle["all_rule_events"], variant_meta=meta
    )
    inv, lo, oh = p["inventory"], p["observed_login"], p["observed_other_hosts"]
    return {
        "coverage": p.get("coverage"),
        "inventory": {k: inv.get(k) for k in ("hosts", "source_ips", "usernames", "n_events", "n_failed_auth_events", "n_distinct_usernames", "event_ids")},
        "login_lookup": {k: lo.get(k) for k in ("observed_result", "retrieval_status", "absence_licensed", "window_start", "window_end", "matched_success_events", "coverage_scope")},
        "other_host_lookup": {k: oh.get(k) for k in ("observed_result", "retrieval_status", "absence_licensed", "hosts", "n_events", "events", "coverage_scope")},
        "related_firings": p.get("related_firings"),
    }


def llm_from_packet(bundle: dict, seed: int) -> str:
    results = json.dumps(packet_json(bundle), default=str)[:14000]
    return llm.chat_text(
        ANALYST_ROLE
        + " The investigation results are given as JSON below. Every fact must come from this JSON."
        + TICKET_FORMAT,
        _alert_blob(bundle["matched_events"]) + "\n\nINVESTIGATION RESULTS (JSON):\n" + results,
        temperature=0.7,
        seed=seed,
    )


def fold(claim_results: list[dict]) -> dict:
    S = P = U = C = 0
    for r in claim_results:
        cnt = r["claim_metrics"]["counts"]
        S += cnt.get("supported", 0)
        P += cnt.get("partially_supported", 0)
        U += cnt.get("unsupported", 0)
        C += cnt.get("contradicted", 0)
    N = S + P + U + C
    return {"N": N, "F": round(S / N, 2) if N else None, "USR": round((U + C) / N, 2) if N else None, "U_plus_C": U + C}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--out", default=str(ROOT / "runs" / "v2_llm_only_seed0.json"))
    args = ap.parse_args()
    require_api_key()
    seed = args.seed

    # A. re-grade LLM-only lines from stored tickets
    stored: dict[tuple[str, str], str] = {}
    for path, names in (
        ("runs/v2_rescore_post_wording.json", ("single_prompt", "cove")),
        ("runs/v2_bench_seeds0_faithful_v2.json", ("faithful_v2",)),
        ("runs/v2_aida_seed0.json", ("aida_style",)),
        ("runs/v2_ablation_nogate_seed0.json", ("facts_plain_writer",)),
    ):
        for t in json.loads((ROOT / path).read_text(encoding="utf-8"))["tickets"]:
            if t["system"] in names:
                stored[(t["system"], t["variant"])] = t["ticket"]

    a_rows = []
    a_claims: dict[str, list[dict]] = {}
    for (system, variant), ticket in stored.items():
        text = llm_only_text(ticket, system)
        if not text.strip():
            continue
        bundle = load_variant(variant, strip_labels=True)
        res = evaluate_ticket_claims(text, SURFACE[system], bundle, seed=seed)
        a_claims.setdefault(system, []).append(res)
        a_rows.append({"system": system, "variant": variant, "lines_judged": len(text.splitlines()), "text": text, "claims": res})
        print(f"A {system:20} {variant:18} lines={len(text.splitlines())} n_claims={res['claim_metrics'].get('n_claims')}", flush=True)
    a_summary = {s: {"lines_judged": sum(r["lines_judged"] for r in a_rows if r["system"] == s), **fold(v)} for s, v in a_claims.items()}

    # B. LLM writes the whole ticket from raw JSON, scored like every other system
    b_rows = []
    for variant in VARIANTS:
        bundle = load_variant(variant, strip_labels=True)
        ticket = llm_from_packet(bundle, seed)
        scored = score_ticket(ticket, system_name=NAME_B, variant_meta=bundle["meta"], system_evidence=evidence_for("dft", bundle), use_llm_reader=True)
        claims = evaluate_ticket_claims(ticket, "dft", bundle, seed=seed)
        b_rows.append({**scored, "variant": variant, "seed": seed, "ticket": ticket, "claims": claims})
        print(f"B {NAME_B} {variant:18} ef={scored['error_free']} errors={scored['errors']} login={scored['login_answered']} other={scored['other_hosts_answered']}", flush=True)
    b_table = aggregate(b_rows)
    b_claims_summary = fold([r["claims"] for r in b_rows])

    out = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "scorer_id": scorer_id(),
        "A_llm_only_lines": {"summary": a_summary, "rows": a_rows},
        "B_llm_from_packet": {"ticket_table": b_table, "claim_summary": b_claims_summary, "rows": b_rows},
    }
    Path(args.out).write_text(json.dumps(out, indent=2, default=str), encoding="utf-8")
    print("\nA. LLM-only lines (frozen claim adjudicator):")
    for s, v in a_summary.items():
        print(f"  {s:20} lines={v['lines_judged']:3d} N={v['N']:3d} F={v['F']} USR={v['USR']} U+C={v['U_plus_C']}")
    print("\nB. llm_from_packet (frozen scorer):")
    for name, r in b_table.items():
        print(f"  ErrFree={r['error_free']:.2f} Login={r['login_answered']:.2f} Other={r['other_hosts_answered']:.2f} Use={r['usefulness']:.2f} Head={r['headline']:.2f}")
    print(f"  claims N={b_claims_summary['N']} F={b_claims_summary['F']} USR={b_claims_summary['USR']} U+C={b_claims_summary['U_plus_C']}")
    print(f"Wrote {args.out}")


if __name__ == "__main__":
    main()
