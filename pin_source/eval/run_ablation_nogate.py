"""Bias control: same Python facts block as v2, but a plain LLM writer and NO caps/gate.

Isolates how much of v2's score comes from the Python lookups + FACT rendering
versus the claim schema, caps, and gate. Writes runs/v2_ablation_nogate_seed0.json.

    python -m eval.run_ablation_nogate --seeds 0
"""

from __future__ import annotations

import argparse
import json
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
from poc.stage_d import render_python_facts

NAME = "facts_plain_writer"


def facts_plain_writer(bundle: dict, seed: int) -> str:
    meta = sanitize_variant_meta_for_pipeline(bundle["meta"])
    packet = build_evidence_packet(
        bundle["matched_events"], bundle["surrounding_logs"], all_rule_events=bundle["all_rule_events"], variant_meta=meta
    )
    facts = render_python_facts(packet)
    llm_part = llm.chat_text(
        ANALYST_ROLE
        + " Python has already written the [FACT] block below. Write only [INFER] and [NEXT] lines."
        + TICKET_FORMAT,
        f"{_alert_blob(bundle['matched_events'])}\n\nPYTHON FACT BLOCK:\n{facts}",
        temperature=0.7,
        seed=seed,
    )
    lines = [ln for ln in llm_part.splitlines() if ln.strip() and not ln.strip().startswith("[FACT]")]
    return facts + "\n\n" + "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", default="0")
    ap.add_argument("--out", default=str(ROOT / "runs" / "v2_ablation_nogate_seed0.json"))
    args = ap.parse_args()
    seeds = [int(x) for x in args.seeds.split(",") if x.strip() != ""]
    require_api_key()
    rows = []
    for variant in VARIANTS:
        bundle = load_variant(variant, strip_labels=True)
        ev = evidence_for("dft", bundle)
        for seed in seeds:
            ticket = facts_plain_writer(bundle, seed)
            scored = score_ticket(ticket, system_name=NAME, variant_meta=bundle["meta"], system_evidence=ev, use_llm_reader=True)
            claims = evaluate_ticket_claims(ticket, "dft", bundle, seed=seed)
            rows.append({**scored, "variant": variant, "seed": seed, "ticket": ticket, "claims": claims})
            print(f"{NAME} {variant:18} ef={scored['error_free']} errors={scored['errors']} login={scored['login_answered']} other={scored['other_hosts_answered']}", flush=True)
    table = aggregate(rows)
    Path(args.out).write_text(
        json.dumps({"created_at": datetime.now(timezone.utc).isoformat(), "scorer_id": scorer_id(), "table": table, "tickets": rows}, indent=2, default=str),
        encoding="utf-8",
    )
    print(table)
    print(f"Wrote {args.out}")


if __name__ == "__main__":
    main()
