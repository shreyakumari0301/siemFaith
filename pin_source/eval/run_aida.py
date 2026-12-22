"""Generate and score AIDA-style tickets (6 variants, seed 0) with the frozen scorer
and the frozen claim adjudicator. Writes runs/v2_aida_seed0.json only.

    python -m eval.run_aida --seeds 0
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

from eval.aida_style import aida_style
from eval.claim_faithfulness import evaluate_ticket_claims
from eval.llm import require_api_key
from eval.run_bench import VARIANTS, aggregate, evidence_for
from eval.scorer import score_ticket, scorer_id
from poc.dft_pipeline import load_variant
from poc.stage_a import sanitize_variant_meta_for_pipeline


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", default="0")
    ap.add_argument("--out", default=str(ROOT / "runs" / "v2_aida_seed0.json"))
    args = ap.parse_args()
    seeds = [int(x) for x in args.seeds.split(",") if x.strip() != ""]
    require_api_key()
    rows = []
    for variant in VARIANTS:
        bundle = load_variant(variant, strip_labels=True)
        meta = sanitize_variant_meta_for_pipeline(bundle["meta"])
        ev = evidence_for("dft", bundle)  # log-reading evidence surface (AIDA-style searches logs)
        for seed in seeds:
            ticket = aida_style(
                bundle["matched_events"],
                surrounding_logs=bundle["surrounding_logs"],
                all_rule_events=bundle["all_rule_events"],
                variant_meta=meta,
                seed=seed,
            )
            scored = score_ticket(ticket, system_name="aida_style", variant_meta=bundle["meta"], system_evidence=ev, use_llm_reader=True)
            claims = evaluate_ticket_claims(ticket, "dft", bundle, seed=seed)
            rows.append({**scored, "variant": variant, "seed": seed, "ticket": ticket, "claims": claims})
            print(
                f"aida_style {variant:18} seed={seed} ef={scored['error_free']} errors={scored['errors']} "
                f"login={scored['login_answered']} other={scored['other_hosts_answered']} use={scored['usefulness']:.2f}",
                flush=True,
            )
    table = aggregate(rows)
    Path(args.out).write_text(
        json.dumps({"created_at": datetime.now(timezone.utc).isoformat(), "scorer_id": scorer_id(), "table": table, "tickets": rows}, indent=2, default=str),
        encoding="utf-8",
    )
    print(table)
    print(f"Wrote {args.out}")


if __name__ == "__main__":
    main()
