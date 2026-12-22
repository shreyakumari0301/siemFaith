"""Run FaithfulSIEM v2 next to a same-session rerun of the frozen DFT.

    python -m eval.run_v2 --seeds 0 [--no-dft-rerun] [--no-claims]

Scores with the frozen ticket scorer (eval/scorer.py) and the frozen claim-level
evaluator (eval/claim_faithfulness.py). Writes only new files under runs/v2_*.
Never edits frozen runs, scorer, or systems.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eval.claim_faithfulness import evaluate_ticket_claims
from eval.claim_metrics import group_by_system
from eval.llm import require_api_key
from eval.run_bench import VARIANTS, aggregate, evidence_for
from eval.scorer import score_ticket, scorer_id
from eval.systems import SYSTEMS
from poc.dft_pipeline import load_variant
from poc.stage_a import sanitize_variant_meta_for_pipeline
from poc.v2.pipeline import run_faithful_v2


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", default="0")
    ap.add_argument("--no-dft-rerun", action="store_true")
    ap.add_argument("--no-claims", action="store_true")
    ap.add_argument("--no-llm-classifier", action="store_true", help="ablation: lexical layer only")
    ap.add_argument("--name", default="faithful_v2")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    seeds = [int(x) for x in args.seeds.split(",") if x.strip() != ""]
    out_path = Path(args.out) if args.out else ROOT / "runs" / f"v2_bench_seeds{''.join(map(str, seeds))}_{args.name}.json"
    require_api_key()

    rows: list[dict] = []
    reasons: Counter = Counter()
    for variant in VARIANTS:
        bundle = load_variant(variant, strip_labels=True)
        meta = sanitize_variant_meta_for_pipeline(bundle["meta"])
        ev = evidence_for("dft", bundle)
        for seed in seeds:
            tickets: dict[str, tuple[str, dict]] = {}
            res = run_faithful_v2(
                bundle["matched_events"],
                bundle["surrounding_logs"],
                bundle["all_rule_events"],
                meta,
                seed=seed,
                use_llm_classifier=not args.no_llm_classifier,
            )
            diag = {
                "n_in": res["n_in"],
                "n_kept": res["n_kept"],
                "c1_rejected": [{"id": r["claim"]["claim_id"], "problems": r["problems"], "text": r["claim"]["text"]} for r in res["rejected_c1"]],
                "c2_rejected": [r["claim"]["claim_id"] if "claim" in r else None for r in res["rejected_c2"]],
                "weakened": res["weakened_ids"],
                "d2_fallback_ids": res["d2_fallback_ids"],
                "d2_failed_lines": [{"text": r["text"], "problems": r["problems"]} for r in res["d2"] if not r["ok"]],
                "used_final_fallback": res["used_fallback"],
                "final_check": res["final_check"],
            }
            for r in res["rejected_c1"]:
                for p in r["problems"]:
                    reasons[p.split(":")[0]] += 1
            tickets[args.name] = (res["ticket"], diag)
            if not args.no_dft_rerun:
                dft_ticket = SYSTEMS["dft"](
                    bundle["matched_events"],
                    surrounding_logs=bundle["surrounding_logs"],
                    all_rule_events=bundle["all_rule_events"],
                    variant_meta=meta,
                    seed=seed,
                )
                tickets["dft_rerun"] = (dft_ticket, {})
            for name, (ticket, diag_) in tickets.items():
                scored = score_ticket(
                    ticket,
                    system_name=name,
                    variant_meta=bundle["meta"],
                    system_evidence=ev,
                    use_llm_reader=True,
                )
                row = {**scored, "variant": variant, "seed": seed, "ticket": ticket, "v2_diag": diag_}
                if not args.no_claims:
                    # Both systems read logs; give the claim judge the same log-backed surface.
                    c = evaluate_ticket_claims(ticket, "dft", bundle, seed=seed)
                    row["claims"] = c
                rows.append(row)
                print(
                    f"{name:14} {variant:18} seed={seed} ef={row['error_free']} "
                    f"login={row['login_answered']} other={row['other_hosts_answered']} "
                    f"use={row['usefulness']:.2f} head={row['headline']:.2f}",
                    flush=True,
                )

    table = aggregate(rows)
    claim_table = {}
    if not args.no_claims:
        claim_rows = [{"system": r["system"], "variant": r["variant"], "seed": r["seed"], **r["claims"]} for r in rows]
        claim_table = group_by_system(claim_rows)
    payload = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "scorer_id": scorer_id(),
        "seeds": seeds,
        "table": table,
        "claim_table": claim_table,
        "c1_rejection_reasons": dict(reasons),
        "tickets": rows,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")

    print("\n=== Ticket-level (frozen scorer) ===")
    print(f"{'System':14} {'ErrFree':>8} {'Login':>7} {'Other':>7} {'Use':>6} {'Head':>6} {'n':>3}")
    for name, r in table.items():
        print(f"{name:14} {r['error_free']:8.2f} {r['login_answered']:7.2f} {r['other_hosts_answered']:7.2f} {r['usefulness']:6.2f} {r['headline']:6.2f} {r['n']:3d}")
    if claim_table:
        print("\n=== Claim-level (frozen adjudicator) ===")
        for name, r in claim_table.items():
            print(name, {k: (round(v, 3) if isinstance(v, float) else v) for k, v in r.items() if k in ("faithfulness", "unsupported_claim_rate", "hallucination_rate", "overclaim_rate", "fact_recall", "n_sub")})
    print("\nC1 rejection reasons:", dict(reasons))
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    main()
