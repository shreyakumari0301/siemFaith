"""Score an existing bench JSON with claim-level faithfulness metrics.

Usage:
  python -m eval.run_claim_eval --in runs/bench_seed0_all7_post_wording.json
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

from eval.claim_faithfulness import evaluate_ticket_claims
from eval.claim_metrics import group_by_system
from eval.llm import require_api_key
from eval.scorer import scorer_id
from poc.dft_pipeline import load_variant


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--in",
        dest="inp",
        default=str(ROOT / "runs" / "bench_seed0_all7_post_wording.json"),
    )
    parser.add_argument(
        "--out",
        default=str(ROOT / "runs" / "claim_faithfulness_seed0_all7_reextract_v2.json"),
    )
    parser.add_argument(
        "--systems",
        default="",
        help="Comma filter (default: all in file)",
    )
    parser.add_argument("--limit", type=int, default=0, help="Max tickets (0=all)")
    args = parser.parse_args()

    require_api_key()
    payload = json.loads(Path(args.inp).read_text(encoding="utf-8"))
    want = {s.strip() for s in args.systems.split(",") if s.strip()}
    tickets = payload.get("tickets") or []
    if want:
        tickets = [t for t in tickets if t["system"] in want]
    if args.limit:
        tickets = tickets[: args.limit]

    ckpt_path = Path(args.out).with_suffix(".checkpoint.jsonl")
    done: dict[str, dict] = {}
    if ckpt_path.exists():
        for line in ckpt_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                row = json.loads(line)
                done[f"{row['system']}|{row['variant']}|{row['seed']}"] = row

    results: list[dict] = []
    for t in tickets:
        key = f"{t['system']}|{t['variant']}|{t['seed']}"
        if key in done:
            results.append(done[key])
            print(f"{key} SKIP")
            continue
        bundle = load_variant(t["variant"])
        ev = evaluate_ticket_claims(
            t["ticket"],
            t["system"],
            bundle,
            seed=int(t.get("seed") or 0),
        )
        row = {
            "system": t["system"],
            "variant": t["variant"],
            "seed": t["seed"],
            "ticket_error_free": t.get("error_free"),
            "ticket_headline": t.get("headline"),
            "ticket_headline_fair": t.get("headline_fair"),
            **ev,
        }
        with ckpt_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
        results.append(row)
        m = ev["claim_metrics"]
        print(
            f"{t['system']:22} {t['variant']:16} "
            f"F={m.get('faithfulness')} USR={m.get('unsupported_claim_rate')} "
            f"n={m.get('n_sub')} recall={ev['fact_recall'].get('fact_recall')}"
        )

    table = group_by_system(results)
    out = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "source_bench": str(args.inp),
        "source_bench_created_at": payload.get("created_at"),
        "source_scorer_id": payload.get("scorer_id"),
        "claim_adjudicator": "gpt-4o temp0 extract+label",
        "ticket_scorer_id": scorer_id(),
        "n_tickets": len(results),
        "table": table,
        "tickets": results,
    }
    Path(args.out).write_text(json.dumps(out, indent=2), encoding="utf-8")
    print("\n=== Claim faithfulness (pooled) ===")
    print(
        f"{'System':22} {'Faith':>7} {'USR':>7} {'Halluc':>7} "
        f"{'Over':>7} {'Recall':>7} {'n_sub':>6}"
    )
    for name, row in table.items():
        def fmt(x):
            return f"{x:7.2f}" if isinstance(x, float) else f"{'—':>7}"

        print(
            f"{name:22} {fmt(row.get('faithfulness'))} "
            f"{fmt(row.get('unsupported_claim_rate'))} "
            f"{fmt(row.get('hallucination_rate'))} "
            f"{fmt(row.get('overclaim_rate'))} "
            f"{fmt(row.get('fact_recall'))} "
            f"{row.get('n_sub', 0):6d}"
        )
    print(f"\nWrote {args.out}")


if __name__ == "__main__":
    main()
