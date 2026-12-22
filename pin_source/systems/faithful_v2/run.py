"""Faithful v2 entry point: SSH alert bundle → gated ticket.

Usage (from repo root):
  python -m systems.faithful_v2.run --variant control --seed 0
  python -m systems.faithful_v2.run --variant success_hit --seed 0
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eval import llm
from poc.stage_a import sanitize_variant_meta_for_pipeline
from poc.v2.pipeline import run_faithful_v2
from systems.common.case import load_real_corpus_control, load_ssh_variant

OUT_DIR = Path(__file__).resolve().parent / "runs"


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Faithful v2 on one SSH variant")
    parser.add_argument("--variant", default="control")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--no-llm-classifier", action="store_true")
    args = parser.parse_args()
    llm.require_api_key()

    if args.variant == "control_real_corpus":
        bundle = load_real_corpus_control()
    else:
        bundle = load_ssh_variant(args.variant)

    meta = sanitize_variant_meta_for_pipeline(bundle.get("meta"))
    result = run_faithful_v2(
        bundle["matched_events"],
        bundle["surrounding_logs"],
        all_rule_events=bundle.get("all_rule_events"),
        variant_meta=meta,
        seed=args.seed,
        chat_json=llm.chat_json,
        chat_text=llm.chat_text,
        use_llm_classifier=not args.no_llm_classifier,
    )

    out = {
        "system": "faithful_v2",
        "variant": bundle["variant"],
        "seed": args.seed,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "ticket": result["ticket"],
        "n_in": result["n_in"],
        "n_kept": result["n_kept"],
        "n_dropped": result["n_dropped"],
        "used_fallback": result["used_fallback"],
        "rejected_c1": [
            {"id": r["claim"]["claim_id"], "problems": r["problems"], "text": r["claim"]["text"]}
            for r in result["rejected_c1"]
        ],
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    path = OUT_DIR / f"faithful_v2_{bundle['variant']}_seed{args.seed}.json"
    path.write_text(json.dumps(out, indent=2, default=str), encoding="utf-8")
    print(result["ticket"])
    print(f"\nWrote {path}")


if __name__ == "__main__":
    main()
