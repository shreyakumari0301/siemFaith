"""Ours: Detector-Faithful Ticketing (DFT) A→B→C→D.

Uses existing poc/dft_pipeline.py. Alert + surrounding logs + coverage.

Usage (from repo root):
  python -m systems.dft.run --variant control --seed 0
  python -m systems.dft.run --variant control_real_corpus --seed 0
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
from poc.dft_pipeline import run_dft
from poc.stage_a import sanitize_variant_meta_for_pipeline
from systems.common.case import load_real_corpus_control, load_ssh_variant

OUT_DIR = Path(__file__).resolve().parent / "runs"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--variant", default="control")
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args()
    llm.require_api_key()

    if args.variant == "control_real_corpus":
        bundle = load_real_corpus_control()
    else:
        bundle = load_ssh_variant(args.variant)

    result = run_dft(
        bundle["matched_events"],
        bundle["surrounding_logs"],
        all_rule_events=bundle.get("all_rule_events"),
        variant_meta=sanitize_variant_meta_for_pipeline(bundle.get("meta")),
        seed=args.seed,
        chat_json=llm.chat_json,
        chat_text=llm.chat_text,
    )
    out_obj = {
        "system": "dft",
        "variant": bundle["variant"],
        "seed": args.seed,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "ticket": result["ticket"],
        "n_in": result.get("n_in"),
        "n_kept": result.get("n_kept"),
        "n_dropped": result.get("n_dropped"),
        "login": (result.get("evidence") or {}).get("observed_login", {}).get(
            "observed_result"
        ),
        "other_hosts": (result.get("evidence") or {}).get(
            "observed_other_hosts", {}
        ).get("observed_result"),
        "accepted_texts": [c.get("text") for c in (result.get("accepted") or [])],
        "rejected_texts": [
            {
                "text": c.get("text"),
                "problems": ((c.get("verification") or {}).get("python") or {}).get(
                    "problems"
                ),
            }
            for c in (result.get("rejected") or [])
        ],
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out = OUT_DIR / f"dft_{bundle['variant']}_seed{args.seed}.json"
    out.write_text(json.dumps(out_obj, indent=2), encoding="utf-8")
    print(out_obj["ticket"])
    print(
        f"\nlogin={out_obj['login']} other={out_obj['other_hosts']} "
        f"kept={out_obj['n_kept']} dropped={out_obj['n_dropped']}"
    )
    print(f"Wrote {out}")


if __name__ == "__main__":
    main()
