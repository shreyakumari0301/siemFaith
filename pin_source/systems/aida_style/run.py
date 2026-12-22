"""AIDA-style entry point.

Usage:
  python -m systems.aida_style.run --variant control --seed 0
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
from systems.aida_style.system import run_aida_style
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

    result = run_aida_style(
        bundle["matched_events"],
        surrounding_logs=bundle.get("surrounding_logs"),
        variant_meta=bundle.get("meta") or {},
        seed=args.seed,
    )
    result.update(
        {
            "variant": bundle["variant"],
            "seed": args.seed,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
    )
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    path = OUT_DIR / f"aida_{bundle['variant']}_seed{args.seed}.json"
    path.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    print(result["ticket"])
    print(f"\nWrote {path}")


if __name__ == "__main__":
    main()
