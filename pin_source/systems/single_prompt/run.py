"""Baseline 1: single-prompt SOC ticket (fair dump surface).

Usage (from repo root):
  python -m systems.single_prompt.run --variant control --seed 0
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
from systems.common.case import (
    ANALYST_ROLE,
    TASK_CONTRACT,
    TICKET_FORMAT,
    evidence_blob,
    load_real_corpus_control,
    load_ssh_variant,
)

OUT_DIR = Path(__file__).resolve().parent / "runs"

def run_single_prompt(
    matched: list,
    surrounding_logs: list | None = None,
    *,
    seed: int = 0,
    careful: bool = False,
    checklist: bool = False,
    with_contract: bool = False,
) -> dict:
    caution = ""
    if careful:
        caution = " Do not claim more than the evidence shows. Prefer unknown over guess."
    extra = TASK_CONTRACT if (checklist or with_contract or careful) else ""
    ticket = llm.chat_text(
        ANALYST_ROLE + extra + caution + TICKET_FORMAT,
        evidence_blob(matched, surrounding_logs),
        temperature=llm.WRITER_TEMPERATURE,
        seed=seed,
    )
    if checklist or with_contract:
        name = "contract_writer"
    elif careful:
        name = "single_prompt_careful"
    else:
        name = "single_prompt"
    return {"system": name, "ticket": ticket}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--variant", default="control")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--careful", action="store_true")
    parser.add_argument(
        "--checklist",
        action="store_true",
        help="Ask explicitly for login / other-host / NEXT (fair vs Stage-A).",
    )
    args = parser.parse_args()
    llm.require_api_key()

    if args.variant == "control_real_corpus":
        bundle = load_real_corpus_control()
    else:
        bundle = load_ssh_variant(args.variant)

    result = run_single_prompt(
        bundle["matched_events"],
        bundle.get("surrounding_logs"),
        seed=args.seed,
        careful=args.careful,
        checklist=args.checklist,
    )
    result.update(
        {
            "variant": bundle["variant"],
            "seed": args.seed,
            "writer_temperature": llm.WRITER_TEMPERATURE,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
    )
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    if args.checklist:
        tag = "checklist"
    elif args.careful:
        tag = "careful"
    else:
        tag = "single"
    out = OUT_DIR / f"{tag}_{bundle['variant']}_seed{args.seed}.json"
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(result["ticket"])
    print(f"\nWrote {out}")


if __name__ == "__main__":
    main()
