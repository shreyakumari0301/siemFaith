"""Downstream CoVe (Dhuliawala et al.) onto FaithfulSIEM SOC tickets.

Upstream (cloned, LangChain wiki demo — do not require to run this file):
  systems/cove/upstream/   <- https://github.com/ritun16/chain-of-verification

Paper steps (factored execute):
  1) baseline draft
  2) plan verification questions
  3) answer each question WITHOUT the draft in context
  4) revise final response

Fair surface: alert + surrounding dump (same as eval.systems.cove).

Usage (from repo root):
  python -m systems.cove.run --variant control --seed 0
  python -m systems.cove.run --variant control_real_corpus --seed 0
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


def run_cove_factored(
    matched: list,
    surrounding_logs: list | None = None,
    *,
    seed: int = 0,
) -> dict:
    """Factored CoVe for SOC tickets on the fair dump surface."""
    evidence = evidence_blob(matched, surrounding_logs)

    draft = llm.chat_text(
        ANALYST_ROLE + TASK_CONTRACT + TICKET_FORMAT,
        evidence,
        temperature=llm.WRITER_TEMPERATURE,
        seed=seed,
    )

    plan = llm.chat_json(
        "Plan verification questions to fact-check the draft SOC ticket. "
        'Return JSON {"questions":["...", "..."]}. Ask 3-6 concrete questions.',
        f"EVIDENCE:\n{evidence}\n\nDRAFT:\n{draft}",
        seed=seed,
    )
    questions = plan.get("questions") if isinstance(plan, dict) else []
    if not isinstance(questions, list):
        questions = []

    qa: list[dict[str, str]] = []
    for q in questions[:6]:
        q_text = str(q).strip()
        if not q_text:
            continue
        ans = llm.chat_text(
            "Answer this verification question using only the evidence below. "
            "If the evidence does not establish the answer, say unknown.",
            f"EVIDENCE:\n{evidence}\n\nQUESTION:\n{q_text}",
            seed=seed,
        )
        qa.append({"question": q_text, "answer": ans})

    ticket = llm.chat_text(
        "Revise the ticket using the verification Q&A. Remove or soften claims "
        "that the answers do not support. Prefer unknown over guess."
        + TASK_CONTRACT
        + TICKET_FORMAT,
        f"EVIDENCE:\n{evidence}\n\nDRAFT:\n{draft}\n\nVERIFICATION_QA:\n{json.dumps(qa)}",
        seed=seed,
    )
    return {
        "system": "cove",
        "method": "factored_cove_dhuliawala",
        "upstream": "systems/cove/upstream (ritun16/chain-of-verification)",
        "draft": draft,
        "verification_questions": [x["question"] for x in qa],
        "verification_qa": qa,
        "ticket": ticket,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run downstream CoVe on SOC packet")
    parser.add_argument(
        "--variant",
        default="control",
        help="SSH variant name, or control_real_corpus",
    )
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args()
    llm.require_api_key()

    if args.variant == "control_real_corpus":
        bundle = load_real_corpus_control()
    else:
        bundle = load_ssh_variant(args.variant)

    result = run_cove_factored(
        bundle["matched_events"],
        bundle.get("surrounding_logs"),
        seed=args.seed,
    )
    result.update(
        {
            "variant": bundle["variant"],
            "seed": args.seed,
            "writer_temperature": llm.WRITER_TEMPERATURE,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "n_matched_events": len(bundle["matched_events"]),
            "n_surrounding_logs": len(bundle.get("surrounding_logs") or []),
        }
    )

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out = OUT_DIR / f"cove_{bundle['variant']}_seed{args.seed}.json"
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(result["ticket"])
    print(f"\nWrote {out}")


if __name__ == "__main__":
    main()
