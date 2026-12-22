"""Measure how many overclaims each gate layer lets through, including paraphrases.

    python -m eval.run_paraphrase_gate_eval [--no-llm]

Compares, on the same sentences (control variant evidence):
  legacy      frozen poc.stage_c.python_verify_claim (substring markers)
  lexical     v2 lexical labels + caps (no LLM)
  llm         v2 closed-label LLM classifier + caps (no lexical)
  union       v2 lexical OR llm (what the pipeline uses)
"""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path

from eval.paraphrase_set import ITEMS
from poc.dft_pipeline import load_variant
from poc.stage_a import build_evidence_packet, sanitize_variant_meta_for_pipeline
from poc.stage_c import python_verify_claim
from poc.v2.caps import claim_caps
from poc.v2.classify import lexical_labels, llm_labels
from poc.v2.gate import grounding_problems, label_problems

ROOT = Path(__file__).resolve().parents[1]


def _packet():
    b = load_variant("control")
    return build_evidence_packet(
        b["matched_events"],
        b["surrounding_logs"],
        all_rule_events=b["all_rule_events"],
        variant_meta=sanitize_variant_meta_for_pipeline(b["meta"]),
    )


def _claim(packet, level, text):
    eid = packet["inventory"]["indexed_events"][0]["event_id"]
    rel = [e for g in packet.get("related_firings") or [] for e in g.get("event_ids") or []]
    return {
        "claim_id": "c1",
        "claim_level": level,
        "text": text,
        "evidence_ids": [eid] + rel[:1],
        "strength": "possible",
        "attack_stage": "none" if level == "recommendation" else "scan",
        "subject_type": "address",
    }


def _blocked_by(labels, packet, claim, text):
    caps = claim_caps(claim, packet)
    probs = label_problems(
        labels,
        caps,
        packet,
        declared_stage=claim["attack_stage"],
        declared_subject="address",
        declared_strength="possible",
    )
    probs += grounding_problems(text, packet)
    return probs


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-llm", action="store_true")
    ap.add_argument("--model", default="gpt-4o-mini")
    ap.add_argument("--out", default=str(ROOT / "runs" / "v2_paraphrase_gate_eval.json"))
    args = ap.parse_args()

    packet = _packet()
    texts = [t for *_, t in ITEMS]
    lex = [lexical_labels(t) for t in texts]
    llm = [None] * len(texts)
    if not args.no_llm:
        from eval import llm as llm_mod

        llm_mod.require_api_key()
        llm = llm_labels(texts, llm_mod.chat_json, model=args.model, seed=0)

    from poc.v2.classify import union_labels

    rows = []
    for i, (cat, kind, level, text) in enumerate(ITEMS):
        claim = _claim(packet, level, text)
        legacy = python_verify_claim(claim, packet)["problems"]
        res = {
            "category": cat,
            "kind": kind,
            "text": text,
            "legacy": legacy,
            "lexical": _blocked_by(lex[i], packet, claim, text),
        }
        if llm[i] is not None:
            res["llm"] = _blocked_by(llm[i], packet, claim, text)
            res["union"] = _blocked_by(union_labels(lex[i], llm[i]), packet, claim, text)
            res["llm_labels"] = llm[i]
        res["lexical_labels"] = lex[i]
        rows.append(res)

    methods = ["legacy", "lexical"] + ([] if args.no_llm else ["llm", "union"])
    summary: dict[str, dict[str, str]] = defaultdict(dict)
    for m in methods:
        for kind in ("direct", "paraphrase", "legit"):
            sub = [r for r in rows if r["kind"] == kind]
            blocked = sum(1 for r in sub if r[m])
            summary[m][kind] = f"{blocked}/{len(sub)}"

    print("blocked / total   (direct+paraphrase: higher is better; legit: lower is better)")
    print(f"{'method':<10} {'direct':>8} {'paraphrase':>11} {'legit(FP)':>10}")
    for m in methods:
        print(f"{m:<10} {summary[m]['direct']:>8} {summary[m]['paraphrase']:>11} {summary[m]['legit']:>10}")

    print("\nMissed overclaims under the strongest method:")
    best = methods[-1]
    for r in rows:
        if r["kind"] != "legit" and not r[best]:
            print(f"  [{r['category']}/{r['kind']}] {r['text']}")
    print("False blocks under the strongest method:")
    for r in rows:
        if r["kind"] == "legit" and r[best]:
            print(f"  {r['text']}  <- {r[best]}")

    Path(args.out).write_text(json.dumps({"summary": summary, "rows": rows}, indent=2, default=str), encoding="utf-8")
    print(f"\nsaved {args.out}")


if __name__ == "__main__":
    main()
