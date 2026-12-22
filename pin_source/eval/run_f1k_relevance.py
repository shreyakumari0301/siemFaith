"""Compute SAFE F1@K (+ optional RAGAS answer relevance) on stored tickets.

F1@K uses already-stored claim adjudicator counts (no re-label of support).
Answer relevance needs OPENAI_API_KEY (RAGAS-style LLM proxy).

    python -m eval.run_f1k_relevance
    python -m eval.run_f1k_relevance --with-relevance
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eval.f1k_and_relevance import (  # noqa: E402
    SSH_INVESTIGATION_QUESTION,
    answer_relevance_ragas_llm,
    counts_from_claim_metrics,
    f1_at_k,
    mean,
)

K_VALUES = (4, 8, 12)
OUT = ROOT / "runs" / "f1k_relevance_seed0.json"

# (path, systems to keep or None=all, how to get ticket + claims)
SOURCES: list[tuple[str, set[str] | None]] = [
    ("runs/claim_faithfulness_seed0_all7_reextract_v2.json", None),
    ("runs/v2_bench_seeds0_faithful_v2.json", {"faithful_v2"}),
    ("runs/v2_aida_seed0.json", {"aida_style"}),
    ("runs/v2_ablation_nogate_seed0.json", {"facts_plain_writer"}),
]


def _claim_blob(t: dict[str, Any]) -> dict[str, Any] | None:
    c = t.get("claims")
    if isinstance(c, dict) and "claim_metrics" in c:
        return c
    if t.get("claim_metrics"):
        return {
            "claim_metrics": t["claim_metrics"],
            "fact_recall": t.get("fact_recall"),
        }
    return None  # claims may be a bare list; metrics must be alongside


def _bench_ticket_index() -> dict[tuple[str, str, int], str]:
    """Map (system, variant, seed) → ticket text from frozen bench + v2 runs."""
    idx: dict[tuple[str, str, int], str] = {}
    for rel in (
        "runs/bench_seed0_all7_post_wording.json",
        "runs/v2_rescore_post_wording.json",
        "runs/v2_bench_seeds0_faithful_v2.json",
        "runs/v2_aida_seed0.json",
        "runs/v2_ablation_nogate_seed0.json",
    ):
        path = ROOT / rel
        if not path.exists():
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        for t in data.get("tickets") or []:
            if not t.get("ticket"):
                continue
            key = (t.get("system"), t.get("variant"), int(t.get("seed") or 0))
            idx.setdefault(key, t["ticket"])
    return idx


def load_rows() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()
    tickets = _bench_ticket_index()
    for rel, keep in SOURCES:
        path = ROOT / rel
        if not path.exists():
            print(f"skip missing {rel}")
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        for t in data.get("tickets") or []:
            system = t.get("system")
            variant = t.get("variant")
            seed = int(t.get("seed") or 0)
            if keep is not None and system not in keep:
                continue
            key = (system, variant, seed)
            if key in seen:
                continue
            blob = _claim_blob(t)
            if not blob:
                continue
            # Prefer embedded ticket; else join from bench artifact.
            ticket = t.get("ticket") or tickets.get(key)
            if not ticket:
                print(f"warn: no ticket text for {system} {variant} seed={seed}")
                continue
            seen.add(key)
            s, n = counts_from_claim_metrics(blob.get("claim_metrics"))
            fr = blob.get("fact_recall") or t.get("fact_recall") or {}
            row = {
                "source": rel,
                "system": system,
                "variant": variant,
                "seed": seed,
                "ticket": ticket,
                "S": s,
                "N": n,
                "claim_metrics": blob.get("claim_metrics"),
                "fact_recall": fr.get("fact_recall"),
                "f1k": {str(k): f1_at_k(s, n, k) for k in K_VALUES},
            }
            rows.append(row)
    return rows


def aggregate(rows: list[dict[str, Any]]) -> dict[str, Any]:
    by: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        by[r["system"]].append(r)
    out: dict[str, Any] = {}
    for system, rs in sorted(by.items()):
        entry: dict[str, Any] = {"n_tickets": len(rs)}
        for k in K_VALUES:
            f1s = [r["f1k"][str(k)]["f1_at_k"] for r in rs]
            precs = [r["f1k"][str(k)]["precision"] for r in rs]
            recs = [r["f1k"][str(k)]["recall_at_k"] for r in rs]
            entry[f"f1@{k}"] = mean(f1s)
            entry[f"prec@{k}"] = mean(precs)
            entry[f"recall@{k}"] = mean(recs)
        # pooled S/N across tickets (one F1 on pooled counts)
        S = sum(r["S"] for r in rs)
        N = sum(r["N"] for r in rs)
        entry["pooled_S"] = S
        entry["pooled_N"] = N
        for k in K_VALUES:
            # SAFE pools at response level; also report pooled-as-one-response style
            # using mean S per ticket as the response length proxy via per-ticket mean F1 above.
            entry[f"pooled_f1@{k}"] = f1_at_k(S, N, k * len(rs))["f1_at_k"]
        frs = [r["fact_recall"] for r in rs if r.get("fact_recall") is not None]
        entry["fact_recall_mean"] = mean([float(x) for x in frs]) if frs else None
        ars = [r["answer_relevance"] for r in rs if r.get("answer_relevance") is not None]
        entry["answer_relevance_mean"] = mean(ars) if ars else None
        entry["mean_S"] = mean([float(r["S"]) for r in rs])
        entry["mean_N"] = mean([float(r["N"]) for r in rs])
        out[system] = entry
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--with-relevance", action="store_true", help="Call LLM for RAGAS-style answer relevance")
    ap.add_argument("--out", default=str(OUT))
    ap.add_argument("--model", default="gpt-4o-mini")
    args = ap.parse_args()

    rows = load_rows()
    print(f"Loaded {len(rows)} tickets with claim labels")
    print(f"Investigation question:\n{SSH_INVESTIGATION_QUESTION}\n")

    if args.with_relevance:
        from eval import llm

        llm.require_api_key()
        for i, r in enumerate(rows):
            ar = answer_relevance_ragas_llm(
                r["ticket"],
                chat_json=llm.chat_json,
                model=args.model,
                seed=0,
            )
            r["answer_relevance"] = ar["answer_relevance"]
            r["answer_relevance_detail"] = {
                "questions": ar["questions"],
                "scores": ar["scores"],
            }
            print(
                f"[{i+1}/{len(rows)}] {r['system']:22} {r['variant']:18} "
                f"F1@8={r['f1k']['8']['f1_at_k']:.3f} AR={r['answer_relevance']:.3f} "
                f"S={r['S']} N={r['N']}",
                flush=True,
            )
    else:
        for r in rows:
            print(
                f"{r['system']:22} {r['variant']:18} "
                f"F1@4={r['f1k']['4']['f1_at_k']:.3f} "
                f"F1@8={r['f1k']['8']['f1_at_k']:.3f} "
                f"F1@12={r['f1k']['12']['f1_at_k']:.3f} "
                f"S={r['S']} N={r['N']}",
                flush=True,
            )

    table = aggregate(rows)
    print("\n=== System means (primary: F1@8) ===")
    print(f"{'system':22} {'n':>3} {'meanS':>6} {'F1@4':>7} {'F1@8':>7} {'F1@12':>7} {'F_prec':>7} {'RFR':>7} {'AR':>7}")
    for system, e in table.items():
        ar = e.get("answer_relevance_mean")
        rfr = e.get("fact_recall_mean")
        print(
            f"{system:22} {e['n_tickets']:3d} {e['mean_S']:6.2f} "
            f"{e['f1@4']:7.3f} {e['f1@8']:7.3f} {e['f1@12']:7.3f} "
            f"{e['prec@8']:7.3f} "
            f"{(rfr if rfr is not None else float('nan')):7.3f} "
            f"{(ar if ar is not None else float('nan')):7.3f}"
        )

    payload = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "metrics": {
            "f1_at_k": "Wei et al. SAFE / Long-form factuality NeurIPS 2024",
            "answer_relevance": "Es et al. RAGAS EACL 2024 (LLM graded alignment proxy)",
            "K_values": list(K_VALUES),
            "primary_K": 8,
            "investigation_question": SSH_INVESTIGATION_QUESTION,
            "S_definition": "supported claims",
            "N_definition": "unsupported + contradicted + partially_supported",
            "with_relevance": bool(args.with_relevance),
        },
        "table": table,
        "tickets": [
            {
                k: v
                for k, v in r.items()
                if k != "ticket"  # keep artifact smaller; ticket already in source runs
            }
            | {"ticket_chars": len(r["ticket"])}
            for r in rows
        ],
    }
    out = Path(args.out)
    out.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    print(f"\nWrote {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
