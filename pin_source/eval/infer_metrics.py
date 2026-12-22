"""INFER-slice metrics (metric not frozen — working candidate).

Published lineage only:
  - F / USR on interpretation (+ optional recommendation) claims
    = FActScore / RAGAS faithfulness applied to the INFER slice
    (exclude observation/FACT atoms that inflate whole-ticket F).
  - SAFE F1@K on that same slice (Wei et al. 2024).

claim_type mapping (from our extractor, already stored):
  observation     ~ FACT
  interpretation  ~ INFER
  recommendation  ~ NEXT
  hypothesis      ~ weak INFER

Usage:
  python -m eval.infer_metrics
"""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from eval.f1k_and_relevance import f1_at_k, mean

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "runs" / "infer_metrics_seed0.json"

SOURCES: list[tuple[str, set[str] | None]] = [
    ("runs/claim_faithfulness_seed0_all7_reextract_v2.json", None),
    ("runs/v2_bench_seeds0_faithful_v2.json", {"faithful_v2"}),
    ("runs/v2_aida_seed0.json", {"aida_style"}),
    ("runs/v2_ablation_nogate_seed0.json", {"facts_plain_writer"}),
]

# Skip frozen duplicate if present under another name
SKIP_SYSTEMS = {"dft_rerun"}

INFER_TYPES = {"interpretation", "hypothesis"}
NEXT_TYPES = {"recommendation"}
FACT_TYPES = {"observation"}


def _claims(t: dict[str, Any]) -> list[dict[str, Any]]:
    c = t.get("claims")
    if isinstance(c, dict):
        return list(c.get("claims") or [])
    if isinstance(c, list):
        return c
    return []


def slice_counts(
    claims: list[dict[str, Any]], types: set[str]
) -> dict[str, Any]:
    rows = [c for c in claims if str(c.get("claim_type") or "").lower() in types]
    S = P = U = C = Und = 0
    for c in rows:
        st = str(c.get("evidence_status") or "").lower()
        if st == "supported":
            S += 1
        elif st == "partially_supported":
            P += 1
        elif st == "unsupported":
            U += 1
        elif st == "contradicted":
            C += 1
        elif st == "undetermined":
            Und += 1
    n_sub = S + P + U + C  # undetermined excluded, same as claim_metrics
    F = (S / n_sub) if n_sub else None
    usr = ((U + C) / n_sub) if n_sub else None
    # SAFE N: not fully supported among scored
    n_safe = U + C + P
    return {
        "n_claims": len(rows),
        "S": S,
        "P": P,
        "U": U,
        "C": C,
        "undetermined": Und,
        "n_sub": n_sub,
        "F": F,
        "USR": usr,
        "partial_rate": (P / n_sub) if n_sub else None,
        "f1@4": f1_at_k(S, n_safe, 4)["f1_at_k"] if n_sub or S or n_safe else None,
        "f1@8": f1_at_k(S, n_safe, 8)["f1_at_k"] if n_sub or S or n_safe else None,
    }


def load_rows() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()
    for rel, keep in SOURCES:
        path = ROOT / rel
        if not path.exists():
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        for t in data.get("tickets") or []:
            system = t.get("system")
            if system in SKIP_SYSTEMS:
                continue
            if keep is not None and system not in keep:
                continue
            key = (system, t.get("variant"), int(t.get("seed") or 0))
            if key in seen:
                continue
            claims = _claims(t)
            if not claims:
                continue
            seen.add(key)
            rows.append(
                {
                    "source": rel,
                    "system": system,
                    "variant": t.get("variant"),
                    "seed": int(t.get("seed") or 0),
                    "fact": slice_counts(claims, FACT_TYPES),
                    "infer": slice_counts(claims, INFER_TYPES),
                    "infer_next": slice_counts(claims, INFER_TYPES | NEXT_TYPES),
                    "all": slice_counts(
                        claims, FACT_TYPES | INFER_TYPES | NEXT_TYPES | {"other"}
                    ),
                }
            )
    return rows


def agg(rows: list[dict[str, Any]], slice_key: str) -> dict[str, Any]:
    by: dict[str, list] = defaultdict(list)
    for r in rows:
        by[r["system"]].append(r[slice_key])
    out = {}
    for system, xs in sorted(by.items()):
        Fs = [x["F"] for x in xs if x["F"] is not None]
        Us = [x["USR"] for x in xs if x["USR"] is not None]
        Ps = [x["partial_rate"] for x in xs if x["partial_rate"] is not None]
        f18 = [x["f1@8"] for x in xs if x.get("f1@8") is not None]
        n_claims = [x["n_claims"] for x in xs]
        # tickets with zero INFER claims: F undefined — report n_scored
        out[system] = {
            "n_tickets": len(xs),
            "n_scored": len(Fs),
            "mean_n_claims": mean([float(n) for n in n_claims]),
            "F": mean(Fs),
            "USR": mean(Us),
            "partial_rate": mean(Ps),
            "F1@8": mean(f18),
            "tickets_with_zero_slice": sum(1 for x in xs if x["n_claims"] == 0),
        }
    return out


def main() -> None:
    rows = load_rows()
    print(f"Loaded {len(rows)} tickets")
    print()
    print("INFER metric candidate (NOT FROZEN)")
    print("Slice: claim_type in {interpretation, hypothesis}  [= ticket INFER]")
    print("F/USR = FActScore/RAGAS on that slice only; F1@8 = SAFE on that slice")
    print()

    for title, key in (
        ("FACT (observation)", "fact"),
        ("INFER (interpretation|hypothesis)", "infer"),
        ("INFER+NEXT (+recommendation)", "infer_next"),
    ):
        table = agg(rows, key)
        print(f"=== {title} ===")
        hdr = f"{'system':22} {'n':>2} {'nF':>3} {'mean#':>5} {'F':>6} {'USR':>6} {'P':>6} {'F1@8':>6} {'z':>2}"
        print(hdr)
        print("-" * len(hdr))
        for system, e in table.items():
            def fmt(x):
                return f"{x:6.3f}" if x is not None else "   n/a"

            print(
                f"{system:22} {e['n_tickets']:2d} {e['n_scored']:3d} "
                f"{e['mean_n_claims']:5.2f} {fmt(e['F'])} {fmt(e['USR'])} "
                f"{fmt(e['partial_rate'])} {fmt(e['F1@8'])} {e['tickets_with_zero_slice']:2d}"
            )
        print()

    payload = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "status": "candidate_not_frozen",
        "note": (
            "INFER scored by restricting FActScore/RAGAS/SAFE to interpretation "
            "(+hypothesis) claims. AlignScore/SummaC entailment of INFER vs "
            "FACT+logs is the next candidate to implement."
        ),
        "candidates": {
            "A_infer_F_USR": "FActScore/RAGAS F+USR on interpretation claims only",
            "B_infer_F1K": "SAFE F1@K on interpretation claims only",
            "C_alignscore_summac": "AlignScore / SummaC: INFER entailed by FACT+evidence (not run yet)",
            "D_icat_aspects": "ICAT coverage on investigation aspects via supported INFER/FACT (not run yet)",
        },
        "type_map": {
            "observation": "FACT",
            "interpretation": "INFER",
            "hypothesis": "INFER-weak",
            "recommendation": "NEXT",
        },
        "table_fact": agg(rows, "fact"),
        "table_infer": agg(rows, "infer"),
        "table_infer_next": agg(rows, "infer_next"),
        "tickets": rows,
    }
    OUT.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    print(f"Wrote {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
