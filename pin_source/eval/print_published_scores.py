"""Print published metrics for brute-force SSH pack (seed 0)."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SOURCES = [
    ("runs/claim_faithfulness_seed0_all7_reextract_v2.json", None),
    ("runs/v2_bench_seeds0_faithful_v2.json", {"faithful_v2"}),
    ("runs/v2_aida_seed0.json", {"aida_style"}),
    ("runs/v2_ablation_nogate_seed0.json", {"facts_plain_writer"}),
]


def _claim_metrics(t: dict):
    c = t.get("claims")
    if isinstance(c, dict) and "claim_metrics" in c:
        return c["claim_metrics"]
    return t.get("claim_metrics")


def _f_usr(cm: dict) -> tuple[float | None, float | None]:
    if not cm:
        return None, None
    F = cm.get("faithfulness")
    usr = cm.get("usr")
    counts = cm.get("counts") or {}
    S = int(counts.get("supported") or 0)
    P = int(counts.get("partially_supported") or 0)
    U = int(counts.get("unsupported") or 0)
    C = int(counts.get("contradicted") or 0)
    n = S + P + U + C
    if F is None and n:
        F = S / n
    if usr is None and n:
        usr = (U + C) / n
    return F, usr


def main() -> None:
    f1 = json.loads((ROOT / "runs/f1k_relevance_seed0.json").read_text(encoding="utf-8"))
    table = f1["table"]

    by: dict[str, list] = defaultdict(list)
    seen: set = set()
    for rel, keep in SOURCES:
        data = json.loads((ROOT / rel).read_text(encoding="utf-8"))
        for t in data.get("tickets") or []:
            system = t.get("system")
            if keep is not None and system not in keep:
                continue
            key = (system, t.get("variant"), int(t.get("seed") or 0))
            if key in seen:
                continue
            cm = _claim_metrics(t)
            if not cm:
                continue
            seen.add(key)
            F, usr = _f_usr(cm)
            by[system].append({"F": F, "USR": usr})

    print("Brute-force SSH | seed 0 | 6 variants per system")
    print("Primary: SAFE F1@8 + RAGAS AR | Constraint: F + USR")
    print()
    hdr = f"{'system':22} {'n':>2} {'F':>6} {'USR':>6} {'F1@8':>6} {'AR':>6}"
    print(hdr)
    print("-" * len(hdr))
    rows_out = []
    for system in sorted(set(list(by) + list(table))):
        rows = by.get(system, [])
        Fs = [r["F"] for r in rows if r["F"] is not None]
        Us = [r["USR"] for r in rows if r["USR"] is not None]
        e = table.get(system, {})
        n = e.get("n_tickets") or len(rows)
        F = sum(Fs) / len(Fs) if Fs else float("nan")
        U = sum(Us) / len(Us) if Us else float("nan")
        f18 = e.get("f1@8", float("nan"))
        ar = e.get("answer_relevance_mean", float("nan"))
        print(f"{system:22} {n:2d} {F:6.3f} {U:6.3f} {f18:6.3f} {ar:6.3f}")
        rows_out.append(
            {
                "system": system,
                "n_variants": n,
                "F": F,
                "USR": U,
                "F1@8": f18,
                "answer_relevance": ar,
            }
        )

    out = ROOT / "runs" / "published_metrics_bruteforce_seed0.json"
    out.write_text(
        json.dumps(
            {
                "domain": "SSH brute_force BOTS v3",
                "seed": 0,
                "unit": "mean over 6 variants",
                "metrics": {
                    "F": "FActScore / RAGAS faithfulness",
                    "USR": "unsupported+contradicted rate",
                    "F1@8": "SAFE Wei et al. NeurIPS 2024",
                    "answer_relevance": "RAGAS Es et al. EACL 2024 (LLM proxy)",
                },
                "systems": rows_out,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"\nWrote {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
