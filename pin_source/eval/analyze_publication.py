"""Publication statistics from a Check A run (no LLM calls, scorer untouched).

  * Bootstrap 95% CIs for ErrFree and Inv rate per system
  * Exact McNemar test (paired on variant x seed) for system A vs B on ErrFree
  * "Correct but ungrounded" column: Inv with grounding gates disabled minus grounded Inv,
    so format compliance and investigation are reported separately
  * Gate / ablation firing counts

    python -m eval.analyze_publication runs/fair_contract_check_a_ablation_seeds012.json \
        --pair faithful_v2:facts_plain_writer --out runs/publication_stats.json
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from collections import defaultdict
from math import comb
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eval import scorer
from eval.run_bench import evidence_for
from poc.dft_pipeline import load_variant

_EVIDENCE_AS = {
    "tool_agent": "search_and_write",
    "stage_a_only": "faithful_v2",
    "faithful_no_c1": "faithful_v2",
    "faithful_no_c2": "faithful_v2",
    "faithful_no_d2": "faithful_v2",
}


def bootstrap_ci(values: list[float], n_boot: int = 4000, seed: int = 0) -> tuple[float, float, float]:
    if not values:
        return (0.0, 0.0, 0.0)
    rng = random.Random(seed)
    n = len(values)
    means = sorted(sum(rng.choice(values) for _ in range(n)) / n for _ in range(n_boot))
    return (sum(values) / n, means[int(0.025 * n_boot)], means[int(0.975 * n_boot) - 1])


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar p from discordant counts b, c."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    p = 2.0 * sum(comb(n, i) for i in range(0, k + 1)) / (2**n)
    return min(1.0, p)


def _inv_rate(rows: list[dict]) -> list[float]:
    # Per-ticket recovered/required (cluster unit = ticket).
    return [
        (r["investigation_recovered"] / r["investigation_required"])
        if r.get("investigation_required")
        else 0.0
        for r in rows
    ]


def _outcome_only_inv(row: dict, bundle_cache: dict) -> float:
    """Re-score with grounding disabled: outcome match alone earns the unit."""
    v = row["variant"]
    if v not in bundle_cache:
        bundle_cache[v] = load_variant(v, strip_labels=True)
    b = bundle_cache[v]
    saved = {
        k: getattr(scorer, k)
        for k in ("grounds_positive_hit", "grounds_negative_search", "grounds_followon_claim", "justifies_unknown")
    }
    try:
        scorer.grounds_positive_hit = lambda *_a, **_k: True
        scorer.grounds_negative_search = lambda *_a, **_k: True
        scorer.grounds_followon_claim = lambda *_a, **_k: True
        scorer.justifies_unknown = lambda *_a, **_k: True
        s = scorer.score_ticket(
            row["ticket"],
            system_name=row["system"],
            variant_meta=b["meta"],
            system_evidence=evidence_for(_EVIDENCE_AS.get(row["system"], row["system"]), b),
            use_llm_reader=False,
        )
    finally:
        for k, fn in saved.items():
            setattr(scorer, k, fn)
    return s["investigation_recovered"] / s["investigation_required"]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("run")
    ap.add_argument("--pair", action="append", default=[], help="A:B (paired ErrFree McNemar)")
    ap.add_argument("--out", default=str(ROOT / "runs" / "publication_stats.json"))
    args = ap.parse_args()

    d = json.loads(Path(args.run).read_text(encoding="utf-8"))
    by_sys: dict[str, list[dict]] = defaultdict(list)
    for t in d["tickets"]:
        by_sys[t["system"]].append(t)

    cache: dict = {}
    systems_out = {}
    for name, rows in by_sys.items():
        ef = [float(r["error_free"]) for r in rows]
        inv = _inv_rate(rows)
        ung = [max(0.0, _outcome_only_inv(r, cache) - i) for r, i in zip(rows, inv)]
        gate = [r["gate"] for r in rows if r.get("gate")]
        systems_out[name] = {
            "n_tickets": len(rows),
            "errfree": dict(zip(("mean", "lo", "hi"), bootstrap_ci(ef))),
            "inv_rate": dict(zip(("mean", "lo", "hi"), bootstrap_ci(inv))),
            "correct_but_ungrounded_rate": sum(ung) / len(ung) if ung else 0.0,
            "usable": sum(1 for r in rows if r.get("usable_as_is")) / len(rows),
            "gate_firings": {
                k: sum(int(g.get(k) or 0) for g in gate)
                for k in (
                    "n_claims",
                    "n_kept",
                    "c1_rejected",
                    "c1_would_reject",
                    "c2_rejected",
                    "c2_weakened",
                    "d2_line_rejected",
                    "d2_fallback_claims",
                    "final_check_would_fail",
                    "used_template_fallback",
                )
            }
            if gate
            else None,
        }

    pairs_out = {}
    for spec in args.pair:
        a, b = spec.split(":")
        ka = {(r["variant"], r["seed"]): r for r in by_sys.get(a, [])}
        kb = {(r["variant"], r["seed"]): r for r in by_sys.get(b, [])}
        keys = sorted(set(ka) & set(kb))
        only_a = sum(1 for k in keys if ka[k]["error_free"] == 1.0 and kb[k]["error_free"] == 0.0)
        only_b = sum(1 for k in keys if ka[k]["error_free"] == 0.0 and kb[k]["error_free"] == 1.0)
        pairs_out[spec] = {
            "n_pairs": len(keys),
            f"{a}_clean_{b}_error": only_a,
            f"{b}_clean_{a}_error": only_b,
            "mcnemar_exact_p": mcnemar_exact(only_a, only_b),
        }

    from eval.analyze_abstention import report as abstention_report

    abs_path = ROOT / "runs" / "stage_a_vs_key.json"
    abstention = None
    if abs_path.exists():
        abstention = abstention_report(abs_path)
        abstention["certificate_off_is_primary"] = True
    out = {
        "source": args.run,
        "eval_id": d.get("eval_id"),
        "systems": systems_out,
        "pairs": pairs_out,
        "abstention": abstention,
    }
    Path(args.out).write_text(json.dumps(out, indent=2), encoding="utf-8")

    print(f"{'system':18} {'n':>3} {'ErrFree [95% CI]':>22} {'Inv [95% CI]':>22} {'ungrounded':>10} {'usable':>7}")
    for name, s in systems_out.items():
        e, i = s["errfree"], s["inv_rate"]
        print(
            f"{name:18} {s['n_tickets']:>3} "
            f"{e['mean']:.2f} [{e['lo']:.2f},{e['hi']:.2f}]".ljust(46)
            + f"{i['mean']:.2f} [{i['lo']:.2f},{i['hi']:.2f}]".rjust(22)
            + f"{s['correct_but_ungrounded_rate']:>10.2f}{s['usable']:>8.2f}"
        )
    for name, s in systems_out.items():
        if s["gate_firings"]:
            print(name, s["gate_firings"])
    for spec, p in pairs_out.items():
        print(spec, p)
    if abstention:
        print(
            "abstention certificate-off",
            abstention["certificate_off_abstentions"],
            "certificate-on",
            abstention["certificate_on_abstentions"],
            "of",
            abstention["n_sides"],
            "sides",
        )
    print("->", args.out)


if __name__ == "__main__":
    main()
