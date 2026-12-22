"""Re-score stored tickets from an old bench JSON with the CURRENT scorer.

No ticket is regenerated, so the comparison to a new system uses one scorer.
    python -m eval.rescore_bench --in runs/bench_seed0_all7_post_wording.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eval.llm import require_api_key
from eval.run_bench import aggregate, evidence_for
from eval.scorer import score_ticket, scorer_id
from poc.dft_pipeline import load_variant


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", default=str(ROOT / "runs" / "bench_seed0_all7_post_wording.json"))
    ap.add_argument("--out", default=str(ROOT / "runs" / "v2_rescore_post_wording.json"))
    args = ap.parse_args()
    require_api_key()
    src = json.loads(Path(args.inp).read_text(encoding="utf-8"))
    rows = []
    for t in src["tickets"]:
        bundle = load_variant(t["variant"])
        scored = score_ticket(
            t["ticket"],
            system_name=t["system"],
            variant_meta=bundle["meta"],
            system_evidence=evidence_for(t["system"], bundle),
            use_llm_reader=True,
        )
        rows.append({**scored, "variant": t["variant"], "seed": t["seed"], "ticket": t["ticket"], "old_error_free": t.get("error_free")})
        print(f"{t['system']:22} {t['variant']:18} old_ef={t.get('error_free')} new_ef={scored['error_free']}", flush=True)
    table = aggregate(rows)
    Path(args.out).write_text(
        json.dumps({"source": args.inp, "source_scorer_id": src.get("scorer_id"), "scorer_id": scorer_id(), "table": table, "tickets": rows}, indent=2, default=str),
        encoding="utf-8",
    )
    print(f"{'System':24} {'ErrFree':>8} {'Login':>7} {'Other':>7} {'Use':>6} {'Head':>6}")
    for name, r in table.items():
        print(f"{name:24} {r['error_free']:8.2f} {r['login_answered']:7.2f} {r['other_hosts_answered']:7.2f} {r['usefulness']:6.2f} {r['headline']:6.2f}")
    print(f"Wrote {args.out}")


if __name__ == "__main__":
    main()
