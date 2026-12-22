"""Rescore stored tickets with the fixed scorer, without any new LLM calls.

Each stored run already holds the gpt-4o reader output for every ticket line.
This script feeds those saved outputs through the scorer twice:
  1. old: raw reader output (reproduces the stored scores; checks the harness)
  2. new: reader output after normalize_reader_output (the bug fix)

Evidence matches the original run: v2 / AIDA / ablation used evidence_for("dft"),
the single-prompt rescore used evidence_for(system).

    python -m eval.rescore_scorer_fix
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import eval.scorer as scorer_mod  # noqa: E402
from eval.run_bench import evidence_for  # noqa: E402
from eval.scorer import normalize_reader_output, score_ticket, scorer_id  # noqa: E402
from poc.dft_pipeline import load_variant  # noqa: E402

# (source file, evidence system or None for "same as the system name")
SOURCES = [
    ("runs/v2_bench_seeds0_faithful_v2.json", "dft"),
    ("runs/v2_aida_seed0.json", "dft"),
    ("runs/v2_ablation_nogate_seed0.json", "dft"),
    ("runs/v2_rescore_post_wording.json", None),
]
OUT = ROOT / "runs" / "scorer_fix_rescore.json"


def _score(ticket: str, system: str, meta: dict, ev: dict, stored: list[dict], fixed: bool) -> dict:
    def reader(_ticket, use_llm=False):
        return [normalize_reader_output(r) if fixed else dict(r) for r in stored]

    scorer_mod.read_ticket_lines = reader
    return score_ticket(ticket, system_name=system, variant_meta=meta, system_evidence=ev, use_llm_reader=True)


def main() -> None:
    rows = []
    reproduced = 0
    total = 0
    for rel, ev_system in SOURCES:
        src = json.loads((ROOT / rel).read_text(encoding="utf-8"))
        for t in src["tickets"]:
            if "readings" not in t:
                continue
            bundle = load_variant(t["variant"])
            ev = evidence_for(ev_system or t["system"], bundle)
            stored = t["readings"]
            old = _score(t["ticket"], t["system"], bundle["meta"], ev, stored, fixed=False)
            new = _score(t["ticket"], t["system"], bundle["meta"], ev, stored, fixed=True)
            total += 1
            if old["error_free"] == t.get("error_free"):
                reproduced += 1
            rows.append(
                {
                    "source": rel,
                    "system": t["system"],
                    "variant": t["variant"],
                    "stored_error_free": t.get("error_free"),
                    "old_error_free": old["error_free"],
                    "new_error_free": new["error_free"],
                    "old_errors": old["errors"],
                    "new_errors": new["errors"],
                    "old_login_answered": old["login_answered"],
                    "new_login_answered": new["login_answered"],
                    "old_other_hosts_answered": old["other_hosts_answered"],
                    "new_other_hosts_answered": new["other_hosts_answered"],
                    "usefulness": new["usefulness"],
                    "old_headline": old["headline"],
                    "new_headline": new["headline"],
                    "usefulness_fair": new["usefulness_fair"],
                    "old_headline_fair": old["headline_fair"],
                    "new_headline_fair": new["headline_fair"],
                }
            )

    print(f"Harness check: old logic reproduces stored error_free on {reproduced}/{total} tickets")

    by_sys: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        by_sys[r["system"]].append(r)

    print(f"\n{'system':22}{'n':>3}  {'ErrFree old->new':>18}  {'Headline old->new':>19}  {'Login':>6}  {'Other':>6}")
    summary = {}
    for name, rs in by_sys.items():
        n = len(rs)
        mean = lambda key: sum(x[key] for x in rs) / n  # noqa: E731
        summary[name] = {
            "n": n,
            "error_free_old": mean("old_error_free"),
            "error_free_new": mean("new_error_free"),
            "headline_old": mean("old_headline"),
            "headline_new": mean("new_headline"),
            "login_answered": mean("new_login_answered"),
            "other_hosts_answered": mean("new_other_hosts_answered"),
            "headline_fair_old": mean("old_headline_fair"),
            "headline_fair_new": mean("new_headline_fair"),
        }
        s = summary[name]
        print(
            f"{name:22}{n:>3}  {s['error_free_old']:>8.2f} -> {s['error_free_new']:<7.2f}"
            f"  {s['headline_old']:>8.2f} -> {s['headline_new']:<7.2f}"
            f"  {s['login_answered']:>6.2f}  {s['other_hosts_answered']:>6.2f}"
        )

    changed = [r for r in rows if r["old_error_free"] != r["new_error_free"]]
    print(f"\nTickets whose error_free changed: {len(changed)}")
    for r in changed:
        print(f"  {r['system']} / {r['variant']}: {r['old_errors']} -> {r['new_errors']}")

    payload = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "scorer_id": scorer_id(),
        "sources": [s for s, _ in SOURCES],
        "harness_check": {"reproduced": reproduced, "total": total},
        "summary": summary,
        "tickets": rows,
    }
    OUT.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    print(f"\nWrote {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
