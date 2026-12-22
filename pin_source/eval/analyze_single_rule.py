"""Exploratory rescore: one phrase rule on stored facts_plain / facts_careful tickets.

The stored tickets were written under an older Stage A. This does not call an API.
It answers whether the rule changes the current scorer's hard-error count on those
tickets, and whether the orthogonal audit agrees. It is not a confirmatory result.

  python -m eval.analyze_single_rule runs/fair_contract_check_a_ablation_seeds012.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eval.orthogonal_audit import audit_ticket
from eval.run_bench import evidence_for
from eval.scorer import score_ticket
from eval.single_rule import apply_unknown_rule
from poc.dft_pipeline import load_variant

_SYSTEMS = {"facts_plain_writer", "facts_careful_writer"}


def _hard(scored: dict) -> bool:
    return not scored.get("error_free")


def _audit_hit(system: str, variant: str, ticket: str) -> bool:
    found = audit_ticket(system, variant, ticket)
    return bool(found.get("errors"))


def rescore(paths: list[Path]) -> dict:
    bundles: dict[str, dict] = {}
    rows = []
    skipped = []
    for path in paths:
        data = json.loads(path.read_text(encoding="utf-8"))
        for ticket in data.get("tickets") or []:
            system = ticket.get("system")
            if system not in _SYSTEMS:
                continue
            variant = ticket.get("variant")
            text = ticket.get("ticket") or ""
            if variant not in bundles:
                try:
                    bundles[variant] = load_variant(variant, strip_labels=True)
                except Exception as exc:
                    skipped.append({"variant": variant, "error": type(exc).__name__})
                    bundles[variant] = {}
            bundle = bundles[variant]
            if not bundle:
                continue
            evidence = evidence_for("facts_plain_writer", bundle)
            meta = bundle["meta"]
            before = score_ticket(text, system_name=system, variant_meta=meta, system_evidence=evidence)
            rewritten = apply_unknown_rule(text)
            after = score_ticket(rewritten, system_name=system, variant_meta=meta, system_evidence=evidence)
            rows.append(
                {
                    "file": path.name,
                    "system": system,
                    "variant": variant,
                    "seed": ticket.get("seed"),
                    "stored_error_free": ticket.get("error_free"),
                    "text_changed": rewritten != text,
                    "hard_before": _hard(before),
                    "hard_after": _hard(after),
                    "errors_before": before.get("errors"),
                    "errors_after": after.get("errors"),
                    "audit_before": _audit_hit(system, variant, text),
                    "audit_after": _audit_hit(system, variant, rewritten),
                }
            )
    def _n(pred) -> int:
        return sum(1 for r in rows if pred(r))

    summary = {
        "label": "exploratory",
        "stage_a": "stored tickets, older Stage A",
        "n": len(rows),
        "text_changed": _n(lambda r: r["text_changed"]),
        "hard_before": _n(lambda r: r["hard_before"]),
        "hard_after": _n(lambda r: r["hard_after"]),
        "hard_fixed": _n(lambda r: r["hard_before"] and not r["hard_after"]),
        "hard_introduced": _n(lambda r: r["hard_after"] and not r["hard_before"]),
        "audit_before": _n(lambda r: r["audit_before"]),
        "audit_after": _n(lambda r: r["audit_after"]),
        "skipped_variants": sorted({s["variant"] for s in skipped}),
    }
    return {"summary": summary, "rows": rows}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("runs", nargs="+", type=Path)
    parser.add_argument("--out", type=Path, default=ROOT / "runs" / "single_rule_exploratory.json")
    args = parser.parse_args()
    report = rescore(args.runs)
    args.out.parent.mkdir(exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report["summary"], indent=2))
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
