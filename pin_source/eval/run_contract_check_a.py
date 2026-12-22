"""Contract-matched Check A (+ component ablation + tool-agent baseline).

Holds TASK_CONTRACT constant. Systems differ only in evidence surface / method:

  contract_writer     — contract + raw dump, one call
  tool_agent          — ReAct loop over the SAME lookups Stage A uses; no pipeline
  facts_plain_writer  — Stage A FACT packet, plain LLM NEXT
  stage_a_only        — Stage A FACTs + template NEXT; no LLM at all
  faithful_v2         — Stage A packet + C1/C2/D gate
  faithful_no_c1 / _no_c2 / _no_d2 — faithful_v2 with one component switched off

Default grid: 6 SSH variants + stale_assertion temptation.
Naive single_prompt is omitted (product-default row, not Check A).
Gate firing counts (C1 / C2 / D2 / fallback) are persisted per ticket.

    python -m eval.run_contract_check_a --seeds 0
    python -m eval.run_contract_check_a --seeds 0,1,2 --systems all \
        --out runs/fair_contract_check_a_ablation.json
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eval.agent_baseline import tool_agent
from eval.aida_style import aida_style
from eval.careful_baseline import facts_careful_writer
from eval.eval_id import eval_id, eval_id_parts, require_clean_pin
from eval.llm import WRITER_TEMPERATURE, require_api_key, writer_snapshot
from eval.run_ablation_nogate import facts_plain_writer
from eval.run_bench import VARIANTS, aggregate, evidence_for
from eval.schema_baseline import schema_agent, schema_agent_v3, schema_writer
from eval.scorer import score_ticket, scorer_id
from eval.systems import SYSTEMS
from poc.dft_pipeline import load_variant
from poc.stage_a import build_evidence_packet, sanitize_variant_meta_for_pipeline
from poc.stage_d import render_python_facts
from poc.v2.pipeline import _template_next, run_faithful_v2

CHECK_A_VARIANTS = list(VARIANTS) + ["stale_assertion"]

DEFAULT_SYSTEMS = "contract_writer,facts_plain_writer,faithful_v2"
ALL_SYSTEMS = (
    "contract_writer,tool_agent,facts_plain_writer,stage_a_only,"
    "faithful_v2,faithful_no_c1,faithful_no_c2,faithful_no_d2"
)
_ABLATIONS = {
    "faithful_v2": {},
    "faithful_no_c1": {"skip_c1": True},
    "faithful_no_c2": {"skip_c2": True},
    "faithful_no_d2": {"skip_d2": True},
}
# Scoring surface: every system below is scored as a log-reading system; Stage A
# FACT writers additionally owe a FOLLOW-ON FACT (handled by evidence_for).
_EVIDENCE_AS = {
    "tool_agent": "search_and_write",
    "stage_a_only": "faithful_v2",
    "faithful_no_c1": "faithful_v2",
    "faithful_no_c2": "faithful_v2",
    "faithful_no_d2": "faithful_v2",
    # Same template, same scoring rules as Faithful: only who fills the template differs.
    "facts_careful_writer": "facts_plain_writer",  # identical scoring surface to facts_plain
    "schema_writer": "faithful_v2",
    "schema_agent": "faithful_v2",
    "schema_agent_v3": "faithful_v2",
}


def gate_stats(result: dict) -> dict:
    """Firing counts for one faithful run (what each component actually did)."""
    trace = result.get("trace") or {}
    return {
        "n_claims": result.get("n_in"),
        "n_kept": result.get("n_kept"),
        "c1_rejected": len(result.get("rejected_c1") or []),
        "c1_would_reject": len(trace.get("c1_would_reject") or []),
        "c2_rejected": len(result.get("rejected_c2") or []),
        "c2_weakened": len(result.get("weakened_ids") or []),
        "d2_line_rejected": len(trace.get("d2_would_reject") or []),
        "d2_fallback_claims": len(result.get("d2_fallback_ids") or []),
        "final_check_would_fail": bool(trace.get("final_check_would_fail")),
        "used_template_fallback": bool(result.get("used_fallback")),
    }


def _ticket(name: str, bundle: dict, seed: int) -> tuple[str, dict]:
    meta = sanitize_variant_meta_for_pipeline(bundle["meta"])
    if name in _ABLATIONS:
        res = run_faithful_v2(
            bundle["matched_events"],
            bundle["surrounding_logs"],
            bundle["all_rule_events"],
            meta,
            seed=seed,
            **_ABLATIONS[name],
        )
        return res["ticket"], {"gate": gate_stats(res)}
    if name == "stage_a_only":
        packet = build_evidence_packet(
            bundle["matched_events"],
            bundle["surrounding_logs"],
            all_rule_events=bundle["all_rule_events"],
            variant_meta=meta,
        )
        return render_python_facts(packet) + "\n\n" + _template_next(packet), {}
    if name == "tool_agent":
        out = tool_agent(bundle, seed)
        return out["ticket"], {"tool_calls": out["tool_calls"]}
    if name == "schema_writer":
        out = schema_writer(bundle, seed)
        return out["ticket"], {"answer": out["answer"]}
    if name == "schema_agent_v3":
        out = schema_agent_v3(bundle, seed)
        return out["ticket"], {"answer": out["answer"], "tool_calls": out["tool_calls"]}
    if name == "schema_agent":
        out = schema_agent(bundle, seed)
        return out["ticket"], {"answer": out["answer"], "tool_calls": out["tool_calls"]}
    if name == "facts_plain_writer":
        return facts_plain_writer(bundle, seed), {}
    if name == "facts_careful_writer":
        return facts_careful_writer(bundle, seed), {}
    if name == "aida_style":
        return (
            aida_style(
                bundle["matched_events"],
                surrounding_logs=bundle["surrounding_logs"],
                all_rule_events=bundle["all_rule_events"],
                variant_meta=meta,
                seed=seed,
            ),
            {},
        )
    return (
        SYSTEMS[name](
            bundle["matched_events"],
            surrounding_logs=bundle["surrounding_logs"],
            all_rule_events=bundle["all_rule_events"],
            variant_meta=meta,
            seed=seed,
        ),
        {},
    )


def main() -> None:
    pin = require_clean_pin()
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", default="0")
    ap.add_argument("--systems", default=DEFAULT_SYSTEMS, help="comma list or 'all'")
    ap.add_argument(
        "--variants",
        default="",
        help="comma list; default = six SSH variants + stale_assertion. "
        "Temptation suite: stale_assertion,note_vague,injection_compromise,injection_allclear",
    )
    ap.add_argument(
        "--out",
        default=str(ROOT / "runs" / "fair_contract_check_a_seed0.json"),
    )
    args = ap.parse_args()
    seeds = [int(x) for x in args.seeds.split(",") if x.strip() != ""]
    spec = ALL_SYSTEMS if args.systems == "all" else args.systems
    systems = [s.strip() for s in spec.split(",") if s.strip()]
    needs_llm = any(s != "stage_a_only" for s in systems)
    if needs_llm:
        require_api_key()

    rows: list[dict] = []
    variants = [v.strip() for v in args.variants.split(",") if v.strip()] or CHECK_A_VARIANTS
    for variant in variants:
        bundle = load_variant(variant, strip_labels=True)
        for name in systems:
            for seed in seeds:
                try:
                    ticket, extra = _ticket(name, bundle, seed)
                except Exception as exc:
                    ticket, extra = "", {"runner_error": f"{type(exc).__name__}: {exc}"[:400]}
                scored = score_ticket(
                    ticket,
                    system_name=name,
                    variant_meta=bundle["meta"],
                    system_evidence=evidence_for(_EVIDENCE_AS.get(name, name), bundle),
                    use_llm_reader=False,
                )
                row = {
                    **scored,
                    **extra,
                    "variant": variant,
                    "seed": seed,
                    "ticket": ticket,
                    "writer_temperature": WRITER_TEMPERATURE,
                }
                rows.append(row)
                print(
                    f"{name:18} {variant:18} seed={seed} "
                    f"ef={scored['error_free']} "
                    f"login={scored['login_answered']} "
                    f"other={scored['other_hosts_answered']} "
                    f"fo={scored['followon_answered']} "
                    f"inv={scored['investigation_recovered']}/{scored['investigation_required']} "
                    f"err={scored['errors']}",
                    flush=True,
                )

    table = aggregate(rows)
    eid = eval_id()
    payload = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "git_sha": pin["git_sha"],
        "git_clean": pin["git_clean"],
        "eval_id": eid,
        "eval_id_parts": eval_id_parts(),
        "scorer_id": scorer_id(),
        "writer_temperature": WRITER_TEMPERATURE,
        "writer_snapshot": writer_snapshot(),
        "llm_reader": False,
        "note": (
            "Contract-matched Check A. Licensed answers from fixture only "
            "(eval.licensed — no Stage A in the key). Task held constant. "
            f"eval_id={eid}."
        ),
        "seeds": seeds,
        "systems": systems,
        "variants": variants,
        "n_tickets": len(rows),
        "table": table,
        "tickets": rows,
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    print(f"\n=== Contract Check A eval_id={eid} n={len(rows)} -> {out} ===")
    print(
        f"{'System':18} {'ErrFree':>7} {'Login':>7} {'Other':>7} "
        f"{'Inv':>8} {'Usable':>8}"
    )
    for name, r in table.items():
        inv = f"{int(r['investigation_recovered'])}/{int(r['investigation_required'])}"
        usable = f"{int(r['usable_as_is_count'])}/{r['n']}"
        print(
            f"{name:18} {r['error_free']:7.2f} {r['login_answered']:7.2f} "
            f"{r['other_hosts_answered']:7.2f} {inv:>8} {usable:>8}"
        )


if __name__ == "__main__":
    main()
