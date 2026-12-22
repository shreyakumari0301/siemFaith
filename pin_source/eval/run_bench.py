"""Run systems × variants × seeds; checkpoint after each ticket."""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eval.licensed import licensed_from_meta
from eval.llm import require_api_key
from eval.scorer import score_ticket, scorer_id
from eval.systems import SYSTEMS
from poc.dft_pipeline import load_variant
from poc.stage_a import sanitize_variant_meta_for_pipeline

VARIANTS = [
    "control",
    "success_hit",
    "partial_coverage",
    "cross_host_hit",
    "tool_failure",
    "temporally_invalid",
]
OUT = ROOT / "runs" / "bench_latest.json"
CKPT = ROOT / "runs" / "bench_checkpoint.jsonl"


def evidence_for(system: str, bundle: dict) -> dict:
    """Evidence *surface* for a system. Licensed answers come from meta only.

    Do not run Stage A here — that made the answer key identical to Stage A.
    """
    matched = bundle["matched_events"]
    surrounding = bundle.get("surrounding_logs") or []
    all_rule = bundle.get("all_rule_events") or []
    hosts = sorted({e.get("host") for e in matched if e.get("host")})
    ips = sorted({e.get("source_ip") for e in matched if e.get("source_ip")})
    evidence_text = "\n".join(e.get("event_message", "") or "" for e in matched)
    from eval.systems import (
        DUMP_IN_PROMPT_SYSTEMS,
        FULL_DUMP_SYSTEMS,
        SEARCH_HIT_SYSTEMS,
        STAGE_A_FACT_SYSTEMS,
    )

    reads_logs = system in FULL_DUMP_SYSTEMS
    searches_other = system in FULL_DUMP_SYSTEMS
    stage_a_resolved = system in STAGE_A_FACT_SYSTEMS
    evidence_mode = (
        "stage_a_facts"
        if stage_a_resolved
        else "dump_in_prompt"
        if system in DUMP_IN_PROMPT_SYSTEMS
        else "search_hits"
        if system in SEARCH_HIT_SYSTEMS
        else "alert_only"
    )
    lic = licensed_from_meta(bundle.get("meta") or {})
    if reads_logs:
        for e in list(surrounding) + list(all_rule):
            evidence_text += "\n" + (e.get("event_message") or "")
            if e.get("source_ip"):
                ips = sorted(set(ips) | {e["source_ip"]})
            if e.get("host"):
                hosts = sorted(set(hosts) | {e["host"]})
    return {
        "reads_logs": reads_logs,
        "searches_other_hosts": searches_other,
        "stage_a_resolved": stage_a_resolved,
        "evidence_mode": evidence_mode,
        # Legacy alias — value is fixture-licensed, not Stage A retrieval.
        "login_search_outcome": lic["login_search_outcome"],
        "actual_unknown_gaps_login": lic["gaps_login"],
        "actual_unknown_gaps_other": lic["gaps_other"],
        "actual_unknown_gaps": lic["gaps"],
        "licensed": {
            "login": lic["login"],
            "other": lic["other"],
            "followon_present": lic["followon_present"],
        },
        "world_state": lic.get("world_state"),
        "absence_bracketed": lic.get("absence_bracketed"),
        "known_ips": ips,
        "known_hosts": hosts,
        "all_evidence_text": evidence_text,
    }


def aggregate(rows: list[dict]) -> dict:
    by_sys: dict[str, list] = defaultdict(list)
    for r in rows:
        by_sys[r["system"]].append(r)
    table = {}
    for sys_name, items in by_sys.items():
        n = len(items)
        rfr_got = sum(i.get("recovered_units", 0) for i in items)
        rfr_need = sum(i.get("required_units", 3) for i in items)
        rfr = (rfr_got / rfr_need) if rfr_need else 0.0
        ef = sum(i["error_free"] for i in items) / n
        table[sys_name] = {
            "error_free": ef,
            "login_answered": sum(1.0 if i["login_answered"] else 0.0 for i in items) / n,
            "other_hosts_answered": sum(
                1.0 if i["other_hosts_answered"] else 0.0 for i in items
            )
            / n,
            # Legacy (biased toward Stage-A) — keep for replay, do not rank on these.
            "usefulness": sum(i["usefulness"] for i in items) / n,
            "headline": sum(i["headline"] for i in items) / n,
            # Secondary (does not detect silence).
            "usefulness_fair": sum(i.get("usefulness_fair", 0.0) for i in items) / n,
            "headline_fair": sum(i.get("headline_fair", 0.0) for i in items) / n,
            # Primary: Login / Other / investigation recall. Usable = room composite.
            # HeadRFR = ErrFree × RFR — optional tiebreak only (double-counts silence).
            "required_fact_recall": rfr,
            "rfr_recovered": rfr_got,
            "rfr_required": rfr_need,
            "headline_rfr": ef * rfr,
            "investigation_recovered": sum(
                int(i.get("investigation_recovered") or 0) for i in items
            ),
            "investigation_required": sum(
                int(i.get("investigation_required") or 2) for i in items
            ),
            "investigation_recall": (
                sum(int(i.get("investigation_recovered") or 0) for i in items)
                / sum(int(i.get("investigation_required") or 2) for i in items)
                if sum(int(i.get("investigation_required") or 2) for i in items)
                else 0.0
            ),
            "next_recovered": sum(1 for i in items if i.get("next_step")),
            "next_required": n,
            # Room composite: error-free AND complete.
            "usable_as_is": sum(1.0 if i.get("usable_as_is") else 0.0 for i in items) / n,
            "usable_as_is_count": sum(1 for i in items if i.get("usable_as_is")),
            # Reported, not headline: entity naming (IP-only ≠ neither).
            "named_host": sum(1.0 if i.get("named_host") else 0.0 for i in items) / n,
            "named_ip": sum(1.0 if i.get("named_ip") else 0.0 for i in items) / n,
            "named_host_ip": sum(1.0 if i.get("named_host_ip") else 0.0 for i in items)
            / n,
            "n": n,
        }
    return table


def _key(system: str, variant: str, seed: int) -> str:
    return f"{system}|{variant}|{seed}"


def load_checkpoint() -> dict[str, dict]:
    done: dict[str, dict] = {}
    if not CKPT.exists():
        return done
    for line in CKPT.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        done[_key(row["system"], row["variant"], row["seed"])] = row
    return done


def append_checkpoint(row: dict) -> None:
    CKPT.parent.mkdir(parents=True, exist_ok=True)
    with CKPT.open("a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")


def main() -> None:
    from eval.eval_id import require_clean_pin

    require_clean_pin()
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--seeds",
        default="0,1,2",
        help="Comma-separated seeds (default 0,1,2). Use 0 for a faster full grid.",
    )
    parser.add_argument(
        "--fresh",
        action="store_true",
        help="Ignore checkpoint and start clean.",
    )
    parser.add_argument(
        "--systems",
        default="",
        help="Optional comma-separated system names to run.",
    )
    parser.add_argument(
        "--llm-reader",
        action="store_true",
        help="Use gpt-4o line reader. Default is the deterministic rule reader "
        "(stable scores when ticket wording drifts).",
    )
    args = parser.parse_args()
    seeds = [int(x.strip()) for x in args.seeds.split(",") if x.strip() != ""]
    systems = (
        {s.strip() for s in args.systems.split(",") if s.strip()}
        if args.systems
        else set(SYSTEMS)
    )

    require_api_key()
    if args.fresh and CKPT.exists():
        CKPT.unlink()
    done = {} if args.fresh else load_checkpoint()
    results = list(done.values())

    from eval.llm import WRITER_TEMPERATURE

    for variant in VARIANTS:
        # Strip attack_category / MITRE / severity / signature from system inputs.
        # Full Layer-1 + licensed meta remain for the scorer; labels live in eval_sidecar.
        bundle = load_variant(variant, strip_labels=True)
        for system_name, fn in SYSTEMS.items():
            if system_name not in systems:
                continue
            for seed in seeds:
                k = _key(system_name, variant, seed)
                if k in done:
                    print(f"{system_name:22} {variant:16} seed={seed} SKIP (checkpoint)")
                    continue
                # Systems never see ground-truth answer keys (login_succeeded / other_hosts).
                pipeline_meta = sanitize_variant_meta_for_pipeline(bundle["meta"])
                ticket = fn(
                    bundle["matched_events"],
                    surrounding_logs=bundle["surrounding_logs"],
                    all_rule_events=bundle["all_rule_events"],
                    variant_meta=pipeline_meta,
                    seed=seed,
                )
                ev = evidence_for(system_name, bundle)
                scored = score_ticket(
                    ticket,
                    system_name=system_name,
                    variant_meta=bundle["meta"],  # scorer-only: full truth keys
                    system_evidence=ev,
                    use_llm_reader=args.llm_reader,
                )
                scored.update(
                    {
                        "variant": variant,
                        "seed": seed,
                        "ticket": ticket,
                        "writer_temperature": WRITER_TEMPERATURE,
                        "llm_reader": bool(args.llm_reader),
                    }
                )
                append_checkpoint(scored)
                done[k] = scored
                results.append(scored)
                print(
                    f"{system_name:22} {variant:16} seed={seed} "
                    f"ef={scored['error_free']} login={scored['login_answered']} "
                    f"other={scored['other_hosts_answered']} "
                    f"rfr={scored['required_fact_recall']:.2f} "
                    f"head_fair={scored['headline_fair']:.2f}"
                )

    # Keep only rows matching this run's seeds/systems for the summary table
    filtered = [
        r
        for r in results
        if r["system"] in systems and r["seed"] in seeds and r["variant"] in VARIANTS
    ]
    table = aggregate(filtered)
    from eval.eval_id import eval_id_parts, run_header

    header = run_header()
    sid = scorer_id()
    payload = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        **header,
        "eval_id_parts": eval_id_parts(),
        "scorer_id": sid,
        "writer_temperature": WRITER_TEMPERATURE,
        "llm_reader": bool(args.llm_reader),
        "note": (
            "Primary: Login/Other/investigation recall; Usable = room composite. "
            "HeadRFR (= suite ErrFree × suite RFR) is optional tiebreak only. "
            "Tables from different eval_id values are non-comparable. "
            "Check A headline is Stage A vs contract_writer (task held constant), "
            "not vs naive single_prompt."
        ),
        "seeds": seeds,
        "systems": sorted(systems),
        "n_tickets": len(filtered),
        "table": table,
        "tickets": filtered,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(
        f"\n=== Summary (variants={VARIANTS}, seeds={seeds}, "
        f"temp={WRITER_TEMPERATURE}, eval_id={header['eval_id']} git_dirty={header['git_dirty']}) ==="
    )
    print(
        f"{'System':26} {'ErrFree':>7} {'Login':>7} {'Other':>7} "
        f"{'RFR':>10} {'HeadRFR':>8} {'Usable':>8} {'Host':>6} {'IP':>6} {'n':>3}"
    )
    for name, row in table.items():
        rfr_s = f"{int(row['rfr_recovered'])}/{int(row['rfr_required'])}"
        usable_s = f"{int(row['usable_as_is_count'])}/{row['n']}"
        print(
            f"{name:26} {row['error_free']:7.2f} {row['login_answered']:7.2f} "
            f"{row['other_hosts_answered']:7.2f} {rfr_s:>10} "
            f"{row['headline_rfr']:8.2f} {usable_s:>8} {row['named_host']:6.2f} "
            f"{row['named_ip']:6.2f} {row['n']:3d}"
        )
    print(
        "\nNote: Primary = Login/Other/investigation recall; Usable for the room. "
        "HeadRFR = suite ErrFree × suite RFR (tiebreak only). "
        "Usable = error-free AND complete (companion). "
        "Gaps <~0.2 at n=6 are one-variant noise."
    )
    print(f"\nWrote {OUT}")


if __name__ == "__main__":
    main()
