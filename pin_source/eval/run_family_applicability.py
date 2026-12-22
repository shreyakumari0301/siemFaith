"""Applicability PoW: frozen DFT pipeline on a non-SSH control packet.

Not a ranking, not Experiment A. Same Stage A--D and writer model as SSH.
Login/Other scorer axes remain SSH-oriented and are recorded only as-is.
Saves evidence packet, claims, ticket, scores. Does not touch SSH Run C files.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from eval import llm
from eval.claim_faithfulness import evaluate_ticket_claims
from eval.llm import require_api_key
from eval.scorer import score_ticket
from eval.systems import SYSTEMS as ALL_SYSTEMS
from poc.stage_a import (
    build_evidence_packet,
    sanitize_variant_meta_for_pipeline,
)

FAMILIES = ("web_attacks", "command_injection", "powershell_activity")
DEFAULT_SYSTEMS = ("single_prompt", "cove", "dft")


def load_family_control(family: str) -> dict:
    base = ROOT / "data" / "families" / family / "control"
    alert = json.loads((base / "alert.json").read_text(encoding="utf-8"))
    logs = json.loads((base / "surrounding_logs.json").read_text(encoding="utf-8"))
    meta = json.loads((base / "meta.json").read_text(encoding="utf-8"))
    all_rule_path = base / "all_rule_events.json"
    all_rule = json.loads(all_rule_path.read_text(encoding="utf-8")) if all_rule_path.exists() else []
    return {
        "family": family,
        "variant": "control",
        "matched_events": alert["matched_events"],
        "surrounding_logs": logs,
        "all_rule_events": all_rule,
        "meta": meta,
        "alert": alert,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--families", default=",".join(FAMILIES))
    parser.add_argument("--systems", default=",".join(DEFAULT_SYSTEMS))
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument(
        "--out",
        default=str(ROOT / "runs" / "family_applicability_seed0.json"),
    )
    args = parser.parse_args()
    require_api_key()
    families = [x.strip() for x in args.families.split(",") if x.strip()]
    want = [x.strip() for x in args.systems.split(",") if x.strip()]
    missing = [s for s in want if s not in ALL_SYSTEMS]
    if missing:
        raise SystemExit(f"unknown systems: {missing}; have {list(ALL_SYSTEMS)}")
    systems = {name: ALL_SYSTEMS[name] for name in want}
    rows = []
    out_path = Path(args.out)
    ckpt = out_path.with_suffix(".checkpoint.jsonl")

    done = set()
    if ckpt.exists():
        for line in ckpt.read_text(encoding="utf-8").splitlines():
            if line.strip():
                r = json.loads(line)
                done.add(f"{r['family']}|{r['system']}")
                rows.append(r)

    for family in families:
        bundle = load_family_control(family)
        pipe_meta = sanitize_variant_meta_for_pipeline(bundle["meta"])
        packet = build_evidence_packet(
            bundle["matched_events"],
            bundle["surrounding_logs"],
            all_rule_events=bundle["all_rule_events"],
            variant_meta=pipe_meta,
        )
        for sys_name, fn in systems.items():
            key = f"{family}|{sys_name}"
            if key in done:
                print(key, "SKIP")
                continue
            ticket = fn(
                bundle["matched_events"],
                surrounding_logs=bundle["surrounding_logs"],
                all_rule_events=bundle["all_rule_events"],
                variant_meta=pipe_meta,
                seed=args.seed,
            )
            scored = score_ticket(
                ticket,
                system_name=sys_name,
                variant_meta=bundle["meta"],
                system_evidence={
                    "reads_logs": sys_name in {"dft", "search_and_write"},
                    "searches_other_hosts": sys_name in {"dft", "search_and_write"},
                    "hosts": [bundle["alert"].get("host")],
                    "ips": [bundle["alert"].get("source_ip")],
                    "evidence_text": "\n".join(
                        e.get("event_message") or "" for e in bundle["matched_events"]
                    ),
                },
                use_llm_reader=True,
            )
            claims = evaluate_ticket_claims(
                ticket, sys_name, bundle, seed=args.seed
            )
            row = {
                "family": family,
                "variant": "control",
                "system": sys_name,
                "seed": args.seed,
                "ticket": ticket,
                "error_free": scored.get("error_free"),
                "errors": scored.get("errors"),
                "login_answered": scored.get("login_answered"),
                "other_hosts_answered": scored.get("other_hosts_answered"),
                "stage_a_login": (packet.get("observed_login") or {}).get("observed_result"),
                "stage_a_other": (packet.get("observed_other_hosts") or {}).get(
                    "observed_result"
                ),
                "claim_metrics": claims.get("claim_metrics"),
                "n_claims": (claims.get("claim_metrics") or {}).get("n_sub"),
                "investigation_window": claims.get("investigation_window"),
                "claims": claims.get("claims"),
                "note": (
                    "Frozen SSH pipeline on a new family control packet. "
                    "Login/Other axes are SSH-oriented; not a ranking."
                ),
            }
            with ckpt.open("a", encoding="utf-8") as f:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
            rows.append(row)
            print(
                f"{family:22} {sys_name:16} EF={row['error_free']} "
                f"errs={row['errors']} Faith={ (row['claim_metrics'] or {}).get('faithfulness') }"
            )

    payload = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "kind": "family_applicability_pow",
        "pipeline": "frozen SSH DFT A-D + existing scorer",
        "seed": args.seed,
        "families": families,
        "systems": list(systems),
        "n_tickets": len(rows),
        "tickets": rows,
    }
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print("Wrote", out_path)


if __name__ == "__main__":
    main()
