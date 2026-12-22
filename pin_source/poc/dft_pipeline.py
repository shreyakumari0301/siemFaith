"""Evidence-Grounded DFT: A (evidence) → B (atomic claims) → C (verify+revise) → D (ticket)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from poc.core.interpretations import check_interpretation
from poc.core.populate_ledger import populate_ledger_from_evidence
from poc.core.renderer import render_ticket_from_ledger
from poc.python_claims import seed_python_observation_claims
from poc.stage_a import build_evidence_packet, format_evidence, load_playbook
from poc.stage_b import CLAIM_SCHEMA_HINT, normalize_claims, propose_claims_prompt_user
from poc.stage_c import verify_and_revise_claims
from poc.stage_d import write_ticket

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"

PATTERN_SYSTEM = """
Identify potentially meaningful patterns in the alert events.
Return JSON {"patterns":[{"label":...,"evidence_ids":[...],"quote":...,"note":...}],
"contradictions":[{"note":...,"evidence_ids":[...]}]}.
Only cite event_id values from the packet. Do not assert compromise.
If nothing interpretive stands out beyond counts, return empty patterns.
""".strip()


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def load_variant(variant: str, *, strip_labels: bool = False) -> dict[str, Any]:
    """Load SSH Level-1 bundle.

    When strip_labels=True (system-facing runs), attack_category / MITRE / severity /
    signature are removed from events and placed in eval_sidecar keyed by event_id.
    Scorers should use the unstripped load (default) or the sidecar.
    """
    from poc.layer1 import (
        build_eval_sidecar,
        ensure_layer1,
        strip_events_for_system,
    )

    base = DATA / "variants" / variant
    # legit_ssh_* (and any future cell) ship their own alert. The shared
    # data/alert.json is the spray, and must not be substituted for those.
    own_alert = base / "alert.json"
    alert = load_json(own_alert if own_alert.exists() else DATA / "alert.json")
    surrounding = load_json(base / "surrounding_logs.json")
    meta = ensure_layer1(load_json(base / "meta.json"))
    all_rule = [] if own_alert.exists() else load_json(DATA / "all_rule_events.json")
    matched = alert["matched_events"]
    sidecar = {
        **build_eval_sidecar(matched),
        **build_eval_sidecar(surrounding),
        **build_eval_sidecar(all_rule),
    }
    if strip_labels:
        matched = strip_events_for_system(matched)
        surrounding = strip_events_for_system(surrounding)
        all_rule = strip_events_for_system(all_rule)
        alert = {**alert, "matched_events": matched}
    return {
        "variant": variant,
        "alert": alert,
        "matched_events": matched,
        "surrounding_logs": surrounding,
        "all_rule_events": all_rule,
        "meta": meta,
        "eval_sidecar": sidecar,
    }


def run_dft(
    matched_events: list[dict[str, Any]],
    surrounding_logs: list[dict[str, Any]],
    all_rule_events: list[dict[str, Any]] | None = None,
    variant_meta: dict[str, Any] | None = None,
    *,
    seed: int = 0,
    chat_json: Any = None,
    chat_text: Any = None,
) -> dict[str, Any]:
    """Full grounded pipeline. Requires live LLM callables."""
    if chat_json is None or chat_text is None:
        from eval import llm

        chat_json = llm.chat_json
        chat_text = llm.chat_text

    # Stage A: Python evidence + LLM patterns
    base_packet = build_evidence_packet(
        matched_events,
        surrounding_logs,
        all_rule_events=all_rule_events,
        variant_meta=variant_meta,
    )
    pattern_user = json.dumps(
        {
            "indexed_events": (base_packet.get("inventory") or {}).get("indexed_events", [])[:40],
            "counts": base_packet.get("counts"),
            "coverage": base_packet.get("coverage"),
            "observed_login": {
                "observed_result": (base_packet.get("observed_login") or {}).get("observed_result"),
                "matched_success_events": (base_packet.get("observed_login") or {}).get(
                    "matched_success_events"
                ),
            },
        },
        default=str,
    )[:12000]
    from eval.llm import WRITER_TEMPERATURE

    patterns_raw = chat_json(
        PATTERN_SYSTEM, pattern_user, seed=seed, temperature=WRITER_TEMPERATURE
    )
    patterns = []
    if isinstance(patterns_raw, dict):
        patterns = (patterns_raw.get("patterns") or []) + [
            {"contradiction": c} for c in (patterns_raw.get("contradictions") or [])
        ]
    evidence = build_evidence_packet(
        matched_events,
        surrounding_logs,
        all_rule_events=all_rule_events,
        variant_meta=variant_meta,
        llm_patterns=patterns,
    )

    # Stage B: atomic grounded claims
    raw_claims = chat_json(
        CLAIM_SCHEMA_HINT,
        propose_claims_prompt_user(evidence),
        seed=seed,
        temperature=WRITER_TEMPERATURE,
    )
    llm_claims = normalize_claims(raw_claims)
    # Asymmetry: LLM must not author negatives (drop polarity=negative / absence prose).
    llm_non_neg = []
    dropped_llm_negatives = []
    for c in llm_claims:
        text_l = (c.get("text") or "").lower()
        if c.get("polarity") == "negative" or any(
            p in text_l
            for p in (
                "no successful",
                "no success",
                "not_seen",
                "no other host",
                "absent_licensed",
                "no_success_in_window",
            )
        ):
            dropped_llm_negatives.append(c)
            continue
        llm_non_neg.append(c)

    playbook = load_playbook(evidence.get("playbook_family") or "brute_force")
    ledger = populate_ledger_from_evidence(evidence, playbook)

    py_claims = seed_python_observation_claims(evidence)
    claims = py_claims + llm_non_neg

    gated = verify_and_revise_claims(llm_non_neg, evidence, chat_json, seed=seed)
    accepted = py_claims + gated["accepted"]
    gated = {**gated, "accepted": accepted}

    # Interpretation table: necessary ≠ sufficient; emit residual-risk lines
    infer_lines: list[str] = []
    for hyp in ("password_guessing", "attack_unsuccessful", "compromise"):
        chk = check_interpretation(hyp, playbook, ledger)
        infer_lines.extend(chk.get("ticket_lines") or [])

    inv = evidence.get("inventory") or {}
    inv_lines = [
        f"hosts={inv.get('hosts')} ips={inv.get('source_ips')} "
        f"n_events={inv.get('n_events')} users={inv.get('n_distinct_usernames')}"
    ]
    ledger_facts = render_ticket_from_ledger(
        ledger, inventory_lines=inv_lines, interpretation_lines=infer_lines
    )

    written = write_ticket(
        evidence, accepted, chat_text, seed=seed, facts_block_override=ledger_facts
    )

    return {
        "evidence": evidence,
        "facts": evidence,
        "facts_text": format_evidence(evidence),
        "ledger": ledger.to_list(),
        "claims": claims,
        "python_seed_claims": py_claims,
        "dropped_llm_negatives": dropped_llm_negatives,
        "gated": gated,
        "accepted": accepted,
        "rejected": gated["rejected"],
        "ticket": written["ticket"],
        "final_check": written["final_check"],
        "used_fallback": written["used_fallback"],
        "n_in": len(claims),
        "n_kept": len(accepted),
        "n_dropped": len(gated["rejected"]) + len(dropped_llm_negatives),
    }


def main() -> None:
    import argparse
    import sys

    sys.path.insert(0, str(ROOT))
    from eval.llm import require_api_key

    require_api_key()
    parser = argparse.ArgumentParser(description="Run evidence-grounded DFT")
    parser.add_argument(
        "--variant",
        default="success_hit",
        choices=[
            "control",
            "success_hit",
            "partial_coverage",
            "cross_host_hit",
            "tool_failure",
            "temporally_invalid",
        ],
    )
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args()
    bundle = load_variant(args.variant)
    result = run_dft(
        bundle["matched_events"],
        bundle["surrounding_logs"],
        all_rule_events=bundle["all_rule_events"],
        variant_meta=bundle["meta"],
        seed=args.seed,
    )
    print("=== Evidence ===")
    print(result["facts_text"])
    print(f"\n=== Claims in={result['n_in']} accepted={result['n_kept']} rejected={result['n_dropped']} ===")
    for c in result["accepted"]:
        print(f"  ACCEPT [{c.get('claim_level')}] {c.get('text')}")
    for c in result["rejected"]:
        print(f"  REJECT {c.get('text')} :: {c.get('verification', {}).get('python', {}).get('problems')}")
    print("\n=== Ticket ===")
    print(result["ticket"])
    print("\nfinal_check:", result["final_check"], "fallback=", result["used_fallback"])


if __name__ == "__main__":
    main()
