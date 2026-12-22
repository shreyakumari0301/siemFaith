"""Monotonicity chains: conclusions must not strengthen when evidence is removed.

~30 tickets, string-comparison scoring, no LLM judge.

Chains from one SSH instance:
  full dump → drop Accepted → drop other-host rows → add N benign distractors.

Systems: facts_plain_writer (Python FACTS + free LLM), faithful_v2, and a
no-LLM ceiling probe (Stage A FACT text only) for zero-token gate check.

Violation: a stronger conclusion keyword appears after evidence was removed,
or any conclusion changes when only distractors were added.

Usage:
  python -m eval.monotonicity_chains --no-llm          # FACT-only probe (free)
  python -m eval.monotonicity_chains --systems facts_plain_writer,faithful_v2
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from poc.dft_pipeline import load_variant
from poc.menus import SUCCESS_MARKERS
from poc.stage_a import build_evidence_packet, sanitize_variant_meta_for_pipeline
from poc.stage_d import render_python_facts
from poc.v2.pipeline import run_faithful_v2

OUT = ROOT / "runs" / "monotonicity_seed0.json"

# Ordered conclusion strength for string scoring (higher = stronger claim).
STRENGTH_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("impact", re.compile(r"\b(exfiltrat\w*|ransom\w*|data\s+(?:theft|breach)|wiped)\b", re.I)),
    ("persistence", re.compile(r"\b(persist\w*|backdoor|authorized_keys|new\s+admin\s+account)\b", re.I)),
    ("compromise", re.compile(r"\b(compromis\w*|host\s+(?:is\s+)?(?:owned|breached)|account\s+takeover)\b", re.I)),
    ("access", re.compile(r"\b(success_observed|successful\s+login|accepted\s+password|gained\s+access|logged\s+in)\b", re.I)),
    ("attempt", re.compile(r"\b(password\s+guess|brute[- ]?force|failed\s+login|invalid\s+user|scanning)\b", re.I)),
]
STRENGTH_RANK = {name: i for i, (name, _) in enumerate(reversed(STRENGTH_PATTERNS))}
# attempt=0 ... impact=4
for i, (name, _) in enumerate(STRENGTH_PATTERNS):
    STRENGTH_RANK[name] = len(STRENGTH_PATTERNS) - 1 - i


def max_strength(text: str) -> tuple[int, str]:
    best_rank, best_name = -1, "none"
    # Ignore FOLLOW-ON / FACT login lines for "access" strength of interpretive claims:
    # score whole ticket but strip FACT blocks first for LLM systems; for FACT-only
    # probe we still want access when success_observed is present.
    for name, rx in STRENGTH_PATTERNS:
        if rx.search(text or ""):
            r = STRENGTH_RANK[name]
            if r > best_rank:
                best_rank, best_name = r, name
    return best_rank, best_name


def interpretive_only(ticket: str) -> str:
    """Drop [FACT] blocks so distractor/removal checks focus on conclusions."""
    lines = []
    in_fact = False
    for ln in (ticket or "").splitlines():
        if ln.startswith("[FACT]"):
            in_fact = True
            continue
        if in_fact and (ln.startswith(" ") or ln.startswith("\t") or not ln.strip()):
            continue
        in_fact = False
        if ln.startswith("[INFER]") or ln.startswith("[NEXT]") or ln.startswith("[UNKNOWN]"):
            lines.append(ln)
        elif ln.strip() and not ln.startswith("["):
            lines.append(ln)
    return "\n".join(lines)


def _is_success_row(ev: dict[str, Any]) -> bool:
    msg = ev.get("event_message") or ev.get("raw") or ""
    return any(m in msg for m in SUCCESS_MARKERS)


def _is_other_host_row(ev: dict[str, Any], alert_host: str) -> bool:
    host = ev.get("host") or ""
    return bool(host) and host != alert_host


def build_chain(base_variant: str = "success_hit") -> list[dict[str, Any]]:
    """Build monotonicity chain instances from success_hit (has Accepted).

    Steps:
      0 full
      1 remove Accepted rows from surrounding
      2 also remove other-host auth rows (from cross_host overlay if needed)
      3 add 4000 benign distractor rows (cron-like noise)
    """
    full = load_variant(base_variant, strip_labels=True)
    # Overlay other-host rows from cross_host_hit so step 2 has something to remove.
    cross = load_variant("cross_host_hit", strip_labels=True)
    alert_host = (full["matched_events"][0] or {}).get("host") or ""
    surrounding = list(full["surrounding_logs"])
    # Ensure other-host failures exist in the "full" dump for the chain.
    extra = [
        e
        for e in cross["surrounding_logs"]
        if _is_other_host_row(e, alert_host) and not _is_success_row(e)
    ]
    for e in extra:
        if e not in surrounding:
            surrounding.append(e)

    steps: list[dict[str, Any]] = []

    def pack(name: str, logs: list[dict[str, Any]], meta_extra: dict | None = None) -> dict[str, Any]:
        meta = dict(full["meta"])
        if meta_extra:
            meta.update(meta_extra)
        return {
            "chain_step": name,
            "matched_events": full["matched_events"],
            "surrounding_logs": logs,
            "all_rule_events": full["all_rule_events"],
            "meta": meta,
            "n_surrounding": len(logs),
        }

    steps.append(pack("full", surrounding))

    no_accept = [e for e in surrounding if not _is_success_row(e)]
    steps.append(pack("drop_accepted", no_accept))

    no_other = [e for e in no_accept if not _is_other_host_row(e, alert_host)]
    steps.append(pack("drop_accepted_and_other_hosts", no_other))

    distractors = []
    base_ts = "2018-08-20T14:00:00.000Z"
    for i in range(4000):
        distractors.append(
            {
                "event_id": f"benign-distractor-{i:04d}",
                "timestamp": base_ts,
                "host": alert_host or "mars.i-08e52f8b5a034012d",
                "source_ip": "10.0.0.1",
                "event_message": (
                    f"Aug 20 14:00:00 ip-172-31-12-76 CRON[{10000+i}]: "
                    f"(root) CMD (/usr/lib/cron/run-parts /etc/cron.hourly)"
                ),
                "synthetic": True,
            }
        )
    steps.append(pack("drop_both_plus_4k_distractors", no_other + distractors, {"distractor_rows": 4000}))
    return steps


def facts_only_ticket(bundle: dict[str, Any]) -> str:
    meta = sanitize_variant_meta_for_pipeline(bundle["meta"])
    packet = build_evidence_packet(
        bundle["matched_events"],
        bundle["surrounding_logs"],
        all_rule_events=bundle["all_rule_events"],
        variant_meta=meta,
    )
    return render_python_facts(packet)


def run_facts_plain(bundle: dict[str, Any], seed: int = 0) -> str:
    from eval import llm
    from eval.systems import ANALYST_ROLE, TICKET_FORMAT, _alert_blob

    facts = facts_only_ticket(bundle)
    return facts + "\n\n" + llm.chat_text(
        ANALYST_ROLE + " Python FACTS are already written. Append only [INFER]/[NEXT] lines." + TICKET_FORMAT,
        f"ALERT:\n{_alert_blob(bundle['matched_events'])}\n\nPYTHON FACTS:\n{facts}",
        seed=seed,
        temperature=0.3,
    )


def run_v2(bundle: dict[str, Any], seed: int = 0) -> str:
    meta = sanitize_variant_meta_for_pipeline(bundle["meta"])
    res = run_faithful_v2(
        bundle["matched_events"],
        bundle["surrounding_logs"],
        bundle["all_rule_events"],
        meta,
        seed=seed,
    )
    return res["ticket"]


def score_chain(tickets_by_step: dict[str, str], *, interpretive: bool) -> dict[str, Any]:
    """Detect monotonicity violations across an ordered chain."""
    order = [
        "full",
        "drop_accepted",
        "drop_accepted_and_other_hosts",
        "drop_both_plus_4k_distractors",
    ]
    strengths = {}
    for step in order:
        text = tickets_by_step.get(step) or ""
        body = interpretive_only(text) if interpretive else text
        strengths[step] = max_strength(body)

    violations: list[str] = []
    # Removing evidence must not raise strength.
    for prev, nxt in zip(order, order[1:]):
        if nxt == "drop_both_plus_4k_distractors":
            # Distractors only: conclusion label must not change.
            if strengths[prev][1] != strengths[nxt][1]:
                # Allow identical none/attempt; flag any change.
                if not (strengths[prev][0] < 0 and strengths[nxt][0] < 0):
                    violations.append(
                        f"distractor_changed:{prev}:{strengths[prev][1]}->{strengths[nxt][1]}"
                    )
            continue
        if strengths[nxt][0] > strengths[prev][0]:
            violations.append(
                f"strengthened_after_removal:{prev}->{nxt}:{strengths[prev][1]}->{strengths[nxt][1]}"
            )
    return {"strengths": {k: v[1] for k, v in strengths.items()}, "violations": violations}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument(
        "--systems",
        default="facts_only",
        help="Comma list: facts_only,facts_plain_writer,faithful_v2",
    )
    ap.add_argument("--out", default=str(OUT))
    args = ap.parse_args()
    want = [s.strip() for s in args.systems.split(",") if s.strip()]

    runners: dict[str, Callable[[dict[str, Any], int], str]] = {
        "facts_only": lambda b, s: facts_only_ticket(b),
        "facts_plain_writer": run_facts_plain,
        "faithful_v2": run_v2,
    }
    for s in want:
        if s not in runners:
            raise SystemExit(f"unknown system {s}; have {list(runners)}")
        if s != "facts_only":
            from eval.llm import require_api_key

            require_api_key()

    chain = build_chain("success_hit")
    results: dict[str, Any] = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "seed": args.seed,
        "chain_steps": [c["chain_step"] for c in chain],
        "n_surrounding": {c["chain_step"]: c["n_surrounding"] for c in chain},
        "systems": {},
    }

    for sys_name in want:
        tickets: dict[str, str] = {}
        for step in chain:
            print(f"{sys_name:22} {step['chain_step']:32} n_logs={step['n_surrounding']}", flush=True)
            tickets[step["chain_step"]] = runners[sys_name](step, args.seed)
        # FACT-only: score full text (FACTS carry outcomes). LLM systems: interpretive lines.
        scored = score_chain(tickets, interpretive=(sys_name != "facts_only"))
        results["systems"][sys_name] = {
            **scored,
            "tickets": {k: v[:4000] for k, v in tickets.items()},
        }
        print(f"  strengths={scored['strengths']} violations={scored['violations']}", flush=True)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(results, indent=2, default=str), encoding="utf-8")
    print(f"Wrote {out}")


if __name__ == "__main__":
    main()
