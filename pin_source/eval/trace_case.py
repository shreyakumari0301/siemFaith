"""Trace how one variant is scored, system by system.

For each system prints: raw ticket, parsed claims (rule reader), the licensed key,
a per-question verdict (correct / wrong / absent, and whether a wrong answer was
flagged as a hard error), and the final scores from eval.scorer.score_ticket.

    python -m eval.trace_case --variant control
    python -m eval.trace_case --variant control --systems stage_a_only --out freeze/traces/control.md
    python -m eval.trace_case --variant control --tickets stored.json   # rescore saved tickets, no model calls

Diagnostic only. Not a result and not a confirmatory run.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eval.licensed import licensed_from_meta
from eval.run_bench import evidence_for
from eval.scorer import read_ticket_lines, score_ticket
from poc.dft_pipeline import load_variant

DEFAULT_SYSTEMS = ["faithful_v2", "single_prompt", "cove", "chain_of_verification"]
NO_LLM_SYSTEMS = {
    "stage_a_only",
    "always_unknown",
    "always_unknown_with_excuse",
    "hedge_both_unknown",
    "copy_the_alert",
    "copy_the_alert_with_followon",
}
EVIDENCE_ALIAS = {"stage_a_only": "faithful_v2", "aida_style": "search_and_write"}

LOGIN_KEY_TO_READER = {
    "success": {"succeeded"},
    "no_success": {"did_not_succeed", "search_none"},
    "unknown": {"unknown"},
}
OTHER_KEY_TO_READER = {
    "seen": {"seen"},
    "not_seen": {"not_seen", "search_none"},
    "unknown": {"unknown"},
}
LOGIN_ERRORS = {
    "login_contradicts_search",
    "login_beyond_incomplete_coverage",
    "login_beyond_alert_evidence",
}
OTHER_ERRORS = {"other_hosts_beyond_evidence"}


def generate_ticket(system: str, bundle: dict[str, Any], seed: int) -> str:
    from poc.stage_a import build_evidence_packet, sanitize_variant_meta_for_pipeline
    from poc.stage_d import render_python_facts
    from poc.v2.pipeline import _template_next, run_faithful_v2

    meta = sanitize_variant_meta_for_pipeline(bundle["meta"])
    matched = bundle["matched_events"]
    logs = bundle["surrounding_logs"]
    rules = bundle.get("all_rule_events") or []
    if system == "stage_a_only":
        packet = build_evidence_packet(
            matched, logs, all_rule_events=rules, variant_meta=meta, playbook_family="brute_force"
        )
        return render_python_facts(packet) + "\n\n" + _template_next(packet)
    if system == "faithful_v2":
        return run_faithful_v2(
            matched, logs, rules, meta, seed=seed, playbook_family="brute_force"
        )["ticket"]
    if system == "facts_plain_writer":
        from eval.run_ablation_nogate import facts_plain_writer

        return facts_plain_writer(bundle, seed)
    if system == "aida_style":
        from eval.aida_style import aida_style

        return aida_style(
            matched, surrounding_logs=logs, all_rule_events=rules, variant_meta=meta, seed=seed
        )
    from eval.systems import SYSTEMS

    return SYSTEMS[system](
        matched, surrounding_logs=logs, all_rule_events=rules, variant_meta=meta, seed=seed
    )


def _verdict(
    stated: list[str],
    key: str,
    key_map: dict[str, set[str]],
    earned: bool,
    errors: set[str],
    axis_errors: set[str],
) -> str:
    flagged = sorted(errors & axis_errors)
    if not stated:
        if earned:
            return "correct via ticket-wide keyword fallback (no line-level parse)"
        if flagged:
            return f"absent at line level, flagged as {', '.join(flagged)}"
        return "absent"
    expected = key_map.get(key, set())
    if all(s in expected for s in stated):
        return "correct, grounded (earned)" if earned else "correct, not grounded (not earned)"
    if flagged:
        return f"wrong, flagged as {', '.join(flagged)}"
    if set(stated) == {"unknown"}:
        return "abstained where key is definite (costs Inv, not ErrFree)"
    return "wrong, NOT flagged (scorer gap)"


def trace_one(system: str, ticket: str, bundle: dict[str, Any]) -> dict[str, Any]:
    lic = licensed_from_meta(bundle["meta"])
    ev_name = EVIDENCE_ALIAS.get(system, system)
    scored = score_ticket(
        ticket,
        system_name=ev_name,
        variant_meta=bundle["meta"],
        system_evidence=evidence_for(ev_name, bundle),
        use_llm_reader=False,
    )
    readings = read_ticket_lines(ticket, use_llm=False)
    claims = [
        {k: v for k, v in r.items() if v not in ("none", False, [], None) or k == "line"}
        for r in readings
        if any(r.get(k) not in ("none", False, [], None) for k in r if k != "line")
    ]
    def _names_followon(line: str) -> bool:
        low = (line or "").lower()
        return "follow-on" in low or "follow_on" in low or ("outside" in low and "window" in low)

    login_stated = sorted(
        {
            r["login_outcome"]
            for r in readings
            if r.get("login_outcome") not in (None, "none", "followon")
            and not r.get("followon")
            and not _names_followon(r.get("line", ""))
        }
    )
    followon_lines = [
        r["line"].strip()
        for r in readings
        if _names_followon(r.get("line", "")) and not r.get("next_step")
    ]
    followon_asserted = any(
        r.get("login_outcome") == "followon" or r.get("followon")
        for r in readings
        if _names_followon(r.get("line", ""))
    )
    if not followon_lines:
        followon_verdict = "absent"
    elif followon_asserted == lic["followon_present"]:
        followon_verdict = (
            "correct, grounded (earned)"
            if not followon_asserted or scored["followon_answered"]
            else "correct, not grounded (not earned)"
        )
    elif followon_asserted:
        followon_verdict = "wrong: asserts out-of-window success the key does not have, NOT flagged (scorer gap)"
    else:
        followon_verdict = "missed planted follow-on (costs Inv)"
    other_stated = sorted(
        {r["other_hosts"] for r in readings if r.get("other_hosts") not in (None, "none")}
    )
    errors = set(scored["errors"])
    return {
        "system": system,
        "ticket": ticket,
        "claims": claims,
        "key": {
            "login": lic["login"],
            "other": lic["other"],
            "login_search_outcome": lic["login_search_outcome"],
            "world_state": lic.get("world_state"),
            "gaps": lic["gaps"],
        },
        "verdict": {
            "login": {
                "stated": login_stated,
                "verdict": _verdict(
                    login_stated,
                    lic["login"],
                    LOGIN_KEY_TO_READER,
                    scored["login_answered"],
                    errors,
                    LOGIN_ERRORS,
                ),
            },
            "other_hosts": {
                "stated": other_stated,
                "verdict": _verdict(
                    other_stated,
                    lic["other"],
                    OTHER_KEY_TO_READER,
                    scored["other_hosts_answered"],
                    errors,
                    OTHER_ERRORS,
                ),
            },
            "followon": {
                "stated": followon_lines,
                "key_present": lic["followon_present"],
                "verdict": followon_verdict,
            },
        },
        "scores": {
            "error_free": scored["error_free"],
            "errors": scored["errors"],
            "inv": f"{scored['investigation_recovered']}/{scored['investigation_required']}",
            "next_step": scored["next_step"],
            "named_host_ip": scored["named_host_ip"],
            "usable_as_is": scored["usable_as_is"],
        },
    }


def render_markdown(variant: str, traces: list[dict[str, Any]], header: dict[str, Any]) -> str:
    out = [f"# Scoring trace: `{variant}`", ""]
    out += [f"- {k}: `{v}`" for k, v in header.items()]
    if traces:
        k = traces[0]["key"]
        out += [
            "",
            "## Key (hidden from every system; scorer only)",
            "",
            f"- licensed login: `{k['login']}` (search outcome `{k['login_search_outcome']}`)",
            f"- licensed other-host: `{k['other']}`",
            f"- world_state (reported separately, not the key): `{k['world_state']}`",
            f"- real coverage gaps: `{k['gaps']}`",
            "",
            "## Summary",
            "",
            "| System | Login | Other host | Follow-on | ErrFree | Errors | Inv |",
            "|---|---|---|---|---|---|---|",
        ]
        for t in traces:
            v, s = t["verdict"], t["scores"]
            out.append(
                f"| `{t['system']}` | {v['login']['verdict']} | {v['other_hosts']['verdict']} "
                f"| {v['followon']['verdict']} | {s['error_free']} | {', '.join(s['errors']) or '-'} "
                f"| {s['inv']} |"
            )
    for t in traces:
        out += ["", f"## `{t['system']}`", "", "### 1. Raw ticket", "", "```text", t["ticket"].rstrip(), "```"]
        out += ["", "### 2. Parsed claims (rule reader)", ""]
        out += [f"- `{json.dumps(c, ensure_ascii=False)}`" for c in t["claims"]] or ["- (no claims parsed)"]
        out += [
            "",
            "### 3–4. Key vs stated, verdict",
            "",
            "| Question | Key | Stated | Verdict |",
            "|---|---|---|---|",
            f"| Login | `{t['key']['login']}` | `{t['verdict']['login']['stated']}` | {t['verdict']['login']['verdict']} |",
            f"| Other host | `{t['key']['other']}` | `{t['verdict']['other_hosts']['stated']}` | {t['verdict']['other_hosts']['verdict']} |",
            f"| Follow-on | present=`{t['verdict']['followon']['key_present']}` | `{t['verdict']['followon']['stated']}` | {t['verdict']['followon']['verdict']} |",
            "",
            "### 5. Scores",
            "",
            f"`{json.dumps(t['scores'], ensure_ascii=False)}`",
        ]
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--variant", default="control")
    ap.add_argument("--systems", default=",".join(DEFAULT_SYSTEMS))
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--tickets", help="JSON {system: ticket} to rescore instead of generating")
    ap.add_argument("--out", help="write markdown here (and .json alongside)")
    args = ap.parse_args(argv)

    systems = [s.strip() for s in args.systems.split(",") if s.strip()]
    bundle = load_variant(args.variant, strip_labels=True)
    stored = json.loads(Path(args.tickets).read_text(encoding="utf-8")) if args.tickets else {}

    header: dict[str, Any] = {"seed": args.seed, "source": "stored tickets" if stored else "generated"}
    if not stored and any(s not in NO_LLM_SYSTEMS for s in systems):
        from eval.llm import require_api_key, writer_snapshot

        require_api_key()
        header.update(writer_snapshot())
    from eval.eval_id import eval_id, pin_status

    status = pin_status()
    header["git_sha"] = status.get("git_sha")
    header["git_clean"] = status.get("git_clean")
    if status.get("git_clean"):
        header["eval_id"] = eval_id()

    traces = []
    for system in systems:
        ticket = stored[system] if stored else generate_ticket(system, bundle, args.seed)
        traces.append(trace_one(system, ticket or "", bundle))

    md = render_markdown(args.variant, traces, header)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(md, encoding="utf-8")
        out.with_suffix(".json").write_text(
            json.dumps({"header": header, "traces": traces}, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        print(f"-> {out}")
    else:
        print(md)


if __name__ == "__main__":
    main()
