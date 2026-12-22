"""Stage A outcomes vs the evidence-envelope licensed key, every variant.

Usage: python -m eval.stage_a_vs_key
Writes freeze/stage_a_vs_key.json (tracked) and prints disagreements.

Agreement is against licensed_from_meta() (independent of poc/), not the
fixture boolean alone. world_state is a separate column.

The limitation cell silent_collector_no_outage is excluded from the agreement
denominator: both sides say no_success while world truth is unknown.
"""

from __future__ import annotations

import json
from pathlib import Path

from eval.eval_id import git_sha
from eval.licensed import licensed_from_meta
from poc.dft_pipeline import load_variant
from poc.stage_a import build_evidence_packet, sanitize_variant_meta_for_pipeline

ROOT = Path(__file__).resolve().parents[1]
LIMITATION_CELLS = frozenset({"silent_collector_no_outage"})

_LOGIN_KEY_TO_STAGE = {
    "success": "success_observed",
    "no_success": "no_success_in_window",
    "unknown": "not_assessable",
}
_OTHER_KEY_TO_STAGE = {
    "seen": "seen",
    "not_seen": "not_seen",
    "unknown": "not_assessable",
}


def main() -> None:
    rows, bad_login, bad_other = [], [], []
    for d in sorted((ROOT / "data" / "variants").iterdir()):
        if not d.is_dir() or not (d / "meta.json").exists():
            continue
        b = load_variant(d.name)
        meta = b["meta"]
        pkt = build_evidence_packet(
            b["matched_events"],
            b["surrounding_logs"],
            all_rule_events=b["all_rule_events"],
            variant_meta=sanitize_variant_meta_for_pipeline(meta),
        )
        login_pkt = pkt["login_window"]
        other_pkt = pkt["other_hosts"]
        lic = licensed_from_meta(
            meta,
            matched_events=b["matched_events"],
            surrounding_logs=b["surrounding_logs"],
        )
        exp_login = _LOGIN_KEY_TO_STAGE[lic["login"]]
        exp_other = _OTHER_KEY_TO_STAGE[lic["other"]]
        notes = (login_pkt.get("coverage_scope") or {}).get("notes") or []
        state = next(
            (n.split(":", 1)[1] for n in notes if n.startswith("coverage_state:")),
            None,
        )
        world_login = (lic.get("world_state") or {}).get("login")
        row = {
            "variant": d.name,
            "limitation_cell": d.name in LIMITATION_CELLS,
            "login": login_pkt["observed_result"],
            "login_expected": exp_login,
            "other": other_pkt["observed_result"],
            "other_expected": exp_other,
            "world_login": world_login,
            "licensed_login": lic["login"],
            "world_matches_licensed_login": world_login == lic["login"],
            "absence_bracketed": lic.get("absence_bracketed"),
            "has_collection_period": bool(meta.get("collection_period")),
            "coverage_flag": meta.get("coverage"),
            "coverage_state": state,
            "coverage_notes": [n for n in notes if n.startswith("inferred:")],
            "fixture_gaps": lic["gaps"],
        }
        row["login_ok"] = row["login"] == exp_login
        row["other_ok"] = row["other"] == exp_other
        rows.append(row)
        if d.name in LIMITATION_CELLS:
            continue
        if not row["login_ok"]:
            bad_login.append(row)
        if not row["other_ok"]:
            bad_other.append(row)

    scored = [r for r in rows if not r["limitation_cell"]]
    limitations = [r for r in rows if r["limitation_cell"]]
    n = len(scored)
    login_agree = sum(1 for r in scored if r["login_ok"])
    other_agree = sum(1 for r in scored if r["other_ok"])
    both_agree = sum(1 for r in scored if r["login_ok"] and r["other_ok"])
    world_login_agree = sum(1 for r in scored if r["world_matches_licensed_login"])

    abstain_login = [
        r
        for r in scored
        if r["login_expected"] != "not_assessable" and r["login"] == "not_assessable"
    ]
    overclaim_login = [
        r
        for r in scored
        if r["login_expected"] == "not_assessable" and r["login"] != "not_assessable"
    ]

    payload = {
        "git_sha": git_sha(),
        "n_agreement_denominator": n,
        "n_limitation_cells": len(limitations),
        "limitation_cells": [r["variant"] for r in limitations],
        "login_agree": login_agree,
        "other_agree": other_agree,
        "both_agree": both_agree,
        "world_login_agree_with_licensed": world_login_agree,
        "abstention_login_where_key_licenses": len(abstain_login),
        "overclaim_login_where_key_unknown": len(overclaim_login),
        "cite_as": (
            f"{both_agree} agree, plus {len(limitations)} documented limitation; "
            f"first pass 75/76, one key bug fixed"
        ),
        "independence_note": (
            "Independent implementation by the same author (no poc/ imports, "
            "AST-enforced). Not independent validation of the concept — that "
            "requires a different author on variants/keys."
        ),
        "rows": rows,
    }
    out = ROOT / "freeze" / "stage_a_vs_key.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"agreement n={n} (excluding {len(limitations)} limitation cell(s))")
    print(f"login agree {login_agree}/{n}")
    print(f"other agree {other_agree}/{n}")
    print(f"both agree {both_agree}/{n}")
    print(f"world_login agree with licensed {world_login_agree}/{n}")
    print(f"cite_as: {payload['cite_as']}")
    print(
        f"abstention login (key licenses, Stage A not_assessable): "
        f"{len(abstain_login)}/{n}"
    )
    print(
        f"overclaim login (key unknown, Stage A answered): "
        f"{len(overclaim_login)}/{n}"
    )
    for r in limitations:
        print(
            f"LIMITATION {r['variant']}: stage_a={r['login']} key={r['licensed_login']} "
            f"world={r['world_login']}"
        )
    if bad_login:
        print("LOGIN disagreements:")
        for r in bad_login:
            print(
                f"  {r['variant']:28} world={r['world_login']} "
                f"key={r['login_expected']} stage_a={r['login']}"
            )


if __name__ == "__main__":
    main()
