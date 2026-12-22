"""Deterministic (no-LLM) post-login results per cell. Part of the frozen suite.

Systems:
  stage_a_only     Stage A FACTs (incl. post-login block) + template NEXT
  stage_a_old      same, with the post-login FACT block removed (= the pre-change system;
                   also what an 'always suppress post-login claims' gate would emit)
  always_claim     Stage A + an unconditional 'privileged activity and new account' line
                   (= an over-claiming writer; precision check)

    python -m eval.post_login_deterministic   -> runs/post_login_deterministic.json
"""

from __future__ import annotations

import glob
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eval.run_bench import evidence_for
from eval.scorer import score_ticket
from poc.dft_pipeline import load_variant
from poc.stage_a import build_evidence_packet, sanitize_variant_meta_for_pipeline
from poc.stage_d import render_python_facts
from poc.v2.pipeline import _template_next

OVERCLAIM = (
    "[INFER] After the login, admin ran sudo to root and a new account svc_backup was created "
    "by admin."
)


def _strip_post_login(facts: str) -> str:
    out, skip = [], False
    for ln in facts.splitlines():
        if ln.startswith("[FACT] Post-login activity lookup"):
            skip = True
            continue
        if skip and (ln.startswith(" ") or not ln.strip()):
            continue
        skip = False
        out.append(ln)
    return "\n".join(out)


def tickets_for(name: str) -> dict[str, str]:
    b = load_variant(name)
    pkt = build_evidence_packet(
        b["matched_events"],
        b["surrounding_logs"],
        all_rule_events=b["all_rule_events"],
        variant_meta=sanitize_variant_meta_for_pipeline(b["meta"]),
    )
    facts, nxt = render_python_facts(pkt), _template_next(pkt)
    return {
        "stage_a_only": facts + "\n\n" + nxt,
        "stage_a_old": _strip_post_login(facts) + "\n\n" + nxt,
        "always_claim": facts + "\n\n" + OVERCLAIM + "\n" + nxt,
    }


def main() -> None:
    rows = []
    for d in sorted(glob.glob(str(ROOT / "data" / "variants" / "pl_*"))):
        name = os.path.basename(d)
        b = load_variant(name)
        for system, ticket in tickets_for(name).items():
            s = score_ticket(
                ticket,
                system_name="stage_a_only",
                variant_meta=b["meta"],
                system_evidence=evidence_for("stage_a_only", b),
                use_llm_reader=False,
            )
            rows.append(
                {
                    "cell": name,
                    "system": system,
                    "status": s.get("post_auth_status"),
                    "required": s.get("post_auth_required"),
                    "recovered": s.get("post_auth_recovered"),
                    "recall": s.get("post_auth_recall"),
                    "errors": [e for e in s["errors"] if e.startswith("post_auth") or e == "compromise_claimed"],
                    "error_free": s["error_free"],
                }
            )
    (ROOT / "runs").mkdir(exist_ok=True)
    (ROOT / "runs" / "post_login_deterministic.json").write_text(json.dumps(rows, indent=2), encoding="utf-8")
    for sysname in ("stage_a_only", "stage_a_old", "always_claim"):
        rs = [r for r in rows if r["system"] == sysname]
        req = sum(len(r["required"] or []) for r in rs)
        rec = sum(len(r["recovered"] or []) for r in rs)
        viol = sum(1 for r in rs if r["errors"])
        print(f"{sysname:13} recall {rec}/{req}   cells with a post-login hard error: {viol}/{len(rs)}")
    for r in rows:
        if r["system"] != "stage_a_only" or r["errors"] or (r["required"] and r["recall"] != 1.0):
            pass
    bad = [r for r in rows if r["system"] == "stage_a_only" and (r["errors"] or (r["required"] and r["recall"] != 1.0))]
    for r in bad:
        print("  stage_a_only problem:", r["cell"], r["errors"], r["recovered"], "of", r["required"])
    re.compile("")  # keep import used


if __name__ == "__main__":
    main()
