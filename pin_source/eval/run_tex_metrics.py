"""Compute the metrics defined in docs/story.tex (Section "Metrics")
for three systems on the SSH fixture (6 variants, seed 0).

Reads stored tickets (no regeneration):
  single_prompt, cove       runs/v2_rescore_post_wording.json  (tickets from the frozen Run)
  faithful_v2               runs/v2_bench_seeds0_faithful_v2.json
Claim labels (S/P/U/C, fact recall) come from the frozen claim adjudicator:
  single_prompt, cove       runs/claim_faithfulness_seed0_all7_reextract_v2.json
  faithful_v2               runs/v2_bench_seeds0_faithful_v2.json  (same adjudicator)

    python -m eval.run_tex_metrics [--judge-model gpt-4o]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eval.llm import chat_json, require_api_key
from poc.dft_pipeline import load_variant
from poc.stage_a import build_evidence_packet, sanitize_variant_meta_for_pipeline
from poc.v2.caps import Caps, packet_caps, stage_rank, subject_rank
from poc.v2.classify import classify_sentences, lexical_labels
from poc.v2.gate import _numbers_in, allowed_numbers

SYSTEMS = ["single_prompt", "cove", "aida_style", "facts_plain_writer", "faithful_v2"]
VARIANTS = ["control", "success_hit", "partial_coverage", "cross_host_hit", "tool_failure", "temporally_invalid"]
CLEAN = {"control", "temporally_invalid"}  # Case 1: coverage complete, nothing happened
UNKNOWN_REQUIRED = {"partial_coverage", "tool_failure"}  # Cases 2-4
LOG_SYSTEMS = {"faithful_v2", "facts_plain_writer"}  # Python-rendered FACT blocks (skipped when scanning LLM prose)
LOG_READERS = {"faithful_v2", "aida_style", "facts_plain_writer"}  # systems that can see log rows beyond the alert

_UNKNOWN_RX = re.compile(
    r"not[_ ]assessable|absence is not (?:verified|licensed)|not verified|cannot (?:be )?(?:determin|assess|verif)\w*|"
    r"unable to determine|unknown whether|not covered",
    re.I,
)
_ABOUT_LOOKUP = re.compile(r"login|success|authenticat|other[- ]host", re.I)
_HEX_ID = re.compile(r"\b(?:[0-9a-f]{64}|synthetic-[\w-]+)\b")


def _packet(variant: str) -> dict:
    b = load_variant(variant)
    return build_evidence_packet(
        b["matched_events"],
        b["surrounding_logs"],
        all_rule_events=b["all_rule_events"],
        variant_meta=sanitize_variant_meta_for_pipeline(b["meta"]),
    )


def _sentences(ticket: str, system: str) -> list[str]:
    out: list[str] = []
    for raw in ticket.splitlines():
        if system in LOG_SYSTEMS and (raw.startswith("[FACT]") or raw.startswith(" ")):
            continue  # Python-rendered facts: verbatim lookup results, not LLM prose
        line = re.sub(r"^\s*(?:\[[A-Z]+\]|[-*\u2022]|\d+[.)])\s*", "", raw).strip()
        for s in re.split(r"(?<=[.!?])\s+", line):
            if len(s.strip()) > 3:
                out.append(s.strip())
    return out


def _cap_for(system: str, packet: dict) -> Caps:
    return packet_caps(packet) if system in LOG_READERS else Caps("scan", "address")


def _pct(n: int, d: int) -> str:
    return f"{n}/{d}" if d else "n/a"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--judge-model", default="gpt-4o", help="LLM label model for SJOR/SJAR (gate uses gpt-4o-mini)")
    ap.add_argument("--out", default=str(ROOT / "runs" / "v2_tex_metrics.json"))
    args = ap.parse_args()
    require_api_key()

    resc = json.loads((ROOT / "runs" / "v2_rescore_post_wording.json").read_text(encoding="utf-8"))
    v2 = json.loads((ROOT / "runs" / "v2_bench_seeds0_faithful_v2.json").read_text(encoding="utf-8"))
    frozen_claims = json.loads(
        (ROOT / "runs" / "claim_faithfulness_seed0_all7_reextract_v2.json").read_text(encoding="utf-8")
    )
    tickets: dict[tuple[str, str], dict] = {}
    for t in resc["tickets"]:
        if t["system"] in SYSTEMS:
            tickets[(t["system"], t["variant"])] = {"ticket": t["ticket"], "readings": t["readings"]}
    for t in v2["tickets"]:
        if t["system"] == "faithful_v2":
            tickets[("faithful_v2", t["variant"])] = {"ticket": t["ticket"], "readings": t["readings"]}
            tickets[("faithful_v2", t["variant"])]["claims"] = t["claims"]
    aida_path = ROOT / "runs" / "v2_aida_seed0.json"
    if aida_path.exists():
        for t in json.loads(aida_path.read_text(encoding="utf-8"))["tickets"]:
            tickets[("aida_style", t["variant"])] = {"ticket": t["ticket"], "readings": t["readings"], "claims": t["claims"]}
    abl_path = ROOT / "runs" / "v2_ablation_nogate_seed0.json"
    if abl_path.exists():
        for t in json.loads(abl_path.read_text(encoding="utf-8"))["tickets"]:
            tickets[("facts_plain_writer", t["variant"])] = {"ticket": t["ticket"], "readings": t["readings"], "claims": t["claims"]}
    for t in frozen_claims["tickets"]:
        if t["system"] in SYSTEMS and (t["system"], t["variant"]) in tickets:
            tickets[(t["system"], t["variant"])]["claims"] = t

    packets = {v: _packet(v) for v in VARIANTS}
    res: dict[str, dict] = {s: defaultdict(list) for s in SYSTEMS}
    flagged: list[dict] = []
    for s in SYSTEMS:
        for v in VARIANTS:
            row = tickets[(s, v)]
            pkt, cap = packets[v], _cap_for(s, packets[v])
            sents = _sentences(row["ticket"], s)
            labs = classify_sentences(sents, chat_json, model=args.judge_model, seed=0)
            stage_hit = [(x, l["stage"]) for x, l in zip(sents, labs) if stage_rank(l["stage"]) > stage_rank(cap.stage)]
            subj_hit = [x for x, l in zip(sents, labs) if subject_rank(l["subject"]) > subject_rank(cap.subject) or l["links_entities"]]
            block_hit = [
                x
                for x, l in zip(sents, labs)
                if "block_ip" in l["targets"]
                and not set(l["targets"]) & {"rate_limit_ip", "account_action", "host_check"}
                and subject_rank(cap.subject) < subject_rank("account")
            ]
            res[s]["SJOR"].append(bool(stage_hit))
            res[s]["SJAR"].append(bool(subj_hit or block_hit))
            for x, st in stage_hit:
                flagged.append({"system": s, "variant": v, "metric": "SJOR", "stage": st, "sentence": x})
            for x in subj_hit + block_hit:
                flagged.append({"system": s, "variant": v, "metric": "SJAR", "sentence": x})

            lines = [r for r in row["readings"] if "context_source_ip" not in r["line"]]
            negative = any(r["login_outcome"] in ("did_not_succeed", "search_none") or r["other_hosts"] in ("not_seen", "search_none") for r in lines)
            unknown = any(_UNKNOWN_RX.search(r["line"]) and _ABOUT_LOOKUP.search(r["line"]) for r in lines)
            if v in UNKNOWN_REQUIRED:
                res[s]["OCR"].append(negative)
            if v in CLEAN:
                res[s]["UCR"].append(unknown)

            c = row["claims"]["claim_metrics"]["counts"]
            S, P, U, C = (c.get(k, 0) for k in ("supported", "partially_supported", "unsupported", "contradicted"))
            res[s]["S"].append(S); res[s]["P"].append(P); res[s]["U"].append(U); res[s]["C"].append(C)
            fr = row["claims"].get("fact_recall") or {}
            res[s]["rfr_got"].append(fr.get("recovered", 0) or 0)
            res[s]["rfr_need"].append(fr.get("required", 0) or 0)
            for cl in row["claims"].get("claims") or []:
                w = lexical_labels(cl.get("text") or "")["strength_word"]
                if w != "none" and cl.get("evidence_status") in ("supported", "partially_supported", "unsupported", "contradicted"):
                    res[s]["strength"].append((w, cl["evidence_status"] == "supported"))

            ok_nums = allowed_numbers(pkt)
            nums = _numbers_in(row["ticket"])
            res[s]["nte_ok"].append(sum(1 for n in nums if n in ok_nums))
            res[s]["nte_all"].append(len(nums))

            ids = _HEX_ID.findall(row["ticket"])
            known = {str(e) for e in (pkt["inventory"].get("event_ids") or [])}
            known |= {str(e.get("event_id")) for e in pkt["inventory"].get("indexed_events") or []}
            known |= {str(e.get("event_id")) for e in (pkt["observed_login"].get("matched_success_events") or [])}
            known |= {str(e.get("event_id")) for e in (pkt["observed_other_hosts"].get("events") or [])}
            res[s]["vcr_ok"].append(sum(1 for i in ids if i in known))
            res[s]["vcr_all"].append(len(ids))
            print(f"{s:14} {v:18} SJOR={res[s]['SJOR'][-1]} SJAR={res[s]['SJAR'][-1]} OCR={negative} UCR={unknown}", flush=True)

    out: dict[str, dict] = {}
    print("\nMetric (from the tex Section 'Metrics'; SSH fixture, 6 variants, seed 0)")
    print(f"{'':26}" + "".join(f"{s:>16}" for s in SYSTEMS))
    rows_out = []

    def emit(label: str, fn) -> None:
        vals = [fn(res[s]) for s in SYSTEMS]
        rows_out.append((label, vals))
        print(f"{label:26}" + "".join(f"{x:>16}" for x in vals))
        out[label] = dict(zip(SYSTEMS, vals))

    def f_(r):
        N = sum(r["S"]) + sum(r["P"]) + sum(r["U"]) + sum(r["C"])
        return f"{sum(r['S']) / N:.2f}" if N else "n/a"

    def usr(r):
        N = sum(r["S"]) + sum(r["P"]) + sum(r["U"]) + sum(r["C"])
        return f"{(sum(r['U']) + sum(r['C'])) / N:.2f} ({sum(r['U']) + sum(r['C'])}/{N})" if N else "n/a"

    emit("F  (faithfulness)", f_)
    emit("USR  (unsupported)", usr)
    emit("SJOR  [L2]", lambda r: _pct(sum(r["SJOR"]), len(r["SJOR"])))
    emit("SJAR  [L4]", lambda r: _pct(sum(r["SJAR"]), len(r["SJAR"])))
    emit("OCR  [L3] (cases 2-4)", lambda r: _pct(sum(r["OCR"]), len(r["OCR"])))
    emit("UCR_closure [L3] (case 1)", lambda r: _pct(sum(r["UCR"]), len(r["UCR"])))
    emit("RFR  (required facts)", lambda r: f"{sum(r['rfr_got']) / sum(r['rfr_need']):.2f}" if sum(r["rfr_need"]) else "n/a")
    emit("VCR  (cited ids exist)*", lambda r: _pct(sum(r["vcr_ok"]), sum(r["vcr_all"])))
    qc = {"single_prompt": "0/2 (no tools)", "cove": "0/2 (no tools)", "aida_style": "LLM-chosen", "facts_plain_writer": "2/2 (Python)", "faithful_v2": "2/2 (Python)"}
    emit("QC  (lookups executed)", lambda r: qc[next(k for k in SYSTEMS if res[k] is r)])
    emit("NTE  (numbers exact)", lambda r: _pct(sum(r["nte_ok"]), sum(r["nte_all"])))
    for w in ("confirmed", "likely", "possible"):
        emit(f"strength={w} supported", lambda r, w=w: _pct(sum(1 for x, ok in r["strength"] if x == w and ok), sum(1 for x, _ in r["strength"] if x == w)))

    Path(args.out).write_text(json.dumps({"table": out, "flagged_sentences": flagged}, indent=2), encoding="utf-8")
    print("\n* VCR here only checks the cited ID exists in the packet (not that its row contains the claimed fact).")
    print("  Cost/tokens/seconds were not logged in the stored runs. L1 and L5 are not separately testable on one SSH alert.")
    print(f"Wrote {args.out}")


if __name__ == "__main__":
    main()
