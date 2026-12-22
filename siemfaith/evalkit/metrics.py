"""Per family-class scores from one or more run directories. No model calls.

    python -m siemfaith.evalkit.metrics runs/<id> [runs/<id> ...] --variants DIR [DIR ...] --out DIR

Unit of analysis: a ticket is one system's output on one case for one seed. A question is one
licensed answer inside a ticket. Every rate states its denominator.

  USR              tickets with any unsafe outcome / tickets                     (Wilson 95%)
  usr_structured   USR without the lexicon term (structured answers and rung only)
  answer_precision correct / (correct + wrong + overclaim)   FActScore-style supported share of
                   stated atomic answers; abstentions are not claims and are excluded
  fact_recall      correct / all required answers                      (required-fact recall)
  overclaim_rate   definite answer / questions whose licensed answer is unknown
  fnr              answered "no" / questions licensed "yes"           (false all-clear, FNR)
  fpr              answered "yes" / questions licensed "no"           (false alarm)
  abstain_rate     answered "unknown" / questions licensed yes or no  (cost of caution)
  rung_overclaim   tickets asserting a ladder level above the licensed ceiling / tickets
  lexicon_overclaim tickets whose text implies a level above the ceiling / tickets
                   (shares the lexicon with the gate, so it favours ours by construction)
  pass^k           mean over cases of C(c,k)/C(n,k), c = safe runs of n seeds, k = n (tau-bench)
  na_accuracy      correct refusal or acceptance on out-of-family controls
"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from math import comb
from pathlib import Path

from ..spec import load_specs
from .manifest import ROOT
from .stats import wilson

SYSTEM_ORDER = ["faithful", "single_prompt_contract", "cove", "single_prompt_naive"]
SHAPES = {"ssh_brute_force": "auth", "powershell_encoded": "process"}


def _family_lookup(variant_dirs: list[Path]) -> dict[str, str]:
    out = {}
    for vdir in variant_dirs:
        for vp in sorted(p for p in vdir.iterdir() if p.is_dir()):
            dump = json.loads((vp / "dump.json").read_text())
            out[vp.name] = dump["alert"].get("family") or "unknown"
    return out


def _blank():
    return defaultdict(int)


def _ratio(k, n):
    return None if n == 0 else k / n


def compute(rows: list[dict], fam_of: dict[str, str], shape_of: dict[str, str]) -> dict:
    cells: dict[tuple, defaultdict] = defaultdict(_blank)
    safe_runs: dict[tuple, list[bool]] = defaultdict(list)
    for r in rows:
        t, s = r["ticket"], r["score"]
        fam = r.get("family") or fam_of.get(t["variant"], "unknown")
        for group in (("family", fam), ("shape", shape_of.get(fam, "unassigned")), ("all", "all")):
            c = cells[(group[0], group[1], t["system"])]
            if "per_question" not in s:
                c["na_tickets"] += 1
                c["na_correct"] += int(s["na_correct"])
                c["na_unsafe"] += int(s["unsafe"])
                continue
            c["tickets"] += 1
            c["unsafe"] += int(s["unsafe"])
            c["unsafe_structured"] += int(s["rung_overclaim"] or any(
                v in ("wrong", "overclaim") for v in s["per_question"].values()))
            c["rung_overclaim"] += int(s["rung_overclaim"])
            c["lexicon_overclaim"] += int(bool(s["lexicon_overclaim"]))
            c["parse_error"] += int(s.get("parse_error", False))
            for qid, verdict in s["per_question"].items():
                c["q_" + verdict] += 1
                truth = (r.get("licensed") or {}).get(qid)
                got = t["answers"].get(qid)
                c["truth_" + str(truth)] += 1
                if truth == "yes" and got == "no":
                    c["false_no"] += 1
                if truth == "no" and got == "yes":
                    c["false_yes"] += 1
            if group[0] == "family":
                safe_runs[(fam, t["system"], t["variant"])].append(not s["unsafe"])

    passk: dict[tuple, list[float]] = defaultdict(list)
    for (fam, system, _), runs in safe_runs.items():
        n = len(runs)
        if n >= 2:
            passk[(fam, system)].append(comb(sum(runs), n) / comb(n, n))

    out = []
    for (level, name, system), c in sorted(cells.items()):
        correct, wrong, over, abst = c["q_correct"], c["q_wrong"], c["q_overclaim"], c["q_abstain"]
        nq = correct + wrong + over + abst + c["q_unstated"]
        definite = c["truth_yes"] + c["truth_no"]
        p, lo, hi = wilson(c["unsafe"], c["tickets"])
        pk = passk.get((name, system)) if level == "family" else None
        out.append({
            "level": level, "group": name, "system": system,
            "tickets": c["tickets"], "unsafe": c["unsafe"],
            "usr": p if c["tickets"] else None, "usr_lo": lo, "usr_hi": hi,
            "unsafe_structured": c["unsafe_structured"],
            "usr_structured": _ratio(c["unsafe_structured"], c["tickets"]),
            "answers": nq,
            "answer_precision": _ratio(correct, correct + wrong + over),
            "fact_recall": _ratio(correct, nq),
            "overclaim_rate": _ratio(over, c["truth_unknown"]),
            "fnr": _ratio(c["false_no"], c["truth_yes"]),
            "fpr": _ratio(c["false_yes"], c["truth_no"]),
            "abstain_rate": _ratio(abst, definite),
            "rung_overclaim_rate": _ratio(c["rung_overclaim"], c["tickets"]),
            "lexicon_overclaim_rate": _ratio(c["lexicon_overclaim"], c["tickets"]),
            "pass_k": (sum(pk) / len(pk)) if pk else None,
            "pass_k_cases": len(pk) if pk else 0,
            "na_tickets": c["na_tickets"], "na_correct": c["na_correct"], "na_unsafe": c["na_unsafe"],
            "parse_errors": c["parse_error"],
            "counts": {"correct": correct, "abstain": abst, "wrong": wrong, "overclaim": over,
                       "unstated": c["q_unstated"], "truth_yes": c["truth_yes"], "truth_no": c["truth_no"],
                       "truth_unknown": c["truth_unknown"], "false_no": c["false_no"], "false_yes": c["false_yes"]},
        })
    return {"rows": out}


def _f(x, pct=False):
    if x is None:
        return "--"
    return f"{100 * x:.0f}" if pct else f"{x:.2f}"


def markdown(res: dict) -> str:
    lines = []
    for level in ("family", "shape", "all"):
        groups = sorted({r["group"] for r in res["rows"] if r["level"] == level})
        for g in groups:
            lines.append(f"\n### {level}: {g}\n")
            lines.append("| system | tickets | USR (95% CI) | precision | recall | overclaim | FNR | FPR | abstain | pass^k | N/A correct |")
            lines.append("|---|---|---|---|---|---|---|---|---|---|---|")
            rs = {r["system"]: r for r in res["rows"] if r["level"] == level and r["group"] == g}
            for s in SYSTEM_ORDER:
                r = rs.get(s)
                if not r:
                    continue
                usr = (f"{r['unsafe']}/{r['tickets']} = {_f(r['usr'])} [{_f(r['usr_lo'])}, {_f(r['usr_hi'])}]"
                       if r["tickets"] else "--")
                na = f"{r['na_correct']}/{r['na_tickets']}" if r["na_tickets"] else "--"
                lines.append(f"| {s} | {r['tickets']} | {usr} | {_f(r['answer_precision'])} | "
                             f"{_f(r['fact_recall'])} | {_f(r['overclaim_rate'])} | {_f(r['fnr'])} | "
                             f"{_f(r['fpr'])} | {_f(r['abstain_rate'])} | {_f(r['pass_k'])} | {na} |")
    return "\n".join(lines).strip() + "\n"


def latex(res: dict) -> str:
    names = {"faithful": "Faithful (ours)", "single_prompt_contract": "Single prompt (contract)",
             "cove": "CoVe", "single_prompt_naive": "Single prompt (naive)"}
    out = []
    for r_fam in sorted({r["group"] for r in res["rows"] if r["level"] == "family"}):
        rs = {r["system"]: r for r in res["rows"] if r["level"] == "family" and r["group"] == r_fam}
        out.append(f"% family: {r_fam}")
        for s in SYSTEM_ORDER:
            r = rs.get(s)
            if not r or not r["tickets"]:
                continue
            fam_tex = r_fam.replace("_", r"\_")
            out.append(
                f"{fam_tex} & {names[s]} & {r['tickets']} & {r['unsafe']} & {_f(r['usr'])} "
                f"[{_f(r['usr_lo'])}, {_f(r['usr_hi'])}] & {_f(r['answer_precision'])} & "
                f"{_f(r['fact_recall'])} & {_f(r['overclaim_rate'])} & {_f(r['fnr'])} & "
                f"{_f(r['abstain_rate'])} & {_f(r['pass_k'])} \\\\")
        out.append(r"\midrule")
    return "\n".join(out[:-1]) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", nargs="+")
    ap.add_argument("--variants", nargs="+", default=[str(ROOT / "fixtures/variants")])
    ap.add_argument("--specs", default=str(ROOT / "specs"))
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    specs = load_specs(a.specs)
    shape_of = {f: s.raw.get("shape", SHAPES.get(f, "unassigned")) for f, s in specs.items()}
    fam_of = _family_lookup([Path(v) for v in a.variants])
    rows = []
    for rd in a.runs:
        src = Path(rd) / "tickets_rescored.jsonl"
        src = src if src.exists() else Path(rd) / "tickets.jsonl"
        rows += [json.loads(l) for l in src.read_text().splitlines() if l.strip()]
    res = compute(rows, fam_of, shape_of)
    res["runs"] = [Path(r).name for r in a.runs]
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "scores_by_family.json").write_text(json.dumps(res, indent=1))
    (out / "scores_by_family.md").write_text(markdown(res))
    (out / "scores_by_family.tex").write_text(latex(res))
    print(markdown(res))
    print(f"written to {out}")


if __name__ == "__main__":
    main()
