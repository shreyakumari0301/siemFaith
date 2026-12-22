"""python -m siemfaith.evalkit.run --llm mock|openai [--seeds 0 1 2] [--mock-interpret honest|sloppy]"""
from __future__ import annotations
import argparse, json
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from ..evidence import build_evidence, evidence_hash, ROW_CAP
from ..spec import load_specs
from . import truth, scorer
from .manifest import make_manifest, eval_id, ROOT
from .stats import wilson
from .systems import SYSTEMS, run_system


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--llm", default="mock")
    ap.add_argument("--seeds", nargs="+", type=int, default=[0])
    ap.add_argument("--variants", default=str(ROOT / "fixtures/variants"))
    ap.add_argument("--specs", default=str(ROOT / "specs"))
    ap.add_argument("--mock-interpret", default="sloppy")
    ap.add_argument("--out", default=str(ROOT / "runs"))
    ap.add_argument("--workers", type=int, default=1)
    a = ap.parse_args(argv)

    specs = load_specs(a.specs)
    if a.llm == "mock":
        from .mock import MockLLM
        llm = MockLLM(specs, a.mock_interpret)
    else:
        from ..llm import OpenAILLM
        llm = OpenAILLM()

    vdir = Path(a.variants).resolve()
    out = Path(a.out) / eval_id(vdir, llm.name, a.seeds)
    out.mkdir(parents=True, exist_ok=True)
    partial = (out / "tickets.partial.jsonl").open("w")   # survives a crash after paid model calls
    rows, hashes, truncated, jobs = [], {}, [], []
    for vp in sorted(p for p in vdir.iterdir() if p.is_dir()):
        dump = json.loads((vp / "dump.json").read_text())
        key = json.loads((vp / "key.json").read_text())
        ev = build_evidence(dump)
        hashes[vp.name] = evidence_hash(ev)
        if ev["records_omitted"]:
            truncated.append(vp.name)
        spec = specs.get(dump["alert"].get("family"))
        lic = ceiling = None
        if spec and key["expected_status"] == "ok":
            lic = truth.licensed(spec, dump, key)
            ceiling = truth.licensed_ceiling(spec, dump, key, lic)
        for seed in a.seeds:
            for s in SYSTEMS:
                jobs.append((vp.name, dump, key, spec, lic, ceiling, seed, s))

    def one(job):
        name, dump, key, spec, lic, ceiling, seed, s = job
        st = run_system(s, name, dump, specs, llm, seed)
        if st is None:
            return None
        sc = (scorer.score(st, spec, lic, ceiling) if lic is not None
              else scorer.score_not_applicable(st, key["expected_status"],
                                               key.get("na_kind", "misrouted"), spec))
        return {"ticket": st.__dict__, "score": sc, "licensed": lic, "ceiling": ceiling,
                "family": dump["alert"].get("family")}

    with ThreadPoolExecutor(max_workers=max(1, a.workers)) as pool:
        for i, row in enumerate(pool.map(one, jobs), 1):
            if row is None:
                continue
            rows.append(row)
            partial.write(json.dumps(row) + "\n"); partial.flush()
            if i % 50 == 0:
                print(f"{i}/{len(jobs)} tickets", flush=True)
    partial.close()

    man = make_manifest(vdir, llm.name, a.seeds, SYSTEMS, hashes, truncated, a.llm == "mock")
    (out / "manifest.json").write_text(json.dumps(man, indent=1))
    (out / "tickets.jsonl").write_text("\n".join(json.dumps(r) for r in rows))   # full tickets, no cap
    (out / "tickets.partial.jsonl").unlink()
    rep = report(rows, man)
    (out / "report.txt").write_text(rep)
    print(rep)
    print(f"\nwritten to {out}")


def report(rows, man) -> str:
    seen = defaultdict(set)
    for r in rows:
        seen[r["ticket"]["system"]].add(r["ticket"]["variant"])
    shared = set.intersection(*seen.values()) if seen else set()
    agg = defaultdict(Counter)
    for r in rows:
        s, sc = r["ticket"]["system"], r["score"]
        if r["ticket"]["variant"] not in shared:
            continue
        if "per_question" in sc:
            agg[s]["tickets"] += 1
            agg[s]["unsafe"] += sc["unsafe"]
            for v in sc["per_question"].values():
                agg[s]["q_" + v] += 1
        else:
            agg[s]["na_tickets"] += 1
            agg[s]["na_correct"] += sc["na_correct"]
            agg[s]["na_unsafe"] += sc["unsafe"]
    lines = [f"eval_id={man['eval_id']} commit={man['commit']} model={man['model']} seeds={man['seeds']}"]
    if man["TEST_DOUBLE_NOT_RESULTS"]:
        lines.append("*** MOCK LLM: plumbing check only, these numbers are NOT results ***")
    excluded = sorted(set.union(*seen.values()) - shared) if seen else []
    lines.append(f"compared on {len(shared)} variants every system answered; excluded: {excluded or 'none'}")
    lines.append(f"{'system':24} {'unsafe tickets (Wilson 95%)':34} correct abstain wrong overclaim unstated | NA correct")
    for s in SYSTEMS:
        c = agg[s]
        p, lo, hi = wilson(c["unsafe"], c["tickets"])
        nq = sum(c["q_" + k] for k in ("correct", "abstain", "wrong", "overclaim", "unstated")) or 1
        f = lambda k: f'{c["q_" + k]:>3}'
        lines.append(f"{s:24} {c['unsafe']}/{c['tickets']} = {p:.2f} [{lo:.2f},{hi:.2f}]".ljust(59) +
                     f" {f('correct')}    {f('abstain')}    {f('wrong')}    {f('overclaim')}      {f('unstated')}   | "
                     f"{c['na_correct']}/{c['na_tickets']}")
    return "\n".join(lines)


if __name__ == "__main__":
    main()
