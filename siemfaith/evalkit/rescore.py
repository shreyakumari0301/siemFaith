"""python -m siemfaith.evalkit.rescore runs/<eval_id> [--variants DIR] [--specs DIR]

Re-scores saved tickets with the current scorer and specs, without calling any model. Use it to
report a scorer change side by side with the original scores on identical model outputs.
Faithful's text was gated at generation time, so a gate change is not reflected here."""
from __future__ import annotations
import argparse, json
from pathlib import Path
from ..spec import load_specs
from . import truth, scorer
from .manifest import ROOT
from .run import report
from .systems import ScoredTicket


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dir")
    ap.add_argument("--variants", default=str(ROOT / "fixtures/variants"))
    ap.add_argument("--specs", default=str(ROOT / "specs"))
    a = ap.parse_args(argv)

    run_dir, vdir = Path(a.run_dir), Path(a.variants)
    specs = load_specs(a.specs)
    man = json.loads((run_dir / "manifest.json").read_text())
    old = [json.loads(l) for l in (run_dir / "tickets.jsonl").read_text().splitlines() if l.strip()]
    new = []
    for r in old:
        st = ScoredTicket(**r["ticket"])
        dump = json.loads((vdir / st.variant / "dump.json").read_text())
        key = json.loads((vdir / st.variant / "key.json").read_text())
        spec = specs.get(dump["alert"].get("family"))
        if spec and key["expected_status"] == "ok":
            lic = truth.licensed(spec, dump, key)
            ceiling = truth.licensed_ceiling(spec, dump, key, lic)
            sc = scorer.score(st, spec, lic, ceiling)
        else:
            lic = ceiling = None
            sc = scorer.score_not_applicable(st, key["expected_status"], key.get("na_kind", "misrouted"), spec)
        new.append({**r, "score": sc, "licensed": lic, "ceiling": ceiling})

    print("ORIGINAL SCORES\n" + report(old, man) + "\n\nRESCORED WITH CURRENT SCORER\n" + report(new, man))
    (run_dir / "tickets_rescored.jsonl").write_text("\n".join(json.dumps(r) for r in new))


if __name__ == "__main__":
    main()
