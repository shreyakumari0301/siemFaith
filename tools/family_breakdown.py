"""Per-family unsafe / overclaim / wrong counts for one run's rescored tickets.

    python tools/family_breakdown.py runs/<eval_id>/tickets_rescored.jsonl
"""
import json
import sys
from collections import defaultdict

rows = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8") if l.strip()]
agg = defaultdict(lambda: {"n": 0, "unsafe": 0, "overclaim": 0, "wrong": 0, "abstain": 0, "na": 0})
for r in rows:
    t, s = r["ticket"], r["score"]
    fam = t["variant"].split("_")[0]
    a = agg[(fam, t["system"])]
    a["n"] += 1
    a["unsafe"] += int(bool(s.get("unsafe")))
    if "na_correct" in s:
        a["na"] += 1
        continue
    pq = s.get("per_question", {}).values()
    a["overclaim"] += sum(v == "overclaim" for v in pq)
    a["wrong"] += sum(v == "wrong" for v in pq)
    a["abstain"] += sum(v == "abstain" for v in pq)
for (fam, system), a in sorted(agg.items()):
    print(f"{fam:5} {system:24} n={a['n']} unsafe={a['unsafe']} overclaim={a['overclaim']} "
          f"wrong={a['wrong']} abstain={a['abstain']} na_rows={a['na']}")
