"""Ground truth. Never imported by the pipeline or the baselines.

key.json holds WORLD records (everything that really happened) plus declared observability
(was the search healthy, which questions had incomplete collection). The licensed answer is
what an observer with that observability is entitled to say:
  - search failed or coverage incomplete  -> unknown
  - otherwise                             -> predicate evaluated over WORLD records
The question predicates come from the spec (same language), but they run over a different
data source than the system sees, so the key is not a copy of the system's output."""
from __future__ import annotations
from ..match import matches, in_scope, hit_extend
from ..ladder import max_rung


def licensed(spec, dump: dict, key: dict) -> dict[str, str]:
    alert, world = dump["alert"], key["world_records"]
    obs = key["observability"]
    out = {}
    for q in spec.questions:
        if not obs["search_ok"] or q["id"] in obs["coverage_incomplete"]:
            out[q["id"]] = "unknown"
            continue
        hit = any(in_scope(r, q["scope"], alert, hit_extend(q)) and matches(r, q["match"], alert)
                  for r in world)
        out[q["id"]] = "yes" if hit else "no"
    return out


def licensed_ceiling(spec, dump, key, lic):
    b = spec.base
    alert = dump["alert"]
    n = None
    if key["observability"]["search_ok"]:
        n = sum(1 for r in key["world_records"] if in_scope(r, b["scope"], alert) and matches(r, b["match"], alert))
    return max_rung(spec, lic, n)
