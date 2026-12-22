"""Stage 2: deterministic. Python computes every licensed outcome and owns receipts."""
from __future__ import annotations
from .match import matches, in_scope, interval, ts, hit_extend, maybe_in_scope, could_match
from .schema import Ans, Outcome, Investigation, Status
from .normalize import validate, partition


def covered(meta: dict, sourcetype: str, lo, hi) -> bool:
    c = (meta.get("collection") or {}).get("sources", {}).get(sourcetype)
    if not c:
        return False
    return ts(c["start"]) <= lo and ts(c["end"]) >= hi


def investigate(dump: dict, specs: dict) -> Investigation:
    spec, why = validate(dump, specs)
    if spec is None:
        return Investigation(status=Status.NOT_APPLICABLE, reason=why)
    alert, meta = dump["alert"], dump["meta"]
    records, quarantined, reasons = partition(dump["records"])
    inv = Investigation(status=Status.OK, family=spec.family)
    inv.quarantine = {"count": len(quarantined), "reasons": dict(reasons)}
    search_ok = meta.get("search_status", "ok") == "ok"
    src = spec.supported_sources
    b = spec.base

    if search_ok:
        base = [r for r in records if r["sourcetype"] in src
                and in_scope(r, b["scope"], alert) and matches(r, b["match"], alert)]
        inv.base = {"count": len(base), "host": alert["host"],
                    "source_ip": alert.get("source_ip"),
                    "distinct": {f: len({r.get(f) for r in base if r.get(f)}) for f in b["distinct"]}}
        inv.receipts["base"] = {"type": "records", "ids": [r["id"] for r in base]}
    else:
        inv.base = {"count": None, "host": alert["host"], "source_ip": alert.get("source_ip"), "distinct": {}}

    for q in spec.questions:
        qid = q["id"]
        if not search_ok:
            inv.outcomes[qid] = Outcome(qid, Ans.UNKNOWN, [], "search_failed")
            continue
        hits = [r for r in records if r["sourcetype"] in src
                and in_scope(r, q["scope"], alert, hit_extend(q))
                and matches(r, q["match"], alert)]
        if hits:
            ids = [r["id"] for r in hits]
            inv.receipts[f"hit:{qid}"] = {"type": "records", "ids": ids}
            inv.outcomes[qid] = Outcome(qid, Ans.YES, [f"hit:{qid}"])
            continue
        extend = q.get("extend_seconds", 0)
        lo, hi = interval(q["scope"], alert["window"], extend)
        if q.get("needs_coverage") and not all(covered(meta, s, lo, hi) for s in src):
            inv.outcomes[qid] = Outcome(qid, Ans.UNKNOWN, [], "coverage_incomplete")
            continue
        unread = [r for r in quarantined if maybe_in_scope(r, q["scope"], alert, extend)
                  and could_match(r, q["match"], alert)]
        if unread:
            rid = f"quarantine:{qid}"
            inv.receipts[rid] = {"type": "quarantined_records", "ids": [r["id"] for r in unread]}
            inv.outcomes[qid] = Outcome(qid, Ans.UNKNOWN, [rid], f"quarantined_rows_in_scope:{len(unread)}")
            continue
        rid = f"scan:{qid}"
        inv.receipts[rid] = {"type": "empty_scan", "scope": q["scope"],
                             "from": lo.isoformat(), "to": hi.isoformat(), "sources": src}
        inv.outcomes[qid] = Outcome(qid, Ans.NO, [rid])
    return inv
