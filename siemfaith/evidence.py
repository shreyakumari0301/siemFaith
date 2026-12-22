"""THE shared input surface. Every system (ours and baselines) gets exactly this
text for a dump: alert, collection period, search status, records (same row cap).
Nothing about ground truth or specs' match logic is in here."""
from __future__ import annotations
import hashlib, json

ROW_CAP = 200


def build_evidence(dump: dict, row_cap: int = ROW_CAP) -> dict:
    recs = dump["records"]
    return {
        "alert": dump["alert"],
        "collection": (dump["meta"].get("collection") or {}),
        "search_status": dump["meta"].get("search_status", "ok"),
        "records_shown": recs[:row_cap],
        "records_omitted": max(0, len(recs) - row_cap),
    }


def evidence_text(ev: dict) -> str:
    return json.dumps(ev, sort_keys=True, indent=1)


def evidence_hash(ev: dict) -> str:
    return hashlib.sha256(evidence_text(ev).encode()).hexdigest()[:16]
