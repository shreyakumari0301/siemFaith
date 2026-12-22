"""Fail the freeze when stored collection_period drifts from a fresh extract.

Recomputes collected_from/to from alert times + CAPTURE_END the same way
extract_collection_period does. Does not rewrite files. Exit 1 on mismatch.
"""

from __future__ import annotations

import json
import sys
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eval.extract_collection_period import CAPTURE_END, PULL_MINUTES, _confirm_capture_end
from eval.licensed import _parse_ts

VARIANTS = ROOT / "data" / "variants"


def expected_bounds(matched: list[dict]) -> tuple[str, str] | None:
    times = [_parse_ts(e.get("timestamp")) for e in matched]
    times = [t for t in times if t is not None]
    if not times:
        return None
    collected_from = min(times) - timedelta(minutes=PULL_MINUTES)
    collected_to = min(max(times) + timedelta(minutes=PULL_MINUTES), CAPTURE_END)
    fmt = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    return fmt(collected_from), fmt(collected_to)


def main() -> int:
    from eval.extract_collection_period import SPLIT

    if not (SPLIT / "2018-08-part-001.json").exists():
        print("skip: BOTS v3 events-split not present in this checkout; bounds check needs the corpus")
        return 0
    _confirm_capture_end()
    bad = []
    for d in sorted(VARIANTS.iterdir()):
        if not (d / "meta.json").exists():
            continue
        meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
        alert_path = d / "alert.json"
        if not alert_path.exists():
            alert_path = ROOT / "data" / "alert.json"
        alert = json.loads(alert_path.read_text(encoding="utf-8"))
        matched = list(alert.get("matched_events") or [])
        exp = expected_bounds(matched)
        if exp is None:
            continue
        periods = meta.get("collection_period") or []
        if not periods:
            bad.append((d.name, "missing_period", exp, None))
            continue
        for p in periods:
            got = (p.get("collected_from"), p.get("collected_to"))
            if got != exp:
                bad.append((d.name, p.get("scope") or p.get("host"), exp, got))
    print(f"checked variants with periods; mismatches={len(bad)}")
    for row in bad[:30]:
        print(row)
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
