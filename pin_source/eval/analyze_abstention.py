"""Certificate-on vs certificate-off abstention from a stored Stage A comparison.

Does not edit Stage A and does not call a model. Certificate-off treats an
unverifiable or contradicted cell as not assessable even when the fixture
certificate would license a definite answer. That rate is a report, not a
target. A high rate on cells with no outside context is the expected reading
until same-source continuity is fixed.

  python -m eval.analyze_abstention runs/stage_a_vs_key.json
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

_DEFINITE = {
    "no_success_in_window",
    "success_in_window",
    "not_seen",
    "seen_elsewhere",
    "success",
    "no_success",
}


def _licenses(expected: str, gaps: list) -> bool:
    return expected in _DEFINITE and not gaps


def report(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    rows = data.get("rows") or []
    states = Counter(r.get("coverage_state") for r in rows)
    off = 0
    on = 0
    for row in rows:
        gaps = row.get("fixture_gaps") or []
        state = row.get("coverage_state")
        for side, expected_key, actual_key in (
            ("login", "login_expected", "login"),
            ("other", "other_expected", "other"),
        ):
            expected = row.get(expected_key) or ""
            actual = row.get(actual_key) or ""
            if not _licenses(expected, gaps):
                continue
            if actual == "not_assessable":
                on += 1
            if state in {"unverifiable", "contradicted"}:
                off += 1
            del side
    sides = len(rows) * 2
    return {
        "file": path.name,
        "git_sha": data.get("git_sha"),
        "n_variants": len(rows),
        "n_sides": sides,
        "coverage_state": dict(states),
        "certificate_on_abstentions": on,
        "certificate_off_abstentions": off,
        "note": (
            "Counts are sides (login and other-host) where the fixture licenses "
            "a definite answer. Certificate-off counts unverifiable and contradicted "
            "sides. Do not tune Stage A to shrink the off rate."
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("path", type=Path, nargs="?", default=Path("runs/stage_a_vs_key.json"))
    args = parser.parse_args()
    print(json.dumps(report(args.path), indent=2))


if __name__ == "__main__":
    main()
