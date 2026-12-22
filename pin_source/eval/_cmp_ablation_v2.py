"""Compare facts_plain_writer vs faithful_v2 from seed-0 runs (no API)."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def summarize(path: Path, want: set[str]) -> None:
    d = json.loads(path.read_text(encoding="utf-8"))
    print(f"\n=== {path.name} ===")
    table = d.get("table") or {}
    for s, r in table.items():
        if s not in want:
            continue
        print(
            f"  {s:22} ef={r.get('error_free'):.2f} login={r.get('login_answered'):.2f} "
            f"other={r.get('other_hosts_answered'):.2f} use={r.get('usefulness'):.2f} "
            f"head={r.get('headline'):.2f} n={r.get('n')}"
        )
    for t in d.get("tickets") or []:
        if t.get("system") not in want:
            continue
        print(
            f"    {t.get('variant'):20} ef={t.get('error_free')} "
            f"login={t.get('login_answered')} other={t.get('other_hosts_answered')} "
            f"use={t.get('usefulness')} errs={t.get('errors')}"
        )


def main() -> None:
    summarize(ROOT / "runs" / "v2_ablation_nogate_seed0.json", {"facts_plain_writer"})
    summarize(ROOT / "runs" / "v2_bench_seeds0_faithful_v2.json", {"faithful_v2", "dft_rerun"})


if __name__ == "__main__":
    main()
