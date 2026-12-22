"""Per-cell main table: hard-error count k/n per system x variant, with a Wilson 95% interval.

A cell of 2 or 3 tickets has an interval too wide to cite as evidence. The pooled row and a
variant-clustered bootstrap are the statistics. The per-cell interval is there so a "0/3" is
not read as a rate. Pooled rows depend on the variant mix of the suite.

    python -m eval.cell_table runs/a.json runs/b.json [--md docs/_cells.md]
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eval.orthogonal_audit import wilson


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", nargs="+")
    ap.add_argument("--md", default="")
    ap.add_argument("--systems", default="")
    args = ap.parse_args()
    want = {s for s in args.systems.split(",") if s}
    tix: dict[tuple, dict] = {}
    for p in args.runs:
        for t in json.loads(Path(p).read_text(encoding="utf-8"))["tickets"]:
            tix.setdefault((t["system"], t["variant"], t["seed"]), t)
    cell = defaultdict(lambda: defaultdict(lambda: [0, 0, 0, 0]))  # k_err, n, inv, inv_req
    for (s, v, _), t in tix.items():
        if want and s not in want:
            continue
        c = cell[s][v]
        c[0] += 1 if t["error_free"] == 0.0 else 0
        c[1] += 1
        c[2] += t["investigation_recovered"]
        c[3] += t["investigation_required"]
    systems = sorted(cell)
    variants = sorted({v for s in systems for v in cell[s]})
    lines = ["| variant | " + " | ".join(systems) + " |", "|---|" + "---|" * len(systems)]
    for v in variants:
        row = []
        for s in systems:
            if v not in cell[s]:
                row.append("-")
                continue
            k, n = cell[s][v][0], cell[s][v][1]
            lo, hi = wilson(k, n)
            row.append(f"{k}/{n} [{lo:.2f},{hi:.2f}]")
        lines.append(f"| {v} | " + " | ".join(row) + " |")
    pooled = []
    for s in systems:
        k = sum(c[0] for c in cell[s].values())
        n = sum(c[1] for c in cell[s].values())
        lo, hi = wilson(k, n)
        pooled.append(f"{k}/{n} [{lo:.2f},{hi:.2f}]")
    lines.append("| **pooled hard-error tickets (Wilson)** | " + " | ".join(pooled) + " |")
    inv = []
    for s in systems:
        a = sum(c[2] for c in cell[s].values())
        b = sum(c[3] for c in cell[s].values())
        inv.append(f"{a}/{b}")
    lines.append("| **Inv recovered / required** | " + " | ".join(inv) + " |")
    lines.append("")
    lines.append(
        "Per-cell Wilson intervals with n of 2 or 3 are not evidence. "
        "Use the pooled row. Abstention is not in this table; "
        "certificate-off and certificate-on are in the publication JSON."
    )
    out = "\n".join(lines)
    print(out)
    if args.md:
        Path(args.md).write_text(out + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
