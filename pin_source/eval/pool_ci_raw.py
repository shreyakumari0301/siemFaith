"""Concatenate raw score files from one adapter SHA into a pooled raw file.

Usage: python -m eval.pool_ci_raw <out.json> <raw1.json> <raw2.json> ...
Refuses to pool raws produced by different adapter SHAs.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    out = ROOT / sys.argv[1]
    raws = [json.loads((ROOT / p).read_text(encoding="utf-8")) for p in sys.argv[2:]]
    shas = {r["adapter_git_sha"] for r in raws}
    if len(shas) != 1:
        raise SystemExit(f"refusing to pool different adapter SHAs: {shas}")
    rows = []
    for r in raws:
        for row in r["rows"]:
            rows.append({**row, "variant": f"{Path(r['batch']).name}/{row['variant']}"})
    pooled = {
        "label": "pooled:" + "+".join(r["label"] for r in raws),
        "batch": "+".join(r["batch"] for r in raws),
        "batch_manifest_sha256": [r["batch_manifest_sha256"] for r in raws],
        "adapter_git_sha": shas.pop(),
        "adapter_git_clean": all(r["adapter_git_clean"] for r in raws),
        "n": len(rows),
        "rows": rows,
    }
    out.write_text(json.dumps(pooled, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out} n={len(rows)}")


if __name__ == "__main__":
    main()
