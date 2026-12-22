"""Verify OUT_BATCH2 MANIFEST hashes. No adapter run."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BATCH = ROOT / "freeze" / "briefs" / "ci_independent_author" / "OUT_BATCH2"


def main() -> None:
    man_path = BATCH / "MANIFEST.json"
    self_sha = hashlib.sha256(man_path.read_bytes()).hexdigest()
    man = json.loads(man_path.read_text(encoding="utf-8"))
    files = man["files"]
    bad: list[tuple] = []
    for rel, e in files.items():
        # Catalog may list MANIFEST.json itself; that self-hash is always stale.
        if rel.replace("\\", "/") in {"MANIFEST.json", "./MANIFEST.json"}:
            continue
        p = BATCH / rel
        if not p.exists():
            bad.append(("missing", rel))
            continue
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        if h != e["sha256"] or p.stat().st_size != e["bytes"]:
            bad.append(("mismatch", rel))
    keys = []
    for d in sorted((BATCH / "variants").iterdir()):
        if not d.is_dir():
            continue
        k = json.loads((d / "licensed_effect.json").read_text(encoding="utf-8"))
        keys.append({"variant": d.name, "process_effect": k.get("process_effect")})
    print(f"MANIFEST.json sha256={self_sha}")
    print(f"n_files={len(files)} bad={len(bad)}")
    if bad:
        print(bad)
        raise SystemExit(1)
    for row in keys:
        print(f"  {row['variant']}: {row['process_effect']}")
    print("OK")


if __name__ == "__main__":
    main()
