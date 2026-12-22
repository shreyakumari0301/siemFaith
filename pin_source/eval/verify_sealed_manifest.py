"""Verify a sealed batch MANIFEST. Prints counts only, never keys or answers.

Usage: python -m eval.verify_sealed_manifest <batch dir relative to repo>

Authors wrote some files with CRLF and some with LF; git stores LF. A file
passes if its manifest hash matches the bytes as checked out, or the same
content with LF or CRLF line endings. Matches other than exact are counted.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _match_mode(data: bytes, want: str) -> str | None:
    lf = data.replace(b"\r\n", b"\n")
    for mode, blob in (("exact", data), ("lf", lf), ("crlf", lf.replace(b"\n", b"\r\n"))):
        if hashlib.sha256(blob).hexdigest() == want:
            return mode
    return None


def main() -> None:
    batch = (ROOT / sys.argv[1]).resolve()
    man_path = batch / "MANIFEST.json"
    man = json.loads(man_path.read_text(encoding="utf-8"))
    files = man["files"]
    entries = files.items() if isinstance(files, dict) else (
        (e["path"], e) for e in files
    )
    bad = []
    modes: dict[str, int] = {}
    n = 0
    for rel, e in entries:
        if rel.replace("\\", "/") == "MANIFEST.json":
            continue
        n += 1
        p = batch / rel
        if not p.exists():
            bad.append(("missing", rel))
            continue
        mode = _match_mode(p.read_bytes(), e["sha256"])
        if mode is None:
            bad.append(("mismatch", rel))
        else:
            modes[mode] = modes.get(mode, 0) + 1
    on_disk = sum(1 for p in batch.rglob("*") if p.is_file() and p.name != "MANIFEST.json")
    n_variants = sum(1 for p in (batch / "variants").iterdir() if p.is_dir())
    print(f"MANIFEST.json sha256={hashlib.sha256(man_path.read_bytes()).hexdigest()}")
    print(f"cataloged={n} on_disk={on_disk} variants={n_variants} bad={len(bad)}")
    print(f"match_modes={modes}")
    if bad or on_disk != n:
        print(bad)
        raise SystemExit(1)
    print("OK")


if __name__ == "__main__":
    main()
