"""Build freeze/manifest.json: corpus hash, pin file hashes, baseline prompt hashes.

Tracked under freeze/ (not runs/). Re-run before tagging.
"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eval.eval_id import _EVAL_FILES, git_sha, pin_status

SPLIT = ROOT / "splunk-analysis-1" / "results" / "v3" / "legitimate" / "events-split"
MAL = ROOT / "splunk-analysis-1" / "results" / "v3" / "malicious"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def corpus_hash() -> dict:
    """Hash the export the extractor reads. Confirmatory machine must match."""
    files: list[Path] = []
    part001 = SPLIT / "2018-08-part-001.json"
    if part001.exists():
        files.append(part001)
    # Bound the hash: part-001 (capture end) + every malicious events.jsonl.
    if MAL.exists():
        files.extend(sorted(MAL.rglob("events.jsonl")))
    if not files:
        return {
            "status": "corpus_absent",
            "note": "BOTS v3 export not on this disk; confirmatory host must supply it and re-run.",
            "sha256": None,
            "n_files": 0,
        }
    h = hashlib.sha256()
    listed = []
    for path in files:
        digest = _sha256_file(path)
        rel = str(path.relative_to(ROOT)).replace("\\", "/")
        h.update(rel.encode())
        h.update(b"\0")
        h.update(digest.encode())
        h.update(b"\n")
        listed.append({"path": rel, "sha256": digest, "bytes": path.stat().st_size})
    return {
        "status": "ok",
        "sha256": h.hexdigest(),
        "n_files": len(files),
        "files": listed,
        "capture_end_check_file": "splunk-analysis-1/results/v3/legitimate/events-split/2018-08-part-001.json",
    }


def pin_file_hashes() -> list[dict]:
    out = []
    for path in _EVAL_FILES:
        rel = str(path.relative_to(ROOT)).replace("\\", "/")
        if path.exists():
            out.append({"path": rel, "sha256": _sha256_file(path), "bytes": path.stat().st_size})
        else:
            out.append({"path": rel, "sha256": None, "bytes": 0})
    return out


def baseline_prompt_hashes() -> dict:
    """Hash the prompt constants systems actually send."""
    from eval import systems as sysmod

    blobs = {
        "TASK_CONTRACT": getattr(sysmod, "TASK_CONTRACT", ""),
        "ANALYST_ROLE": getattr(sysmod, "ANALYST_ROLE", ""),
        "TICKET_FORMAT": getattr(sysmod, "TICKET_FORMAT", ""),
    }
    try:
        from poc.v2 import pipeline as v2

        blobs["faithful_v2.B_SYSTEM"] = getattr(v2, "B_SYSTEM", "")
        blobs["faithful_v2.C2_SYSTEM"] = getattr(v2, "C2_SYSTEM", "")
        blobs["faithful_v2.D1_SYSTEM"] = getattr(v2, "D1_SYSTEM", "")
    except Exception as exc:  # noqa: BLE001
        blobs["faithful_v2_error"] = str(exc)
    return {
        name: _sha256_bytes(text.encode("utf-8")) if isinstance(text, str) else None
        for name, text in blobs.items()
    }


def main() -> None:
    status = pin_status()
    from eval.eval_id import eval_id as compute_eval_id

    eid = None
    if status.get("git_clean"):
        try:
            eid = compute_eval_id()
        except SystemExit:
            eid = None
    payload = {
        "built_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git_sha": str(status.get("git_sha")),
        "git_clean": bool(status.get("git_clean")),
        "eval_id": eid,
        "preregistration": "freeze/PREREGISTRATION.md",
        "corpus": corpus_hash(),
        "pin_files": pin_file_hashes(),
        "baseline_prompts": baseline_prompt_hashes(),
        "notes": [
            "Tag only when git_clean is true and this file is committed.",
            "Confirmatory machine must match corpus.sha256 when status=ok.",
            "corpus_absent is expected on machines without the BOTS v3 export.",
        ],
    }
    out = ROOT / "freeze" / "manifest.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out}")
    print(f"corpus status={payload['corpus']['status']} sha={payload['corpus'].get('sha256')}")


if __name__ == "__main__":
    main()
