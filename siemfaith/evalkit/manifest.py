"""Every run writes a manifest. eval_id hashes everything that defines the experiment, so two
tables are comparable iff their eval_ids match."""
from __future__ import annotations
import hashlib, json, subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _commit():
    try:
        sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
        dirty = subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
        return (sha or "no-git") + ("+dirty" if dirty else "")
    except Exception:
        return "no-git"


def eval_id(variant_dir: Path, llm_name: str = "", seeds=()) -> str:
    h = hashlib.sha256()
    h.update(json.dumps([llm_name, list(seeds)]).encode())
    files = (sorted(ROOT.glob("specs/*.json")) + sorted(variant_dir.glob("*/*.json"))
             + sorted(ROOT.glob("siemfaith/*.py")) + sorted(ROOT.glob("siemfaith/evalkit/*.py")))
    for f in files:                      # any code or data change changes eval_id
        if f.name == "run.py":
            continue                     # runner/report formatting only
        f = f.resolve()
        name = f.relative_to(ROOT) if f.is_relative_to(ROOT) else f.relative_to(variant_dir.resolve().parent)
        h.update(name.as_posix().encode()); h.update(f.read_bytes())
    return h.hexdigest()[:16]


def make_manifest(variant_dir, llm_name, seeds, systems, input_hashes, truncated, is_test_double):
    return {"commit": _commit(), "eval_id": eval_id(Path(variant_dir), llm_name, seeds), "model": llm_name,
            "seeds": seeds, "systems": systems, "input_hashes": input_hashes,
            "truncated_variants": truncated, "TEST_DOUBLE_NOT_RESULTS": is_test_double}
