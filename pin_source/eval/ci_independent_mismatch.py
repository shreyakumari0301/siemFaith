"""One-shot: existing CI adapter vs independent OUT keys. Do not edit OUT/."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from poc.generic.pipeline import run_generic
from poc.generic.router import route

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "freeze" / "briefs" / "ci_independent_author" / "OUT"
REPORT = ROOT / "freeze" / "briefs" / "ci_independent_author" / "MISMATCH_REPORT.json"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    man = json.loads((OUT / "MANIFEST.json").read_text(encoding="utf-8"))
    bad: list[tuple] = []
    for e in man["files"]:
        p = OUT / e["path"]
        if not p.exists():
            bad.append(("missing", e["path"]))
            continue
        if _sha(p) != e["sha256"] or p.stat().st_size != e["bytes"]:
            bad.append(("hash_mismatch", e["path"]))

    indep_spec = json.loads((OUT / "spec.json").read_text(encoding="utf-8"))
    rows_out: list[dict] = []
    for d in sorted((OUT / "variants").iterdir()):
        if not d.is_dir():
            continue
        alert = json.loads((d / "alert.json").read_text(encoding="utf-8"))
        logs = json.loads((d / "surrounding_logs.json").read_text(encoding="utf-8"))
        meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
        key = json.loads((d / "licensed_effect.json").read_text(encoding="utf-8"))
        alert_obj = alert if isinstance(alert, dict) else {"matched_events": alert}
        existing = route(
            family="command_injection", alert=alert_obj, rows=logs, meta=meta
        )
        indep = run_generic(spec=indep_spec, alert=alert_obj, rows=logs, meta=meta)
        exp = key.get("process_effect")
        got_e = (existing.get("answer") or {}).get("process_effect")
        got_i = (indep.get("answer") or {}).get("process_effect")
        row = {
            "variant": d.name,
            "key": exp,
            "existing_adapter": got_e,
            "existing_match": got_e == exp,
            "indep_spec": got_i,
            "indep_match": got_i == exp,
            "existing_receipts": [
                {
                    "plan_id": r.get("plan_id"),
                    "label": r.get("label"),
                    "n_hits": len(r.get("hit_ids") or []),
                    "notes": list(r.get("notes") or [])[:4],
                }
                for r in existing.get("receipts") or []
            ],
        }
        rows_out.append(row)
        mark_e = "OK" if row["existing_match"] else "MISMATCH"
        mark_i = "OK" if row["indep_match"] else "MISMATCH"
        print(
            f"{d.name:28} key={exp!s:14} existing={got_e!s:14} {mark_e}  "
            f"indep_spec={got_i!s:14} {mark_i}"
        )

    report = {
        "existing_adapter_path": "poc/adapters/command_injection/spec.json",
        "indep_spec_path": str(OUT / "spec.json").replace("\\", "/"),
        "manifest_sha256": _sha(OUT / "MANIFEST.json"),
        "manifest_files_ok": not bad,
        "manifest_bad": bad,
        "n": len(rows_out),
        "existing_agree": sum(1 for r in rows_out if r["existing_match"]),
        "indep_spec_agree": sum(1 for r in rows_out if r["indep_match"]),
        "mismatches_existing": [r for r in rows_out if not r["existing_match"]],
        "mismatches_indep_spec": [r for r in rows_out if not r["indep_match"]],
        "rows": rows_out,
        "note": (
            "Primary result = existing_adapter vs independent keys. "
            "indep_spec column is the author's own spec on the same packets."
        ),
    }
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {REPORT}")
    print(f"existing_adapter {report['existing_agree']}/{report['n']}")
    print(f"indep_spec {report['indep_spec_agree']}/{report['n']}")


if __name__ == "__main__":
    main()
