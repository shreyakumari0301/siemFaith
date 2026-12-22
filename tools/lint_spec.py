"""python tools/lint_spec.py specs/*.json   -> exit 1 if any spec is not ready to be scored.
Structural validity (validate_spec) + the traps we hit: placeholders left in, ungated top rungs,
rungs with no lexicon, predicates that don't compile, questions with no coverage decision."""
import json, re, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from siemfaith.spec import validate_spec


def lint(path):
    errs, warns = [], []
    raw = Path(path).read_text()
    d = json.loads(raw)
    if "TODO" in raw:
        errs.append(f"placeholder: {raw.count('TODO')} 'TODO' marker(s) still present")
    try:
        validate_spec(d)
    except Exception as e:
        errs.append(f"structure: {e}")
    missing = [k for k in ("supported_sources", "base", "questions", "ladder", "rung_requires", "lexicon")
               if k not in d]
    if missing:
        errs.append(f"cannot check further, missing {missing}")
        return errs, warns
    if not d["supported_sources"]:
        errs.append("supported_sources empty")
    if not d["base"].get("required_fields"):
        errs.append("base.required_fields empty (coherence guard would be a no-op)")
    if len(d["ladder"]) < 3:
        errs.append("ladder needs >= 3 rungs (attempt/observed/escalation)")
    seen = set()
    for q in d["questions"]:
        if q["id"] in seen: errs.append(f"duplicate question id {q['id']}")
        seen.add(q["id"])
        if "needs_coverage" not in q:
            errs.append(f"{q['id']}: needs_coverage not decided (a 'no' without coverage is a false all-clear)")
        if q.get("scope") not in ("window_host", "window_any", "after_window_any"):
            errs.append(f"{q['id']}: bad scope {q.get('scope')!r}")
        if q.get("scope") == "after_window_any" and not q.get("extend_seconds"):
            errs.append(f"{q['id']}: after_window_any needs extend_seconds (the bounded, covered interval for 'no')")
        for k, c in q.get("match", {}).items():
            if isinstance(c, dict) and "regex" in c:
                try: re.compile(c["regex"])
                except re.error as e: errs.append(f"{q['id']}.{k}: regex does not compile: {e}")
    if Path(path).parent.name != "drafts" and "TODO" in raw:
        errs.append("scaffold is in specs/: load_specs will fail for every family; keep drafts in specs/drafts/")
    for rung in d["ladder"][1:]:
        req = d["rung_requires"].get(rung)
        if req is None:
            errs.append(f"rung {rung!r} is ungated (anything could assert it)")
        elif not req.get("never") and not req.get("questions") and "base_count_gte" not in req:
            errs.append(f"rung {rung!r} has an empty requirement")
        if rung not in d["lexicon"] and rung != d["ladder"][1]:
            warns.append(f"rung {rung!r} has no lexicon terms (free text can imply it unchecked)")
    for rung, terms in d["lexicon"].items():
        if rung not in d["ladder"]: errs.append(f"lexicon rung {rung!r} not in ladder")
        for t in terms:
            try: re.compile(t)
            except re.error as e: errs.append(f"lexicon {rung}: {t!r} bad regex: {e}")
    if not any(r.get("never") for r in d["rung_requires"].values()):
        warns.append("no rung is 'never' licensed; check the top of the ladder really is derivable from evidence")
    return errs, warns


if __name__ == "__main__":
    import glob
    bad = 0
    # PowerShell does not expand globs for native commands.
    paths = [m for a in sys.argv[1:] for m in (sorted(glob.glob(a)) or [a])]
    for p in paths:
        e, w = lint(p)
        print(f"{'FAIL' if e else 'ok  '} {p}")
        for x in e: print("   error:", x)
        for x in w: print("   warn: ", x)
        bad += bool(e)
    sys.exit(1 if bad else 0)
