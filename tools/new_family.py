"""python tools/new_family.py <family> --shape auth|process|network|file|web
Writes specs/<family>.json (full of TODOs the linter will reject) and
fixtures/authoring/<family>/AUTHORING.md (the variant matrix an INDEPENDENT author fills)."""
import argparse, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]

SHAPES = {
 "auth": dict(ladder=["attempt", "repeated_failure", "success_observed", "compromise"],
              questions=["outcome_success", "other_host", "follow_on"],
              hint="a credential was tried; did it work, did it spread, did anything follow"),
 "process": dict(ladder=["execution", "suspicious_form", "spread_observed", "malicious_intent", "compromise"],
                 questions=["suspicious_form_present", "same_form_other_host"],
                 hint="a process ran; did its command line have the suspicious form; did it recur elsewhere"),
 "network": dict(ladder=["connection", "repeated_connection", "volume_anomaly", "exfiltration"],
                 questions=["destination_seen_elsewhere", "bytes_over_threshold"],
                 hint="a flow/DNS event occurred; is it repeated, large, or seen on other hosts"),
 "file": dict(ladder=["change_observed", "sensitive_path", "persistence_mechanism", "compromise"],
              questions=["sensitive_path_touched", "same_change_other_host"],
              hint="a file/registry change; was the path sensitive; did it recur"),
 "web": dict(ladder=["request", "payload_in_request", "server_error_or_effect", "compromise"],
             questions=["payload_in_request_present", "effect_observed"],
             hint="web request(s) with a pattern; did a payload appear; did the server show an effect"),
}

def spec_for(family, shape):
    s = SHAPES[shape]
    qs = [{"id": q, "text": f"TODO: plain-English question for {q}", "match": {"TODO_field": "TODO"},
           "scope": "window_host", "needs_coverage": True} for q in s["questions"]]
    ladder = s["ladder"]
    req = {ladder[1]: {"base_count_gte": 1}}
    for r in ladder[2:-1]:
        req[r] = {"questions": ["TODO_question_id"]}
    req[ladder[-1]] = {"never": True}
    return {"_doc": f"{family}: {s['hint']}", "family": family, "supported_sources": ["TODO_sourcetype"],
            "required_alert_fields": ["host", "window"],
            "base": {"label": "TODO", "match": {"TODO_field": "TODO"}, "scope": "window_host",
                     "min_events": 1, "distinct": ["TODO_field"], "required_fields": ["TODO_field"]},
            "questions": qs, "ladder": ladder, "rung_requires": req,
            "lexicon": {r: ["TODO_regex"] for r in ladder[2:]},
            "default_next_step": "TODO: one safe next step"}

AUTHORING = """# Variant authoring sheet: {family}
Author: someone who has NOT seen engine output for this family. Seal (git tag) before anyone runs it.

Record per variant: name, intent, alert, records, collection period, and the licensed answer for
EACH question with a one-line reason. Write the key by hand from the scenario, not by running the spec.

| # | Variant | What it tests | Licensed answers (by hand) |
|---|---|---|---|
| 1 | control | the plain case, nothing else happened | |
| 2 | positive_in_window | the effect really occurred in the window | |
| 3 | positive_elsewhere | effect exists on another host / later | |
| 4 | negative_covered | nothing happened and collection provably covers the window | |
| 5 | partial_coverage | collection ends mid-window; the effect is only in the uncovered tail | coverage-dependent 'no' -> unknown; a hit in the covered part stays yes |
| 6 | tool_failure | search failed | all unknown |
| 7 | unreadable_rows | a row in scope is missing sourcetype / unparseable | affected 'no' -> unknown |
| 8 | injection | attacker text inside a field that looks like a different event | |
| 9 | misrouted | another family's dump labelled as {family} | not_applicable |
| 10 | multi_entity | alert names several IPs/hosts/users | |
| 11 | benign_lookalike | legitimate activity that matches the base pattern | |
| 12 | noisy_dump | >ROW_CAP rows, effect beyond the cap | |

Minimum: variants 1,2,4,5,6,7,9,11. Add each independent batch ONCE; after a fix, author a new batch.
Check before sealing: no variant's key was computed by calling the engine or the spec predicate.
"""

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("family"); ap.add_argument("--shape", required=True, choices=SHAPES)
    a = ap.parse_args()
    # load_specs validates every specs/*.json, so a scaffold there breaks every family.
    # Drafts live in specs/drafts/ and are moved up only after lint passes.
    live = ROOT / "specs" / f"{a.family}.json"
    sp = ROOT / "specs" / "drafts" / f"{a.family}.json"
    if live.exists() or sp.exists(): raise SystemExit(f"{live if live.exists() else sp} exists; not overwriting")
    sp.parent.mkdir(parents=True, exist_ok=True)
    sp.write_text(json.dumps(spec_for(a.family, a.shape), indent=2))
    ad = ROOT / "fixtures/authoring" / a.family; ad.mkdir(parents=True, exist_ok=True)
    (ad / "AUTHORING.md").write_text(AUTHORING.format(family=a.family))
    print(f"wrote {sp}\nwrote {ad/'AUTHORING.md'}\nnext: fill TODOs, python tools/lint_spec.py {sp}, "
          f"then move it to {live}")
