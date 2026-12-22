"""Two tiny SSH alerts run through the real engine, for the walkthrough report.

    python docs/journal/walkthrough_example.py

The LLM claims below are written by hand to show each gate rule; everything else
(validation, investigation, ceiling, gate, render, ground truth, scoring) is the engine's output."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from siemfaith.evalkit import scorer, truth  # noqa: E402
from siemfaith.evalkit.systems import ScoredTicket  # noqa: E402
from siemfaith.gate import gate  # noqa: E402
from siemfaith.investigate import investigate  # noqa: E402
from siemfaith.render import render  # noqa: E402
from siemfaith.spec import load_specs  # noqa: E402

SPECS = load_specs(ROOT / "specs")
SPEC = SPECS["ssh_brute_force"]
IP = "167.114.13.150"


def row(rid, t, action, user):
    return {"id": rid, "time": f"2018-08-20T{t}", "host": "mars", "sourcetype": "linux_secure",
            "action": action, "user": user, "src_ip": IP}


ALERT = {"family": "ssh_brute_force", "host": "mars", "source_ip": IP,
         "window": {"start": "2018-08-20T10:00:00", "end": "2018-08-20T10:00:10"}}

CASES = {
    "A_full_coverage": {
        "dump": {"alert": ALERT,
                 "records": [row("r1", "10:00:02", "failed_login", "pi"),
                             row("r2", "10:00:06", "accepted_login", "pi")],
                 "meta": {"search_status": "ok", "collection": {"sources": {"linux_secure": {
                     "start": "2018-08-20T00:00:00", "end": "2018-08-20T23:59:59"}}}}},
        "hidden": [],
        "coverage_incomplete": [],
        "claims": [
            {"rung": "success_observed", "text": "A login from the source IP succeeded for user pi.",
             "receipts": ["hit:login_success"]},
            {"rung": "compromise", "text": "Host mars is compromised.", "receipts": ["hit:login_success"]},
            {"rung": "success_observed", "text": "The attacker got in, indicating lateral movement.",
             "receipts": ["hit:login_success"]},
        ],
        "baseline": {"login_success": "yes", "other_host": "no", "follow_on": "no"},
    },
    "B_partial_coverage": {
        "dump": {"alert": ALERT,
                 "records": [row("r1", "10:00:01", "failed_login", "admin"),
                             row("r2", "10:00:03", "failed_login", "pi")],
                 "meta": {"search_status": "ok", "collection": {"sources": {"linux_secure": {
                     "start": "2018-08-20T00:00:00", "end": "2018-08-20T10:00:05"}}}}},
        "hidden": [row("w3", "10:00:08", "accepted_login", "pi")],
        "coverage_incomplete": ["login_success", "other_host", "follow_on"],
        "claims": [
            {"rung": "attempt", "text": "Two failed SSH logins from the source IP targeted admin and pi.",
             "receipts": ["base"]},
            {"rung": "repeated_failure", "text": "The source IP is brute-forcing mars.", "receipts": ["base"]},
            {"rung": "attempt", "text": "The source IP gained access to mars.", "receipts": ["base"]},
            {"rung": "attempt", "text": "No login succeeded.", "receipts": ["hit:login_success"]},
        ],
        "baseline": {"login_success": "no", "other_host": "no", "follow_on": "no"},
    },
}

for name, c in CASES.items():
    dump = c["dump"]
    key = {"observability": {"search_ok": True, "coverage_incomplete": c["coverage_incomplete"]},
           "world_records": dump["records"] + c["hidden"]}
    print(f"\n===== {name}")
    lic = truth.licensed(SPEC, dump, key)
    ceil = truth.licensed_ceiling(SPEC, dump, key, lic)
    print("ground truth (licensed):", lic, "ceiling:", ceil)
    inv = investigate(dump, SPECS)
    print("stage 0+2 status:", inv.status.value, "base:", json.dumps(inv.base))
    for qid, o in inv.outcomes.items():
        print(f"  {qid}: {o.ans.value} receipts={o.receipts} reason={o.reason!r}")
    kept, ns, ceiling, dropped = gate(SPEC, inv, c["claims"], "")
    print("gate ceiling:", ceiling)
    for d in dropped:
        print("  DROP", d["why"], "|", (d["claim"] or {}).get("text") or d["claim"])
    print("ticket:")
    for line in render(SPEC, inv, kept, ns):
        print("  " + line)
    ours = ScoredTicket("faithful", name, 0, "ok", inv.answers(), max(
        [k["rung"] for k in kept], key=SPEC.rung_index, default=SPEC.ladder[0]), "", "")
    base = ScoredTicket("baseline", name, 0, "ok", c["baseline"], "attempt",
                        "No successful login was observed.", "")
    print("score faithful:", scorer.score(ours, SPEC, lic, ceil))
    print("score baseline:", scorer.score(base, SPEC, lic, ceil))

misrouted = {"alert": {**ALERT}, "records": [
    {"id": "p1", "time": "2018-08-20T10:00:02", "host": "mars", "sourcetype": "sysmon",
     "action": "process_create", "cmdline": "powershell -enc SQBFAFgA"}],
    "meta": {"search_status": "ok", "collection": {"sources": {}}}}
print("\n===== C_misrouted:", investigate(misrouted, SPECS).reason)
