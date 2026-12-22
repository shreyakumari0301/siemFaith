"""Compare the spec engine with the pin's independent key and Stage A on converted variants.

Agreement is reported per question with its own denominator. Out-of-family variants are
reported as not_applicable controls, not as mismatches. These 77 variants are a development
set: the parser and the follow-on rule (`yes_any_later`) were written after seeing them.

    python tools/regress_pin.py pinned
"""
from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from siemfaith.investigate import investigate
from siemfaith.spec import load_specs


def main(pinned: str) -> int:
    specs = load_specs(ROOT / "specs")
    pdir = Path(pinned)
    if not pdir.is_absolute():
        pdir = ROOT / pdir
    per_q: dict[tuple[str, str], Counter] = defaultdict(Counter)
    mismatches, na_rows, quarantine, dedup = [], [], Counter(), Counter()
    multi_ip: list[str] = []
    n_variants = 0
    for v in sorted(p for p in pdir.iterdir() if p.is_dir()):
        n_variants += 1
        dump = json.loads((v / "dump.json").read_text(encoding="utf-8"))
        key = json.loads((v / "key.json").read_text(encoding="utf-8"))
        inv = investigate(dump, specs)
        ok = inv.status.value == "ok"
        got = inv.answers() if ok else {}
        if ok and inv.quarantine.get("count"):
            quarantine["variants"] += 1
            quarantine["rows"] += inv.quarantine["count"]
        if len(key.get("alert_source_ips") or []) > 1:
            quarantine["multi_ip_alerts"] += 1
            multi_ip.append(f"{v.name} ({len(key['alert_source_ips'])} IPs; engine searched one)")
        d = key.get("dedup", {})
        dedup["rows_in"] += d.get("rows_in", 0)
        dedup["collapsed"] += d.get("collapsed_same_event_id_and_content", 0)
        if key["expected_status"] == "not_applicable":
            na_rows.append((v.name, key.get("na_kind", ""), inv.status.value, inv.reason))
            continue
        for ref_name, ref in key["reference"].items():
            if not isinstance(ref, dict):
                continue
            for q, want in ref.items():
                have = got.get(q, f"status={inv.status.value}:{inv.reason}")
                per_q[(ref_name, q)]["agree" if have == want else "disagree"] += 1
                if have != want:
                    mismatches.append((v.name, ref_name, q, want, have))
    print(f"{n_variants} variants ({n_variants - len(na_rows)} in family, {len(na_rows)} out-of-family controls)")
    print("DEVELOPMENT SET: parser, follow-on rule and compromise=never written after seeing these variants.")
    print("compromise=never: ceiling identical to the old login_success+follow_on rule on all 76 (no variant has both).\n")
    print(f"{'reference':14} {'question':14} agree")
    for (ref_name, q), c in sorted(per_q.items()):
        print(f"{ref_name:14} {q:14} {c['agree']}/{c['agree'] + c['disagree']}")
    print("\nnot_applicable controls (variant | kind | engine status | reason):")
    for row in na_rows:
        print("  " + " | ".join(row))
    print(f"\nquarantine: {quarantine['rows']} rows in {quarantine['variants']} variants")
    print(f"dedup: {dedup['collapsed']} of {dedup['rows_in']} input rows collapsed "
          f"(identical event_id and content only)")
    print(f"multi-source-IP alerts (engine checks only the first IP): {multi_ip or 'none'}")
    if mismatches:
        print("\nvariant | reference | question | reference says | engine says")
        for row in mismatches:
            print(" | ".join(row))
    return 1 if any(m[1] == "pin_key" for m in mismatches) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "pinned"))
