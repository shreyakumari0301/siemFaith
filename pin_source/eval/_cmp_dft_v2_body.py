import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ticket_idx = {}
for rel in (
    "runs/bench_seed0_all7_post_wording.json",
    "runs/v2_rescore_post_wording.json",
    "runs/v2_bench_seeds0_faithful_v2.json",
):
    p = ROOT / rel
    if not p.exists():
        continue
    for t in json.loads(p.read_text(encoding="utf-8")).get("tickets") or []:
        if t.get("system") not in ("dft", "faithful_v2"):
            continue
        key = (t["system"], t["variant"], int(t.get("seed") or 0))
        ticket_idx.setdefault(key, t.get("ticket") or "")


def sections(text: str) -> dict[str, str]:
    parts = re.split(r"(?=^\[)", text, flags=re.M)
    out = {}
    for p in parts:
        m = re.match(r"\[([A-Z_]+)\]", p.strip())
        if m:
            out[m.group(1)] = p.strip()[:400]
    return out


for variant in ("control", "temporally_invalid", "cross_host_hit"):
    print(f"\n######## {variant} ########")
    for sys in ("dft", "faithful_v2"):
        text = ticket_idx.get((sys, variant, 0), "")
        sec = sections(text)
        print(f"\n== {sys} keys={list(sec)} ==")
        for k in ("FACT", "INFER", "NEXT", "IDENTITY", "CHECKED_NEGATIVE", "UNKNOWN"):
            if k in sec:
                print(f"[{k}]\n{sec[k][:350]}\n")
