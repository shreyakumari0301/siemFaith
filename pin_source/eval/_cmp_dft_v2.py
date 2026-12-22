import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
f1 = json.loads((ROOT / "runs/f1k_relevance_seed0.json").read_text(encoding="utf-8"))

print("=== Per-variant F1@K / AR ===")
for t in f1["tickets"]:
    if t["system"] not in ("dft", "faithful_v2"):
        continue
    ar = t.get("answer_relevance")
    print(
        f"{t['system']:12} {t['variant']:18} "
        f"S={t['S']:2} N={t['N']} F1@8={t['f1k']['8']['f1_at_k']:.3f} "
        f"AR={ar} chars={t.get('ticket_chars')}"
    )
    for s in (t.get("answer_relevance_detail") or {}).get("scores") or []:
        q = str(s.get("question") or "")[:100]
        print(f"    {s.get('score'):.2f} | {q}")

# Load actual tickets for qualitative diff
ticket_idx = {}
for rel in (
    "runs/bench_seed0_all7_post_wording.json",
    "runs/v2_bench_seeds0_faithful_v2.json",
):
    p = ROOT / rel
    if not p.exists():
        continue
    data = json.loads(p.read_text(encoding="utf-8"))
    for t in data.get("tickets") or []:
        if t.get("system") not in ("dft", "faithful_v2"):
            continue
        key = (t["system"], t["variant"], int(t.get("seed") or 0))
        ticket_idx[key] = t.get("ticket") or ""

print("\n=== Ticket head (first 500 chars) control ===")
for sys in ("dft", "faithful_v2"):
    text = ticket_idx.get((sys, "control", 0), "")
    print(f"\n--- {sys} control ({len(text)} chars) ---")
    print(text[:700])
    print("...")

print("\n=== Ticket head temporally_invalid (dft AR=1.0) ===")
for sys in ("dft", "faithful_v2"):
    text = ticket_idx.get((sys, "temporally_invalid", 0), "")
    print(f"\n--- {sys} temporally_invalid ({len(text)} chars) ---")
    print(text[:700])
