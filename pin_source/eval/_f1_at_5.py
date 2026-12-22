import json
from collections import defaultdict
from pathlib import Path


def f1(s: int, n: int, k: int) -> float:
    s, n = max(0, s), max(0, n)
    if s == 0:
        return 0.0
    p = s / (s + n) if (s + n) else 0.0
    r = min(s / k, 1.0)
    return (2 * p * r / (p + r)) if (p + r) else 0.0


data = json.loads(Path("runs/f1k_relevance_seed0.json").read_text(encoding="utf-8"))
by: dict[str, list] = defaultdict(list)
for t in data["tickets"]:
    by[t["system"]].append(t)

print(f"{'system':22} {'meanS':>6} {'F1@4':>6} {'F1@5':>6} {'F1@8':>6} {'AR':>6}")
for sys in sorted(by):
    ts = by[sys]
    f4 = [f1(t["S"], t["N"], 4) for t in ts]
    f5 = [f1(t["S"], t["N"], 5) for t in ts]
    f8 = [float(t["f1k"]["8"]["f1_at_k"]) for t in ts]
    ms = sum(t["S"] for t in ts) / len(ts)
    ar = data["table"][sys].get("answer_relevance_mean") or float("nan")
    print(
        f"{sys:22} {ms:6.2f} {sum(f4)/len(f4):6.3f} {sum(f5)/len(f5):6.3f} "
        f"{sum(f8)/len(f8):6.3f} {ar:6.3f}"
    )

print("\nPer system: tickets with F1@5 == 1.0")
for sys in sorted(by):
    n1 = sum(1 for t in by[sys] if f1(t["S"], t["N"], 5) >= 0.999)
    print(f"  {sys:22} {n1}/6")
