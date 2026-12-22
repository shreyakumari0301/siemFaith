from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
doc = ROOT / "docs" / "poc.md"
frag = ROOT / "docs" / "_tickets_fragment.md"

fragment = frag.read_text(encoding="utf-8")
i = fragment.find("### Final tickets")
assert i >= 0
tickets = fragment[i:].replace(
    "### Final tickets — variant `control`, seed 0",
    "### Final tickets each system wrote — variant `control`, seed 0\n\n"
    "Same alert and control envelope for every system. Scores above are means over all six variants; "
    "these tickets are **control only** so you can read what each architecture actually emitted.",
)

text = doc.read_text(encoding="utf-8")
old = (
    "Artifacts: `runs/published_metrics_bruteforce_seed0.json`, "
    "`runs/f1k_relevance_seed0.json`.\n\n### Answer relevance"
)
new = (
    "Artifacts: `runs/published_metrics_bruteforce_seed0.json`, "
    "`runs/f1k_relevance_seed0.json`.\n\n"
    + tickets
    + "\n### Answer relevance"
)
if old not in text:
    raise SystemExit("anchor not found")
doc.write_text(text.replace(old, new, 1), encoding="utf-8")
frag.unlink(missing_ok=True)
print("ok", doc.stat().st_size)
