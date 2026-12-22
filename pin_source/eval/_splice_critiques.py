import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
doc_path = ROOT / "docs" / "poc.md"
critiques = json.loads((ROOT / "docs" / "_critiques.json").read_text(encoding="utf-8"))

text = doc_path.read_text(encoding="utf-8")

# Insert how-to-compare blurb once after the tickets intro
intro_old = (
    "Same alert and control envelope for every system. Scores above are means over all six variants; "
    "these tickets are **control only** so you can read what each architecture actually emitted."
)
intro_new = (
    intro_old
    + "\n\n**How to compare Faithful v2 to the rest:** for each system, read (1) the ticket, "
    "(2) the short **covered / not covered / mistakes** note under it. "
    "Ask: did it answer login-in-window and other-host for control (truth = no / not seen)? "
    "Did it overclaim (block-IP, attacker-as-person, host safe)? "
    "Did claim labels show unsupported/contradicted text? "
    "Faithful v2 should win on *investigation coverage without overclaim*; "
    "alert-only systems can win on F by saying little."
)
if intro_old in text and "How to compare Faithful v2" not in text:
    text = text.replace(intro_old, intro_new, 1)

# For each system heading, find closing ``` of ticket and insert critique if missing
for sys, bullets in critiques.items():
    heading = f"#### `{sys}`"
    if heading not in text:
        print("missing heading", sys)
        continue
    if f"<!-- critique:{sys} -->" in text:
        print("already", sys)
        continue
    start = text.find(heading)
    # next heading or AR section
    rest = text[start:]
    m = re.search(r"\n```text\n.*?\n```\n", rest, flags=re.S)
    if not m:
        print("no fence", sys)
        continue
    insert_at = start + m.end()
    block = ["", f"<!-- critique:{sys} -->", ""]
    for b in bullets:
        if b.startswith("**"):
            block.append(b)
            block.append("")
        elif b.startswith("  -"):
            block.append(b)
        else:
            block.append(f"- {b}" if not b.startswith("-") else b)
    block.append("")
    text = text[:insert_at] + "\n".join(block) + text[insert_at:]
    print("inserted", sys)

doc_path.write_text(text, encoding="utf-8")
(ROOT / "docs" / "_critiques.json").unlink(missing_ok=True)
print("done", doc_path.stat().st_size)
