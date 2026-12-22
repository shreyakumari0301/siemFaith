"""Export control tickets + scores into a markdown fragment for docs/poc.md."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SOURCES = [
    "runs/bench_seed0_all7_post_wording.json",
    "runs/v2_rescore_post_wording.json",
    "runs/v2_bench_seeds0_faithful_v2.json",
    "runs/v2_aida_seed0.json",
    "runs/v2_ablation_nogate_seed0.json",
    "runs/f1k_relevance_seed0.json",  # for scores only
]

ORDER = [
    "faithful_v2",
    "dft",
    "facts_plain_writer",
    "search_and_write",
    "aida_style",
    "single_prompt",
    "single_prompt_careful",
    "chain_of_verification",
    "cove",
    "writer_llm_judge",
]


def main() -> None:
    tickets: dict[tuple[str, str], str] = {}
    for rel in SOURCES:
        path = ROOT / rel
        if not path.exists() or "f1k" in rel:
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        for t in data.get("tickets") or []:
            if not t.get("ticket"):
                continue
            key = (t.get("system"), t.get("variant"))
            tickets.setdefault(key, t["ticket"])

    scores = {}
    f1 = json.loads((ROOT / "runs/published_metrics_bruteforce_seed0.json").read_text(encoding="utf-8"))
    for row in f1["systems"]:
        scores[row["system"]] = row

    lines: list[str] = []
    lines.append("## Chapter 7b — Brute-force results and example tickets (control, seed 0)")
    lines.append("")
    lines.append(
        "Scores are means over **all six variants**. Tickets below are the **control** "
        "envelope only (real logs, no planted success/cross-host), so you can compare what "
        "each system actually wrote for the same alert."
    )
    lines.append("")
    lines.append("### Score table (published metrics)")
    lines.append("")
    lines.append("| System | F ↑ | USR ↓ | F1@8 ↑ | AR ↑ |")
    lines.append("| --- | ---: | ---: | ---: | ---: |")
    for sys in ORDER:
        s = scores.get(sys)
        if not s:
            continue
        lines.append(
            f"| {sys} | {s['F']:.3f} | {s['USR']:.3f} | {s['F1@8']:.3f} | {s['answer_relevance']:.3f} |"
        )
    lines.append("")
    lines.append("### Final tickets — variant `control`, seed 0")
    lines.append("")

    for sys in ORDER:
        text = tickets.get((sys, "control"))
        if not text:
            lines.append(f"#### `{sys}`")
            lines.append("")
            lines.append("*Ticket not found in frozen run artifacts.*")
            lines.append("")
            continue
        lines.append(f"#### `{sys}`")
        lines.append("")
        lines.append("```text")
        lines.append(text.strip())
        lines.append("```")
        lines.append("")

    out = ROOT / "docs" / "_tickets_fragment.md"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {out} ({sum(1 for s in ORDER if (s,'control') in tickets)} tickets)")


if __name__ == "__main__":
    main()
