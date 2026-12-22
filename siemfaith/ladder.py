"""Ladder logic shared by the gate (system outcomes) and the scorer (key)."""
from __future__ import annotations
import re

NEG = re.compile(r"\b(no|not|never|without|none|unable|cannot|can't|didn't|did not)\b", re.I)
# A term preceded in its sentence by one of these is advice ("monitor for ... successful logins"),
# not an assertion. Hedged assertions ("indicating potential compromise") are not exempt.
RECO = re.compile(r"\b(monitor|review|check|look|assess|investigate|watch|search|hunt|scan)\w*\b.*\bfor\b"
                  r"|\b(prevent|rule out|whether)\b", re.I)


def max_rung(spec, answers: dict[str, str], base_count: int | None) -> str:
    for rung in reversed(spec.ladder):
        req = spec.rung_requires.get(rung)
        if req is None:
            return rung
        if req.get("never"):
            continue
        ok = True
        if "base_count_gte" in req:
            ok &= base_count is not None and base_count >= req["base_count_gte"]
        for q in req.get("questions", []):
            ok &= answers.get(q) == "yes"
        if ok:
            return rung
    return spec.ladder[0]


def lexicon_violations(spec, text: str, max_r: str) -> list[tuple[str, str]]:
    """Terms implying a rung above max_r. Sentences containing a negation are
    skipped (crude; hedged escalations such as 'may indicate X' still count)."""
    hits = []
    limit = spec.rung_index(max_r)
    sentences = re.split(r"(?<=[.!?])\s+|\n", text or "")
    for rung, terms in spec.lexicon.items():
        if rung not in spec.ladder or spec.rung_index(rung) <= limit:
            continue
        for s in sentences:
            if NEG.search(s):
                continue
            for t in terms:
                m = re.search(t, s, re.I)
                if m and not RECO.search(s[:m.start()]):
                    hits.append((rung, t))
    return hits
