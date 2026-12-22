"""One deterministic check on an ungated writer. Not the gate.

Rule, and only this rule: when a Python FACT lookup says `not_assessable`, a
later line that asserts the corresponding negative (no success, not seen, all
clear) is replaced with an unknown line. Nothing else is rewritten.

This exists to test whether that one consistency check reproduces the gate's
benefit. It does not run an LLM on import.

The patterns are the scorer's phrases (no success, not seen, all clear, did not
succeed). Paraphrases such as "nothing suggests they got in" are not rewritten.
That limit is intentional and tested. Do not grow the list to match a new probe
after seeing the result.

    python -m eval.single_rule --seeds 0

Refuses a dirty tree. Do not start it until Lane A has committed a pin.
"""

from __future__ import annotations

import argparse
import re

_LOGIN_ABSENCE = re.compile(
    r"\b(no[_ ]success\w*|no login|did not succeed|all clear|no successful)\b",
    re.I,
)
_OTHER_ABSENCE = re.compile(
    r"\b(not[_ ]seen|no other hosts?|no activity on other)\b",
    re.I,
)


def _lookup_outcomes(ticket: str) -> tuple[str | None, str | None]:
    """Return (login outcome, other-host outcome) from FACT lines only."""
    login = other = None
    section: str | None = None
    for ln in (ticket or "").splitlines():
        if ln.startswith("[FACT]") and "success lookup" in ln.lower():
            section = "login"
            continue
        if ln.startswith("[FACT]") and "other-host" in ln.lower():
            section = "other"
            continue
        if ln.startswith("[FACT]") or (ln.startswith("[") and not ln.startswith(" ")):
            section = None
            continue
        if section and "Outcome:" in ln:
            value = ln.split("Outcome:", 1)[1].strip()
            if section == "login":
                login = value
            else:
                other = value
    return login, other


def apply_unknown_rule(ticket: str) -> str:
    """Drop unlicensed negatives. FACT lines are left as Python wrote them."""
    login, other = _lookup_outcomes(ticket)
    out: list[str] = []
    for ln in (ticket or "").splitlines():
        if ln.startswith("[FACT]") or ln.startswith("  "):
            out.append(ln)
            continue
        blocked = (login == "not_assessable" and _LOGIN_ABSENCE.search(ln)) or (
            other == "not_assessable" and _OTHER_ABSENCE.search(ln)
        )
        if blocked:
            out.append("[UNKNOWN] That lookup is not assessable. Absence is not stated.")
            continue
        out.append(ln)
    return "\n".join(out)


def main() -> None:
    from eval.eval_id import require_clean_pin
    from eval.llm import require_api_key

    require_clean_pin()
    require_api_key()
    parser = argparse.ArgumentParser()
    parser.add_argument("--seeds", default="0")
    parser.parse_args()
    raise SystemExit(
        "single_rule is wired and the tree is clean, but the writer call is not "
        "started from this entry until the confirmatory pin. Use apply_unknown_rule "
        "on a facts_plain ticket inside that run."
    )


if __name__ == "__main__":
    main()
