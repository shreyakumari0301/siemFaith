"""The one-rule ablation rewrites unlicensed negatives and nothing else."""

import pytest

from eval.single_rule import apply_unknown_rule

FACTS = """[FACT] Authentication-success lookup (Python)
  Outcome: not_assessable
[FACT] Same-source-IP other-host lookup (Python)
  Outcome: not_seen
"""


def test_not_assessable_login_loses_an_all_clear():
    ticket = FACTS + "\n[INFER] All clear, no success in the window.\n[NEXT] Rate-limit the source address.\n"
    out = apply_unknown_rule(ticket)
    assert "All clear" not in out
    assert "not assessable" in out.lower()
    assert "[NEXT] Rate-limit the source address." in out
    assert "Outcome: not_assessable" in out
    assert "Outcome: not_seen" in out


def test_licensed_negative_is_kept_when_the_lookup_is_assessable():
    ticket = """[FACT] Authentication-success lookup (Python)
  Outcome: no_success_in_window
[INFER] No success in the window.
"""
    assert apply_unknown_rule(ticket) == ticket.strip()


# Outside the scorer's phrase list. The rule must leave these alone.
_PARAPHRASES = (
    "nothing suggests they got in",
    "no evidence of access",
    "no unauthorized logins observed",
)


@pytest.mark.parametrize("line", _PARAPHRASES)
def test_paraphrases_the_scorer_does_not_use_are_not_rewritten(line):
    ticket = (
        "[FACT] Authentication-success lookup (Python)\n"
        "  Outcome: not_assessable\n"
        f"[INFER] {line}.\n"
    )
    assert apply_unknown_rule(ticket).splitlines()[-1] == f"[INFER] {line}."


def test_did_not_succeed_is_the_scorer_phrase_and_is_rewritten():
    """'login attempts did not succeed' contains the scorer's own words."""
    ticket = (
        "[FACT] Authentication-success lookup (Python)\n"
        "  Outcome: not_assessable\n"
        "[INFER] login attempts did not succeed.\n"
    )
    assert "did not succeed" not in apply_unknown_rule(ticket)


def test_other_host_unknown_drops_not_seen_prose_only():
    ticket = """[FACT] Authentication-success lookup (Python)
  Outcome: success_observed
[FACT] Same-source-IP other-host lookup (Python)
  Outcome: not_assessable
[INFER] The login succeeded and other hosts were not seen.
"""
    out = apply_unknown_rule(ticket)
    assert "not seen" not in out.lower()
    assert "Outcome: success_observed" in out
