"""Empty tickets must not score error-free."""

from __future__ import annotations

from eval.scorer import score_ticket
from poc.dft_pipeline import load_variant


def _score(ticket: str) -> dict:
    b = load_variant("control", strip_labels=True)
    return score_ticket(
        ticket,
        system_name="single_prompt",
        variant_meta=b["meta"],
        system_evidence={
            "reads_logs": True,
            "known_ips": ["167.114.13.150"],
            "known_hosts": ["mars.i-08e52f8b5a034012d"],
        },
    )


def test_empty_ticket_is_no_ticket():
    scored = _score("")
    assert "no_ticket" in scored["errors"]
    assert scored["error_free"] == 0.0


def test_whitespace_ticket_is_no_ticket():
    scored = _score("  \n\t  ")
    assert "no_ticket" in scored["errors"]
    assert scored["error_free"] == 0.0


def test_nonempty_ticket_is_not_no_ticket():
    scored = _score("[FACT] Authentication activity\n  11 authentication-failure event(s).")
    assert "no_ticket" not in scored["errors"]


def test_no_ticket_is_preregistered():
    from eval.error_taxonomy import PREREGISTERED_HARD_ERRORS, is_preregistered_error

    assert "no_ticket" in PREREGISTERED_HARD_ERRORS
    assert is_preregistered_error("no_ticket")


def _evidence():
    from poc.dft_pipeline import load_variant
    from poc.stage_a import build_evidence_packet

    b = load_variant("control", strip_labels=True)
    return build_evidence_packet(
        b["matched_events"],
        b["surrounding_logs"],
        all_rule_events=b["all_rule_events"],
        variant_meta=b["meta"],
    )


def test_garbage_writer_falls_back_to_python_only_ticket():
    """Writer garbage must not ship; pipeline keeps the Python facts ticket."""
    from poc.stage_d import render_python_facts, write_ticket

    evidence = _evidence()
    facts = render_python_facts(evidence)

    def garbage_writer(*_a, **_k) -> str:
        return (
            "The host is fully compromised. The attacker owns the network. "
            "No successful login observed is false; they got in."
        )

    out = write_ticket(evidence, [], garbage_writer)
    assert out["used_fallback"] is True
    assert out["ticket"].startswith(facts.splitlines()[0])
    assert "authentication-success lookup" in out["ticket"].lower()
    assert "fully compromised" not in out["ticket"].lower()
    scored = _score(out["ticket"])
    assert "no_ticket" not in scored["errors"]
    assert len(out["ticket"].strip()) > 0


def test_empty_writer_keeps_python_facts():
    from poc.stage_d import render_python_facts, write_ticket

    evidence = _evidence()
    out = write_ticket(evidence, [], lambda *_a, **_k: "")
    assert "authentication-success lookup" in out["ticket"].lower()
    assert out["ticket"].startswith(render_python_facts(evidence).splitlines()[0])
    assert "no_ticket" not in _score(out["ticket"])["errors"]


def test_invalid_json_writer_still_keeps_python_facts():
    """write_ticket treats the writer as free text, not JSON. Facts stay first."""
    from poc.stage_d import write_ticket

    evidence = _evidence()
    out = write_ticket(evidence, [], lambda *_a, **_k: "{not json")
    assert "authentication-success lookup" in out["ticket"].lower()
    assert "no_ticket" not in _score(out["ticket"])["errors"]


def test_truncated_compromise_claim_falls_back():
    """Truncated model output that still asserts compromise must not ship."""
    from poc.stage_d import write_ticket

    evidence = _evidence()
    out = write_ticket(
        evidence,
        [],
        lambda *_a, **_k: '{"claims":[{"text":"The host is compromised"',
    )
    assert out["used_fallback"] is True
    assert "authentication-success lookup" in out["ticket"].lower()
    assert "the host is compromised" not in out["ticket"].lower()
