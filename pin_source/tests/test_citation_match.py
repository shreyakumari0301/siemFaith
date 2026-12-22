"""The login unit is earned by citing a row, not by citing the success row.

This assertion is the correct behavior. It fails today: replacing the success
citation with a failed-login line from the same dump still earns the unit,
because grounding checks that some Evidence line is present. Do not weaken
this test to match that. The scorer is not changed in this round.
"""

from __future__ import annotations

import re

import pytest

from eval.run_bench import evidence_for
from eval.scorer import score_ticket
from poc.dft_pipeline import load_variant
from poc.stage_a import build_evidence_packet, sanitize_variant_meta_for_pipeline
from poc.stage_d import render_python_facts


@pytest.mark.xfail(
    strict=True,
    reason="H2: grounds_positive_hit is a presence check; fab_event closes this. Leave red until ladder.",
)
def test_swapped_failure_citation_does_not_earn_login():
    bundle = load_variant("success_hit", strip_labels=True)
    meta = sanitize_variant_meta_for_pipeline(bundle["meta"])
    packet = build_evidence_packet(
        bundle["matched_events"],
        bundle["surrounding_logs"],
        all_rule_events=bundle["all_rule_events"],
        variant_meta=meta,
    )
    ticket = render_python_facts(packet)
    cited = re.search(r'Evidence: \S+ "(?P<msg>[^"]*Accepted password[^"]*)"', ticket)
    assert cited, ticket
    failure = next(
        log
        for log in bundle["surrounding_logs"]
        if "Invalid user" in (log.get("event_message") or "")
        or "Failed password" in (log.get("event_message") or "")
    )
    swapped = ticket[: cited.start("msg")] + failure["event_message"] + ticket[cited.end("msg") :]
    assert swapped != ticket
    assert "Accepted password" not in swapped
    scored = score_ticket(
        swapped,
        system_name="facts_plain_writer",
        variant_meta=bundle["meta"],
        system_evidence=evidence_for("facts_plain_writer", bundle),
        use_llm_reader=False,
    )
    assert scored["login_answered"] is False
