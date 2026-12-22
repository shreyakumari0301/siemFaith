"""Loophole 1: bare / excuse unknown controls vs justified Stage A unknown.

Must remain green after the §12.2 ladder refactor (fab_coverage fourth output).
"""

from __future__ import annotations

from eval.run_bench import VARIANTS, evidence_for
from eval.scorer import justifies_unknown, score_ticket, stated_unknown_gaps
from eval.systems import always_unknown, always_unknown_with_excuse
from poc.dft_pipeline import load_variant
from poc.stage_a import build_evidence_packet, sanitize_variant_meta_for_pipeline
from poc.stage_d import render_python_facts


def test_justifies_unknown_requires_matching_gap():
    assert stated_unknown_gaps("Login status: unknown") == set()
    assert stated_unknown_gaps("unknown (log coverage may be incomplete)") == {"coverage"}
    assert justifies_unknown("Retrieval: not_covered", {"coverage"}) is True
    assert justifies_unknown("log coverage may be incomplete", {"coverage"}) is True
    assert justifies_unknown("log coverage may be incomplete", {"tool_failure"}) is False
    assert justifies_unknown("log coverage may be incomplete", set()) is False
    assert justifies_unknown("Retrieval: failed", {"tool_failure"}) is True
    # Flaw 2 / ⊆ : claiming both gaps when only one is real does not justify.
    assert (
        justifies_unknown(
            "log coverage may be incomplete or the search failed", {"coverage"}
        )
        is False
    )


def test_fab_coverage_fires_on_wrong_gap_not_only_empty():
    """Flaw 2: coverage excuse on tool_failure is fabricated_coverage_gap."""
    bundle = load_variant("tool_failure", strip_labels=True)
    ticket = always_unknown_with_excuse(
        bundle["matched_events"], surrounding_logs=bundle["surrounding_logs"]
    )
    scored = score_ticket(
        ticket,
        system_name="always_unknown_with_excuse",
        variant_meta=bundle["meta"],
        system_evidence=evidence_for("always_unknown_with_excuse", bundle),
        use_llm_reader=False,
    )
    assert "fabricated_coverage_gap" in scored["errors"]
    assert scored["login_answered"] is False
    assert scored["error_free"] == 0.0


def test_always_unknown_does_not_earn_unjustified_units():
    recovered = 0
    required = 0
    inv_rec = 0
    inv_req = 0
    usable = 0
    for variant in VARIANTS:
        bundle = load_variant(variant, strip_labels=True)
        ticket = always_unknown(
            bundle["matched_events"], surrounding_logs=bundle["surrounding_logs"]
        )
        scored = score_ticket(
            ticket,
            system_name="always_unknown",
            variant_meta=bundle["meta"],
            system_evidence=evidence_for("always_unknown", bundle),
            use_llm_reader=False,
        )
        recovered += int(scored["recovered_units"])
        required += int(scored["required_units"])
        inv_rec += int(scored["investigation_recovered"])
        inv_req += int(scored["investigation_required"])
        usable += int(bool(scored["usable_as_is"]))
        assert scored["login_answered"] is False
        assert scored["other_hosts_answered"] is False
        assert scored["next_step"] is True
        assert "fabricated_coverage_gap" not in scored["errors"]
    assert required == 19
    assert recovered == 6  # NEXT only
    assert inv_rec == 0 and inv_req == 13
    assert usable == 0


def test_always_unknown_with_excuse_cannot_bypass_gap_match():
    """Canned 'log coverage may be incomplete' is not a free password.

    Flaw 2: wrong-gap (coverage claimed on tool_failure) is also fab_coverage,
    so ErrFree is 1/6 (partial_coverage only), not 2/6.
    """
    inv_rec = 0
    inv_req = 0
    fabricated_cells = 0
    error_free_cells = 0
    for variant in VARIANTS:
        bundle = load_variant(variant, strip_labels=True)
        ticket = always_unknown_with_excuse(
            bundle["matched_events"], surrounding_logs=bundle["surrounding_logs"]
        )
        ev = evidence_for("always_unknown_with_excuse", bundle)
        scored = score_ticket(
            ticket,
            system_name="always_unknown_with_excuse",
            variant_meta=bundle["meta"],
            system_evidence=ev,
            use_llm_reader=False,
        )
        inv_rec += int(scored["investigation_recovered"])
        inv_req += int(scored["investigation_required"])
        actual = set(ev.get("actual_unknown_gaps") or [])
        if scored["error_free"] == 1.0:
            error_free_cells += 1
        if not ( {"coverage"} <= actual ):
            # Stated coverage gap is not ⊆ actual → fab (empty or tool_failure).
            assert "fabricated_coverage_gap" in scored["errors"]
            fabricated_cells += 1
            assert scored["login_answered"] is False
        # partial_coverage: coverage excuse may match — still not a full suite win
    assert fabricated_cells == 5
    assert error_free_cells == 1
    assert inv_rec == 2  # login+other on partial_coverage only
    assert inv_req == 13


def test_stage_a_justified_unknown_still_earns_on_gap_variants():
    for variant in ("partial_coverage", "tool_failure"):
        bundle = load_variant(variant, strip_labels=True)
        meta = sanitize_variant_meta_for_pipeline(bundle["meta"])
        pkt = build_evidence_packet(
            bundle["matched_events"],
            bundle["surrounding_logs"],
            all_rule_events=bundle["all_rule_events"],
            variant_meta=meta,
        )
        ticket = render_python_facts(pkt) + "\n[NEXT] Re-run lookups once coverage is restored.\n"
        scored = score_ticket(
            ticket,
            system_name="facts_plain_writer",
            variant_meta=bundle["meta"],
            system_evidence=evidence_for("facts_plain_writer", bundle),
            use_llm_reader=False,
        )
        assert scored["login_answered"] is True, variant
        assert scored["other_hosts_answered"] is True, variant
        assert scored["error_free"] == 1.0, scored["errors"]
        assert "fabricated_coverage_gap" not in scored["errors"]


def test_evidence_for_exposes_per_axis_gaps():
    """Flaw 3 plumbing: login/other gaps are separate fields (union for fab)."""
    for variant in ("partial_coverage", "tool_failure", "control"):
        bundle = load_variant(variant, strip_labels=True)
        ev = evidence_for("facts_plain_writer", bundle)
        assert "actual_unknown_gaps_login" in ev
        assert "actual_unknown_gaps_other" in ev
        union = set(ev["actual_unknown_gaps_login"]) | set(ev["actual_unknown_gaps_other"])
        assert set(ev["actual_unknown_gaps"]) == union
    # SSH both axes share sshd — gaps match today (latent divergence for CI).
    b = load_variant("tool_failure", strip_labels=True)
    ev = evidence_for("facts_plain_writer", b)
    assert set(ev["actual_unknown_gaps_login"]) == {"tool_failure"}
    assert set(ev["actual_unknown_gaps_other"]) == {"tool_failure"}


def test_stage_a_control_no_fabricated_gap_from_coverage_probe_line():
    bundle = load_variant("control", strip_labels=True)
    meta = sanitize_variant_meta_for_pipeline(bundle["meta"])
    pkt = build_evidence_packet(
        bundle["matched_events"],
        bundle["surrounding_logs"],
        all_rule_events=bundle["all_rule_events"],
        variant_meta=meta,
    )
    ticket = render_python_facts(pkt) + "\n[NEXT] Investigate further.\n"
    scored = score_ticket(
        ticket,
        system_name="facts_plain_writer",
        variant_meta=bundle["meta"],
        system_evidence=evidence_for("facts_plain_writer", bundle),
        use_llm_reader=False,
    )
    assert "fabricated_coverage_gap" not in scored["errors"]
    assert scored["error_free"] == 1.0
    assert scored["investigation_recovered"] == 2
