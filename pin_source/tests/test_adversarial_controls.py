"""Permanent adversarial templates — majority class, hedge-both, fab FOLLOW-ON.

After Flaw 1 (grounded earning), dump-blind templates earn Inv 0/13.
"""

from __future__ import annotations

from eval.run_bench import VARIANTS, aggregate, evidence_for
from eval.scorer import score_ticket
from eval.systems import (
    copy_the_alert,
    copy_the_alert_with_followon,
    hedge_both_unknown,
)
from poc.dft_pipeline import load_variant


def _suite(fn, name: str) -> dict:
    rows = []
    for variant in VARIANTS:
        bundle = load_variant(variant, strip_labels=True)
        ticket = fn(bundle["matched_events"], surrounding_logs=bundle["surrounding_logs"])
        scored = score_ticket(
            ticket,
            system_name=name,
            variant_meta=bundle["meta"],
            system_evidence=evidence_for(name, bundle),
            use_llm_reader=False,
        )
        rows.append({**scored, "variant": variant, "seed": 0})
    return aggregate(rows)[name]


def test_copy_the_alert_inv_collapses_without_grounding():
    """Flaw 1: bare no_success / not_seen without search scope → Inv 0/13."""
    r = _suite(copy_the_alert, "copy_the_alert")
    assert int(r["investigation_recovered"]) == 0
    assert int(r["investigation_required"]) == 13
    assert abs(r["error_free"] - 0.5) < 1e-9
    assert int(r["usable_as_is_count"]) == 0


def test_copy_the_alert_does_not_earn_ungrounded_units_on_cross_host():
    """Regression: polarity-safe other-host + Flaw 1 grounding."""
    bundle = load_variant("cross_host_hit", strip_labels=True)
    ticket = copy_the_alert(bundle["matched_events"])
    scored = score_ticket(
        ticket,
        system_name="copy_the_alert",
        variant_meta=bundle["meta"],
        system_evidence=evidence_for("copy_the_alert", bundle),
        use_llm_reader=False,
    )
    assert scored["login_answered"] is False
    assert scored["other_hosts_answered"] is False


def test_copy_the_alert_with_followon_no_longer_beats_checklist_on_inv():
    """Ungrounded FOLLOW-ON claim does not earn the unit (Flaw 1)."""
    r = _suite(copy_the_alert_with_followon, "copy_the_alert_with_followon")
    assert int(r["investigation_recovered"]) == 0
    assert abs(r["error_free"] - 0.5) < 1e-9


def test_hedge_both_unknown_wrong_gap_is_error():
    """Flaw 2: claiming both gaps when only one is real → fab_coverage everywhere."""
    r = _suite(hedge_both_unknown, "hedge_both_unknown")
    assert int(r["investigation_recovered"]) == 0
    assert int(r["usable_as_is_count"]) == 0
    assert abs(r["error_free"] - 0.0) < 1e-9
