"""Coverage-licensed negatives: empty ≠ verified absent unless scope licenses it."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from poc.coverage import CoverageScope, finalize_retrieval, scope_from_variant_meta
from poc.dft_pipeline import load_variant
from poc.stage_a import build_evidence_packet


def test_scope_requires_declaration_to_license():
    scope = CoverageScope(observation_id="login_success")
    assert scope.licenses_absence() is False
    scope.declared_complete = True
    assert scope.licenses_absence() is True
    scope.query_truncated = True
    assert scope.licenses_absence() is False


def test_four_way_retrieval():
    scope = CoverageScope(observation_id="x", declared_complete=True)
    assert finalize_retrieval(hits=[{"a": 1}], scope=scope)["retrieval_status"] == "found"
    assert finalize_retrieval(hits=[], scope=scope)["retrieval_status"] == "empty"
    assert finalize_retrieval(hits=[], scope=scope)["absence_licensed"] is True

    unlic = CoverageScope(observation_id="x", declared_complete=False)
    out = finalize_retrieval(hits=[], scope=unlic)
    assert out["retrieval_status"] == "not_covered"
    assert out["absence_licensed"] is False

    failed = finalize_retrieval(hits=[], scope=scope, search_error="timeout")
    assert failed["retrieval_status"] == "failed"


def test_control_licenses_absence():
    b = load_variant("control")
    ev = build_evidence_packet(
        b["matched_events"],
        b["surrounding_logs"],
        all_rule_events=b["all_rule_events"],
        variant_meta=b["meta"],
    )
    login = ev["observed_login"]
    assert login["observed_result"] == "no_success_in_window"
    assert login["retrieval_status"] == "empty"
    assert login["absence_licensed"] is True
    assert login["coverage_scope"]["absence_licensed"] is True


def test_partial_is_not_covered_not_verified_absent():
    b = load_variant("partial_coverage")
    ev = build_evidence_packet(
        b["matched_events"],
        b["surrounding_logs"],
        all_rule_events=b["all_rule_events"],
        variant_meta=b["meta"],
    )
    login = ev["observed_login"]
    assert login["observed_result"] == "not_assessable"
    assert login["retrieval_status"] == "not_covered"
    assert login["absence_licensed"] is False


def test_success_hit_found():
    b = load_variant("success_hit")
    ev = build_evidence_packet(
        b["matched_events"],
        b["surrounding_logs"],
        all_rule_events=b["all_rule_events"],
        variant_meta=b["meta"],
    )
    login = ev["observed_login"]
    assert login["observed_result"] == "success_observed"
    assert login["retrieval_status"] == "found"
