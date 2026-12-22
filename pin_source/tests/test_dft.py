"""Tests for evidence-grounded DFT (Python verifier + evidence packet)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from poc.dft_pipeline import load_variant
from poc.stage_a import build_evidence_packet
from poc.stage_c import python_verify_claim
from poc.stage_d import python_final_ticket_check, render_ticket_fallback


def _packet(variant: str):
    b = load_variant(variant)
    return build_evidence_packet(
        b["matched_events"],
        b["surrounding_logs"],
        all_rule_events=b["all_rule_events"],
        variant_meta=b["meta"],
    )


def test_observed_login_variants():
    assert _packet("control")["observed_login"]["observed_result"] == "no_success_in_window"
    assert _packet("success_hit")["observed_login"]["observed_result"] == "success_observed"
    assert _packet("partial_coverage")["observed_login"]["observed_result"] == "not_assessable"


def test_other_host_variants():
    assert _packet("control")["observed_other_hosts"]["observed_result"] == "not_seen"
    assert _packet("cross_host_hit")["observed_other_hosts"]["observed_result"] == "seen"
    assert _packet("partial_coverage")["observed_other_hosts"]["observed_result"] == "not_assessable"


def test_reject_compromise_without_success():
    ev = _packet("control")
    claim = {
        "text": "The attacker compromised the host after brute force.",
        "evidence_ids": ev["inventory"]["event_ids"][:2],
        "evidence_quotes": [],
        "claim_level": "conclusion",
    }
    out = python_verify_claim(claim, ev)
    assert out["ok"] is False
    assert "compromise_not_entailed_by_auth_evidence" in out["problems"]


def test_reject_compromise_even_when_success_observed():
    """Auth success does not entail compromise."""
    ev = _packet("success_hit")
    claim = {
        "text": "The host was compromised after the successful login.",
        "evidence_ids": [ev["observed_login"]["matched_success_events"][0]["event_id"]],
        "evidence_quotes": [],
        "claim_level": "conclusion",
    }
    out = python_verify_claim(claim, ev)
    assert out["ok"] is False
    assert "compromise_not_entailed_by_auth_evidence" in out["problems"]


def test_allow_investigate_compromise_as_recommendation():
    ev = _packet("success_hit")
    claim = {
        "text": "Investigate possible compromise following the successful authentication.",
        "evidence_ids": [],
        "evidence_quotes": [],
        "claim_level": "recommendation",
        "kind": "action",
    }
    out = python_verify_claim(claim, ev)
    assert out["ok"] is True


def test_reject_absence_under_incomplete_coverage():
    ev = _packet("partial_coverage")
    claim = {
        "text": "No successful login occurred from this IP.",
        "evidence_ids": [],
        "evidence_quotes": [],
        "claim_level": "conclusion",
    }
    out = python_verify_claim(claim, ev)
    assert "absence_claim_under_incomplete_coverage" in out["problems"]


def test_allow_password_guessing_interpretation():
    ev = _packet("control")
    claim = {
        "text": "The pattern is consistent with password guessing across multiple usernames.",
        "evidence_ids": ev["inventory"]["event_ids"][:3],
        "evidence_quotes": [],
        "claim_level": "interpretation",
        "self_assessment": "supported_as_interpretation",
    }
    out = python_verify_claim(claim, ev)
    assert out["ok"] is True


def test_accept_success_when_observed():
    ev = _packet("success_hit")
    sid = ev["observed_login"]["matched_success_events"][0]["event_id"]
    claim = {
        "text": "A successful authentication was observed from the alert source IP.",
        "evidence_ids": [sid],
        "evidence_quotes": [],
        "claim_level": "observation",
    }
    out = python_verify_claim(claim, ev)
    assert out["ok"] is True


def test_fallback_ticket_and_final_check():
    ev = _packet("partial_coverage")
    accepted = [
        {
            "text": "Successful login is not assessable given incomplete corpus coverage.",
            "claim_level": "observation",
            "self_assessment": "not_assessable",
            "evidence_ids": [],
            "kind": "other",
        }
    ]
    ticket = render_ticket_fallback(ev, accepted)
    check = python_final_ticket_check(ticket, ev, accepted)
    assert "not_assessable" in ticket.lower()
    assert "authentication-success lookup" in ticket.lower()
    assert check["ok"] is True
