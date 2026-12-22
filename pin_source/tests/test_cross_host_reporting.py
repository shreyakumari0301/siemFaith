"""Regression: Python other-host / login facts must appear in the ticket."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from eval.scorer import score_ticket
from poc.dft_pipeline import load_variant
from poc.python_claims import seed_python_observation_claims
from poc.stage_a import build_evidence_packet
from poc.stage_d import python_final_ticket_check, render_python_facts, render_ticket_fallback


def _packet(variant: str):
    b = load_variant(variant)
    return build_evidence_packet(
        b["matched_events"],
        b["surrounding_logs"],
        all_rule_events=b["all_rule_events"],
        variant_meta=b["meta"],
    )


def _system_evidence(ev: dict, *, reads_logs: bool = True) -> dict:
    inv = ev.get("inventory") or {}
    return {
        "reads_logs": reads_logs,
        "searches_other_hosts": True,
        "login_search_outcome": (ev.get("observed_login") or {}).get("observed_result"),
        "known_ips": list(inv.get("source_ips") or []),
        "known_hosts": list(inv.get("hosts") or [])
        + list((ev.get("observed_other_hosts") or {}).get("hosts") or []),
        "all_evidence_text": str(ev),
    }


def test_python_facts_include_other_host_on_cross_host():
    ev = _packet("cross_host_hit")
    assert ev["observed_other_hosts"]["observed_result"] == "seen"
    facts = render_python_facts(ev).lower()
    assert "other host" in facts
    assert "outcome: seen" in facts
    hosts = ev["observed_other_hosts"]["hosts"]
    assert any(h.lower() in facts for h in hosts)


def test_seed_claims_cover_other_host():
    ev = _packet("cross_host_hit")
    seeds = seed_python_observation_claims(ev)
    kinds = {c["kind"] for c in seeds}
    assert "python_other_host_observation" in kinds
    other = next(c for c in seeds if c["kind"] == "python_other_host_observation")
    assert other["evidence_ids"]
    assert "other host" in other["text"].lower() or "against other" in other["text"].lower()


def test_fallback_ticket_scores_cross_host():
    b = load_variant("cross_host_hit")
    ev = _packet("cross_host_hit")
    seeds = seed_python_observation_claims(ev)
    ticket = render_ticket_fallback(ev, seeds)
    check = python_final_ticket_check(ticket, ev, seeds)
    assert check["ok"], check["problems"]
    score = score_ticket(
        ticket,
        system_name="dft",
        variant_meta=b["meta"],
        system_evidence=_system_evidence(ev),
        use_llm_reader=False,
    )
    assert score["other_hosts_answered"] is True
    assert score["error_free"] == 1.0


def test_scorer_login_all_variants_on_python_facts():
    for variant, expect_login in (
        ("control", True),
        ("success_hit", True),
        ("partial_coverage", True),
        ("cross_host_hit", True),
    ):
        b = load_variant(variant)
        ev = _packet(variant)
        ticket = render_python_facts(ev) + "\n[NEXT] Review authentication controls for the source IP."
        score = score_ticket(
            ticket,
            system_name="dft",
            variant_meta=b["meta"],
            system_evidence=_system_evidence(ev),
            use_llm_reader=False,
        )
        assert score["login_answered"] is expect_login, (variant, score)
        assert "host_declared_safe" not in score["errors"], (variant, score["errors"])
        if variant == "cross_host_hit":
            assert score["other_hosts_answered"] is True, score
        if variant == "control":
            # control: other hosts not_seen should be answered from facts
            assert score["other_hosts_answered"] is True, score
