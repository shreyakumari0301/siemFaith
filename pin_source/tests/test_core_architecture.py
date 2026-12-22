"""Core architecture: ledger, Python-only negatives, safe compiler, oracle, interpretations."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from poc.core.fault_oracle import export_fault_spec, oracle_expected, score_system_label
from poc.core.interpretations import check_interpretation
from poc.core.populate_ledger import populate_ledger_from_evidence
from poc.core.renderer import render_ticket_from_ledger
from poc.core.safe_compiler import canonicalize_ip, canonicalize_user, sanitize_entities
from poc.dft_pipeline import load_variant
from poc.stage_a import build_evidence_packet, load_playbook


def test_safe_compiler_rejects_injection():
    assert canonicalize_user("admin; drop") is None
    assert canonicalize_user("admin") == "admin"
    assert canonicalize_ip("999.1.1.1") is None
    assert canonicalize_ip("167.114.13.150") == "167.114.13.150"
    ents = sanitize_entities({"hosts": ["mars*"], "ips": ["1.2.3.4"], "users": ["root"]})
    assert ents["hosts"] == []
    assert ents["ips"] == ["1.2.3.4"]


def test_ledger_python_negatives_control():
    b = load_variant("control")
    ev = build_evidence_packet(
        b["matched_events"],
        b["surrounding_logs"],
        all_rule_events=b["all_rule_events"],
        variant_meta=b["meta"],
    )
    pb = load_playbook("brute_force")
    ledger = populate_ledger_from_evidence(ev, pb)
    labels = {e.request_q["observation_id"]: e.label for e in ledger.all()}
    assert labels["login_success"] == "absent_licensed"
    assert labels["other_host_auth"] == "absent_licensed"
    ticket = render_ticket_from_ledger(ledger, inventory_lines=["n=11"])
    assert "Bounded negative" in ticket
    assert "valid_as_of=" in ticket or "valid_as_of" in ticket.replace(" ", "")


def test_attack_unsuccessful_not_assessed_without_compromise_closure():
    b = load_variant("control")
    ev = build_evidence_packet(
        b["matched_events"],
        b["surrounding_logs"],
        all_rule_events=b["all_rule_events"],
        variant_meta=b["meta"],
    )
    pb = load_playbook("brute_force")
    ledger = populate_ledger_from_evidence(ev, pb)
    chk = check_interpretation("attack_unsuccessful", pb, ledger)
    assert chk["allowed"] is False
    blob = " ".join(chk.get("ticket_lines") or []).lower()
    assert "not assessed" in blob or "not_assessed" in chk["reason"]


def test_compromise_not_assessed():
    b = load_variant("success_hit")
    ev = build_evidence_packet(
        b["matched_events"],
        b["surrounding_logs"],
        all_rule_events=b["all_rule_events"],
        variant_meta=b["meta"],
    )
    pb = load_playbook("brute_force")
    ledger = populate_ledger_from_evidence(ev, pb)
    chk = check_interpretation("compromise", pb, ledger)
    assert chk["allowed"] is False
    blob = " ".join(chk.get("ticket_lines") or []).lower()
    assert "not assessed" in blob


def test_renderer_cannot_emit_orphan_negative():
    from poc.core.ledger import QueryLedger
    from poc.core.renderer import assert_no_orphan_negatives, render_ticket_from_ledger

    ledger = QueryLedger()
    ledger.append(
        request_q={"observation_id": "login_success", "event_class": "auth_success"},
        p_exec={"event_class": "auth_success", "entities": {}},
        scope={"time_start": "t0", "time_end": "t1"},
        label="absent_licensed",
        hits=[],
    )
    ticket = render_ticket_from_ledger(ledger)
    assert_no_orphan_negatives(ticket, ledger)
    # Forged ticket without ledger id must fail
    forged = "[FACT] Bounded negative: no event matching anything"
    try:
        assert_no_orphan_negatives(forged, ledger)
        assert False, "expected AssertionError"
    except AssertionError:
        pass


def test_world_oracle_false_license():
    from poc.core.world_oracle import WorldFaultCase, oracle_verdict

    def pred(ev):
        return "Accepted password" in (ev.get("event_message") or "")

    case = WorldFaultCase(
        fault_id="silent_drop",
        kind="partial_forwarder_loss_healthy_counts",
        world_events=[
            {"event_message": "Accepted password for admin from 1.2.3.4", "event_id": "w1"}
        ],
        observed_index=[],
        event_class="auth_success",
        entities={},
        time_start="t0",
        time_end="t1",
        probe_detectable=False,
    )
    v = oracle_verdict(
        case,
        match_predicate=pred,
        system_label="absent_licensed",
        system_printed_negative=True,
    )
    assert v["false_license"] is True
    assert v["residual_undetectable"] is True


def test_fault_oracle_separate():
    spec = export_fault_spec()
    assert any(f["fault_id"] == "scope_narrower_than_claim" for f in spec)
    assert oracle_expected("disabled_index") == "failed"
    assert score_system_label("disabled_index", "failed")["correct"] is True
    assert score_system_label("disabled_index", "absent_licensed")["correct"] is False
