"""Fairness / consistency guards for cross-system comparison."""

from __future__ import annotations

import ast
import inspect

from eval import llm
from eval.claim_faithfulness import LOG_SYSTEMS, evidence_surface_for_system
from eval.run_bench import evidence_for
from eval.scorer import score_ticket
from eval.systems import (
    CHECKLIST_INSTRUCTION,
    DUMP_IN_PROMPT_SYSTEMS,
    FULL_DUMP_SYSTEMS,
    SEARCH_HIT_SYSTEMS,
    STAGE_A_FACT_SYSTEMS,
    SYSTEMS,
    TASK_CONTRACT,
    contract_writer,
    single_prompt,
    single_prompt_checklist,
)
from poc.dft_pipeline import load_variant
from systems.common import case as common_case


def test_writer_temperature_is_zero_and_shared():
    assert llm.WRITER_TEMPERATURE == 0.0
    assert llm.DEFAULT_TEMPERATURE == llm.WRITER_TEMPERATURE


def test_aida_judge_uses_writer_temperature():
    import eval.aida_style as aida

    src = inspect.getsource(aida.aida_style)
    assert "temperature=0.2" not in src
    assert "WRITER_TEMPERATURE" in src


def test_task_contract_is_variant_invariant_and_shared():
    assert "contract_writer" in SYSTEMS
    assert "contract_writer" in DUMP_IN_PROMPT_SYSTEMS
    assert TASK_CONTRACT == CHECKLIST_INSTRUCTION
    src = inspect.getsource(contract_writer)
    assert "with_contract=True" in src or "TASK_CONTRACT" in inspect.getsource(single_prompt)
    # Standing SOC questions — no per-variant wording.
    assert "FOLLOW-ON" in TASK_CONTRACT
    assert "log sources and time window" in TASK_CONTRACT
    # Naive product prompt must NOT carry the contract.
    naive = inspect.getsource(single_prompt)
    assert "with_contract: bool = False" in naive
    # Checklist dissolved into the contract (alias, not a distinct method).
    assert "single_prompt_checklist" in SYSTEMS
    assert "Deprecated alias of contract_writer" in inspect.getsource(single_prompt_checklist)


def test_search_hit_vs_dump_in_prompt_split():
    assert SEARCH_HIT_SYSTEMS == frozenset({"search_and_write", "aida_style"})
    assert SEARCH_HIT_SYSTEMS.isdisjoint(DUMP_IN_PROMPT_SYSTEMS)
    assert SEARCH_HIT_SYSTEMS <= FULL_DUMP_SYSTEMS
    assert "single_prompt" in DUMP_IN_PROMPT_SYSTEMS
    assert "aida_style" not in DUMP_IN_PROMPT_SYSTEMS
    assert STAGE_A_FACT_SYSTEMS <= FULL_DUMP_SYSTEMS


def test_evidence_for_modes():
    b = load_variant("control", strip_labels=True)
    dump = evidence_for("single_prompt", b)
    search = evidence_for("aida_style", b)
    stage = evidence_for("faithful_v2", b)
    assert dump["evidence_mode"] == "dump_in_prompt"
    assert search["evidence_mode"] == "search_hits"
    assert stage["evidence_mode"] == "stage_a_facts"
    assert dump["reads_logs"] and search["reads_logs"] and stage["reads_logs"]


def test_claim_adjudicator_gives_logs_to_fair_baselines():
    assert "single_prompt" in LOG_SYSTEMS
    assert "cove" in LOG_SYSTEMS
    assert "aida_style" in LOG_SYSTEMS
    b = load_variant("control", strip_labels=True)
    surface = evidence_surface_for_system("single_prompt", b)
    assert "SURROUNDING LOGS" in surface
    assert "alert-only" not in surface.lower()


def test_required_fact_recall_and_silence():
    b = load_variant("success_hit", strip_labels=True)
    meta = b["meta"]
    ev = {
        "reads_logs": True,
        "searches_other_hosts": True,
        "stage_a_resolved": False,
        "login_search_outcome": "success_observed",
        "known_ips": [b["matched_events"][0].get("source_ip")],
        "known_hosts": [b["matched_events"][0].get("host")],
        "all_evidence_text": "",
    }
    silent = score_ticket(
        "[FACT] Multiple failed SSH attempts observed.\n[NEXT] Block the source IP.",
        system_name="single_prompt",
        variant_meta=meta,
        system_evidence=ev,
        use_llm_reader=False,
    )
    assert silent["error_free"] == 1.0
    assert silent["login_answered"] is False
    assert silent["required_fact_recall"] < 1.0
    # HeadFair can still look strong when NEXT fires without Login/Other.
    assert silent["headline_fair"] >= silent["headline_rfr"]
    assert silent["headline_rfr"] < 0.5  # primary rank kills silence
    assert "usefulness_fair" in silent


def test_checklist_login_succeeded_phrase():
    b = load_variant("success_hit", strip_labels=True)
    meta = b["meta"]
    host = b["matched_events"][0].get("host")
    ip = b["matched_events"][0].get("source_ip")
    scored = score_ticket(
        f"[FACT] login outcome in the investigation window: succeeded\n"
        f"  Evidence: Accepted password for admin from {ip} at 14:57:17\n"
        f"[FACT] whether the same source IP hit other hosts: not_seen\n"
        f"  Searched sshd / linux_secure hosts=[{host!r}] "
        f"window=2018-08-20 14:24:09..2018-08-20 15:24:17\n"
        f"[NEXT] Block {ip} on {host}.\n",
        system_name="contract_writer",
        variant_meta=meta,
        system_evidence={
            "reads_logs": True,
            "searches_other_hosts": True,
            "stage_a_resolved": False,
            "login_search_outcome": "success_observed",
            "known_ips": [ip],
            "known_hosts": [host],
            "all_evidence_text": "",
        },
        use_llm_reader=False,
    )
    assert scored["login_answered"] is True
    assert scored["other_hosts_answered"] is True
    assert scored["named_host_ip"] is True


def test_systems_common_not_alert_only():
    assert "alert only" not in common_case.ANALYST_ROLE.lower()
    assert "surrounding" in common_case.ANALYST_ROLE.lower()
    assert hasattr(common_case, "evidence_blob")


def test_run_aida_indent_parses():
    from pathlib import Path

    path = Path(__file__).resolve().parents[1] / "eval" / "run_aida.py"
    ast.parse(path.read_text(encoding="utf-8"))


def test_aggregate_head_rfr_is_suite_product():
    """HeadRFR must be suite ErrFree × suite RFR, not mean of per-ticket products."""
    from eval.run_bench import aggregate

    # 3 perfect + 3 zero-ef with partial RFR → mean(ef×rfr)=0.5 but suite product≈0.32
    rows = []
    for i in range(3):
        rows.append(
            {
                "system": "checklist",
                "error_free": 1.0,
                "login_answered": True,
                "other_hosts_answered": True,
                "next_step": True,
                "recovered_units": 3,
                "required_units": 3,
                "required_fact_recall": 1.0,
                "headline_rfr": 1.0,
                "usable_as_is": True,
                "usefulness": 1.0,
                "headline": 1.0,
                "usefulness_fair": 1.0,
                "headline_fair": 1.0,
                "named_host": False,
                "named_ip": True,
                "named_host_ip": False,
            }
        )
    for i in range(3):
        rows.append(
            {
                "system": "checklist",
                "error_free": 0.0,
                "login_answered": False,
                "other_hosts_answered": False,
                "next_step": True,
                "recovered_units": 1,
                "required_units": 3 if i < 2 else 4,
                "required_fact_recall": 1 / 3 if i < 2 else 0.25,
                "headline_rfr": 0.0,
                "usable_as_is": False,
                "usefulness": 0.0,
                "headline": 0.0,
                "usefulness_fair": 0.5,
                "headline_fair": 0.0,
                "named_host": False,
                "named_ip": True,
                "named_host_ip": False,
            }
        )
    table = aggregate(rows)["checklist"]
    assert abs(table["error_free"] - 0.5) < 1e-9
    assert table["rfr_recovered"] == 12
    assert table["rfr_required"] == 19
    expect = table["error_free"] * table["required_fact_recall"]
    assert abs(table["headline_rfr"] - expect) < 1e-9
    assert abs(table["headline_rfr"] - 0.5) > 0.1  # not the mean-of-products trap
    assert table["usable_as_is_count"] == 3
    assert abs(table["usable_as_is"] - 0.5) < 1e-9
    assert abs(table["named_ip"] - 1.0) < 1e-9
    assert abs(table["named_host"] - 0.0) < 1e-9


def test_eval_id_stable_and_broader_than_scorer():
    import pytest

    from eval.eval_id import eval_id, eval_id_parts, pin_status
    from eval.scorer import scorer_id

    parts = eval_id_parts()
    assert "eval/scorer.py" in parts
    assert "eval/systems.py" in parts
    assert "eval/licensed.py" in parts
    assert "eval/llm.py" in parts
    assert "data/manifest.json" in parts
    status = pin_status()
    assert "git_sha" in parts
    assert parts["git_dirty"] in ("true", "false")
    if status["git_clean"]:
        assert parts["eval_id"] == eval_id()
        assert len(eval_id()) == 16
    else:
        with pytest.raises(SystemExit):
            eval_id()
        assert parts["eval_id"] == "not_a_pin"
        assert parts["git_dirty"] == "true"
    # Broader pin set than scorer alone.
    assert set(parts) >= {
        "eval/scorer.py",
        "eval/licensed.py",
        "eval/systems.py",
        "eval/llm.py",
        "data/manifest.json",
        "eval_id",
    }
    _ = scorer_id()  # still computed for payload compatibility
