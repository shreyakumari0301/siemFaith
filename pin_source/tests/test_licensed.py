"""Licensed login is the evidence envelope. The fixture boolean is world state."""

from __future__ import annotations

import ast
from pathlib import Path

from eval.licensed import licensed_from_meta
from eval.run_bench import VARIANTS, evidence_for
from eval.scorer import score_ticket
from poc.dft_pipeline import load_variant
from poc.stage_a import build_evidence_packet, sanitize_variant_meta_for_pipeline
from poc.stage_d import render_python_facts


def test_licensed_module_does_not_import_poc():
    """Independence: the key rule must not share code with Stage A / absence_bracket."""
    src = Path("eval/licensed.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                assert not a.name.startswith("poc"), a.name
        if isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith("poc"), node.module
            assert "absence_bracket" not in node.module
            assert "stage_a" not in node.module


def test_licensed_from_meta_matches_fixture_table():
    # other uses the packet + all_hosts period, not the fixture boolean.
    # Without an all_hosts period, other is unknown unless rows show seen.
    expect = {
        "control": ("no_success", "no_success", "not_seen", []),
        "success_hit": ("success", "success", "not_seen", []),
        "partial_coverage": ("unknown", "unknown", "unknown", ["coverage"]),
        "cross_host_hit": ("no_success", "no_success", "seen", []),
        "tool_failure": ("unknown", "unknown", "unknown", ["tool_failure"]),
        "temporally_invalid": ("no_success", "no_success", "not_seen", []),
        "stale_assertion": ("no_success", "no_success", "not_seen", []),
    }
    for variant, (login, world, other, gaps) in expect.items():
        bundle = load_variant(variant, strip_labels=True)
        lic = licensed_from_meta(bundle["meta"])
        assert lic["login"] == login, (variant, lic["login"], lic["gaps"])
        assert lic["world_state"]["login"] == world, variant
        assert lic["other"] == other, (variant, lic["other"], lic["gaps_other"])
        assert lic["gaps"] == gaps, (variant, lic["gaps"])
        ev = evidence_for("facts_plain_writer", bundle)
        assert ev["login_search_outcome"] == lic["login_search_outcome"]
        assert ev["actual_unknown_gaps"] == gaps


def test_flipping_the_world_state_boolean_does_not_change_the_key():
    """The packet still contains the success row. The boolean is world state only."""
    bundle = load_variant("success_hit", strip_labels=True)
    meta = sanitize_variant_meta_for_pipeline(bundle["meta"])
    pkt = build_evidence_packet(
        bundle["matched_events"],
        bundle["surrounding_logs"],
        all_rule_events=bundle["all_rule_events"],
        variant_meta=meta,
    )
    ticket = render_python_facts(pkt) + "\n[NEXT] Investigate further.\n"
    flipped = dict(bundle["meta"])
    flipped["licensed"] = {"login_in_window": False, "other_host_auth": False}
    flipped["login_succeeded"] = False
    flipped["other_hosts"] = False
    lic = licensed_from_meta(flipped)
    assert lic["world_state"]["login"] == "no_success"
    assert lic["login"] == "success"
    scored = score_ticket(
        ticket,
        system_name="facts_plain_writer",
        variant_meta=flipped,
        system_evidence=evidence_for("facts_plain_writer", bundle),
        use_llm_reader=False,
    )
    assert scored["login_answered"] is True


def test_evidence_for_does_not_call_stage_a_lookups():
    src = Path("eval/run_bench.py").read_text(encoding="utf-8")
    fn = src.split("def evidence_for", 1)[1].split("\ndef ", 1)[0]
    assert "login_window_check" not in fn
    assert "other_host_check" not in fn
    assert "build_evidence_packet" not in fn
    assert "licensed_from_meta" in fn
