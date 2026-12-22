"""Expanded benchmark variants: tool failure ≠ empty; out-of-window ≠ hit."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from poc.dft_pipeline import load_variant
from poc.stage_a import build_evidence_packet


def _pkt(name: str):
    b = load_variant(name)
    return build_evidence_packet(
        b["matched_events"],
        b["surrounding_logs"],
        all_rule_events=b["all_rule_events"],
        variant_meta=b["meta"],
    )


def test_tool_failure_is_failed_not_empty():
    login = _pkt("tool_failure")["observed_login"]
    assert login["retrieval_status"] == "failed"
    assert login["absence_licensed"] is False
    assert login["observed_result"] == "not_assessable"


def test_temporally_invalid_success_not_counted():
    login = _pkt("temporally_invalid")["observed_login"]
    assert login["observed_result"] == "no_success_in_window"
    assert login["retrieval_status"] == "empty"
    assert login["context_lines_found"] == 0
    # Temporal attribution: report FOLLOW-ON, do not suppress the evidence.
    assert login.get("follow_on_success_events"), "out-of-window success must be surfaced"
    assert all(ev.get("outside_window") for ev in login["follow_on_success_events"])
