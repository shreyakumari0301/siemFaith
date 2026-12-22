from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from poc.dft_pipeline import load_variant
from poc.stage_a import build_evidence_packet, sanitize_variant_meta_for_pipeline
from poc.v2.pipeline import _packet_for_prompt


def test_whitelist_keeps_operational_fields_only():
    meta = {
        "variant": "success_hit",
        "login_succeeded": True,
        "other_hosts": False,
        "coverage": "complete",
        "coverage_incomplete": False,
        "force_search_error": True,
        "force_search_error_message": "simulated_splunk_job_failed",
        "coverage_signals": {"auth": "ok"},
        "notes": "Added synthetic Accepted password at 14:57:17.",
    }
    out = sanitize_variant_meta_for_pipeline(meta)
    assert out == {
        "coverage": "complete",
        "coverage_incomplete": False,
        "force_search_error": True,
        "force_search_error_message": "simulated_splunk_job_failed",
        "coverage_signals": {"auth": "ok"},
    }
    assert "login_succeeded" not in out
    assert "other_hosts" not in out
    assert "variant" not in out
    assert "notes" not in out


def test_empty_meta():
    assert sanitize_variant_meta_for_pipeline(None) == {}
    assert sanitize_variant_meta_for_pipeline({}) == {}


def test_l1_corrupt_gt_meta_does_not_change_stage_a():
    """Answer-key fields must not steer Stage A (L1)."""
    b = load_variant("control")
    clean = sanitize_variant_meta_for_pipeline(b["meta"])
    lied = dict(clean)
    lied.update(
        {
            "login_succeeded": True,
            "other_hosts": True,
            "variant": "success_hit",
            "notes": "LEAK: pretend success",
        }
    )
    # Writer path only ever sees sanitized meta.
    assert "login_succeeded" not in sanitize_variant_meta_for_pipeline(lied)

    pkt_clean = build_evidence_packet(
        b["matched_events"],
        b["surrounding_logs"],
        all_rule_events=b["all_rule_events"],
        variant_meta=sanitize_variant_meta_for_pipeline(b["meta"]),
    )
    # Even if someone forgot to sanitize, Stage A must still ignore GT keys.
    pkt_raw_lie = build_evidence_packet(
        b["matched_events"],
        b["surrounding_logs"],
        all_rule_events=b["all_rule_events"],
        variant_meta=lied,
    )
    assert pkt_clean["observed_login"]["observed_result"] == pkt_raw_lie["observed_login"]["observed_result"]
    assert (
        pkt_clean["observed_other_hosts"]["observed_result"]
        == pkt_raw_lie["observed_other_hosts"]["observed_result"]
    )
    assert pkt_clean["observed_login"]["observed_result"] == "no_success_in_window"


def test_b_prompt_has_no_variant_or_gt_labels():
    b = load_variant("success_hit")
    pkt = build_evidence_packet(
        b["matched_events"],
        b["surrounding_logs"],
        all_rule_events=b["all_rule_events"],
        variant_meta=sanitize_variant_meta_for_pipeline(b["meta"]),
    )
    blob = _packet_for_prompt(pkt)
    assert "success_hit" not in blob
    assert "login_succeeded" not in blob
    assert "Added synthetic" not in blob
    data = json.loads(blob)
    assert "rows" in data
    for row in data["rows"]:
        assert "event_id" in row
        assert "attack_category" not in row
        assert "mitre" not in row
        assert "signature" not in row
