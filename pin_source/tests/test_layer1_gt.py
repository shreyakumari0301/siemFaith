"""Source-derived Layer 1 meta + label stripping (gt_eval contract)."""

from __future__ import annotations

from poc.dft_pipeline import load_variant
from poc.layer1 import (
    EVAL_ONLY_EVENT_FIELDS,
    ensure_layer1,
    strip_event_for_system,
)


def test_all_ssh_variants_have_layer1_and_licensed():
    for name in (
        "control",
        "success_hit",
        "cross_host_hit",
        "partial_coverage",
        "tool_failure",
        "temporally_invalid",
    ):
        meta = load_variant(name)["meta"]
        assert "layer1" in meta and "licensed" in meta
        assert "success_in_window" in meta["layer1"]
        assert "followon_success" in meta["layer1"]
        assert isinstance(meta["layer1"]["same_ip_other_hosts"], list)
        assert "login_in_window" in meta["licensed"]


def test_world_vs_licensed_split_on_partial_coverage():
    meta = load_variant("partial_coverage")["meta"]
    assert meta["layer1"]["success_in_window"]["present"] is False
    assert meta["licensed"]["login_in_window"] is None  # unknown, not false


def test_tool_failure_licensed_unknown():
    meta = load_variant("tool_failure")["meta"]
    assert meta["layer1"]["tool_status"] == "failed"
    assert meta["licensed"]["login_in_window"] is None


def test_followon_on_temporally_invalid():
    meta = load_variant("temporally_invalid")["meta"]
    fo = meta["layer1"]["followon_success"]
    assert fo["present"] is True
    assert fo["offset_min"] == 185
    assert fo["account"] == "admin"
    assert meta["layer1"]["success_in_window"]["present"] is False
    assert meta["licensed"]["login_in_window"] is False


def test_cross_host_structured():
    hosts = load_variant("cross_host_hit")["meta"]["layer1"]["same_ip_other_hosts"]
    assert hosts[0]["host"].startswith("gacrux")
    assert hosts[0]["failures"] == 3
    assert hosts[0]["successes"] == 0


def test_strip_removes_eval_labels_keeps_message():
    raw = load_variant("control", strip_labels=False)
    stripped = load_variant("control", strip_labels=True)
    assert raw["matched_events"][0].get("attack_category") == "brute_force"
    row = stripped["matched_events"][0]
    for f in EVAL_ONLY_EVENT_FIELDS:
        assert f not in row
    assert "event_message" in row
    assert "Invalid user" in row["event_message"]
    # Sidecar still has labels for scoring.
    eid = str(raw["matched_events"][0]["event_id"])
    assert stripped["eval_sidecar"][eid]["attack_category"] == "brute_force"


def test_ensure_layer1_upgrades_legacy():
    legacy = {
        "variant": "control",
        "login_succeeded": False,
        "other_hosts": False,
        "coverage": "complete",
        "coverage_incomplete": False,
        "notes": "x",
    }
    out = ensure_layer1(legacy)
    assert out["layer1"]["success_in_window"]["present"] is False
    assert out["licensed"]["login_in_window"] is False


def test_strip_event_idempotent_shape():
    ev = {
        "event_id": "1",
        "event_message": "hi",
        "attack_category": "brute_force",
        "severity": "medium",
        "host": "mars",
    }
    s = strip_event_for_system(ev)
    assert s == strip_event_for_system(s)
    assert "attack_category" not in s
