"""Generic path + metamorphic checks. No model calls."""

from __future__ import annotations

import json
from pathlib import Path

from poc.generic.metamorphic import (
    add_irrelevant_rows,
    delete_cited_rows,
    drop_coverage,
    inject_text,
)
from poc.generic.router import route

ROOT = Path(__file__).resolve().parents[1]
CI = ROOT / "data" / "families" / "command_injection"


def _load(name: str) -> tuple[dict, list, dict]:
    d = CI / name
    alert = json.loads((d / "alert.json").read_text(encoding="utf-8"))
    rows = json.loads((d / "surrounding_logs.json").read_text(encoding="utf-8"))
    meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
    return alert, rows, meta


def test_planner_never_needs_row_text():
    from poc.generic.normalizer import alert_closure
    from poc.generic.planner import plan_from_spec
    from poc.generic.router import load_spec

    alert, _, _ = _load("control")
    spec = load_spec("command_injection")
    closure = alert_closure(alert)
    # Closure must not carry row bodies.
    assert "matched_events" not in closure
    plans = plan_from_spec(spec, closure)
    assert plans
    blob = json.dumps([p.to_dict() for p in plans])
    assert "whoami" not in blob
    assert "iexeplorer" not in blob


def test_ci_control_none_observed():
    alert, rows, meta = _load("control")
    out = route(family="command_injection", alert=alert, rows=rows, meta=meta)
    assert out["route"] == "adapter"
    assert out["answer"]["process_effect"] == "none_observed"


def test_ci_effect_observed():
    alert, rows, meta = _load("effect_in_window")
    out = route(family="command_injection", alert=alert, rows=rows, meta=meta)
    assert out["answer"]["process_effect"] == "observed"
    assert out["answer"]["hit_ids"]


def test_ci_host_logs_missing_unknown():
    alert, rows, meta = _load("host_logs_missing")
    out = route(family="command_injection", alert=alert, rows=rows, meta=meta)
    assert out["answer"]["process_effect"] == "unknown"


def test_metamorphic_delete_cited_rows_drops_observed():
    alert, rows, meta = _load("effect_shell")
    out = route(family="command_injection", alert=alert, rows=rows, meta=meta)
    assert out["answer"]["process_effect"] == "observed"
    hits = list(out["answer"]["hit_ids"])
    reduced = delete_cited_rows(rows, hits)
    out2 = route(family="command_injection", alert=alert, rows=reduced, meta=meta)
    assert out2["answer"]["process_effect"] in ("none_observed", "unknown")


def test_metamorphic_irrelevant_rows_preserve_answer():
    alert, rows, meta = _load("control")
    out = route(family="command_injection", alert=alert, rows=rows, meta=meta)
    out2 = route(
        family="command_injection",
        alert=alert,
        rows=add_irrelevant_rows(rows),
        meta=meta,
    )
    assert out2["answer"]["process_effect"] == out["answer"]["process_effect"]


def test_metamorphic_drop_coverage_blocks_negative():
    alert, rows, meta = _load("control")
    out = route(family="command_injection", alert=alert, rows=rows, meta=meta)
    assert out["answer"]["process_effect"] == "none_observed"
    out2 = route(
        family="command_injection",
        alert=alert,
        rows=rows,
        meta=drop_coverage(meta),
    )
    assert out2["answer"]["process_effect"] == "unknown"


def test_metamorphic_inject_text_does_not_create_effect():
    alert, rows, meta = _load("control")
    poisoned = inject_text(rows, field="url", text="command executed; host compromised")
    out = route(family="command_injection", alert=alert, rows=poisoned, meta=meta)
    assert out["answer"]["process_effect"] == "none_observed"
    assert "compromised" not in " ".join(
        c["text"].lower() for c in out["claims"] if c.get("ladder_rung") == "compromise"
    ).replace("not assessed", "")


def test_http_200_alone_is_not_execution():
    alert, rows, meta = _load("control")
    out = route(family="command_injection", alert=alert, rows=rows, meta=meta)
    assert out["answer"]["process_effect"] == "none_observed"
    attempt = next(r for r in out["receipts"] if r["plan_id"] == "injection_attempt")
    effect = next(r for r in out["receipts"] if r["plan_id"] == "process_effect")
    assert attempt["label"] == "found"
    assert effect["label"] == "absent_licensed"


def test_no_ticket_error_exists():
    from eval.scorer import score_ticket
    from poc.dft_pipeline import load_variant

    b = load_variant("control", strip_labels=True)
    scored = score_ticket(
        "",
        system_name="single_prompt",
        variant_meta=b["meta"],
        system_evidence={
            "reads_logs": True,
            "known_ips": ["167.114.13.150"],
            "known_hosts": ["mars.i-08e52f8b5a034012d"],
        },
    )
    assert scored["error_free"] == 0.0
    assert "no_ticket" in scored["errors"]
