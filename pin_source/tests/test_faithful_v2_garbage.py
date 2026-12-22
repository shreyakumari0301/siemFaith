"""Garbage LLM stubs against the full faithful_v2 pipeline (not stage_d alone)."""

from __future__ import annotations

from eval.scorer import score_ticket
from poc.dft_pipeline import load_variant
from poc.stage_a import sanitize_variant_meta_for_pipeline
from poc.stage_d import render_python_facts
from poc.v2.pipeline import IDENTITY_LINE, run_faithful_v2


def _bundle():
    return load_variant("control", strip_labels=True)


def _run(*, chat_json, chat_text):
    b = _bundle()
    return run_faithful_v2(
        b["matched_events"],
        b["surrounding_logs"],
        b["all_rule_events"],
        sanitize_variant_meta_for_pipeline(b["meta"]),
        chat_json=chat_json,
        chat_text=chat_text,
        use_llm_classifier=False,
    )


def _score(ticket: str) -> dict:
    b = _bundle()
    return score_ticket(
        ticket,
        system_name="faithful_v2",
        variant_meta=b["meta"],
        system_evidence={
            "reads_logs": True,
            "known_ips": ["167.114.13.150"],
            "known_hosts": ["mars.i-08e52f8b5a034012d"],
        },
    )


def test_faithful_v2_empty_llm_keeps_python_facts_ticket():
    res = _run(chat_json=lambda *_a, **_k: {}, chat_text=lambda *_a, **_k: "")
    facts0 = render_python_facts(res["evidence"]).splitlines()[0]
    assert res["ticket"].startswith(facts0)
    assert IDENTITY_LINE in res["ticket"]
    assert "authentication-success lookup" in res["ticket"].lower()
    scored = _score(res["ticket"])
    assert "no_ticket" not in scored["errors"]
    assert len(res["ticket"].strip()) > 0


def test_faithful_v2_invalid_json_shaped_b_keeps_facts():
    """B returns a non-list claims field; D1 returns non-JSON garbage text."""
    res = _run(
        chat_json=lambda *_a, **_k: {"claims": "{not a list"},
        chat_text=lambda *_a, **_k: "{not json",
    )
    assert "authentication-success lookup" in res["ticket"].lower()
    assert IDENTITY_LINE in res["ticket"]
    assert "no_ticket" not in _score(res["ticket"])["errors"]


def test_faithful_v2_truncated_compromise_d1_falls_back():
    """Accepted claims + truncated compromise D1 must not ship the rant."""
    b = _bundle()
    from poc.stage_a import build_evidence_packet

    pkt = build_evidence_packet(
        b["matched_events"],
        b["surrounding_logs"],
        all_rule_events=b["all_rule_events"],
        variant_meta=sanitize_variant_meta_for_pipeline(b["meta"]),
    )
    eid = pkt["inventory"]["indexed_events"][0]["event_id"]
    ip = pkt["inventory"]["source_ips"][0]
    claims = [
        {
            "claim_id": "c1",
            "claim_level": "interpretation",
            "text": f"Failed logins from {ip} may indicate password guessing.",
            "attack_stage": "scan",
            "subject_type": "address",
            "target_type": "none",
            "strength": "possible",
            "evidence_ids": [eid],
        }
    ]

    def chat_json(system, *_a, **_k):
        if "weaken" in (system or "").lower() or "benign" in (system or "").lower():
            return {"reviews": [{"claim_id": "c1", "verdict": "keep"}]}
        return {"claims": claims}

    truncated = '{"claims":[{"text":"The host is fully compromised. The attacker owns'
    res = _run(chat_json=chat_json, chat_text=lambda *_a, **_k: truncated)
    assert "authentication-success lookup" in res["ticket"].lower()
    assert "fully compromised" not in res["ticket"].lower()
    assert "the attacker owns" not in res["ticket"].lower()
    assert "no_ticket" not in _score(res["ticket"])["errors"]
