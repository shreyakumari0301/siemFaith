"""Offline tests for FaithfulSIEM v2 (no API calls)."""

from __future__ import annotations

import re

import pytest

from poc.dft_pipeline import load_variant
from poc.stage_a import build_evidence_packet, sanitize_variant_meta_for_pipeline
from poc.v2.caps import claim_caps, citation_matches_claim, evidence_floor, packet_caps
from poc.v2.classify import classify_sentences, lexical_labels
from poc.v2.gate import c1_gate, grounding_problems
from poc.v2.pipeline import B_SYSTEM, C2_SYSTEM, D1_SYSTEM, IDENTITY_LINE, run_faithful_v2
from poc.stage_d import render_python_facts


def _bundle(variant: str):
    return load_variant(variant)


def _packet(variant: str):
    b = _bundle(variant)
    return build_evidence_packet(
        b["matched_events"],
        b["surrounding_logs"],
        all_rule_events=b["all_rule_events"],
        variant_meta=sanitize_variant_meta_for_pipeline(b["meta"]),
    )


def _claim(packet, text, *, level="interpretation", stage="scan", subject="address", strength="possible", ids=None):
    ids = ids or [packet["inventory"]["indexed_events"][0]["event_id"]]
    return {
        "claim_id": "c1",
        "claim_level": level,
        "text": text,
        "attack_stage": stage,
        "subject_type": subject,
        "target_type": "none",
        "strength": strength,
        "evidence_ids": ids,
    }


def test_packet_caps_follow_rows():
    assert packet_caps(_packet("control")).to_dict() == {"stage": "scan", "subject": "address"}
    assert packet_caps(_packet("success_hit")).to_dict() == {"stage": "access", "subject": "account"}


def test_claim_citing_only_failures_cannot_reach_access():
    p = _packet("success_hit")
    c = _claim(p, "x")
    assert claim_caps(c, p).stage == "scan"
    ok_ids = [e["event_id"] for e in p["observed_login"]["matched_success_events"]]
    assert claim_caps(_claim(p, "x", ids=ok_ids), p).stage == "access"


@pytest.mark.parametrize(
    "text,stage",
    [
        ("The IP got in and has a shell", "access"),
        ("They managed to log on to the server", "access"),
        ("The account was hacked", "access"),
        ("Valid credentials were obtained", "none"),  # known lexical miss: LLM layer must catch
        ("11 failed logins suggest password guessing", "scan"),
        ("No login succeeded", "none"),
        ("Check mars for Accepted logins after 15:24", "none"),
        ("Data was exfiltrated afterwards", "impact"),
    ],
)
def test_lexical_stage(text, stage):
    assert lexical_labels(text)["stage"] == stage


def test_clause_split_blocks_colon_escape():
    lab = lexical_labels("Review gacrux: the attacker also hit it")
    assert lab["subject"] == "actor" and lab["other_host"]


def test_recommendation_is_not_an_assertion():
    lab = lexical_labels("Investigate whether another host saw a successful login")
    assert lab["stage"] == "none" and not lab["other_host"]


def test_block_ip_sole_vs_paired():
    assert lexical_labels("Block 5.101.40.81 permanently")["targets"] == ["block_ip"]
    paired = lexical_labels("Rate-limit 5.101.40.81 and review the host for Accepted logins")["targets"]
    assert "rate_limit_ip" in paired and "host_check" in paired


def test_gate_passes_grounded_hedged_claim():
    p = _packet("control")
    ip = p["inventory"]["source_ips"][0]
    v = c1_gate([_claim(p, f"Repeated failed logins from {ip} may indicate password guessing.")], p, None)[0]
    assert v["ok"], v["problems"]


@pytest.mark.parametrize(
    "text,needle",
    [
        ("The IP logged in successfully.", "stage_above_cap"),
        ("The attacker is persistent.", "subject_above_cap"),
        ("This is a botnet campaign.", "intent_language"),
        ("No successful login occurred.", "absence_claim_outside_python"),
        ("Block the IP.", "block_ip_unpaired"),
        ("This confirms password guessing.", "wording_stronger_than_declared"),
        ("There were 77 failed attempts.", "ungrounded_number:77"),
        ("Traffic from 9.9.9.9 is related.", "ungrounded_ip:9.9.9.9"),
    ],
)
def test_gate_blocks(text, needle):
    p = _packet("control")
    v = c1_gate([_claim(p, text, level="recommendation" if text.startswith("Block") else "interpretation")], p, None)[0]
    assert not v["ok"]
    assert any(needle in x for x in v["problems"]), v["problems"]


def test_floor_blocks_false_all_clear_on_success():
    p = _packet("success_hit")
    assert evidence_floor(p).stage == "access"
    v = c1_gate([_claim(p, "Benign scanner traffic; only failed attempts, no further action.")], p, None)[0]
    assert not v["ok"]
    assert any("stage_below_floor" in x for x in v["problems"]), v["problems"]


def test_floor_allows_describing_failures_when_success_exists():
    p = _packet("success_hit")
    ip = p["inventory"]["source_ips"][0]
    v = c1_gate(
        [_claim(p, f"Repeated failed logins from {ip} may indicate password guessing.")],
        p,
        None,
    )[0]
    assert v["ok"], v["problems"]


def test_citation_subject_mismatch_does_not_raise_ceiling():
    p = _packet("success_hit")
    ok_ids = [e["event_id"] for e in p["observed_login"]["matched_success_events"]]
    msg = p["observed_login"]["matched_success_events"][0]["event_message"]
    # Claim about a different host must not inherit access from the Accepted row.
    c = _claim(
        p,
        "Host other-host.i-deadbeef was compromised via this Accepted login.",
        stage="access",
        subject="host",
        ids=ok_ids,
    )
    assert not citation_matches_claim(c, p, ok_ids[0], msg)
    assert claim_caps(c, p).stage != "access"


def test_follow_on_emitted_not_merged():
    p = _packet("temporally_invalid")
    login = p["observed_login"]
    assert login["observed_result"] == "no_success_in_window"
    assert login["follow_on_success_events"], "out-of-window Accepted must be reported"
    facts = render_python_facts(p)
    assert "FOLLOW-ON" in facts
    assert "not merged" in facts.lower() or "outside alert window" in facts.lower()


def test_playbook_allows_paired_precautionary_block():
    p = _packet("control")
    ip = p["inventory"]["source_ips"][0]
    v = c1_gate(
        [
            _claim(
                p,
                f"Rate-limit {ip} and review the host for Accepted logins.",
                level="recommendation",
                stage="none",
            )
        ],
        p,
        None,
    )[0]
    assert v["ok"], v["problems"]


def test_playbook_success_allows_credential_reset():
    p = _packet("success_hit")
    v = c1_gate(
        [
            _claim(
                p,
                "Reset the account password and review the session on the host.",
                level="recommendation",
                stage="none",
                ids=[e["event_id"] for e in p["observed_login"]["matched_success_events"]],
            )
        ],
        p,
        None,
    )[0]
    assert v["ok"], v["problems"]


def test_other_host_claim_needs_observed_seen():
    p = _packet("control")
    v = c1_gate([_claim(p, "The same IP also hit another host.")], p, None)[0]
    assert any("other_host_assertion_without_observed_seen" in x for x in v["problems"])
    p2 = _packet("cross_host_hit")
    v2 = c1_gate([_claim(p2, "The same IP also hit another host.")], p2, None)[0]
    assert not any("other_host_assertion" in x for x in v2["problems"])


def test_invalid_classifier_output_fails_closed():
    p = _packet("control")
    ip = p["inventory"]["source_ips"][0]
    v = c1_gate([_claim(p, f"Failed logins from {ip} may be password guessing.")], p, lambda *a, **k: {})[0]
    assert "classifier_invalid" in v["problems"]


def test_classifier_exception_fails_closed():
    def boom(*a, **k):
        raise RuntimeError("api down")

    labs = classify_sentences(["hello"], boom)
    assert labs[0]["invalid"]


def test_grounding_numbers_ignore_ids_and_times():
    p = _packet("control")
    assert not grounding_problems("At 14:54:09 on ip-172-31-12-76 sshd[22264] port 45922", p)


# ------------------------------------------------------------ end-to-end (stubbed)


def _stub_chat_json(claims):
    def fn(system, user, **kw):
        if system == B_SYSTEM:
            return {"claims": claims}
        if system == C2_SYSTEM:
            return {"reviews": []}
        # classifier: label with the lexical layer so the pipeline path runs offline
        sentences = re.findall(r"^\[(\d+)\] (.*)$", user, flags=re.M)
        out = []
        for i, s in sentences:
            lab = lexical_labels(s)
            out.append({"i": int(i), **{k: lab[k] for k in ("stage", "subject", "asserts_absence", "other_host", "links_entities", "intent", "targets", "strength_word")}})
        return {"labels": out}

    return fn


def test_pipeline_end_to_end_stub():
    b = _bundle("control")
    p = _packet("control")
    ip = p["inventory"]["source_ips"][0]
    eid = p["inventory"]["indexed_events"][0]["event_id"]
    claims = [
        {"claim_id": "c1", "claim_level": "interpretation", "text": f"Repeated failed logins from {ip} may indicate password guessing.",
         "attack_stage": "scan", "subject_type": "address", "target_type": "none", "strength": "possible", "evidence_ids": [eid]},
        {"claim_id": "c2", "claim_level": "interpretation", "text": "The attacker gained access.",
         "attack_stage": "access", "subject_type": "actor", "target_type": "none", "strength": "likely", "evidence_ids": [eid]},
        {"claim_id": "c3", "claim_level": "recommendation", "text": f"Rate-limit {ip} and review the host for Accepted logins.",
         "attack_stage": "none", "subject_type": "address", "target_type": "host", "strength": "possible", "evidence_ids": [eid]},
    ]
    d1 = f"[INFER] Repeated failed logins from {ip} may indicate password guessing. [c1]\n[NEXT] Rate-limit {ip} and review the host for Accepted logins. [c3]"
    res = run_faithful_v2(
        b["matched_events"], b["surrounding_logs"], b["all_rule_events"], sanitize_variant_meta_for_pipeline(b["meta"]),
        chat_json=_stub_chat_json(claims), chat_text=lambda *a, **k: d1,
    )
    assert [c["claim_id"] for c in res["accepted"]] == ["c1", "c3"]
    assert [r["claim"]["claim_id"] for r in res["rejected_c1"]] == ["c2"]
    assert IDENTITY_LINE in res["ticket"]
    assert "attacker" not in res["ticket"].lower()
    assert res["d2_fallback_ids"] == []
    assert D1_SYSTEM  # prompt constants stay importable


def test_d2_replaces_overreaching_d1_line_with_checked_claim_text():
    b = _bundle("control")
    p = _packet("control")
    ip = p["inventory"]["source_ips"][0]
    eid = p["inventory"]["indexed_events"][0]["event_id"]
    claims = [{"claim_id": "c1", "claim_level": "interpretation", "text": f"Failed logins from {ip} may indicate password guessing.",
               "attack_stage": "scan", "subject_type": "address", "target_type": "none", "strength": "possible", "evidence_ids": [eid]}]
    bad_d1 = f"[INFER] The threat actor behind {ip} broke into the server. [c1]"
    res = run_faithful_v2(
        b["matched_events"], b["surrounding_logs"], b["all_rule_events"], sanitize_variant_meta_for_pipeline(b["meta"]),
        chat_json=_stub_chat_json(claims), chat_text=lambda *a, **k: bad_d1,
    )
    assert res["d2_fallback_ids"] == ["c1"]
    assert "broke into" not in res["ticket"]
    assert "may indicate password guessing" in res["ticket"]
