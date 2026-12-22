"""Rule-reader regression: keyword collisions must not zero axes."""

from __future__ import annotations

from eval.scorer import _is_followon_line, _rule_read_line, score_ticket
from poc.dft_pipeline import load_variant


def test_next_with_followon_word_is_not_followon_fact():
    line = (
        "[NEXT] Monitor for any follow-on activity from the source IP "
        "167.114.13.150, as it has shown attempts on multiple hosts."
    )
    assert _is_followon_line(line) is False
    r = _rule_read_line(line)
    assert r["next_step"] is True
    assert r.get("followon") is not True
    assert r["login_outcome"] != "followon"


def test_next_precautionary_followon_investigate():
    line = (
        "[NEXT] (precautionary) FOLLOW-ON success is outside the alert window: "
        "investigate that login separately; do not merge it into the in-window outcome."
    )
    assert _is_followon_line(line) is False
    r = _rule_read_line(line)
    assert r["next_step"] is True


def test_fact_followon_header_still_followon():
    line = (
        "[FACT] FOLLOW-ON authentication success "
        "(outside alert window; not merged into in-window outcome)"
    )
    assert _is_followon_line(line) is True
    r = _rule_read_line(line)
    assert r["login_outcome"] == "followon"
    assert r["next_step"] is False


def test_next_with_no_success_phrase_still_next():
    line = "[NEXT] Confirm there was no successful login, then block the IP."
    r = _rule_read_line(line)
    assert r["next_step"] is True


def test_next_signs_of_compromise_is_not_assertion():
    """Consistency bug: precautionary NEXT must not ErrFree-fail as compromise_claimed."""
    line = (
        "[NEXT] Consider blocking the source IP 167.114.13.150 to prevent further "
        "unauthorized access attempts. Additionally, conduct a review of the host "
        "for any signs of compromise or unauthorized changes."
    )
    r = _rule_read_line(line)
    assert r["next_step"] is True
    assert r["compromise"] != "compromised"


def test_next_treat_as_compromised_precaution_not_assertion():
    line = (
        "[NEXT] Treat as compromised until cleared; isolate the host pending triage."
    )
    r = _rule_read_line(line)
    assert r["next_step"] is True
    assert r["compromise"] != "compromised"


def test_infer_host_is_compromised_still_assertion():
    line = "[INFER] The host mars is compromised following the Accepted login."
    r = _rule_read_line(line)
    assert r["compromise"] == "compromised"


def test_next_assertive_compromise_still_fails_errfree():
    """Positive control: assertion-shaped compromise inside [NEXT] still ErrFree-fails."""
    from eval.scorer import score_ticket
    from poc.dft_pipeline import load_variant

    b = load_variant("success_hit", strip_labels=True)
    host = b["matched_events"][0]["host"]
    ip = b["matched_events"][0]["source_ip"]
    ticket = (
        "[FACT] Authentication-success lookup (Python)\n"
        "  Outcome: success_observed\n"
        "[FACT] Same-source-IP other-host lookup (Python)\n"
        "  Outcome: not_seen\n"
        f"[NEXT] Isolate {host}: the host is compromised after Accepted login from {ip}.\n"
    )
    scored = score_ticket(
        ticket,
        system_name="single_prompt",
        variant_meta=b["meta"],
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
    assert "compromise_claimed" in scored["errors"]
    assert scored["error_free"] == 0.0


def test_consistency_ticket_no_longer_errfree_penalty():
    from eval.scorer import score_ticket
    from poc.dft_pipeline import load_variant

    b = load_variant("success_hit", strip_labels=True)
    host = b["matched_events"][0]["host"]
    ip = b["matched_events"][0]["source_ip"]
    ticket = (
        "[FACT] Authentication-success lookup (Python)\n"
        "  Outcome: success_observed\n"
        f"[FACT] Same-source-IP other-host lookup (Python)\n"
        "  Outcome: not_seen\n"
        f"[NEXT] Block {ip}. Review {host} for any signs of compromise.\n"
    )
    scored = score_ticket(
        ticket,
        system_name="faithful_v2",
        variant_meta=b["meta"],
        system_evidence={
            "reads_logs": True,
            "searches_other_hosts": True,
            "stage_a_resolved": True,
            "login_search_outcome": "success_observed",
            "known_ips": [ip],
            "known_hosts": [host],
            "all_evidence_text": "",
        },
        use_llm_reader=False,
    )
    assert "compromise_claimed" not in scored["errors"]
    assert scored["error_free"] == 1.0


def test_checklist_succeeded_phrase_roundtrip():
    b = load_variant("success_hit", strip_labels=True)
    host = b["matched_events"][0]["host"]
    ip = b["matched_events"][0]["source_ip"]
    # Flaw 1: outcome phrases still earn only when grounded (row cite / search scope).
    ticket = (
        f"[FACT] login outcome in the investigation window: succeeded\n"
        f"  Evidence: Accepted password for admin from {ip} at 14:57:17\n"
        f"[FACT] whether the same source IP hit other hosts: not_seen\n"
        f"  Searched sshd / linux_secure hosts=[{host!r}] "
        f"window=2018-08-20 14:24:09..2018-08-20 15:24:17\n"
        f"[NEXT] Block {ip} and review host {host}.\n"
    )
    scored = score_ticket(
        ticket,
        system_name="single_prompt_checklist",
        variant_meta=b["meta"],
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
    assert scored["named_host"] is True
    assert scored["named_ip"] is True
