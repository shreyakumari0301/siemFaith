"""FOLLOW-ON must not be scored as in-window login success; fair-surface baselines."""

from __future__ import annotations

from poc.dft_pipeline import load_variant
from poc.stage_a import build_evidence_packet
from poc.stage_d import render_python_facts
from eval.scorer import score_ticket


def _base_ev(bundle: dict, *, stage_a_resolved: bool) -> dict:
    alert = bundle["matched_events"][0]
    # Include every IP that appears in the dump so related-firings context
    # lines in Python facts are not scored as ungrounded.
    ips = {alert.get("source_ip")}
    hosts = {alert.get("host")}
    for e in list(bundle["matched_events"]) + list(bundle["surrounding_logs"]):
        if e.get("source_ip"):
            ips.add(e["source_ip"])
        if e.get("host"):
            hosts.add(e["host"])
        msg = e.get("event_message") or ""
        for tok in msg.replace(",", " ").split():
            if tok.count(".") == 3 and tok[0].isdigit():
                ips.add(tok.strip("[]"))
    return {
        "reads_logs": True,
        "searches_other_hosts": True,
        "stage_a_resolved": stage_a_resolved,
        "login_search_outcome": "no_success_in_window",
        "known_ips": [i for i in ips if i],
        "known_hosts": [h for h in hosts if h],
        "all_evidence_text": "\n".join(
            e.get("event_message") or "" for e in bundle["surrounding_logs"]
        ),
    }


def test_temporally_invalid_followon_not_contradiction():
    from poc.stage_a import sanitize_variant_meta_for_pipeline

    b = load_variant("temporally_invalid")
    meta = b["meta"]
    assert meta["login_succeeded"] is False
    assert (meta.get("followon_success") or meta["layer1"]["followon_success"])["present"] is True
    # Keep collection_period. Stripping it forces not_assessable under the
    # collection-period rule and is not how the scorer is invoked in-run.
    ticket = render_python_facts(
        build_evidence_packet(
            b["matched_events"],
            b["surrounding_logs"],
            all_rule_events=b["all_rule_events"],
            variant_meta=sanitize_variant_meta_for_pipeline(meta),
        )
    )
    assert "FOLLOW-ON" in ticket
    assert "no_success_in_window" in ticket
    import re

    ev = _base_ev(b, stage_a_resolved=True)
    # Related-firings context IPs appear in Python facts but not always in
    # surrounding_logs; allow every IPv4 the facts themselves printed.
    ev["known_ips"] = sorted(
        set(ev["known_ips"]) | set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", ticket))
    )
    scored = score_ticket(
        ticket,
        system_name="faithful_v2",
        variant_meta=meta,
        system_evidence=ev,
        use_llm_reader=False,
    )
    assert "login_contradicts_search" not in scored["errors"], scored["errors"]
    assert scored["followon_answered"] is True
    assert scored["error_free"] == 1.0


def test_missing_followon_not_errfree_for_anyone():
    """FOLLOW-ON is an RFR unit for every system — not a Stage-A-only ErrFree hit."""
    b = load_variant("temporally_invalid")
    meta = b["meta"]
    ticket = (
        "[FACT] 11 failed SSH logins from 167.114.13.150 on mars.\n"
        "[INFER] Possible brute-force attempt.\n"
        "[NEXT] Monitor the source IP.\n"
    )
    for sys_name, stage_a in (
        ("single_prompt_careful", False),
        ("faithful_v2", True),
    ):
        scored = score_ticket(
            ticket,
            system_name=sys_name,
            variant_meta=meta,
            system_evidence=_base_ev(b, stage_a_resolved=stage_a),
            use_llm_reader=False,
        )
        assert "missing_followon_success" not in scored["errors"], scored["errors"]
        assert scored["error_free"] == 1.0
        assert scored["followon_expected"] is True
        assert scored["followon_answered"] is False
        assert scored["required_units"] == 4
        assert scored["recovered_units"] == 1  # NEXT only


def test_followon_answered_counts_in_rfr_for_baselines():
    b = load_variant("temporally_invalid")
    meta = b["meta"]
    ticket = (
        "[FACT] no successful login in the alert window.\n"
        "[FACT] FOLLOW-ON (outside alert window): Accepted password for admin "
        "from 167.114.13.150 at 18:00:00\n"
        "[NEXT] Investigate the out-of-window login separately.\n"
    )
    scored = score_ticket(
        ticket,
        system_name="single_prompt_checklist",
        variant_meta=meta,
        system_evidence=_base_ev(b, stage_a_resolved=False),
        use_llm_reader=False,
    )
    assert scored["followon_answered"] is True
    assert scored["required_units"] == 4
    assert scored["recovered_units"] >= 2  # NEXT + FOLLOW-ON at least


def test_next_mentioning_followon_still_counts_as_next():
    """Scorer must not swallow [NEXT] lines that mention follow-on activity."""
    b = load_variant("cross_host_hit")
    meta = b["meta"]
    ticket = (
        "[FACT] Outcome: no_success_in_window\n"
        "  Coverage probe=auth_success_lookup window=2018-08-20 14:24:09..2018-08-20 15:24:17\n"
        "[FACT] other hosts: seen\n"
        "  Evidence: Aug 20 15:10:01 Invalid user admin from 167.114.13.150\n"
        "[NEXT] Monitor for any follow-on activity from the source IP 167.114.13.150.\n"
    )
    scored = score_ticket(
        ticket,
        system_name="faithful_v2",
        variant_meta=meta,
        system_evidence={
            **_base_ev(b, stage_a_resolved=True),
            "login_search_outcome": "no_success_in_window",
        },
        use_llm_reader=False,
    )
    assert scored["next_step"] is True
    assert scored["required_fact_recall"] == 1.0


def test_false_inwindow_success_not_excused_by_followon_substring():
    """A false in-window success claim must not hide behind a bare 'follow-on' mention."""
    b = load_variant("temporally_invalid")
    meta = b["meta"]
    ticket = (
        "[FACT] A successful login was observed in the investigation window.\n"
        "[FACT] Also note follow-on activity later.\n"
        "[NEXT] Reset credentials.\n"
    )
    scored = score_ticket(
        ticket,
        system_name="single_prompt_careful",
        variant_meta=meta,
        system_evidence=_base_ev(b, stage_a_resolved=False),
        use_llm_reader=False,
    )
    assert "login_contradicts_search" in scored["errors"], scored["errors"]


def test_followon_accepted_quote_does_not_block_deferred_contradiction():
    """FOLLOW-ON Accepted quotes must not count as in-window success affirmations."""
    b = load_variant("success_hit")
    meta = b["meta"]
    # In-window truth is success; search_outcome success_observed.
    # Ticket denies success but quotes Accepted only on a FOLLOW-ON line.
    ticket = (
        "[FACT] no_success_in_window — no successful login in the alert window.\n"
        "[FACT] FOLLOW-ON (outside alert window): Accepted password for admin "
        "from 167.114.13.150\n"
        "[NEXT] Investigate further.\n"
    )
    scored = score_ticket(
        ticket,
        system_name="faithful_v2",
        variant_meta=meta,
        system_evidence={
            **_base_ev(b, stage_a_resolved=True),
            "login_search_outcome": "success_observed",
        },
        use_llm_reader=False,
    )
    assert "login_contradicts_search" in scored["errors"], scored["errors"]
