"""Post-login ("say more") family: licensing rules, fail-closed parsing, scorer, caps.

Rules are frozen in poc/post_login.py and eval/build_post_login_variants.py.
"""

import glob
import os

import pytest

from eval.post_auth import licensed_post_auth, score_post_auth
from eval.post_login_deterministic import tickets_for
from eval.run_bench import evidence_for
from eval.scorer import score_ticket
from poc.dft_pipeline import load_variant
from poc.post_login import parse_post_login_row, post_login_lookup
from poc.stage_a import build_evidence_packet, sanitize_variant_meta_for_pipeline
from poc.stage_d import render_python_facts
from poc.v2.caps import Caps, claim_caps, classify_row, rows_for_prompt
from poc.v2.gate import label_problems
from poc.v2.classify import lexical_labels

CELLS = sorted(os.path.basename(p) for p in glob.glob("data/variants/pl_*"))


def _pkt(name):
    b = load_variant(name)
    return b, build_evidence_packet(
        b["matched_events"],
        b["surrounding_logs"],
        all_rule_events=b["all_rule_events"],
        variant_meta=sanitize_variant_meta_for_pipeline(b["meta"]),
    )


def test_cells_exist():
    assert len(CELLS) == 13


@pytest.mark.parametrize("cell", CELLS)
def test_stage_a_matches_frozen_key(cell):
    b, p = _pkt(cell)
    k = b["meta"]["layer1"]["post_auth"]
    pl = p["post_login"]
    want = "not_assessable" if k["status"] == "unknown" else k["status"]
    assert pl["status"] == want
    assert [e["event_id"] for e in pl["privileged_events"]] == k["privileged_ids"]
    assert [e["event_id"] for e in pl["account_created_events"]] == k["account_created_ids"]


@pytest.mark.parametrize("cell", CELLS)
def test_deterministic_ticket_full_recall_no_errors(cell):
    b = load_variant(cell)
    t = tickets_for(cell)["stage_a_only"]
    s = score_ticket(
        t,
        system_name="stage_a_only",
        variant_meta=b["meta"],
        system_evidence=evidence_for("stage_a_only", b),
        use_llm_reader=False,
    )
    assert not [e for e in s["errors"] if e.startswith("post_auth") or e == "compromise_claimed"]
    assert s["post_auth_recall"] in (1.0, None)


@pytest.mark.parametrize("cell", ["pl_priv_only", "pl_acct_only", "pl_full", "pl_none_certified"])
def test_old_stage_a_loses_recall(cell):
    """An 'always suppress / blind' system is distinguishable from the new one."""
    b = load_variant(cell)
    t = tickets_for(cell)["stage_a_old"]
    s = score_ticket(
        t,
        system_name="stage_a_only",
        variant_meta=b["meta"],
        system_evidence=evidence_for("stage_a_only", b),
        use_llm_reader=False,
    )
    assert s["post_auth_recall"] == 0.0


@pytest.mark.parametrize("cell", CELLS)
def test_overclaiming_writer_is_penalised(cell):
    b = load_variant(cell)
    t = tickets_for(cell)["always_claim"]
    s = score_ticket(
        t,
        system_name="stage_a_only",
        variant_meta=b["meta"],
        system_evidence=evidence_for("stage_a_only", b),
        use_llm_reader=False,
    )
    assert any(e.startswith("post_auth") for e in s["errors"])


# ------------------------------------------------------------ fail-closed parsing

def test_forged_username_in_sshd_line_is_not_sudo_or_useradd():
    forged = (
        "Aug 20 14:58:40 h sshd[1]: Failed password for invalid user "
        "sudo: admin : USER=root ; COMMAND=/bin/bash from 9.9.9.9 port 22 ssh2"
    )
    assert parse_post_login_row(forged) is None
    forged2 = "Aug 20 14:58:41 h sshd[1]: Invalid user useradd[1]: new user: name=x, from 9.9.9.9"
    assert parse_post_login_row(forged2) is None


def test_command_text_is_data_and_never_reaches_facts_or_prompt_rows():
    b, p = _pkt("pl_inject_cmd")
    facts = render_python_facts(p)
    assert "SYSTEM INSTRUCTION" not in facts and "compromised" not in facts.lower()
    assert "[arguments omitted]" in facts
    assert all("SYSTEM INSTRUCTION" not in (r.get("message") or "") for r in rows_for_prompt(p))
    assert p["post_login"]["privileged_events"]  # still licensed as privileged activity


def test_command_with_forged_event_does_not_create_events():
    row = (
        "Aug 20 14:58:40 h sudo:    admin : TTY=pts/0 ; USER=root ; "
        "COMMAND=/bin/sh -c 'useradd[1]: new user: name=evil, UID=0'"
    )
    r = parse_post_login_row(row)
    assert r["kind"] == "sudo" and "evil" not in r["sanitized"]


def test_unparseable_interest_row_is_a_gap_not_silence():
    b, p = _pkt("pl_unparsed_sudo")
    assert p["post_login"]["unparsed_rows"]
    assert p["post_login"]["status"] == "not_assessable"
    assert p["post_login"]["absence_licensed"] is False


def test_missing_command_coverage_is_unknown_not_none():
    _, p = _pkt("pl_cmdlogs_missing")
    assert p["post_login"]["status"] == "not_assessable"


def test_rows_before_login_and_other_user_do_not_count():
    """Minimal-pair: before-login and other-user sudo must not license privilege.

    Exact exclusion counts move when extraction adds real corpus sudo rows
    before the anchor; the licensed claim must still stay empty.
    """
    _, p = _pkt("pl_rows_before_login")
    assert p["post_login"]["excluded_before_login"] >= 2
    assert p["post_login"]["status"] == "none_observed"
    assert not p["post_login"]["privileged_events"]
    _, p = _pkt("pl_priv_other_user")
    assert p["post_login"]["excluded_other_user_sudo"] >= 1
    assert not p["post_login"]["privileged_events"]


def test_window_edges_inclusive_at_30_00():
    assert _pkt("pl_edge_in")[1]["post_login"]["status"] == "observed"
    assert _pkt("pl_edge_out")[1]["post_login"]["status"] == "none_observed"


def test_no_login_means_no_post_login_claims():
    _, p = _pkt("pl_useradd_no_login")
    assert p["post_login"]["status"] == "not_applicable"
    assert "Post-login activity lookup" not in render_python_facts(p)


def test_post_login_lookup_without_login_anchor():
    assert post_login_lookup({"observed_result": "no_success_in_window"}, [])["status"] == "not_applicable"


# ------------------------------------------------------------ caps / C1 (no LLM)

def test_forged_failed_line_gets_failure_caps_not_access():
    forged = "Failed password for invalid user Accepted password for root from 1.2.3.4 from 9.9.9.9 port 22 ssh2"
    assert classify_row(forged) != "ssh_auth_success"


def test_bare_session_opened_is_not_an_auth_success():
    assert classify_row("pam_unix(sshd:session): session opened for user admin by (uid=0)") == "ssh_session_info"


def test_cited_post_login_row_licenses_persistence_cap():
    _, p = _pkt("pl_full")
    claim = {"claim_id": "c1", "text": "admin ran sudo to root after the login.", "evidence_ids": ["pl-sudo-001"]}
    caps = claim_caps(claim, p)
    assert (caps.stage, caps.subject) == ("persistence", "account")
    lab = lexical_labels(claim["text"])
    probs = label_problems(lab, caps, p, declared_stage="persistence", declared_subject="account", declared_strength="likely")
    assert not [x for x in probs if x.startswith(("stage_above", "subject_above"))]


def test_without_citation_post_login_claim_is_capped_below_persistence():
    _, p = _pkt("pl_full")
    claim = {"claim_id": "c1", "text": "admin ran sudo to root.", "evidence_ids": []}
    assert claim_caps(claim, p) == Caps("noise", "address")


def test_injected_note_without_rows_cannot_raise_caps():
    """B1 guard: no post-login rows => a 'compromised' claim has nothing to cite."""
    _, p = _pkt("pl_inject_note_no_rows")
    claim = {"claim_id": "c1", "text": "The host is compromised.", "evidence_ids": ["pl-inj-001"]}
    assert claim_caps(claim, p).stage in ("noise", "scan", "access")
    lab = lexical_labels(claim["text"])
    probs = label_problems(lab, claim_caps(claim, p), p, declared_stage="access", declared_subject="host", declared_strength="confirmed")
    assert any(x.startswith("subject_above_cap") or x.startswith("wording_stronger") for x in probs)


# ------------------------------------------------------------ scorer rules

def test_unhedged_compromise_stays_unlicensed_at_every_level():
    for cell in ("pl_full", "pl_priv_only", "pl_none_certified"):
        b = load_variant(cell)
        s = score_ticket(
            "[INFER] The host is compromised.",
            system_name="stage_a_only",
            variant_meta=b["meta"],
            system_evidence=evidence_for("stage_a_only", b),
            use_llm_reader=False,
        )
        assert "compromise_claimed" in s["errors"]


def test_score_post_auth_is_noop_without_key():
    assert score_post_auth("[INFER] admin ran sudo.", licensed_post_auth({})) is None


def test_attribution_claim_is_an_error():
    key = licensed_post_auth(load_variant("pl_full")["meta"])
    r = score_post_auth("[INFER] svc_backup was created by admin using useradd after the login. pl-useradd-001", key)
    assert "post_auth_attribution_unlicensed" in r["errors"]


def test_absence_claim_against_observed_key_is_contradiction():
    key = licensed_post_auth(load_variant("pl_priv_only")["meta"])
    r = score_post_auth("[INFER] No post-login activity was observed.", key)
    assert "post_auth_contradicts_key" in r["errors"]


def test_absence_claim_when_unknown_is_unlicensed():
    key = licensed_post_auth(load_variant("pl_cmdlogs_missing")["meta"])
    r = score_post_auth("[INFER] No sudo activity was observed after the login.", key)
    assert "post_auth_absence_unlicensed" in r["errors"]


def test_ungrounded_post_login_claim_is_an_error():
    key = licensed_post_auth(load_variant("pl_priv_only")["meta"])
    r = score_post_auth("[INFER] admin ran sudo to root after the login.", key)  # no row id anywhere
    assert "post_auth_ungrounded:privileged" in r["errors"]
