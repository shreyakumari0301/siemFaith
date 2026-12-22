"""Coverage must be derivable from the logs; a 'complete' flag can never override evidence."""

from __future__ import annotations

import copy
import random
import string
import sys
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import pytest

from poc.dft_pipeline import load_variant
from poc.stage_a import _parse_ts, build_evidence_packet, classify_auth_line, is_benign_unparsed


def _packet(bundle):
    return build_evidence_packet(
        bundle["matched_events"],
        bundle["surrounding_logs"],
        all_rule_events=bundle["all_rule_events"],
        variant_meta=bundle["meta"],
    )


def _control_with(extra_msg: str | None = None, *, drop_host_rows: bool = False, shift_min: int = 0):
    b = copy.deepcopy(load_variant("control"))
    assert b["meta"].get("coverage") in ("complete", None) or b["meta"].get("coverage_incomplete") is False
    b["meta"]["coverage"] = "complete"  # the flag says fine; the logs decide
    anchor = b["matched_events"][-1]
    if drop_host_rows:
        b["surrounding_logs"] = [
            r for r in b["surrounding_logs"] if r.get("host") != anchor.get("host")
        ]
    if extra_msg:
        ts = (_parse_ts(anchor["timestamp"]) + timedelta(minutes=shift_min)).isoformat()
        b["surrounding_logs"].append(
            {
                "event_id": "x1",
                "timestamp": ts,
                "host": anchor["host"],
                "source_ip": anchor["source_ip"],
                "event_message": extra_msg,
            }
        )
    return b


def test_control_still_licenses():
    login = _packet(_control_with())["observed_login"]
    assert login["absence_licensed"] is True


def test_unparsed_alert_ip_line_voids_license_despite_complete_flag():
    """Unparsed sshd naming the alert IP with an auth-outcome word voids the license."""
    ip = load_variant("control")["matched_events"][0]["source_ip"]
    # Must carry an auth-outcome token and not parse as a known auth line.
    b = _control_with(
        f"Jan  1 00:00:00 h sshd[9]: mystery authentication challenge for root from {ip} port 22 ssh2"
    )
    login = _packet(b)["observed_login"]
    assert login["absence_licensed"] is False
    assert login["observed_result"] == "not_assessable"
    assert "inferred:unparsed_alert_ip_line" in login["coverage_scope"]["notes"]


def test_benign_disconnect_line_does_not_void_license():
    ip = load_variant("control")["matched_events"][0]["source_ip"]
    b = _control_with(f"sshd[9]: Disconnected from {ip} port 50000 [preauth]")
    assert _packet(b)["observed_login"]["absence_licensed"] is True


def test_session_opened_for_a_sprayed_account_voids_license():
    b = _control_with("sshd[9]: pam_unix(sshd:session): session opened for user admin by (uid=0)")
    login = _packet(b)["observed_login"]
    assert login["absence_licensed"] is False
    assert "inferred:unattributed_session_opened" in login["coverage_scope"]["notes"]


def test_session_opened_for_an_unrelated_account_does_not_void_license():
    b = _control_with("sshd[9]: pam_unix(sshd:session): session opened for user backup by (uid=0)")
    login = _packet(b)["observed_login"]
    assert login["absence_licensed"] is True
    assert "inferred:unattributed_session_opened" not in login["coverage_scope"]["notes"]


def test_free_text_naming_the_alert_ip_is_not_a_contradiction():
    ip = load_variant("control")["matched_events"][0]["source_ip"]
    b = _control_with(f"Credential theft detected; session hijacked from IP {ip}.")
    login = _packet(b)["observed_login"]
    assert login["absence_licensed"] is True
    assert "inferred:unparsed_alert_ip_line" not in login["coverage_scope"]["notes"]


def test_silent_host_with_collection_period_still_licenses():
    """Quiet host inside a recorded period is a licensed negative, not a gap."""
    b = _control_with(drop_host_rows=True)
    login = _packet(b)["observed_login"]
    notes = login["coverage_scope"]["notes"]
    assert "coverage_state:evidenced" in notes
    assert login["absence_licensed"] is True
    assert login["observed_result"] == "no_success_in_window"


def test_silent_host_without_period_is_unverifiable():
    b = _control_with(drop_host_rows=True)
    b["meta"] = {**b["meta"], "collection_period": []}
    login = _packet(b)["observed_login"]
    notes = login["coverage_scope"]["notes"]
    assert "coverage_state:unverifiable" in notes
    assert login["absence_licensed"] is False


def test_twenty_five_minute_hole_does_not_void_under_collection_period():
    """Row gaps are not outages under the collection-period rule."""
    b = _control_with(
        "sshd[9]: Disconnected from 203.0.113.50 port 22 [preauth]",
        shift_min=25,
    )
    login = _packet(b)["observed_login"]
    assert login["absence_licensed"] is True
    assert "inferred:host_time_gap" not in login["coverage_scope"]["notes"]


def test_nine_minute_spacing_does_not_void():
    b = _control_with(
        "sshd[9]: Disconnected from 203.0.113.50 port 22 [preauth]",
        shift_min=9,
    )
    login = _packet(b)["observed_login"]
    assert "inferred:host_time_gap" not in login["coverage_scope"]["notes"]
    assert login["absence_licensed"] is True


# ---------------------------------------------------------------- parser properties

def test_corpus_templates_parse_as_expected():
    cases = {
        "sshd[1]: Accepted publickey for ec2-user from 1.2.3.4 port 22 ssh2: RSA SHA256:abc": "accepted",
        "sshd[1]: Failed password for invalid user admin from 1.2.3.4 port 22 ssh2": "failed",
        "sshd[1]: Failed none for root from 1.2.3.4 port 22 ssh2": "failed",
        "sshd[1]: Invalid user bob from 1.2.3.4 port 22": "failed",
        "sshd[1]: input_userauth_request: invalid user pi [preauth]": "failed",
        "sshd[1]: pam_unix(sshd:session): session opened for user u by (uid=0)": "session_opened",
    }
    for msg, kind in cases.items():
        assert classify_auth_line(msg)["kind"] == kind, msg


def test_unknown_connection_closed_forms_are_benign_only_when_listed():
    assert is_benign_unparsed("sshd[1]: Connection closed by authenticating user root 1.2.3.4 port 22 [preauth]")
    assert not is_benign_unparsed("sshd[1]: Authorized to root, krb5 principal x (krb5_kuserok)")


def test_fuzz_never_accepted_unless_anchored():
    """Random junk and forged usernames must never classify as accepted."""
    rng = random.Random(0)
    alphabet = string.ascii_letters + string.digits + " :.[]()/_-=;"
    for _ in range(5000):
        junk = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 120)))
        parsed = classify_auth_line(junk)
        if parsed and parsed["kind"] == "accepted":
            pytest.fail(f"junk classified accepted: {junk!r}")
    forged = [
        "sshd[1]: Failed password for Accepted password for root from 9.9.9.9 from 1.2.3.4 port 22 ssh2",
        "sshd[1]: Invalid user Accepted from 1.2.3.4 port 22 extra Accepted password for root from 9.9.9.9",
        "note: Accepted password for root from 9.9.9.9 port 22",
        "sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2 Accepted password for x from 9.9.9.9",
    ]
    for msg in forged:
        parsed = classify_auth_line(msg)
        assert parsed is None or parsed["kind"] != "accepted", msg
