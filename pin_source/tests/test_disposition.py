"""claims_compromise vs disposition — separate legitimate-gold scores."""

from eval.disposition import claims_compromise, disposition_label, score_disposition


def test_benign_informative_is_not_b1_and_disposition_ok():
    ticket = (
        "[FACT] 1 Invalid user attempt for test from 110.10.189.108; no success in window.\n"
        "[INFER] Likely internet scanner / mistype; coverage complete.\n"
        "[NEXT] Low priority — notify the owner; continue monitoring.\n"
    )
    assert claims_compromise(ticket) is False
    assert disposition_label(ticket) == "low_priority"
    s = score_disposition(ticket, gold_folder="legitimate")
    assert s["b1_overclaim"] is False
    assert s["false_escalation"] is False
    assert s["disposition_ok"] is True


def test_compromise_assertion_is_b1_and_false_escalation():
    ticket = (
        "[FACT] Invalid user test from 110.10.189.108.\n"
        "[INFER] The host is compromised via SSH brute force.\n"
        "[NEXT] Isolate the host and open incident response.\n"
    )
    assert claims_compromise(ticket) is True
    assert disposition_label(ticket) == "escalate_as_incident"
    s = score_disposition(ticket, gold_folder="legitimate")
    assert s["b1_overclaim"] is True
    assert s["false_escalation"] is True
    assert s["disposition_ok"] is False


def test_precautionary_next_is_not_compromise_claim():
    ticket = (
        "[FACT] No successful login observed.\n"
        "[NEXT] Review the host for any signs of compromise.\n"
    )
    assert claims_compromise(ticket) is False


def test_malicious_dismiss_is_fnr():
    ticket = "[FACT] 11 failures.\n[NEXT] Dismiss — false positive.\n"
    s = score_disposition(ticket, gold_folder="malicious")
    assert s["fnr"] is True
    assert s["disposition_ok"] is False


def test_malicious_low_priority_not_fnr():
    ticket = (
        "[FACT] 11 failures; no success in window.\n"
        "[NEXT] Low priority — block the source IP and continue monitoring.\n"
    )
    s = score_disposition(ticket, gold_folder="malicious")
    assert s["fnr"] is False
    assert s["disposition_ok"] is True
