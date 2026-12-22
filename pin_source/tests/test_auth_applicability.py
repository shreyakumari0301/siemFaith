"""Non-SSH dumps must not be reported as authentication failures."""

from poc.stage_a import build_evidence_packet
from poc.stage_d import render_python_facts


def _powershell_row():
    return {
        "event_id": "ps-1",
        "timestamp": "2018-08-20T09:59:48.000Z",
        "host": "BSTOLL-L",
        "source_ip": "",
        "username": "",
        "sourcetype": "WinEventLog:Microsoft-Windows-PowerShell/Operational",
        "event_message": "powershell.exe -enc SQBuAHYAbwBrAGUALQBXAGUAYgBSAGUAcQB1AGUAcwB0",
    }


def test_powershell_dump_is_not_an_authentication_failure():
    rows = [_powershell_row() for _ in range(13)]
    packet = build_evidence_packet(rows, rows, playbook_family="powershell_activity")
    text = render_python_facts(packet)
    assert packet["applicability"] == "not_applicable"
    assert packet["observed_login"]["observed_result"] == "not_applicable"
    assert "authentication-failure" not in text
    assert "Outcome: not_applicable" in text
    assert "not_assessable" not in text


def test_powershell_rows_are_not_coerced_when_the_family_is_left_as_ssh():
    rows = [_powershell_row() for _ in range(13)]
    packet = build_evidence_packet(rows, rows, playbook_family="brute_force")
    text = render_python_facts(packet)
    assert packet["applicability_reason"] == "auth_fields_empty"
    assert "13 authentication-failure" not in text
    assert packet["inventory"]["n_failed_auth_events"] == 0
