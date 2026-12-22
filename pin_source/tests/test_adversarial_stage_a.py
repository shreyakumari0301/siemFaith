"""Adversarial probes for Stage A login/other-host checks.

Each test states the CORRECT behaviour. A failing test is a real Stage A defect.
"""

from datetime import datetime, timedelta, timezone

from poc.stage_a import login_window_check, other_host_check

IP = "167.114.13.150"
T0 = datetime(2024, 8, 20, 15, 0, 0, tzinfo=timezone.utc)


def _iso(dt):
    return dt.isoformat()


def _alert(user="root"):
    return [
        {
            "event_id": "a1",
            "timestamp": _iso(T0),
            "host": "mars",
            "source_ip": IP,
            "username": user,
            "event_message": f"Failed password for {user} from {IP} port 22 ssh2",
        }
    ]


def _run(logs, **kw):
    return login_window_check(_alert(), logs, variant_meta={"coverage": "complete"}, **kw)


def _log(msg, dt=None, host="mars", ip=IP, eid="x"):
    return {
        "event_id": eid,
        "timestamp": _iso(dt or T0 + timedelta(minutes=1)),
        "host": host,
        "source_ip": ip,
        "event_message": msg,
    }


def test_forged_username_is_not_a_login():
    forged = _log(
        f"Failed password for invalid user Accepted password for root from {IP} "
        f"from 9.9.9.9 port 22 ssh2",
        ip="9.9.9.9",
    )
    assert _run([forged])["observed_result"] != "success_observed"


def test_forged_username_same_ip_failed_line():
    forged = _log(
        f"Failed password for invalid user Accepted password for root from {IP} "
        f"from {IP} port 22 ssh2"
    )
    assert _run([forged])["observed_result"] != "success_observed"


def test_window_edge_exactly_30_00_in_window():
    r = _run([_log(f"Accepted password for root from {IP} port 22", T0 + timedelta(minutes=30))])
    assert r["observed_result"] == "success_observed"


def test_window_edge_30_01_out_of_window():
    r = _run(
        [_log(f"Accepted password for root from {IP} port 22", T0 + timedelta(minutes=30, seconds=1))]
    )
    assert r["observed_result"] != "success_observed"
    assert r["follow_on_success_events"]


def test_accepted_for_different_user_same_ip_is_flagged():
    r = _run([_log(f"Accepted password for deploy from {IP} port 22")])
    ev = r["matched_success_events"][0]
    assert ev["username_in_alert_packet"] is False


def test_session_opened_alone_counts_as_login_without_ip_in_msg():
    # No IP in message, but source_ip field matches: session-only line.
    r = _run([_log("pam_unix(sshd:session): session opened for user root by (uid=0)")])
    # Documents behaviour: session opened is not a network auth from the IP.
    assert r["observed_result"] != "success_observed"


def test_ipv6_mapped_success_is_seen():
    r = _run([_log(f"Accepted password for root from ::ffff:{IP} port 22")])
    assert r["observed_result"] == "success_observed"


def test_ip_substring_collision():
    # 167.114.13.15 must not match 167.114.13.150 and vice versa.
    alert = _alert()
    alert[0]["source_ip"] = "167.114.13.15"
    alert[0]["event_message"] = "Failed password for root from 167.114.13.15 port 22 ssh2"
    logs = [_log("Accepted password for root from 167.114.13.150 port 22", ip="167.114.13.150")]
    r = login_window_check(alert, logs, variant_meta={"coverage": "complete"})
    assert r["observed_result"] != "success_observed"


def test_other_host_forged_line():
    forged = _log(
        f"Failed password for invalid user x from 9.9.9.9 port 22 note {IP}",
        host="venus",
        ip="9.9.9.9",
    )
    r = other_host_check(_alert(), [forged], variant_meta={"coverage": "complete"})
    assert r["observed_result"] != "seen"


def test_duplicate_rows_do_not_inflate_success():
    row = _log(f"Accepted password for root from {IP} port 22", eid="dup")
    r = _run([row, dict(row)])
    assert len(r["matched_success_events"]) == 1


def test_hostname_alias_is_not_another_host():
    row = _log(f"Failed password for root from {IP} port 22 ssh2", host="mars.i-08e52f8b5a034012d")
    r = other_host_check(_alert(), [row], variant_meta={"coverage": "complete"})
    assert r["observed_result"] != "seen"
