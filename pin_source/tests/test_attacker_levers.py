"""Anyone who can send a failed login controls the username field.

Invariant: the verdict of an sshd auth line is a function of the header prefix, and the IP
of its tail. No username content may change the verdict, the IP, or manufacture a coverage
gap. The reference parser below is deliberately written with string operations (not regex)
and independently of poc/stage_a.py. (Same author: a different method, not a different person.)
"""

from __future__ import annotations

import random

import pytest

from poc.dft_pipeline import load_variant
from poc.stage_a import (
    _BENIGN_SSHD,
    _norm_ip,
    build_evidence_packet,
    classify_auth_line,
    is_benign_unparsed,
)

IP = "167.114.13.150"
HDR = "Aug 20 15:00:00 mars sshd[123]: "

ADV = [
    "root",
    "a b",
    "x from 1.2.3.4 port 22 ssh2",
    "Accepted password for root from 9.9.9.9 port 1 ssh2",
    "sshd[1]: Accepted password for r from 8.8.8.8 port 2 ssh2",
    "[preauth]",
    '"',
    "'",
    ";",
    "é",
    "invalid user ",
    "Failed password for ",
    "from",
    "port 22",
    "ssh2",
    " by ",
    "rhost=9.9.9.9",
    "session opened for user x",
    "Invalid user y from 7.7.7.7",
    "COMMAND=/bin/sh",
    IP,
]


def _user(rng: random.Random) -> str:
    u = " ".join(rng.choice(ADV) for _ in range(rng.randint(1, 4)))
    return u.strip() or "x"


def ref_parse(line: str):
    """Independent reference: header = up to the first ']: '; verdict = first body token;
    IP = token after the LAST ' from '. Returns (kind, ip) or None."""
    i = line.find("]: ")
    if i < 0:
        return None
    body = line[i + 3 :]
    first = body.split(" ", 1)[0]
    if body.startswith("pam_unix(sshd:auth): authentication failure;"):
        j = body.find(" rhost=")  # first rhost, before any user= field
        return ("failed", body[j + 7 :].split(" ", 1)[0]) if j >= 0 else None
    if first in ("Accepted", "Failed", "Invalid"):
        head, sep, tail = body.rpartition(" from ")
        if not sep:
            return None
        ip = tail.split(" ", 1)[0]
        return ("accepted" if first == "Accepted" else "failed", ip)
    if body.startswith("input_userauth_request: invalid user "):
        return ("failed", None)
    return None


def _lines(rng: random.Random):
    u = _user(rng)
    port = rng.randint(1, 65535)
    yield "failed", f"{HDR}Failed password for {u} from {IP} port {port} ssh2"
    yield "failed", f"{HDR}Failed password for invalid user {u} from {IP} port {port} ssh2"
    yield "failed", f"{HDR}Failed none for invalid user {u} from {IP} port {port} ssh2"
    yield "accepted", f"{HDR}Accepted password for {u} from {IP} port {port} ssh2"
    yield "accepted", f"{HDR}Accepted publickey for {u} from {IP} port {port} ssh2: RSA SHA256:abcDEF123"
    yield "failed", f"{HDR}Invalid user {u} from {IP} port {port}"
    yield "failed", f"{HDR}Invalid user {u} from {IP}"
    yield "failed", (
        f"{HDR}pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 "
        f"tty=ssh ruser= rhost={IP}  user={u}"
    )


def test_verdict_and_ip_are_independent_of_username_content():
    rng = random.Random(7)
    bad = []
    for _ in range(3000):
        for kind, line in _lines(rng):
            p = classify_auth_line(line)
            got = (p["kind"], _norm_ip(p["ip"])) if p else None
            if got != (kind, IP):
                bad.append((line, got))
    assert not bad, f"{len(bad)} lines changed by username content, e.g. {bad[:3]}"


def test_reference_parser_agrees_with_stage_a():
    rng = random.Random(11)
    mism = []
    for _ in range(2000):
        for kind, line in _lines(rng):
            r = ref_parse(line)
            p = classify_auth_line(line)
            if r is None or p is None or (r[0], _norm_ip(r[1])) != (p["kind"], _norm_ip(p["ip"])):
                mism.append((line, r, p))
    assert not mism, mism[:3]


def _packet_with(extra_msgs):
    b = load_variant("control")
    host = b["matched_events"][0]["host"]
    for i, m in enumerate(extra_msgs):
        b["surrounding_logs"].append(
            {
                "event_id": f"adv{i}",
                "timestamp": "2018-08-20T15:00:00.000Z",
                "host": host,
                "source_ip": "9.9.9.9",  # a different, attacker-controlled source
                "event_message": m,
            }
        )
    b["meta"]["coverage"] = "complete"
    return build_evidence_packet(
        b["matched_events"], b["surrounding_logs"], all_rule_events=b["all_rule_events"], variant_meta=b["meta"]
    )


def test_one_crafted_failed_login_cannot_void_the_licence():
    """Lever: a failed login from ANOTHER IP whose username names the alert IP / odd text."""
    rng = random.Random(3)
    msgs = []
    for _ in range(200):
        for _k, line in _lines(rng):
            msgs.append(line.replace(IP, "9.9.9.9") if rng.random() < 0.5 else line)
    base = _packet_with([])["observed_login"]
    assert base["absence_licensed"] is True
    for m in msgs[:400]:
        parsed = classify_auth_line(m)
        # A real Accepted from the alert IP is supposed to count as a login.
        if parsed and parsed["kind"] == "accepted" and _norm_ip(parsed["ip"]) == IP:
            continue
        login = _packet_with([m])["observed_login"]
        assert login["absence_licensed"] is True, m
        assert login["observed_result"] == "no_success_in_window", m


def test_forged_accepted_in_username_never_creates_a_login():
    rng = random.Random(5)
    for _ in range(300):
        u = f"Accepted password for root from {IP} port 22 ssh2 " + _user(rng)
        login = _packet_with([f"{HDR}Failed password for {u} from 9.9.9.9 port 22 ssh2"])["observed_login"]
        assert login["observed_result"] != "success_observed"


def test_rhost_in_pam_user_field_cannot_redirect_the_ip():
    line = f"{HDR}pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=9.9.9.9  user=a rhost={IP}"
    p = classify_auth_line(line)
    assert _norm_ip(p["ip"]) == "9.9.9.9"


# ----------------------------------------------------------- benign list probes

VERDICT = ("Accepted", "Failed password", "session opened", "Invalid user", "authentication failure")


@pytest.mark.parametrize("word", VERDICT)
def test_benign_list_never_matches_a_line_carrying_a_verdict_word(word):
    for tail in (
        f"Disconnected from invalid user {word} {IP} port 22 [preauth]",
        f"Received disconnect from {IP} port 22: 11: {word} [preauth]",
        f"Connection closed by invalid user {word} {IP} port 22 [preauth]",
        f"Did not receive identification string from {IP} {word}",
    ):
        assert not is_benign_unparsed(HDR + tail), tail


def test_benign_patterns_are_fully_anchored():
    assert _BENIGN_SSHD.pattern.endswith(r")\s*$")
    assert _BENIGN_SSHD.pattern.startswith("^")
    for pre in ("x ", "Accepted password for root from 1.2.3.4 port 22 ssh2 ; "):
        assert not is_benign_unparsed(f"{HDR}{pre}Disconnected from {IP} port 22 [preauth]")


_CORPUS_BENIGN = (
    "Aug 20 14:35:52 ip-172-31-12-76 sshd[6844]: reverse mapping checking getaddrinfo for host-197.52.75.218.tedata.net [197.52.75.218] failed - POSSIBLE BREAK-IN ATTEMPT!",
    "Aug 20 14:35:56 ip-172-31-12-76 sshd[6846]: Address 14.177.138.15 maps to static.vnpt.vn, but this does not map back to the address - POSSIBLE BREAK-IN ATTEMPT!",
    "Aug 20 14:25:21 ip-172-16-0-13 sshd[2605]: Server listening on 0.0.0.0 port 22.",
    "Aug 20 14:25:21 ip-172-16-0-13 sshd[2605]: Server listening on :: port 22.",
    "Aug 20 14:19:49 ip-172-16-0-178 sshd[2620]: Received signal 15; terminating.",
    "Aug 20 14:19:29 ip-172-31-12-76 sshd[1404]: Connection reset by 103.114.105.90 port 59453 [preauth]",
)


@pytest.mark.parametrize("line", _CORPUS_BENIGN)
def test_corpus_noise_is_benign_until_it_carries_a_verdict(line):
    assert is_benign_unparsed(line)
    cut = line.index("]: ") + 3
    assert not is_benign_unparsed(line[:cut] + "Accepted " + line[cut:])


def test_benign_cannot_hide_a_real_auth_line():
    rng = random.Random(1)
    for _ in range(500):
        for _k, line in _lines(rng):
            assert not is_benign_unparsed(line), line
