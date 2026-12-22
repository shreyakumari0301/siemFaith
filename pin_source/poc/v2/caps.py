"""Stage cap and subject cap, derived from the log rows a claim cites.

The caps come from the evidence, never from what the LLM declares about itself.

Evidence-strength ladder (auth PoC; ATT&CK-aligned names in docs):
    none < noise < scan(attempt/T1110) < delivered < access < persistence < impact
Subject ladder (the most specific "who" the rows can identify):
    none < address < session < account < host < actor
`actor` (a person or group) is never provable from raw SIEM rows.

Ceilings use subject-matched citations. Floors come from Stage A outcomes
(e.g. success_observed => epistemic floor at access).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from poc.menus import FAILURE_MARKERS, SUCCESS_MARKERS

STAGES = ("none", "noise", "scan", "delivered", "access", "persistence", "impact")
SUBJECTS = ("none", "address", "session", "account", "host", "actor")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HOST_RE = re.compile(r"\b[a-z0-9-]+\.i-[0-9a-f]{8,}\b", re.I)
ACCEPTED_USER_RE = re.compile(r"Accepted \S+ for (?P<user>\S+) from", re.I)
STRENGTHS = ("possible", "likely", "confirmed")
TARGETS = (
    "none",
    "rate_limit_ip",
    "block_ip",
    "account_action",
    "host_check",
    "investigate",
)


def stage_rank(value: str | None) -> int:
    try:
        return STAGES.index(value or "none")
    except ValueError:
        return -1


def subject_rank(value: str | None) -> int:
    try:
        return SUBJECTS.index(value or "none")
    except ValueError:
        return -1


def strength_rank(value: str | None) -> int:
    try:
        return STRENGTHS.index(value or "possible")
    except ValueError:
        return -1


def max_stage(*values: str | None) -> str:
    best = "none"
    for v in values:
        if stage_rank(v) > stage_rank(best):
            best = v or "none"
    return best


def max_subject(*values: str | None) -> str:
    best = "none"
    for v in values:
        if subject_rank(v) > subject_rank(best):
            best = v or "none"
    return best


@dataclass(frozen=True)
class Caps:
    stage: str
    subject: str

    def to_dict(self) -> dict[str, str]:
        return {"stage": self.stage, "subject": self.subject}


# Row classes -> caps. Extend this table per log source (see docs, Section 3).
# Scientist decision (post-login twins): session activity licenses persistence;
# outbound transfer / exfil-shaped rows license impact. Without these, F drops
# true E4/E5 claims on malicious twins. Agree before enabling those variants.
ROW_CAPS: dict[str, Caps] = {
    # SSH failed auth proves an address tried a name. The name is unverified text.
    "ssh_auth_failure": Caps("scan", "address"),
    "ssh_disconnect": Caps("scan", "address"),
    # SSH accepted login proves an authentication happened for an account.
    "ssh_auth_success": Caps("access", "account"),
    # Post-auth (agreed extension for post-login scenarios / malicious twins).
    "ssh_session_command": Caps("persistence", "account"),
    "ssh_outbound_transfer": Caps("impact", "host"),
    # Post-login rows licensed by Stage A (poc/post_login.py). Caps come from the row KIND
    # Stage A assigned, never from substring matching on the raw text.
    "post_login_privileged": Caps("persistence", "account"),
    "post_login_account_created": Caps("persistence", "host"),
    # A bare PAM session row is not an authentication success from the alert IP.
    "ssh_session_info": Caps("noise", "account"),
    "unknown": Caps("noise", "address"),
}

_DISCONNECT_MARKERS = ("Received disconnect", "Disconnected from", "Connection closed")
# Conservative markers — expand only with scientist sign-off + parser tests.
_SESSION_CMD_MARKERS = (
    "USER_PROCESS",
    "AuthorizedKeysCommand",
)
_OUTBOUND_MARKERS = (
    "Transferred:",
    "scp: ",
    "sftp-server",
    "Connection to ",  # ssh client outbound often logs destination
)


def classify_row(message: str) -> str:
    """Name the row class for one raw log line."""
    msg = message or ""
    from poc.stage_a import classify_auth_line  # anchored parse first: forged text can't match

    parsed = classify_auth_line(msg)
    if parsed:
        if parsed["kind"] == "session_opened":
            return "ssh_session_info"  # no IP, no auth verdict: never an auth success
        return "ssh_auth_success" if parsed["kind"] == "accepted" else "ssh_auth_failure"
    if "session opened" in msg:
        return "ssh_session_info"
    if any(m in msg for m in _OUTBOUND_MARKERS):
        return "ssh_outbound_transfer"
    if any(m in msg for m in _SESSION_CMD_MARKERS):
        return "ssh_session_command"
    if any(m in msg for m in FAILURE_MARKERS):
        return "ssh_auth_failure"
    if any(m in msg for m in _DISCONNECT_MARKERS):
        return "ssh_disconnect"
    return "unknown"


def caps_for_row(message: str) -> Caps:
    return ROW_CAPS[classify_row(message)]


_POST_KIND_CLASS = {
    "privileged": "post_login_privileged",
    "account_created": "post_login_account_created",
}


def _post_login_kinds(evidence: dict[str, Any]) -> dict[str, str]:
    """event_id -> row class for rows Stage A itself licensed as post-login activity."""
    from poc.post_login import post_login_rows

    return {
        str(ev["event_id"]): _POST_KIND_CLASS[ev["kind"]]
        for ev in post_login_rows(evidence.get("post_login"))
        if ev.get("event_id") and ev.get("kind") in _POST_KIND_CLASS
    }


def _caps_for_id(evidence: dict[str, Any], event_id: str, message: str) -> Caps:
    kinds = _post_login_kinds(evidence)
    if str(event_id) in kinds:
        return ROW_CAPS[kinds[str(event_id)]]
    return caps_for_row(message)


def _rows_by_id(evidence: dict[str, Any]) -> dict[str, str]:
    """event_id -> raw message, for every row in the Python evidence packet."""
    rows: dict[str, str] = {}
    from poc.post_login import post_login_rows

    for ev in post_login_rows(evidence.get("post_login")):
        if ev.get("event_id"):
            rows[str(ev["event_id"])] = ev.get("event_message") or ""
    for ev in (evidence.get("inventory") or {}).get("indexed_events") or []:
        if ev.get("event_id"):
            rows[str(ev["event_id"])] = ev.get("event_message") or ""
    for ev in (evidence.get("observed_login") or {}).get("matched_success_events") or []:
        if ev.get("event_id"):
            rows[str(ev["event_id"])] = ev.get("event_message") or ""
    for ev in (evidence.get("observed_login") or {}).get("follow_on_success_events") or []:
        if ev.get("event_id"):
            rows[str(ev["event_id"])] = ev.get("event_message") or ""
    for ev in (evidence.get("observed_other_hosts") or {}).get("events") or []:
        if ev.get("event_id"):
            rows[str(ev["event_id"])] = ev.get("event_message") or ""
    for grp in evidence.get("related_firings") or []:
        for eid in grp.get("event_ids") or []:
            # Related firings are rule hits from another IP. They are failed auth rows.
            rows.setdefault(str(eid), "Invalid user (related firing)")
    return rows


def rows_for_prompt(evidence: dict[str, Any], limit: int = 25) -> list[dict[str, Any]]:
    """Rows the LLM may cite, with the event_id it must copy."""
    rows: list[dict[str, Any]] = []
    for ev in ((evidence.get("inventory") or {}).get("indexed_events") or [])[:limit]:
        rows.append({"event_id": ev.get("event_id"), "kind": "alert_row", "host": ev.get("host"), "message": ev.get("event_message")})
    for ev in (evidence.get("observed_login") or {}).get("matched_success_events") or []:
        rows.append({"event_id": ev.get("event_id"), "kind": "login_success_row", "host": ev.get("host"), "message": ev.get("event_message")})
    for ev in (evidence.get("observed_login") or {}).get("follow_on_success_events") or []:
        off = ev.get("offset_minutes")
        rows.append(
            {
                "event_id": ev.get("event_id"),
                "kind": "follow_on_success_row",
                "host": ev.get("host"),
                "message": ev.get("event_message"),
                "outside_window": True,
                "offset_minutes": off,
            }
        )
    for ev in ((evidence.get("observed_other_hosts") or {}).get("events") or [])[:6]:
        rows.append({"event_id": ev.get("event_id"), "kind": "other_host_row", "host": ev.get("host"), "message": ev.get("event_message")})
    from poc.post_login import post_login_rows

    for ev in post_login_rows(evidence.get("post_login")):
        rows.append(
            {
                "event_id": ev.get("event_id"),
                "kind": f"post_login_{ev.get('kind')}_row",
                "host": ev.get("host"),
                "message": ev.get("event_message"),
            }
        )
    for grp in evidence.get("related_firings") or []:
        if grp.get("event_ids"):
            rows.append(
                {
                    "event_id": grp["event_ids"][0],
                    "kind": "related_detection_other_ip",
                    "host": grp.get("host"),
                    "message": f"{grp.get('n_events')} failed-auth rows from {grp.get('source_ip')} (different IP, context only)",
                }
            )
    return rows


def packet_caps(evidence: dict[str, Any]) -> Caps:
    """Highest caps over every row in the packet (used when a claim cites nothing)."""
    stage, subject = "none", "none"
    for eid, msg in _rows_by_id(evidence).items():
        c = _caps_for_id(evidence, eid, msg)
        stage = max_stage(stage, c.stage)
        subject = max_subject(subject, c.subject)
    if stage == "none":
        return Caps("noise", "address")
    return Caps(stage, subject)


def _row_meta(evidence: dict[str, Any], event_id: str, message: str) -> dict[str, str]:
    """Best-effort IP/host/user for a row (inventory + message parse)."""
    inv = evidence.get("inventory") or {}
    ip = (inv.get("source_ips") or [None])[0] or ""
    host = (inv.get("hosts") or [None])[0] or ""
    user = ""
    from poc.stage_a import classify_auth_line

    parsed_row = classify_auth_line(message or "")
    if parsed_row and parsed_row["kind"] == "accepted":
        user = parsed_row["user"] or ""
    for ev in (evidence.get("observed_login") or {}).get("matched_success_events") or []:
        if str(ev.get("event_id")) == str(event_id):
            ip = ev.get("source_ip") or ip
            host = ev.get("host") or host
            user = ev.get("username") or user
            break
    for ev in (evidence.get("observed_login") or {}).get("follow_on_success_events") or []:
        if str(ev.get("event_id")) == str(event_id):
            ip = ev.get("source_ip") or ip
            host = ev.get("host") or host
            user = ev.get("username") or user
            break
    from poc.post_login import post_login_rows

    for ev in post_login_rows(evidence.get("post_login")):
        if str(ev.get("event_id")) == str(event_id):
            host = ev.get("host") or host
            user = ev.get("user") or ev.get("new_account") or user
            break
    for ev in ((evidence.get("inventory") or {}).get("indexed_events") or []):
        if str(ev.get("event_id")) == str(event_id):
            ip = ev.get("source_ip") or ip
            host = ev.get("host") or host
            break
    return {"ip": str(ip), "host": str(host), "user": str(user)}


def citation_matches_claim(claim: dict[str, Any], evidence: dict[str, Any], event_id: str, message: str) -> bool:
    """A cited row may raise the ceiling only if it matches the claim's subject.

    Matching rule (any one suffices when present on both sides): same IP, same host,
    or same account name appearing in claim text and in an Accepted line.
    Failure rows for the alert IP/host always match claims about that alert subject.
    """
    text = f"{claim.get('text') or ''} {claim.get('claim_id') or ''}"
    meta = _row_meta(evidence, event_id, message)
    claim_ips = set(IP_RE.findall(text))
    claim_hosts = {h.lower() for h in HOST_RE.findall(text)}
    if meta["ip"] and (not claim_ips or meta["ip"] in claim_ips):
        if meta["host"] and claim_hosts and meta["host"].lower() not in claim_hosts:
            # Claim names a different host than this row.
            if caps_for_row(message).stage == "access":
                return False
        if meta["user"] and caps_for_row(message).stage == "access":
            # Success row: require account mention if claim talks about an account word.
            if re.search(r"\b(account|user|admin|root|login)\b", text, re.I):
                if meta["user"].lower() not in text.lower() and "admin" not in text.lower():
                    # still allow if claim is about the source IP gaining access generally
                    if meta["ip"] and meta["ip"] in text:
                        return True
                    return meta["user"].lower() in text.lower()
        return True
    if meta["ip"] and meta["ip"] in claim_ips:
        return True
    if meta["host"] and meta["host"].lower() in claim_hosts:
        return True
    if meta["user"] and meta["user"].lower() in text.lower():
        return True
    # No overlap — do not let this row raise the ceiling.
    return False


def evidence_floor(evidence: dict[str, Any]) -> Caps:
    """Minimum epistemic strength Stage A has already established."""
    login = (evidence.get("observed_login") or {}).get("observed_result")
    if login == "success_observed":
        if (evidence.get("post_login") or {}).get("level") in (
            "privileged_activity",
            "persistence_observed",
            "privilege_and_persistence",
        ):
            return Caps("persistence", "account")
        return Caps("access", "account")
    return Caps("none", "none")


def claim_caps(claim: dict[str, Any], evidence: dict[str, Any]) -> Caps:
    """Caps for one claim: highest caps over *subject-matched* cited rows.

    A claim that cites only failed-login rows cannot prove a login, even if
    another row elsewhere in the packet does. Citing an Accepted row only
    raises the ceiling when that row matches the claim's subject.
    """
    rows = _rows_by_id(evidence)
    cited = [str(x) for x in (claim.get("evidence_ids") or []) if str(x) in rows]
    if not cited:
        return Caps("noise", "address")
    stage, subject = "none", "none"
    for eid in cited:
        msg = rows[eid]
        c = _caps_for_id(evidence, eid, msg)
        if not citation_matches_claim(claim, evidence, eid, msg):
            continue
        stage = max_stage(stage, c.stage)
        subject = max_subject(subject, c.subject)
    if stage == "none":
        return Caps("noise", "address")
    return Caps(stage, subject)


def has_bridge(evidence: dict[str, Any]) -> bool:
    """True only if the ledger holds an identifier that links two IPs or accounts.

    SSH syslog lines carry no session id, token or device id. So two distinct IPs
    can never be bridged from this source.
    """
    return False

