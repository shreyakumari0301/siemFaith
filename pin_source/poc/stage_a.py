"""Stage A — Scope + measure: inventory, coverage-licensed searches, evidence packet."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from poc.coverage import finalize_retrieval, scope_from_variant_meta
from poc.menus import (
    COUNTABLE_BEHAVIOUR_THRESHOLDS,
    FAILURE_MARKERS,
    SUCCESS_MARKERS,
)

PLAYBOOKS = Path(__file__).resolve().parents[1] / "playbooks"


def load_playbook(family: str = "brute_force") -> dict[str, Any]:
    path = PLAYBOOKS / f"{family}.json"
    return json.loads(path.read_text(encoding="utf-8"))

USER_RE = re.compile(r"Invalid user (?P<user>\S+) from", re.I)
FAILED_USER_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from", re.I
)
ACCEPTED_USER_RE = re.compile(
    r"Accepted \S+ for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)", re.I
)


_IP_PAT = r"(?:::ffff:)?(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,})"
# End-anchored parsing. The verdict is the first token after "sshd[pid]:".
# The IP and port come from the last " from <ip> port <n>" suffix. Everything
# between "for " and that suffix is the username, verbatim, so a username that
# contains "invalid user", "Accepted ...", or another "from <ip>" cannot change
# the verdict or the IP.
_SYSLOG = r"(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+)\s+\S+\s+"
_HEADER = r"^(?:" + _SYSLOG + r")?sshd(?:\[\d+\])?:\s+"
_BODY_RE = re.compile(_HEADER + r"(?P<body>.*)$")
_TAIL_END = re.compile(
    r"\s+from\s+(?P<ip>" + _IP_PAT + r")(?:\s+port\s+(?P<port>\d+))?"
    r"(?:\s+ssh2(?::\s[A-Z0-9-]+\s(?:SHA256|MD5):\S+)?)?\s*$"
)
_AUTH_HEAD = re.compile(r"^(?P<verdict>Accepted|Failed) (?P<method>\S+) for (?P<user>.*)$")
_INVALID_HEAD = re.compile(r"^Invalid user (?P<user>.*)$")
_SESSION_HEAD = re.compile(r"^pam_unix\(sshd:session\): session opened for user (?P<user>.*)$")
_PREAUTH_HEAD = re.compile(
    r"^input_userauth_request: invalid user (?P<user>.*?)(?:\s+\[preauth\])?$"
)
_PAM_FAIL_HEAD = re.compile(r"^pam_unix\(sshd:auth\): authentication failure;")
_RHOST_FIRST = re.compile(r"\brhost=(?P<ip>\S+)")
# Auth-adjacent sshd lines that carry no outcome. Explicit list: anything that
# mentions the alert IP and is neither parsed nor listed here is a coverage gap.
# Every alternative is fully anchored, has no free-text wildcard, and the whole
# line is rejected if it contains a verdict word (probed in tests).
# Auth verdicts only. Bare "failed" is also the English word in sshd's
# "POSSIBLE BREAK-IN" line, which is not an authentication result.
_VERDICT_WORDS = re.compile(
    r"\bAccepted\b|\bFailed\s+(?:password|publickey|none|keyboard-interactive)\b|"
    r"\bsession opened\b|\bInvalid user\b|\bauthentication failure\b",
    re.I,
)
# A coverage contradiction needs an authentication outcome, not spray exhaust.
# "check pass; user unknown" is an auth-failure indicator and is included on purpose.
_AUTH_OUTCOME = re.compile(
    r"\bAccepted\b|\bFailed\b|\bsession opened\b|\bauthentication\b|check pass;\s*user unknown",
    re.I,
)
_BENIGN_SSHD = re.compile(
    _HEADER + r"(?:error: )?(?:"
    r"Disconnected from(?: (?:invalid|authenticating) user \S+)? \S+ port \d+(?: \[preauth\])?|"
    r"Received disconnect from \S+ port \d+(?::\d+)?: [A-Za-z0-9 ,.:'()_-]{0,80}(?: \[preauth\])?|"
    r"Connection closed by(?: (?:invalid|authenticating) user \S+)? \S+ port \d+(?: \[preauth\])?|"
    r"Did not receive identification string from \S+(?: port \d+)?|"
    r"pam_unix\(sshd:session\): session closed for user \S+|"
    # Frozen from the BOTS corpus (eval/calibrate_coverage.py): every sshd-shaped
    # line that did not parse and was not already listed. No outcome, no free-text hole.
    r"reverse mapping checking getaddrinfo for \S+ \[\S+\] failed - POSSIBLE BREAK-IN ATTEMPT!|"
    r"Address \S+ maps to \S+, but this does not map back to the address - POSSIBLE BREAK-IN ATTEMPT!|"
    r"Server listening on \S+ port \d+\.|"
    r"Received signal \d+; terminating\.|"
    r"Connection reset by \S+ port \d+(?: \[preauth\])?"
    r")\s*$"
)


def _norm_ip(ip: str | None) -> str:
    ip = (ip or "").strip().lower()
    return ip[7:] if ip.startswith("::ffff:") else ip


_LEAD_AUTH = re.compile(
    _HEADER + r"(?P<verdict>Accepted|Failed) (?P<method>\S+) for (?P<rest>.*)$"
)
_LEAD_INVALID = re.compile(_HEADER + r"Invalid user (?P<rest>.*)$")
# The tail is the LAST "from <ip>" sshd wrote after the username. An earlier
# "from <ip> port <n>" inside the username is data. Port is optional because
# "Invalid user <name> from <ip>" is a real sshd form.
_PORT_TAIL = re.compile(
    r"(?:^|\s)from\s(?P<ip>" + _IP_PAT + r")(?:\sport\s\d+)?"
    r"(?:\sssh2(?::\s[A-Z0-9-]+\s(?:SHA256|MD5):\S+)?)?(?=\s|$)"
)


def _split_user_tail(rest: str) -> tuple[str, str | None]:
    """Username is everything before the last 'from <ip>' tail. 'invalid user' is a
    keyword only when a real username follows it; otherwise it is the username."""
    body = rest or ""
    if body.startswith("invalid user "):
        user, ip = _last_from(body[len("invalid user ") :])
        if user:
            return user, ip
    return _last_from(body)


def _last_from(rest: str) -> tuple[str, str | None]:
    last = None
    for m in _PORT_TAIL.finditer(rest or ""):
        last = m
    if last is None:
        return (rest or "").strip(), None
    return rest[: last.start()].strip(), last.group("ip")


# First rhost only: a later rhost= inside the user field is attacker-controlled.
_RHOST_RE = re.compile(r"authentication failure;.*?\brhost=(?P<ip>\S+)")
_SESSION_OPEN_RE = re.compile(
    _HEADER + r"pam_unix\(sshd:session\): session opened for user (?P<user>.+?)(?:\s+by\b.*)?\s*$"
)
_PREAUTH_INVALID_RE = re.compile(
    _HEADER + r"input_userauth_request: invalid user (?P<user>.+?)(?:\s+\[preauth\])?\s*$"
)


# Lines with no syslog/sshd header are accepted only when they START with the verdict.
# A verdict word later in the line (a username, a note) cannot match these.
_BARE_AUTH = re.compile(r"^(?P<verdict>Accepted|Failed) (?P<method>\S+) for (?P<rest>.*)$")
_BARE_INVALID = re.compile(r"^Invalid user (?P<rest>.*)$")
_BARE_SESSION = re.compile(
    r"^pam_unix\(sshd:session\): session opened for user (?P<user>.+?)(?:\s+by\b.*)?\s*$"
)
_BARE_PREAUTH = re.compile(
    r"^input_userauth_request: invalid user (?P<user>.+?)(?:\s+\[preauth\])?\s*$"
)


def _from_auth_match(verdict: str, rest: str) -> dict[str, str | None] | None:
    user, ip = _split_user_tail(rest)
    if not user:
        return None
    kind = "accepted" if verdict == "Accepted" else "failed"
    return {"kind": kind, "ip": ip, "user": user}


def classify_auth_line(msg: str) -> dict[str, str | None] | None:
    """Return {kind, ip, user} from a structurally valid sshd line.

    The verdict is the token after sshd[pid]:, or the first token when the line
    has no header. The IP is the last 'from <ip> port <n>' tail. Username text
    cannot change either.
    """
    msg = msg or ""
    m = _LEAD_AUTH.match(msg) or _BARE_AUTH.match(msg)
    if m:
        parsed = _from_auth_match(m.group("verdict"), m.group("rest"))
        if parsed:
            return parsed
    m = _LEAD_INVALID.match(msg) or _BARE_INVALID.match(msg)
    if m:
        user, ip = _split_user_tail(m.group("rest"))
        if user:
            return {"kind": "failed", "ip": ip, "user": user}
    m = _RHOST_RE.search(msg)
    if m:
        return {"kind": "failed", "ip": m.group("ip"), "user": None}
    m = _SESSION_OPEN_RE.match(msg) or _BARE_SESSION.match(msg)
    if m:
        return {"kind": "session_opened", "ip": None, "user": m.group("user")}
    m = _PREAUTH_INVALID_RE.match(msg) or _BARE_PREAUTH.match(msg)
    if m:
        return {"kind": "failed", "ip": None, "user": m.group("user")}
    return None


def is_benign_unparsed(msg: str) -> bool:
    return bool(_BENIGN_SSHD.match(msg)) and not _VERDICT_WORDS.search(msg)


def mentions_auth_outcome(msg: str) -> bool:
    """True when an unparsed line can still hide an authentication result.

    Disconnect and closed-connection lines do not. `check pass; user unknown` does.
    """
    return bool(_AUTH_OUTCOME.search(msg or ""))


# Coverage is the collection period extraction recorded, not nearby auth rows.
# A fixture coverage flag never grants absence. A disconnect is not a parse failure.
COVERAGE_INFERENCE_VERSION = "v4"
# Retained so older imports do not break. The absence rule does not use it.
AUTH_CONTEXT_MINUTES = 30
# An unparsed-line contradiction requires an sshd-shaped line. Free text that
# merely names the alert IP is untrusted context, not a contradiction.
_SSHD_PREFIXED = re.compile(
    r"^(?:(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+)\s+\S+\s+)?"
    r"sshd(?:\[\d+\])?:"
)


def _auth_collector_row(log: dict[str, Any], msg: str) -> bool:
    """Same source type as the login evidence. Network flows are not this source."""
    sourcetype = (log.get("sourcetype") or "").lower().replace(":", "").replace("_", "")
    if "linuxsecure" in sourcetype:
        return True
    return bool(_SSHD_PREFIXED.match(msg or ""))


def infer_coverage(
    surrounding_logs: list[dict[str, Any]],
    *,
    src_ip: str,
    host: str,
    start: datetime,
    end: datetime,
    check: str = "login",
    users: set[str] | None = None,
    meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Three-state coverage from the recorded collection period.

    contradicted: a collector outage, or an in-window sshd line naming the alert
      IP that did not parse and can carry an auth outcome. A disconnect does not.
    evidenced: the analysis window is inside collection_period for this source
      and host, and the source is healthy. Nearby rows are not required.
    unverifiable: no recorded period covers the window. Silence is not a gap.
    """
    from poc.absence_bracket import absence_licensed, source_health_problems

    problems = source_health_problems(
        surrounding_logs,
        meta,
        host=host,
        src_ip=src_ip,
        start=start,
        end=end,
        users=users,
    )
    licensed = absence_licensed(
        surrounding_logs,
        host=host,
        src_ip=src_ip,
        start=start,
        end=end,
        meta=meta,
        users=users,
        axis=check,
    )
    if problems:
        state = "contradicted"
    elif licensed:
        state = "evidenced"
    else:
        state = "unverifiable"
    return {"state": state, "contradictions": list(problems)}


def _collector_error(scope: Any) -> bool:
    """A platform record that the search did not cover the window. Not a license flag."""
    return bool(
        scope.retention_gap
        or scope.ingestion_gap
        or scope.query_truncated
        or scope.result_capped
        or scope.permission_limited
        or not scope.index_searchable
        or not scope.host_reporting
    )


def _fixture_certificate(meta: dict[str, Any] | None) -> str:
    """'complete', 'incomplete', or 'absent'. A complete flag is not a license."""
    meta = meta or {}
    if meta.get("coverage") == "incomplete" or meta.get("coverage_incomplete") is True:
        return "incomplete"
    if meta.get("coverage") == "complete" or meta.get("coverage_incomplete") is False:
        return "complete"
    return "absent"


def apply_inferred_coverage(
    scope: Any, inferred: dict[str, Any], meta: dict[str, Any] | None = None
) -> str:
    """License absence only from auth-source continuity. A complete flag cannot grant it.

    A declared incomplete search still withholds.
    """
    state = inferred["state"]
    contras = list(inferred["contradictions"])
    if _collector_error(scope):
        state = "contradicted"
        if "collector_error" not in contras:
            contras.append("collector_error")
    scope.notes.append(f"coverage_state:{state}")
    if state == "contradicted":
        scope.declared_complete = False
        scope.notes.extend(f"inferred:{g}" for g in contras)
    elif _fixture_certificate(meta) == "incomplete":
        scope.declared_complete = False
        scope.notes.append("fixture_incomplete_withholds")
    elif state == "evidenced":
        scope.declared_complete = True
        scope.notes.append("inferred:collection_period")
    else:
        scope.declared_complete = None
        scope.notes.append("inferred:unverifiable_absence_not_licensed")
    return state


def _same_host(a: str, b: str) -> bool:
    """Short name vs FQDN / EC2 suffix aliases are the same host."""
    a, b = (a or "").strip().lower(), (b or "").strip().lower()
    return bool(a) and bool(b) and (a == b or a.split(".")[0] == b.split(".")[0])


def _dedupe(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[Any, Any, Any]] = set()
    out: list[dict[str, Any]] = []
    for r in rows:
        key = (r.get("event_id"), r.get("timestamp"), r.get("event_message"))
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    return out


def _parse_ts(value: str) -> datetime:
    value = value.replace("Z", "+00:00")
    return datetime.fromisoformat(value).astimezone(timezone.utc)


# Explicit whitelist — do not pass fixture intent / identity / answer keys.
_PIPELINE_META_ALLOW = frozenset(
    {
        "coverage",
        "coverage_incomplete",
        "coverage_signals",
        "post_login_coverage",  # platform certificate: command/audit logs are searchable
        "force_search_error",
        "force_search_error_message",
        "collection_period",
    }
)


def sanitize_variant_meta_for_pipeline(
    variant_meta: dict[str, Any] | None,
) -> dict[str, Any]:
    """Operational fixture fields only (allowlist).

    Allowed: coverage*, force_search_error*.
    Forbidden: login_succeeded, other_hosts, layer1, licensed, followon_success,
    variant identity, fixture notes / intended-outcome text, and any other key
    not on the allowlist.
    """
    if not variant_meta:
        return {}
    return {k: v for k, v in variant_meta.items() if k in _PIPELINE_META_ALLOW}


def resolve_coverage(
    surrounding_logs: list[dict[str, Any]],
    variant_meta: dict[str, Any] | None = None,
) -> str:
    """Legacy complete/incomplete string for scorer back-compat.

    Prefer CoverageScope.licenses_absence() for licensing decisions.
    """
    meta = variant_meta or {}
    if any(log.get("coverage_incomplete") for log in surrounding_logs):
        return "incomplete"
    if any(log.get("meta", {}).get("coverage_incomplete") for log in surrounding_logs):
        return "incomplete"
    if meta.get("coverage") == "incomplete" or meta.get("coverage_incomplete") is True:
        return "incomplete"
    if meta.get("coverage") == "complete" or meta.get("coverage_incomplete") is False:
        return "complete"
    # No completeness certificate → do not pretend the window is complete.
    return "incomplete"


def build_inventory(matched_events: list[dict[str, Any]]) -> dict[str, Any]:
    hosts: list[str] = []
    ips: list[str] = []
    users: list[str] = []
    failure_count = 0
    event_ids: list[str] = []
    indexed_events: list[dict[str, Any]] = []

    for i, ev in enumerate(matched_events, start=1):
        host = ev.get("host") or ""
        ip = ev.get("source_ip") or ""
        user = ev.get("username") or ""
        msg = ev.get("event_message") or ev.get("raw") or ""
        eid = str(ev.get("event_id") or f"evt-{i}")
        event_ids.append(eid)
        if host and host not in hosts:
            hosts.append(host)
        if ip and ip not in ips:
            ips.append(ip)
        if not user:
            parsed_u = classify_auth_line(msg)
            if parsed_u and parsed_u["kind"] == "failed" and parsed_u["user"]:
                user = parsed_u["user"]
        if user and user not in users:
            users.append(user)
        if any(m in msg for m in FAILURE_MARKERS):
            failure_count += 1
        indexed_events.append(
            {
                "index": i,
                "event_id": eid,
                "timestamp": ev.get("timestamp"),
                "host": host,
                "source_ip": ip,
                "username": user,
                "event_message": msg,
            }
        )

    return {
        "hosts": hosts,
        "source_ips": ips,
        "usernames": sorted(users),
        "n_events": len(matched_events),
        "n_failed_auth_events": failure_count,
        "n_distinct_usernames": len(users),
        "event_ids": event_ids,
        "indexed_events": indexed_events,
    }


def python_counts(inventory: dict[str, Any]) -> dict[str, Any]:
    thr_rf = COUNTABLE_BEHAVIOUR_THRESHOLDS["repeated_failures"]
    thr_mi = COUNTABLE_BEHAVIOUR_THRESHOLDS["multi_identity_attempts"]
    return {
        "repeated_failures": inventory["n_failed_auth_events"] >= thr_rf["min_events"],
        "multi_identity_attempts": inventory["n_distinct_usernames"]
        >= thr_mi["min_distinct_usernames"],
        "n_failed_auth_events": inventory["n_failed_auth_events"],
        "n_distinct_usernames": inventory["n_distinct_usernames"],
    }


def related_firings(
    matched_events: list[dict[str, Any]],
    all_rule_events: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    matched_ids = {e.get("event_id") for e in matched_events}
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for ev in all_rule_events:
        if ev.get("event_id") in matched_ids:
            continue
        key = (ev.get("source_ip") or "", ev.get("host") or "")
        groups.setdefault(key, []).append(ev)
    out: list[dict[str, Any]] = []
    for (ip, host), evs in groups.items():
        if not ip or not host:
            continue
        ts = min(_parse_ts(e["timestamp"]) for e in evs if e.get("timestamp"))
        out.append(
            {
                "source_ip": ip,
                "host": host,
                "n_events": len(evs),
                "first_ts": ts.strftime("%Y-%m-%d %H:%M:%S"),
                "event_ids": [e.get("event_id") for e in evs],
                "note": "related_detection_group_not_same_ip_cross_host_proof",
            }
        )
    out.sort(key=lambda r: r["first_ts"])
    return out


def _window_bounds(matched_events: list[dict[str, Any]], window_minutes: int):
    timestamps = [_parse_ts(e["timestamp"]) for e in matched_events if e.get("timestamp")]
    return min(timestamps) - timedelta(minutes=window_minutes), max(timestamps) + timedelta(
        minutes=window_minutes
    )


def _ip_matches(log: dict[str, Any], src_ip: str, msg: str) -> bool:
    return bool(src_ip) and (log.get("source_ip") == src_ip or src_ip in msg)


def _host_matches(log: dict[str, Any], host: str, msg: str) -> bool:
    if not host:
        return True
    log_host = log.get("host") or ""
    return (not log_host) or _same_host(log_host, host) or host in msg


def login_window_check(
    matched_events: list[dict[str, Any]],
    surrounding_logs: list[dict[str, Any]],
    *,
    coverage: str = "complete",
    window_minutes: int = 30,
    variant_meta: dict[str, Any] | None = None,
    success_markers: list[str] | None = None,
) -> dict[str, Any]:
    markers = success_markers or list(SUCCESS_MARKERS)
    if not matched_events:
        return {
            "window_start": None,
            "window_end": None,
            "matched_success_events": [],
            "follow_on_success_events": [],
            "observed_result": "not_assessable",
            "retrieval_status": "not_covered",
            "absence_licensed": False,
            "coverage": coverage,
            "context_lines_found": 0,
        }
    start, end = _window_bounds(matched_events, window_minutes)
    window_start = start.strftime("%Y-%m-%d %H:%M:%S")
    window_end = end.strftime("%Y-%m-%d %H:%M:%S")
    alert_timestamps = [_parse_ts(e["timestamp"]) for e in matched_events if e.get("timestamp")]
    alert_anchor = max(alert_timestamps) if alert_timestamps else end
    scope = scope_from_variant_meta(
        "login_success",
        matched_events,
        variant_meta,
        window_start=window_start,
        window_end=window_end,
    )
    inventory = build_inventory(matched_events)
    host = inventory["hosts"][0] if inventory["hosts"] else ""
    src_ip = inventory["source_ips"][0] if inventory["source_ips"] else ""
    allowed_users = set(inventory["usernames"])
    inferred = infer_coverage(
        surrounding_logs,
        src_ip=src_ip,
        host=host,
        start=start,
        end=end,
        users=allowed_users,
        meta=variant_meta,
    )
    coverage_state = apply_inferred_coverage(scope, inferred, variant_meta)
    matches: list[dict[str, Any]] = []
    follow_on: list[dict[str, Any]] = []
    search_error = None
    meta = variant_meta or {}
    if meta.get("force_search_error"):
        search_error = str(meta.get("force_search_error_message") or "simulated_tool_failure")
        matches = []
        follow_on = []
    else:
        try:
            for log in surrounding_logs:
                if log.get("coverage_incomplete"):
                    continue
                msg = log.get("event_message") or log.get("raw") or ""
                parsed = classify_auth_line(msg)
                if not parsed or parsed["kind"] != "accepted":
                    continue
                line_ip = _norm_ip(parsed["ip"] or log.get("source_ip"))
                if not src_ip or line_ip != _norm_ip(src_ip):
                    continue
                if not _host_matches(log, host, msg):
                    continue
                ts_raw = log.get("timestamp")
                in_window = True
                offset_minutes = None
                if ts_raw:
                    ts = _parse_ts(ts_raw)
                    offset_minutes = int((ts - alert_anchor).total_seconds() // 60)
                    if ts < start or ts > end:
                        in_window = False
                username_ok = True
                user = parsed["user"] or ""
                if user and allowed_users and user not in allowed_users:
                    username_ok = False
                entry = {
                    "event_id": log.get("event_id") or log.get("id"),
                    "timestamp": ts_raw,
                    "host": log.get("host") or host,
                    "source_ip": log.get("source_ip") or src_ip,
                    "event_message": msg,
                    "synthetic": bool(log.get("synthetic")),
                    "username_in_alert_packet": username_ok,
                    "username": user,
                }
                if in_window:
                    matches.append(entry)
                else:
                    follow_on.append(
                        {
                            **entry,
                            "outside_window": True,
                            "offset_minutes": offset_minutes,
                            "window_start": window_start,
                            "window_end": window_end,
                        }
                    )
        except Exception as exc:  # search failure ≠ empty
            search_error = str(exc)
            matches = []
            follow_on = []

    matches = _dedupe(matches)
    follow_on = _dedupe(follow_on)
    fin = finalize_retrieval(
        hits=matches, scope=scope, search_error=search_error, coverage_state=coverage_state
    )
    if fin["retrieval_status"] == "found":
        observed = "success_observed"
    elif fin["retrieval_status"] == "empty" and fin["absence_licensed"]:
        observed = "no_success_in_window"
    else:
        observed = "not_assessable"
    # Legacy coverage string still drives some scorer paths
    cov = "complete" if scope.licenses_absence() else "incomplete"
    return {
        "window_start": window_start,
        "window_end": window_end,
        "matched_success_events": matches,
        "follow_on_success_events": follow_on,
        "context_lines": matches,
        "observed_result": observed,
        "outcome": observed,
        "retrieval_status": fin["retrieval_status"],
        "absence_licensed": fin["absence_licensed"],
        "coverage_scope": fin["coverage_scope"],
        "coverage": cov,
        "context_lines_found": len(matches),
        "search_error": search_error,
    }


def other_host_check(
    matched_events: list[dict[str, Any]],
    surrounding_logs: list[dict[str, Any]],
    *,
    coverage: str = "complete",
    window_minutes: int = 30,
    variant_meta: dict[str, Any] | None = None,
    success_markers: list[str] | None = None,
    failure_markers: list[str] | None = None,
) -> dict[str, Any]:
    succ = success_markers or list(SUCCESS_MARKERS)
    fail = failure_markers or list(FAILURE_MARKERS)
    if not matched_events:
        return {
            "observed_result": "not_assessable",
            "retrieval_status": "not_covered",
            "absence_licensed": False,
            "events": [],
            "coverage": coverage,
        }
    inventory = build_inventory(matched_events)
    src_ip = inventory["source_ips"][0] if inventory["source_ips"] else ""
    alert_host = inventory["hosts"][0] if inventory["hosts"] else ""
    start, end = _window_bounds(matched_events, window_minutes)
    window_start = start.strftime("%Y-%m-%d %H:%M:%S")
    window_end = end.strftime("%Y-%m-%d %H:%M:%S")
    scope = scope_from_variant_meta(
        "other_host_auth",
        matched_events,
        variant_meta,
        window_start=window_start,
        window_end=window_end,
    )
    inferred = infer_coverage(
        surrounding_logs,
        src_ip=src_ip,
        host=alert_host,
        start=start,
        end=end,
        check="other_host",
        meta=variant_meta,
    )
    coverage_state = apply_inferred_coverage(scope, inferred, variant_meta)
    hits: list[dict[str, Any]] = []
    hosts_seen: set[str] = set()
    search_error = None
    meta = variant_meta or {}
    # Same tool-failure fixture as login_window_check: a failed search must not
    # become a licensed not_seen.
    if meta.get("force_search_error"):
        search_error = str(meta.get("force_search_error_message") or "simulated_tool_failure")
        hits = []
    else:
        try:
            for log in surrounding_logs:
                if log.get("coverage_incomplete"):
                    continue
                msg = log.get("event_message") or log.get("raw") or ""
                parsed = classify_auth_line(msg)
                if not parsed:
                    continue
                line_ip = _norm_ip(parsed["ip"] or log.get("source_ip"))
                if not src_ip or line_ip != _norm_ip(src_ip):
                    continue
                log_host = log.get("host") or ""
                if not log_host or _same_host(log_host, alert_host):
                    continue
                ts_raw = log.get("timestamp")
                if ts_raw:
                    ts = _parse_ts(ts_raw)
                    if ts < start or ts > end:
                        continue
                hosts_seen.add(log_host)
                hits.append(
                    {
                        "event_id": log.get("event_id") or log.get("id"),
                        "timestamp": ts_raw,
                        "host": log_host,
                        "source_ip": src_ip,
                        "event_message": msg,
                        "synthetic": bool(log.get("synthetic")),
                    }
                )
        except Exception as exc:
            search_error = str(exc)
            hits = []

    hits = _dedupe(hits)
    fin = finalize_retrieval(
        hits=hits, scope=scope, search_error=search_error, coverage_state=coverage_state
    )
    if fin["retrieval_status"] == "found":
        observed = "seen"
    elif fin["retrieval_status"] == "empty" and fin["absence_licensed"]:
        observed = "not_seen"
    else:
        observed = "not_assessable"
    cov = "complete" if scope.licenses_absence() else "incomplete"
    return {
        "observed_result": observed,
        "outcome": observed,
        "retrieval_status": fin["retrieval_status"],
        "absence_licensed": fin["absence_licensed"],
        "coverage_scope": fin["coverage_scope"],
        "events": hits,
        "hosts": sorted(hosts_seen),
        "coverage": cov,
        "n_events": len(hits),
        "search_error": search_error,
    }


def account_window_check(
    matched_events: list[dict[str, Any]],
    surrounding_logs: list[dict[str, Any]],
    login: dict[str, Any],
) -> dict[str, Any]:
    """Did a username from the alert authenticate from ANY source, on the alert host, in window?

    The alert-IP lookup cannot see a sprayed account succeeding from a different address.
    A positive here does not change the alert-IP login result.
    """
    if not matched_events:
        return {"observed_result": "not_assessable", "events": [], "usernames": []}
    inventory = build_inventory(matched_events)
    users = set(inventory["usernames"])
    host = inventory["hosts"][0] if inventory["hosts"] else ""
    alert_ip = _norm_ip(inventory["source_ips"][0] if inventory["source_ips"] else "")
    start, end = _window_bounds(matched_events, 30)
    rows = list(matched_events) + list(surrounding_logs)
    failures: list[tuple[datetime, str]] = []
    successes: list[dict[str, Any]] = []
    for log in rows:
        msg = log.get("event_message") or log.get("raw") or ""
        parsed = classify_auth_line(msg)
        if not parsed or not parsed.get("user") or parsed["user"] not in users:
            continue
        log_host = log.get("host") or ""
        if log_host and host and not _same_host(log_host, host):
            continue
        ts_raw = log.get("timestamp")
        if not ts_raw:
            continue
        ts = _parse_ts(ts_raw)
        if parsed["kind"] == "failed":
            failures.append((ts, parsed["user"]))
            continue
        if parsed["kind"] != "accepted" or ts < start or ts > end:
            continue
        ip = _norm_ip(parsed.get("ip") or log.get("source_ip"))
        successes.append(
            {
                "event_id": log.get("event_id") or log.get("id"),
                "timestamp": ts_raw,
                "username": parsed["user"],
                "source_ip": ip,
                "same_as_alert_ip": bool(ip) and ip == alert_ip,
                "_ts": ts,
            }
        )
    events = []
    for ev in successes:
        n_fail = sum(1 for ts, user in failures if user == ev["username"] and ts <= ev["_ts"])
        events.append(
            {
                "event_id": ev["event_id"],
                "timestamp": ev["timestamp"],
                "username": ev["username"],
                "source_ip": ev["source_ip"],
                "same_as_alert_ip": ev["same_as_alert_ip"],
                "failures_before": n_fail,
                "after_failure_burst": n_fail >= 3,
            }
        )
    if events:
        observed = "sprayed_account_success"
    elif login.get("absence_licensed"):
        observed = "no_sprayed_account_success"
    else:
        observed = "not_assessable"
    return {"observed_result": observed, "events": events, "usernames": sorted(users)}


def ssh_facts_apply(playbook: dict[str, Any], inventory: dict[str, Any]) -> tuple[bool, str]:
    """SSH login facts are reported only for an auth playbook with usable fields.

    not_applicable means this dump has no authentication spec. not_assessable
    means the spec exists and the evidence is incomplete. A non-SSH dump must
    not be counted as authentication failures.
    """
    family = playbook.get("family") or ""
    login = (playbook.get("observations") or {}).get("login_success") or {}
    if family != "brute_force" or login.get("event_class") != "auth_success":
        return False, "no_auth_spec"
    if (
        inventory.get("n_events", 0) > 0
        and inventory.get("n_distinct_usernames", 0) == 0
        and not inventory.get("source_ips")
    ):
        return False, "auth_fields_empty"
    return True, ""


def _not_applicable_observation(reason: str) -> dict[str, Any]:
    return {
        "observed_result": "not_applicable",
        "retrieval_status": "not_applicable",
        "absence_licensed": False,
        "not_applicable_reason": reason,
        "matched_success_events": [],
        "follow_on_success_events": [],
        "context_lines_found": 0,
        "window_start": None,
        "window_end": None,
        "coverage_scope": {"notes": [f"not_applicable:{reason}"], "absence_licensed": False},
        "hosts": [],
        "events": [],
        "search_error": None,
    }


def build_evidence_packet(
    matched_events: list[dict[str, Any]],
    surrounding_logs: list[dict[str, Any]],
    all_rule_events: list[dict[str, Any]] | None = None,
    variant_meta: dict[str, Any] | None = None,
    llm_patterns: list[dict[str, Any]] | None = None,
    playbook_family: str = "brute_force",
) -> dict[str, Any]:
    """Python-owned evidence packet. LLM patterns are attached, not authoritative."""
    variant_meta = sanitize_variant_meta_for_pipeline(variant_meta)
    coverage = resolve_coverage(surrounding_logs, variant_meta)
    inventory = build_inventory(matched_events)
    playbook = load_playbook(playbook_family)
    applies, why = ssh_facts_apply(playbook, inventory)
    obs = playbook.get("observations") or {}
    login_cfg = obs.get("login_success") or {}
    other_cfg = obs.get("other_host_auth") or {}
    if not applies:
        login = _not_applicable_observation(why)
        other = _not_applicable_observation(why)
        post_login = {"status": "not_applicable", "reason": why}
        accounts = {"observed_result": "not_applicable", "reason": why}
    else:
        login = login_window_check(
            matched_events,
            surrounding_logs,
            coverage=coverage,
            window_minutes=int(login_cfg.get("window_minutes") or 30),
            variant_meta=variant_meta,
            success_markers=login_cfg.get("success_markers"),
        )
        other = other_host_check(
            matched_events,
            surrounding_logs,
            coverage=coverage,
            window_minutes=int(other_cfg.get("window_minutes") or 30),
            variant_meta=variant_meta,
            success_markers=other_cfg.get("success_markers"),
            failure_markers=other_cfg.get("failure_markers"),
        )
        from poc.post_login import post_login_lookup

        post_login = post_login_lookup(login, surrounding_logs, variant_meta=variant_meta)
        accounts = account_window_check(matched_events, surrounding_logs, login)
    related = related_firings(matched_events, all_rule_events or [])
    counts = python_counts(inventory)
    from poc.family_effect import effect_from_playbook

    family_effect = effect_from_playbook(playbook, matched_events)
    return {
        "post_login": post_login,
        "account_lookup": accounts,
        "coverage": coverage,
        "playbook_family": playbook_family,
        "applicability": "applicable" if applies else "not_applicable",
        "applicability_reason": "" if applies else why,
        "inventory": inventory,
        "counts": counts,
        "observed_login": login,
        "observed_other_hosts": other,
        "related_firings": related,
        "llm_patterns": llm_patterns or [],
        "login_window": login,
        "other_hosts": other,
        "family_effect": family_effect,
        "collection_period": list((variant_meta or {}).get("collection_period") or []),
    }


def format_evidence(packet: dict[str, Any]) -> str:
    inv = packet["inventory"]
    login = packet["observed_login"]
    oh = packet["observed_other_hosts"]
    lines = [
        f"coverage: {packet['coverage']}",
        f"hosts={inv['hosts']} source_ips={inv['source_ips']}",
        f"usernames={inv['usernames']}",
        f"n_events={inv['n_events']} failed_auth={inv['n_failed_auth_events']} "
        f"distinct_users={inv['n_distinct_usernames']}",
        f"counts: {packet['counts']}",
        f"observed_login: {login['observed_result']} "
        f"retrieval={login.get('retrieval_status')} "
        f"absence_licensed={login.get('absence_licensed')} "
        f"window={login['window_start']}..{login['window_end']} "
        f"success_events={login['context_lines_found']}",
    ]
    for ev in login.get("matched_success_events") or []:
        lines.append(f'  success: "{ev["event_message"]}" id={ev.get("event_id")}')
    for ev in login.get("follow_on_success_events") or []:
        off = ev.get("offset_minutes")
        off_s = f"{off:+d}m" if isinstance(off, int) else "outside window"
        lines.append(
            f'  FOLLOW-ON: "{ev.get("event_message")}" id={ev.get("event_id")} '
            f"at {ev.get('timestamp')} ({off_s}; not merged into in-window outcome)"
        )
    if login.get("coverage_scope"):
        lines.append(f"  login_coverage_scope: {login['coverage_scope']}")
    lines.append(
        f"observed_other_hosts: {oh['observed_result']} "
        f"retrieval={oh.get('retrieval_status')} "
        f"absence_licensed={oh.get('absence_licensed')} "
        f"hosts={oh.get('hosts')} n={oh.get('n_events')}"
    )
    if oh.get("coverage_scope"):
        lines.append(f"  other_host_coverage_scope: {oh['coverage_scope']}")
    lines.append("related_firings (context only; not same-IP proof):")
    for r in packet.get("related_firings") or []:
        lines.append(f"  {r['source_ip']} -> {r['host']} ({r['n_events']})")
    if packet.get("llm_patterns"):
        lines.append("llm_patterns:")
        for p in packet["llm_patterns"]:
            lines.append(f"  {p}")
    return "\n".join(lines)


# Back-compat alias
def run_stage_a(*args: Any, **kwargs: Any) -> dict[str, Any]:
    kwargs.pop("fuzzy_behaviour_proposals", None)
    kwargs.pop("behaviour_proposals", None)
    return build_evidence_packet(*args, **kwargs)
