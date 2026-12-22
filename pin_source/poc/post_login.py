"""Stage A post-login activity lookup (FROZEN licensing rules, see docs Part 15.2).

Severity ladder (each level licensed only by specific row types):
  access_obtained       Accepted login from the alert IP in window       (existing)
  privileged_activity   sudo by the SAME account as the login, same host,
                        in [login, login + POST_LOGIN_MINUTES]
  persistence_observed  new user account created on the same host in the same bounds;
                        actor is NOT attributed (no session/PID linkage exists in the data)
  privilege_and_persistence  privileged_activity AND persistence_observed both observed.
                        Licenses a Python-written urgency NEXT only. The words
                        "compromised" / "breach confirmed" as a CONCLUSION are never licensed
                        by log rows (needs IR confirmation).

Fail closed:
  - lines are parsed with anchored regexes; a program tag must be the first token after the
    syslog header, so text forged inside another program's message can never match;
  - COMMAND= content is attacker-controlled data: it is never re-parsed and never printed
    (only the first path-like token is kept);
  - an in-bounds row from a post-login-relevant program that cannot be parsed becomes an
    `unparsed` gap: absence is then not licensed;
  - absence ("none_observed") needs an explicit `post_login_coverage: complete` certificate.
"""

from __future__ import annotations

import re
from datetime import timedelta
from typing import Any

POST_LOGIN_MINUTES = 30
LEVELS = (
    "none",
    "access_obtained",
    "privileged_activity",
    "persistence_observed",
    "privilege_and_persistence",
)

_HDR = r"^(?P<hdr>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+)?)"
_PROG_RE = re.compile(
    _HDR + r"(?P<prog>[A-Za-z0-9_.-]+)(?:\[\d+\])?:\s+(?P<body>.*)$", re.S
)
_SUDO_BODY = re.compile(
    r"^(?P<user>[A-Za-z0-9_.$-]+)\s*:\s*(?:TTY=[^;]*;\s*)?(?:PWD=[^;]*;\s*)?"
    r"USER=(?P<target>[A-Za-z0-9_.$-]+)\s*;\s*COMMAND=(?P<cmd>.*)$",
    re.S,
)
_USERADD_BODY = re.compile(
    r"^new user: name=(?P<name>[A-Za-z0-9_.$-]{1,32})(?:,\s*UID=(?P<uid>\d+))?(?:,.*)?$"
)
_GROUP_BODY = re.compile(r"^new group: name=[A-Za-z0-9_.$-]{1,32}(?:,.*)?$")
_SESSION_BODY = re.compile(
    r"^pam_unix\((?:sshd|sudo|su)[:\w-]*\): session (?:opened|closed) for user "
    r"[A-Za-z0-9_.$-]+(?: by .*)?$"
)
_CMD_TOKEN = re.compile(r"^[A-Za-z0-9_./+-]{1,80}$")
# Programs whose rows matter after a login. An unparseable row from one of these in
# the bounded set is a coverage gap, never silently dropped.
_INTEREST_PROGS = frozenset(
    {
        "sudo", "su", "useradd", "adduser", "usermod", "userdel", "groupadd",
        "passwd", "chpasswd", "visudo", "crontab", "cron", "auditd",
    }
)
_INTEREST_TEXT = ("COMMAND=", "authorized_keys")


def _first_token(cmd: str) -> tuple[str, bool]:
    parts = (cmd or "").strip().split()
    tok = parts[0] if parts else ""
    if not _CMD_TOKEN.match(tok):
        return "[non-printable-or-empty]", len(parts) > 1
    return tok, len(parts) > 1


def parse_post_login_row(msg: str) -> dict[str, Any] | None:
    """Anchored parse. Returns None when the row is not a post-login-relevant program."""
    m = _PROG_RE.match(msg or "")
    if not m:
        return {"kind": "unparsed", "reason": "no_program_tag"} if any(
            t in (msg or "") for t in _INTEREST_TEXT
        ) else None
    prog, body, hdr = m.group("prog"), m.group("body"), m.group("hdr")
    if prog == "sudo":
        s = _SUDO_BODY.match(body)
        if not s:
            return {"kind": "unparsed", "reason": "sudo_unrecognised"}
        tok, more = _first_token(s.group("cmd"))
        return {
            "kind": "sudo",
            "user": s.group("user"),
            "target": s.group("target"),
            "cmd": tok,
            "sanitized": f"{hdr}sudo: {s.group('user')} : USER={s.group('target')} ; "
            f"COMMAND={tok}{' [arguments omitted]' if more else ''}",
        }
    if prog in ("useradd", "adduser"):
        u = _USERADD_BODY.match(body)
        if u:
            uid = f", UID={u.group('uid')}" if u.group("uid") else ""
            return {
                "kind": "account_created",
                "name": u.group("name"),
                "sanitized": f"{hdr}{prog}: new user: name={u.group('name')}{uid}",
            }
        if _GROUP_BODY.match(body):
            return {"kind": "info"}
        return {"kind": "unparsed", "reason": f"{prog}_unrecognised"}
    if prog == "sshd" and _SESSION_BODY.match(body):
        return {"kind": "info"}
    if prog in _INTEREST_PROGS:
        if prog == "su" and _SESSION_BODY.match(body):
            return {"kind": "info"}
        return {"kind": "unparsed", "reason": f"{prog}_unrecognised"}
    if prog != "sshd" and any(t in body for t in _INTEREST_TEXT):
        # sshd rows are pre-auth attacker-controlled text (usernames): treated as data only,
        # so a forged username cannot manufacture a coverage gap either.
        return {"kind": "unparsed", "reason": "interest_text_in_other_program"}
    return None


def _empty(status: str, **extra: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "status": status,
        "level": "none",
        "anchor": None,
        "window_start": None,
        "window_end": None,
        "privileged_events": [],
        "account_created_events": [],
        "excluded_other_user_sudo": 0,
        "excluded_before_login": 0,
        "unparsed_rows": [],
        "absence_licensed": False,
        "attribution": "unattributed",
        "coverage_declared": False,
    }
    base.update(extra)
    return base


def post_login_lookup(
    login: dict[str, Any],
    surrounding_logs: list[dict[str, Any]],
    *,
    variant_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    from poc.stage_a import _parse_ts, _same_host, classify_auth_line

    meta = variant_meta or {}
    declared = meta.get("post_login_coverage") == "complete" and (
        meta.get("coverage") == "complete" or meta.get("coverage_incomplete") is False
    )
    successes = login.get("matched_success_events") or []
    if login.get("observed_result") != "success_observed" or not successes:
        return _empty("not_applicable", coverage_declared=declared)

    def _ts(e: dict[str, Any]):
        return _parse_ts(e["timestamp"]) if e.get("timestamp") else None

    anchored = sorted((e for e in successes if _ts(e)), key=_ts)
    if not anchored:
        return _empty("not_assessable", coverage_declared=declared)
    a = anchored[0]
    parsed = classify_auth_line(a.get("event_message") or "") or {}
    user = a.get("username") or parsed.get("user") or ""
    host = a.get("host") or ""
    t0 = _ts(a)
    t1 = t0 + timedelta(minutes=POST_LOGIN_MINUTES)
    out = _empty(
        "not_assessable",
        coverage_declared=declared,
        window_start=t0.strftime("%Y-%m-%d %H:%M:%S"),
        window_end=t1.strftime("%Y-%m-%d %H:%M:%S"),
        anchor={
            "event_id": a.get("event_id"),
            "user": user,
            "host": host,
            "timestamp": a.get("timestamp"),
        },
    )
    seen: set[tuple[Any, ...]] = set()
    for log in surrounding_logs:
        if log.get("coverage_incomplete"):
            continue
        msg = log.get("event_message") or log.get("raw") or ""
        row = parse_post_login_row(msg)
        if row is None or row["kind"] == "info":
            continue
        ts_raw = log.get("timestamp")
        log_host = log.get("host") or ""
        eid = log.get("event_id") or log.get("id")
        if not ts_raw:
            out["unparsed_rows"].append({"event_id": eid, "reason": "no_timestamp"})
            continue
        ts = _parse_ts(ts_raw)
        if ts < t0:
            out["excluded_before_login"] += 1
            continue
        if ts > t1:
            continue
        if not log_host:
            out["unparsed_rows"].append({"event_id": eid, "reason": "host_unknown"})
            continue
        if not _same_host(log_host, host):
            continue
        if row["kind"] == "unparsed":
            out["unparsed_rows"].append({"event_id": eid, "reason": row["reason"]})
            continue
        key = (eid, ts_raw, msg)
        if key in seen:
            continue
        seen.add(key)
        ev = {
            "event_id": eid,
            "timestamp": ts_raw,
            "host": log_host,
            "event_message": row["sanitized"],
        }
        if row["kind"] == "sudo":
            if user and row["user"] == user:
                out["privileged_events"].append({**ev, "user": row["user"], "kind": "privileged"})
            else:
                out["excluded_other_user_sudo"] += 1
        elif row["kind"] == "account_created":
            out["account_created_events"].append(
                {**ev, "new_account": row["name"], "kind": "account_created"}
            )

    priv, acct = out["privileged_events"], out["account_created_events"]
    level = "access_obtained"
    if priv:
        level = "privileged_activity"
    if acct:
        level = "persistence_observed"
    if priv and acct:
        level = "privilege_and_persistence"
    out["level"] = level
    clean = not out["unparsed_rows"]
    if priv or acct:
        out["status"] = "observed"
    elif declared and clean:
        out["status"] = "none_observed"
        out["absence_licensed"] = True
    else:
        out["status"] = "not_assessable"
    return out


def post_login_rows(pl: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Citable rows (sanitized). Excluded / unparsed rows are never citable."""
    pl = pl or {}
    return list(pl.get("privileged_events") or []) + list(pl.get("account_created_events") or [])


def render_post_login_lines(pl: dict[str, Any] | None) -> list[str]:
    pl = pl or {}
    st = pl.get("status")
    if not st or st == "not_applicable":
        return []
    lines = ["[FACT] Post-login activity lookup (Python)"]
    anc = pl.get("anchor") or {}
    lines.append(
        f"  Scope: host={anc.get('host')} account={anc.get('user')} "
        f"window={pl.get('window_start')}..{pl.get('window_end')} "
        f"(rows before the login are excluded)"
    )
    lines.append(f"  Outcome: {st}")
    if st == "observed":
        for ev in pl.get("privileged_events") or []:
            lines.append(
                f"  Privileged activity by {ev.get('user')} (sudo) after the login: "
                f'Evidence: {ev.get("event_id")} "{ev.get("event_message")}"'
            )
        for ev in pl.get("account_created_events") or []:
            lines.append(
                f"  New account {ev.get('new_account')} created on the host after the login "
                f"(actor not attributed): "
                f'Evidence: {ev.get("event_id")} "{ev.get("event_message")}"'
            )
        lines.append(f"  Severity level: {pl.get('level')}")
        lines.append(
            "  Note: rows show activity, not intent or who ran it; account creation is not "
            "attributed to the logged-in account."
        )
    elif st == "none_observed":
        lines.append(
            "  Retrieval: empty (absence_licensed=True) — certified post-login coverage."
        )
        lines.append("  Bounded observation only — not a security conclusion.")
    else:
        lines.append(
            "  Post-login command and audit sources are not certified (absence_licensed=False)"
            + (
                "; some in-window rows could not be parsed"
                if pl.get("unparsed_rows")
                else ""
            )
            + ". Absence of post-login activity is not stated."
        )
    if st == "observed" and pl.get("unparsed_rows"):
        lines.append(
            f"  Gap: {len(pl['unparsed_rows'])} in-window row(s) could not be parsed; "
            "other post-login activity is not ruled out."
        )
    return lines
