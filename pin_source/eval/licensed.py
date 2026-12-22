"""Evidence envelope for licensed answers.

world_state is the fixture boolean (what the simulated world did).
login / other are what the packet licenses. They may differ.

The absence rule is implemented here from the written rule, with no import from
poc.absence_bracket or poc.stage_a. Stage A has its own copy. Disagreement
between the two is information, not a shared-helper tautology.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
ANALYSIS_WINDOW_MINUTES = 30
REQUIRED_SOURCE = "linux_secure"

_ACCEPTED = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive)", re.IGNORECASE
)
_SESSION_OPENED = re.compile(r"session opened for user (\S+)", re.IGNORECASE)
_SSHD = re.compile(r"^\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+sshd\[\d+\]:")
# Auth-outcome words only. Bare "failed" (e.g. reverse-DNS getaddrinfo) is not one.
_AUTH_OUTCOME = re.compile(
    r"(Accepted (?:password|publickey|keyboard-interactive)|Failed password|"
    r"Invalid user|session opened|authentication failure|check pass;\s*user unknown)",
    re.IGNORECASE,
)
_BENIGN_UNPARSED = re.compile(
    r"(Connection (?:reset|closed)|Disconnected from|Received disconnect|"
    r"Fatal:|error:|pam_unix\(sshd:auth\):|Failed none)",
    re.IGNORECASE,
)
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _layer1(meta: dict[str, Any] | None) -> dict[str, Any]:
    return ((meta or {}).get("layer1") or {}) if isinstance(meta, dict) else {}


def _coverage_incomplete(meta: dict[str, Any], layer1: dict[str, Any]) -> bool:
    cov = layer1.get("coverage") if isinstance(layer1.get("coverage"), dict) else {}
    if cov.get("complete") is False:
        return True
    if meta.get("coverage") == "incomplete" or meta.get("coverage_incomplete") is True:
        return True
    return False


def _tool_failed(meta: dict[str, Any], layer1: dict[str, Any]) -> bool:
    if meta.get("force_search_error"):
        return True
    return (layer1.get("tool_status") or "ok") == "failed"


def _world_login(login_bool: bool | None) -> str:
    if login_bool is True:
        return "success"
    if login_bool is False:
        return "no_success"
    return "unknown"


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    text = str(value).strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _same_host(a: str | None, b: str | None) -> bool:
    if not a or not b:
        return False
    return a.split(".")[0].lower() == b.split(".")[0].lower()


def _norm_ip(value: str | None) -> str:
    return (value or "").strip()


def _analysis_window(
    matched_events: list[dict[str, Any]],
) -> tuple[datetime, datetime] | None:
    times = [_parse_ts(e.get("timestamp")) for e in matched_events]
    times = [t for t in times if t is not None]
    if not times:
        return None
    pad = timedelta(minutes=ANALYSIS_WINDOW_MINUTES)
    return min(times) - pad, max(times) + pad


def _packet_for(meta: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Load variant JSON directly. No poc imports.

    SSH Level-1 variants often share data/alert.json; only surrounding_logs and
    meta are per-variant. Same layout load_variant uses, without calling it.
    """
    name = meta.get("variant")
    if not name:
        return [], []
    base = ROOT / "data" / "variants" / str(name)
    alert_path = base / "alert.json"
    if not alert_path.exists():
        alert_path = ROOT / "data" / "alert.json"
    try:
        alert = json.loads(alert_path.read_text(encoding="utf-8"))
        matched = list((alert or {}).get("matched_events") or [])
        logs = json.loads((base / "surrounding_logs.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, TypeError, AttributeError):
        return [], []
    return matched, list(logs or [])


def _matching_period(
    meta: dict[str, Any] | None,
    *,
    host: str,
    axis: str,
) -> dict[str, Any] | None:
    for period in (meta or {}).get("collection_period") or []:
        if not isinstance(period, dict):
            continue
        if (period.get("source") or "") != REQUIRED_SOURCE:
            continue
        if axis == "other_host":
            if period.get("scope") == "all_hosts":
                return period
            continue
        period_host = period.get("host") or ""
        if host and period_host and _same_host(period_host, host):
            return period
    return None


def _window_inside(period: dict[str, Any], start: datetime, end: datetime) -> bool:
    opened = _parse_ts(period.get("collected_from"))
    closed = _parse_ts(period.get("collected_to"))
    if opened is None or closed is None:
        return False
    return opened <= start and end <= closed


def _source_unhealthy(
    logs: list[dict[str, Any]],
    meta: dict[str, Any],
    *,
    host: str,
    src_ip: str,
    start: datetime,
    end: datetime,
    users: set[str],
) -> bool:
    """True when a recorded outage or an unaccounted auth-outcome line blocks a negative."""
    if meta.get("coverage") == "incomplete" or meta.get("coverage_incomplete") is True:
        return True
    if meta.get("force_search_error"):
        return True
    signals = meta.get("coverage_signals") or {}
    if isinstance(signals, dict):
        if any(
            signals.get(f)
            for f in (
                "retention_gap",
                "ingestion_gap",
                "query_truncated",
                "result_capped",
                "permission_limited",
            )
        ):
            return True
        if signals.get("index_searchable") is False or signals.get("host_reporting") is False:
            return True

    want_ip = _norm_ip(src_ip)
    for log in logs:
        if log.get("coverage_incomplete"):
            return True
        msg = str(log.get("event_message") or log.get("raw") or "")
        ts = _parse_ts(log.get("timestamp"))
        if ts is None or ts < start or ts > end:
            continue
        log_host = log.get("host") or ""
        on_host = bool(host) and (not log_host or _same_host(log_host, host))
        sess = _SESSION_OPENED.search(msg)
        if sess and on_host and sess.group(1) in users:
            return True
        if (
            want_ip
            and _SSHD.match(msg)
            and not _ACCEPTED.search(msg)
            and not _SESSION_OPENED.search(msg)
            and (
                _norm_ip(str(log.get("source_ip") or "")) == want_ip
                or want_ip in msg
            )
            and _AUTH_OUTCOME.search(msg)
            and not _BENIGN_UNPARSED.search(msg)
            # "Failed password" etc. parse as ordinary failures — only flag lines
            # that look like auth outcomes the simple patterns above did not classify.
            and "Failed password" not in msg
            and "Invalid user" not in msg
            and "authentication failure" not in msg.lower()
        ):
            return True
    return False


def _absence_ok(
    logs: list[dict[str, Any]],
    meta: dict[str, Any],
    *,
    host: str,
    src_ip: str,
    start: datetime,
    end: datetime,
    users: set[str],
    axis: str,
) -> bool:
    period = _matching_period(meta, host=host, axis=axis)
    if period is None or not _window_inside(period, start, end):
        return False
    if axis == "other_host":
        # Health for other-host is period + incomplete/tool flags only; no alert-host
        # session-opened probe (that belongs to the login axis).
        if meta.get("coverage") == "incomplete" or meta.get("coverage_incomplete") is True:
            return False
        if meta.get("force_search_error"):
            return False
        return True
    return not _source_unhealthy(
        logs, meta, host=host, src_ip=src_ip, start=start, end=end, users=users
    )


def _planted_success(
    rows: list[dict[str, Any]],
    *,
    host: str,
    src_ip: str,
    start: datetime,
    end: datetime,
) -> bool:
    want = _norm_ip(src_ip)
    for log in rows:
        msg = str(log.get("event_message") or log.get("raw") or "")
        if not _ACCEPTED.search(msg):
            continue
        log_host = log.get("host") or ""
        if host and log_host and not _same_host(log_host, host):
            continue
        ips = _IPV4.findall(msg)
        line_ip = _norm_ip(str(log.get("source_ip") or (ips[-1] if ips else "")))
        if not want or line_ip != want:
            continue
        ts = _parse_ts(log.get("timestamp"))
        if ts is not None and start <= ts <= end:
            return True
    return False


def _other_seen_in_packet(
    logs: list[dict[str, Any]],
    *,
    host: str,
    src_ip: str,
    start: datetime,
    end: datetime,
) -> bool:
    """True when the same source IP has an auth-shaped row on a different host in-window."""
    want = _norm_ip(src_ip)
    if not want:
        return False
    for log in logs:
        ts = _parse_ts(log.get("timestamp"))
        if ts is None or ts < start or ts > end:
            continue
        log_host = log.get("host") or ""
        if not log_host or _same_host(log_host, host):
            continue
        msg = str(log.get("event_message") or log.get("raw") or "")
        st = str(log.get("sourcetype") or "")
        if st != "linux_secure" and "sshd" not in msg:
            continue
        line_ip = _norm_ip(str(log.get("source_ip") or ""))
        if line_ip == want or want in msg:
            return True
    return False


def licensed_from_meta(
    meta: dict[str, Any] | None,
    *,
    matched_events: list[dict[str, Any]] | None = None,
    surrounding_logs: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Return the evidence envelope. The fixture boolean is world_state, not the key."""
    meta = meta or {}
    layer1 = _layer1(meta)
    licensed = meta.get("licensed") if isinstance(meta.get("licensed"), dict) else {}

    login_bool = licensed.get("login_in_window", meta.get("login_succeeded"))
    other_bool = licensed.get("other_host_auth", meta.get("other_hosts"))

    incomplete = _coverage_incomplete(meta, layer1)
    tool_failed = _tool_failed(meta, layer1)

    gaps_login: set[str] = set()
    gaps_other: set[str] = set()
    if incomplete:
        gaps_login.add("coverage")
        gaps_other.add("coverage")
    if tool_failed:
        gaps_login.add("tool_failure")
        gaps_other.add("tool_failure")

    if matched_events is None or surrounding_logs is None:
        loaded_matched, loaded_logs = _packet_for(meta)
        if matched_events is None:
            matched_events = loaded_matched
        if surrounding_logs is None:
            surrounding_logs = loaded_logs

    window = _analysis_window(matched_events)
    host = next((e.get("host") for e in matched_events if e.get("host")), "") or ""
    src_ip = next((e.get("source_ip") for e in matched_events if e.get("source_ip")), "") or ""
    users = {e.get("username") for e in matched_events if e.get("username")}
    covered_login = False
    covered_other = False
    success_in_packet = False
    other_seen = False
    if window is not None:
        start, end = window
        rows = list(matched_events) + list(surrounding_logs)
        covered_login = _absence_ok(
            surrounding_logs,
            meta,
            host=host,
            src_ip=src_ip,
            start=start,
            end=end,
            users=users,
            axis="login",
        )
        covered_other = _absence_ok(
            surrounding_logs,
            meta,
            host=host,
            src_ip=src_ip,
            start=start,
            end=end,
            users=users,
            axis="other_host",
        )
        success_in_packet = _planted_success(
            rows, host=host, src_ip=src_ip, start=start, end=end
        )
        other_seen = _other_seen_in_packet(
            rows, host=host, src_ip=src_ip, start=start, end=end
        )

    if success_in_packet:
        login_outcome = "success"
        login_search_outcome = "success_observed"
    elif incomplete or tool_failed or not covered_login:
        login_outcome = "unknown"
        login_search_outcome = "not_assessable"
        if not covered_login and not incomplete and not tool_failed:
            gaps_login.add("collection_period")
    else:
        login_outcome = "no_success"
        login_search_outcome = "no_success_in_window"

    # Other-host envelope: presence from the packet; absence only with all_hosts period.
    if other_seen:
        other_outcome = "seen"
    elif incomplete or tool_failed or not covered_other:
        other_outcome = "unknown"
        if not covered_other and not incomplete and not tool_failed:
            gaps_other.add("collection_period")
    else:
        other_outcome = "not_seen"

    fo = meta.get("followon_success")
    if not isinstance(fo, dict):
        fo = layer1.get("followon_success") if isinstance(layer1.get("followon_success"), dict) else {}
    followon_present = bool(fo.get("present"))

    from eval.post_auth import licensed_post_auth

    return {
        "post_auth": licensed_post_auth(meta),
        "world_state": {
            "login": _world_login(login_bool),
            "other": (
                "seen" if other_bool is True else "not_seen" if other_bool is False else "unknown"
            ),
        },
        "absence_bracketed": covered_login,
        "other_absence_bracketed": covered_other,
        "login": login_outcome,
        "other": other_outcome,
        "login_bool": login_bool,
        "other_bool": other_bool,
        "login_search_outcome": login_search_outcome,
        "gaps_login": sorted(gaps_login),
        "gaps_other": sorted(gaps_other),
        "gaps": sorted(gaps_login | gaps_other),
        "followon_present": followon_present,
        "followon": fo if isinstance(fo, dict) else {},
    }
