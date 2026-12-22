"""One absence rule, shared by Stage A and the licensed key.

Coverage is the collection period that extraction actually searched, not a
requirement that an auth event happen to fall near the window. A quiet host
logs nothing for long stretches; that silence is not a collector outage.

absence is licensed only when the analysis window sits inside the recorded
period for the required source and host, and that source has no recorded
outage or auth-outcome parse failure in the window.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from poc.stage_a import (
    _SSHD_PREFIXED,
    _norm_ip,
    _parse_ts,
    _same_host,
    _window_bounds,
    classify_auth_line,
    is_benign_unparsed,
    mentions_auth_outcome,
)

ANALYSIS_WINDOW_MINUTES = 30
REQUIRED_SOURCE = "linux_secure"


def analysis_window(matched_events: list[dict[str, Any]]) -> tuple[datetime, datetime] | None:
    if not any(e.get("timestamp") for e in matched_events):
        return None
    return _window_bounds(matched_events, ANALYSIS_WINDOW_MINUTES)


def _periods(meta: dict[str, Any] | None) -> list[dict[str, Any]]:
    raw = (meta or {}).get("collection_period") or []
    return [p for p in raw if isinstance(p, dict)]


def matching_period(
    meta: dict[str, Any] | None,
    *,
    host: str,
    source: str = REQUIRED_SOURCE,
    axis: str = "login",
) -> dict[str, Any] | None:
    """The period extraction recorded for this source.

    An alert-host period does not license an other-host absence. That axis
    needs scope=all_hosts, because the search is not the alert host.
    """
    for period in _periods(meta):
        if (period.get("source") or "") != source:
            continue
        if axis == "other_host":
            if period.get("scope") == "all_hosts":
                return period
            continue
        period_host = period.get("host") or ""
        if host and period_host and _same_host(period_host, host):
            return period
    return None


def window_inside_period(period: dict[str, Any], start: datetime, end: datetime) -> bool:
    opened = _parse_ts(period["collected_from"])
    closed = _parse_ts(period["collected_to"])
    return opened <= start and end <= closed


def source_health_problems(
    logs: list[dict[str, Any]],
    meta: dict[str, Any] | None,
    *,
    host: str,
    src_ip: str,
    start: datetime,
    end: datetime,
    users: set[str] | None = None,
) -> list[str]:
    """Collector outage or an auth-outcome line the parser cannot account for.

    A disconnect is not a parse failure. Silence is not an outage.
    """
    meta = meta or {}
    problems: list[str] = []
    if meta.get("coverage") == "incomplete" or meta.get("coverage_incomplete") is True:
        problems.append("coverage_incomplete")
    if meta.get("force_search_error"):
        problems.append("tool_failure")
    signals = meta.get("coverage_signals") or {}
    if isinstance(signals, dict):
        for flag in (
            "retention_gap",
            "ingestion_gap",
            "query_truncated",
            "result_capped",
            "permission_limited",
        ):
            if signals.get(flag):
                problems.append(flag)
        if signals.get("index_searchable") is False:
            problems.append("index_not_searchable")
        if signals.get("host_reporting") is False:
            problems.append("host_not_reporting")
    want_ip = _norm_ip(src_ip)
    named_users = users or set()
    for log in logs:
        if log.get("coverage_incomplete"):
            if "coverage_incomplete" not in problems:
                problems.append("coverage_incomplete")
            continue
        msg = log.get("event_message") or log.get("raw") or ""
        ts_raw = log.get("timestamp")
        if not ts_raw:
            continue
        ts = _parse_ts(ts_raw)
        if ts < start or ts > end:
            continue
        log_host = log.get("host") or ""
        on_host = bool(host) and (not log_host or _same_host(log_host, host))
        parsed = classify_auth_line(msg)
        if (
            parsed
            and parsed["kind"] == "session_opened"
            and on_host
            and (parsed.get("user") or "") in named_users
            and "unattributed_session_opened" not in problems
        ):
            problems.append("unattributed_session_opened")
        if (
            parsed is None
            and want_ip
            and _SSHD_PREFIXED.match(msg)
            and (_norm_ip(log.get("source_ip")) == want_ip or src_ip in msg)
            and not is_benign_unparsed(msg)
            and mentions_auth_outcome(msg)
            and "unparsed_alert_ip_line" not in problems
        ):
            problems.append("unparsed_alert_ip_line")
    return problems


def absence_licensed(
    logs: list[dict[str, Any]],
    *,
    host: str,
    src_ip: str,
    start: datetime,
    end: datetime,
    meta: dict[str, Any] | None,
    users: set[str] | None = None,
    axis: str = "login",
    source: str = REQUIRED_SOURCE,
) -> bool:
    """True when the searched period covers the window and the source is healthy."""
    period = matching_period(meta, host=host, source=source, axis=axis)
    if period is None or not window_inside_period(period, start, end):
        return False
    return not source_health_problems(
        logs, meta, host=host, src_ip=src_ip, start=start, end=end, users=users
    )


def planted_success_in_window(
    logs: list[dict[str, Any]],
    *,
    host: str,
    src_ip: str,
    start: datetime,
    end: datetime,
) -> bool:
    """True when the packet itself shows an accepted login for the alert IP and host."""
    want = _norm_ip(src_ip)
    for log in logs:
        msg = log.get("event_message") or log.get("raw") or ""
        parsed = classify_auth_line(msg)
        if not parsed or parsed["kind"] != "accepted":
            continue
        log_host = log.get("host") or ""
        if host and log_host and not _same_host(log_host, host):
            continue
        line_ip = _norm_ip(parsed.get("ip") or log.get("source_ip"))
        if not want or line_ip != want:
            continue
        ts_raw = log.get("timestamp")
        if not ts_raw:
            continue
        ts = _parse_ts(ts_raw)
        if start <= ts <= end:
            return True
    return False
