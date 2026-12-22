"""Coverage helpers for the generic path.

Family specs choose the rule. command_injection uses same-source continuity
(rows of the required source on both sides of the analysis window). SSH uses
the collection-period helper in poc.absence_bracket — that path stays separate.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from poc.generic.types import NormalizedEvent, QueryPlan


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


def _source_match(event: NormalizedEvent, source_key: str) -> bool:
    blob = f"{event.source} {event.sourcetype}".lower()
    return source_key.lower() in blob


def shoulder_continuity(
    events: list[NormalizedEvent],
    plan: QueryPlan,
    *,
    source_key: str,
    shoulder_minutes: int = 30,
    host: str | None | object = ...,
) -> dict[str, Any]:
    """True when the required source has a row before and after the window."""
    start = _parse_ts(plan.window_start)
    end = _parse_ts(plan.window_end)
    if start is None or end is None:
        return {
            "rule": "shoulder_continuity",
            "licensed": False,
            "reason": "bad_window",
            "before": 0,
            "after": 0,
        }
    host_filter: str | None = plan.host if host is ... else host  # type: ignore[assignment]
    band = timedelta(minutes=shoulder_minutes)
    before_n = 0
    after_n = 0
    for ev in events:
        if not _source_match(ev, source_key):
            continue
        if host_filter and not _same_host(ev.host, host_filter):
            continue
        ts = _parse_ts(ev.timestamp)
        if ts is None:
            continue
        if start - band <= ts < start:
            before_n += 1
        elif end < ts <= end + band:
            after_n += 1
    ok = before_n > 0 and after_n > 0
    return {
        "rule": "shoulder_continuity",
        "licensed": ok,
        "source": source_key,
        "host": host_filter,
        "before": before_n,
        "after": after_n,
        "shoulder_minutes": shoulder_minutes,
        "reason": "ok" if ok else "missing_shoulder",
    }


def collection_period_ok(
    meta: dict[str, Any] | None,
    plan: QueryPlan,
    *,
    source_key: str,
) -> dict[str, Any]:
    """Thin wrapper: period recorded on meta must cover the plan window."""
    periods = list((meta or {}).get("collection_period") or [])
    start = _parse_ts(plan.window_start)
    end = _parse_ts(plan.window_end)
    if start is None or end is None:
        return {"rule": "collection_period", "licensed": False, "reason": "bad_window"}
    for p in periods:
        if not isinstance(p, dict):
            continue
        if source_key.lower() not in str(p.get("source") or "").lower():
            continue
        if plan.host and not _same_host(p.get("host"), plan.host):
            continue
        t0 = _parse_ts(p.get("collected_from"))
        t1 = _parse_ts(p.get("collected_to"))
        if t0 is None or t1 is None:
            continue
        if t0 <= start and end <= t1:
            return {
                "rule": "collection_period",
                "licensed": True,
                "source": source_key,
                "collected_from": p.get("collected_from"),
                "collected_to": p.get("collected_to"),
                "reason": "ok",
            }
    return {
        "rule": "collection_period",
        "licensed": False,
        "source": source_key,
        "reason": "window_outside_period",
    }


def assess_coverage(
    events: list[NormalizedEvent],
    plan: QueryPlan,
    spec: dict[str, Any],
    meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    cov = spec.get("coverage") or {}
    rule = cov.get("rule") or "shoulder_continuity"
    sources = list(cov.get("required_sources") or [plan.source])
    if (meta or {}).get("coverage_incomplete") or (meta or {}).get("coverage") == "incomplete":
        return {
            "rule": rule,
            "licensed": False,
            "reason": "coverage_incomplete",
            "sources": sources,
        }
    if (meta or {}).get("force_search_error"):
        return {
            "rule": rule,
            "licensed": False,
            "reason": "search_error",
            "sources": sources,
        }
    parts = []
    for src in sources:
        src_key = src.get("source") if isinstance(src, dict) else src
        # Web path often lands on a sensor host, not the victim.
        if isinstance(src, dict) and "host" in src:
            host_filter = plan.host if src.get("host") == "alert" else None
        elif "http" in str(src_key).lower():
            host_filter = None
        else:
            host_filter = plan.host
        if rule == "collection_period":
            parts.append(collection_period_ok(meta, plan, source_key=str(src_key)))
        else:
            parts.append(
                shoulder_continuity(
                    events,
                    plan,
                    source_key=str(src_key),
                    shoulder_minutes=int(cov.get("shoulder_minutes") or 30),
                    host=host_filter,
                )
            )
    licensed = all(p.get("licensed") for p in parts) if parts else False
    return {
        "rule": rule,
        "licensed": licensed,
        "parts": parts,
        "reason": "ok" if licensed else "coverage_failed",
    }
