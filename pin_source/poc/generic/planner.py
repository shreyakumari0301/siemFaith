"""Build query plans from a family spec and the alert closure.

The planner must never receive row text, command strings, URLs, or user-agents.
Those live only in the executor's normalized events.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from poc.generic.types import QueryPlan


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


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def analysis_window(
    alert: dict[str, Any], *, pad_minutes: int = 30
) -> tuple[str, str] | None:
    start = _parse_ts(alert.get("time_start"))
    end = _parse_ts(alert.get("time_end"))
    if start is None or end is None:
        return None
    pad = timedelta(minutes=pad_minutes)
    return _iso(start - pad), _iso(end + pad)


def plan_from_spec(
    spec: dict[str, Any],
    alert: dict[str, Any],
) -> list[QueryPlan]:
    """Emit one plan per mandatory observation. Spec + alert entities only."""
    window = analysis_window(alert, pad_minutes=int(spec.get("window_minutes") or 30))
    if window is None:
        return []
    w0, w1 = window
    host = alert.get("host")
    plans: list[QueryPlan] = []
    for obs in spec.get("observations") or []:
        if not isinstance(obs, dict):
            continue
        if obs.get("mandatory") is False:
            continue
        oid = str(obs.get("id") or obs.get("observation_id") or "")
        if not oid:
            continue
        plans.append(
            QueryPlan(
                observation_id=oid,
                question=str(obs.get("question") or ""),
                source=str(obs.get("source") or ""),
                host=host if obs.get("require_alert_host", True) else None,
                window_start=w0,
                window_end=w1,
                match=dict(obs.get("match") or {}),
                quantifier=str(obs.get("quantifier") or "EXISTS"),
            )
        )
    return plans
