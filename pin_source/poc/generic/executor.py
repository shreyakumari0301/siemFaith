"""Run plans against normalized events. Emit receipts, never free text claims."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from poc.generic.coverage import assess_coverage
from poc.generic.types import NormalizedEvent, QueryPlan, Receipt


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
    if not source_key:
        return True
    blob = f"{event.source} {event.sourcetype}".lower()
    return source_key.lower() in blob


def _field_match(event: NormalizedEvent, match: dict[str, Any]) -> bool:
    """Structural match only. Attacker strings are compared as data, not parsed as code."""
    data = event.data or {}
    if "sourcetype_contains" in match:
        if str(match["sourcetype_contains"]).lower() not in event.sourcetype.lower():
            return False
    if "sysmon_event_id" in match:
        if str(data.get("sysmon_event_id")) != str(match["sysmon_event_id"]):
            return False
    if "status_in" in match:
        try:
            if int(data.get("status_code")) not in {int(x) for x in match["status_in"]}:
                return False
        except (TypeError, ValueError):
            return False
    if "field_present" in match:
        field = match["field_present"]
        if not data.get(field):
            return False
    if "field_contains_any" in match:
        field = match.get("field") or "command"
        blob = str(data.get(field) or "").lower()
        needles = [str(n).lower() for n in match["field_contains_any"]]
        if not any(n in blob for n in needles):
            return False
    if match.get("exclude_forge_probes") and any(
        n.startswith("forge_probe:") for n in event.parse_notes
    ):
        return False
    if match.get("require_parse_ok") and not event.parse_ok:
        return False
    return True


def _in_window(event: NormalizedEvent, plan: QueryPlan) -> bool:
    ts = _parse_ts(event.timestamp)
    start = _parse_ts(plan.window_start)
    end = _parse_ts(plan.window_end)
    if ts is None or start is None or end is None:
        return False
    return start <= ts <= end


def execute_plan(
    plan: QueryPlan,
    events: list[NormalizedEvent],
    *,
    spec: dict[str, Any],
    meta: dict[str, Any] | None = None,
) -> Receipt:
    hits: list[str] = []
    for ev in events:
        if plan.host and not _same_host(ev.host, plan.host):
            continue
        if not _source_match(ev, plan.source):
            continue
        if not _in_window(ev, plan):
            continue
        if not _field_match(ev, plan.match):
            continue
        hits.append(ev.event_id)

    cov = assess_coverage(events, plan, spec, meta=meta)
    notes: list[str] = []
    if hits:
        label = "found"
    elif cov.get("licensed"):
        label = "absent_licensed"
        notes.append("negative_licensed_by_coverage")
    else:
        label = "not_covered"
        notes.append(f"coverage:{cov.get('reason')}")

    if (meta or {}).get("force_search_error"):
        label = "failed"
        notes.append("search_error")

    return Receipt(
        plan_id=plan.observation_id,
        label=label,
        hit_ids=tuple(hits),
        coverage=cov,
        notes=tuple(notes),
    )


def execute_all(
    plans: list[QueryPlan],
    events: list[NormalizedEvent],
    *,
    spec: dict[str, Any],
    meta: dict[str, Any] | None = None,
) -> list[Receipt]:
    return [execute_plan(p, events, spec=spec, meta=meta) for p in plans]
