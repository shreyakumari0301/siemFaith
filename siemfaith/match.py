"""Tiny declarative predicate language shared by Stage 2 (observed data) and
the truth module (world data). Records are plain dicts."""
from __future__ import annotations
import re
from datetime import datetime, timedelta


def ts(s: str) -> datetime:
    return datetime.fromisoformat(s)


def _resolve(v, alert):
    if isinstance(v, str) and v.startswith("$alert."):
        return alert.get(v[len("$alert."):])
    return v


def matches(rec: dict, match: dict, alert: dict) -> bool:
    for key, cond in match.items():
        val = rec.get(key)
        if isinstance(cond, dict):
            if "ne" in cond:
                if val is None or val == _resolve(cond["ne"], alert):
                    return False
            if "regex" in cond:
                if not isinstance(val, str) or not re.search(cond["regex"], val):
                    return False
            if "in" in cond and val not in cond["in"]:
                return False
        elif val != _resolve(cond, alert):
            return False
    return True


def interval(scope: str, window: dict, extend_seconds: int | None = 0):
    """Time interval a scope inspects (also the interval collection must cover).

    extend_seconds=None means unbounded after the window (only valid for finding hits;
    an unbounded interval can never be covered, so it can never license `no`).
    """
    start, end = ts(window["start"]), ts(window["end"])
    if scope in ("window_host", "window_any"):
        return start, end
    if scope == "after_window_any":
        return end, (datetime.max if extend_seconds is None else end + timedelta(seconds=extend_seconds))
    raise ValueError(f"unknown scope {scope}")


def hit_extend(q: dict) -> int | None:
    """Extent used when looking for a `yes`. `yes_any_later` accepts any later hit in the data."""
    return None if q.get("yes_any_later") else q.get("extend_seconds", 0)


def maybe_in_scope(rec: dict, scope: str, alert: dict, extend_seconds: int | None = 0) -> bool:
    """For quarantined rows: unknown time or host counts as possibly in scope."""
    lo, hi = interval(scope, alert["window"], extend_seconds)
    try:
        t = ts(rec["time"])
    except Exception:
        return True
    inside = (lo < t <= hi) if scope == "after_window_any" else (lo <= t <= hi)
    if not inside:
        return False
    if scope == "window_host" and rec.get("host") not in (None, "", alert.get("host")):
        return False
    return True


def could_match(rec: dict, match: dict, alert: dict) -> bool:
    """For quarantined rows: True unless a field the row does have rules the match out.

    Missing fields could hold anything. `possible_actions` (set by the parser) narrows `action`.
    """
    for key, cond in match.items():
        if key == "action" and rec.get("possible_actions") is not None:
            want = cond.get("in") if isinstance(cond, dict) else [_resolve(cond, alert)]
            if want is not None and not set(want) & set(rec["possible_actions"]):
                return False
            continue
        if rec.get(key) in (None, ""):
            continue
        if not matches({key: rec[key]}, {key: cond}, alert):
            return False
    return True


def in_scope(rec: dict, scope: str, alert: dict, extend_seconds: int | None = 0) -> bool:
    lo, hi = interval(scope, alert["window"], extend_seconds)
    t = ts(rec["time"])
    if scope == "after_window_any":
        if not (lo < t <= hi):
            return False
    elif not (lo <= t <= hi):
        return False
    if scope == "window_host" and rec.get("host") != alert.get("host"):
        return False
    return True
