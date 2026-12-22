"""Near-miss / residual scan: auth-like events not matched by any closure member."""

from __future__ import annotations

import re
from typing import Any

# Tokens that look authentication-related but may not be in the closure
AUTH_LIKE = re.compile(
    r"(Accepted|Failed|Invalid user|session opened|authentication|sudo:|pam_unix)",
    re.I,
)


def residual_near_misses(
    window_events: list[dict[str, Any]],
    closure_members: list[dict[str, Any]],
    *,
    sourcetype: str | None = None,
) -> list[dict[str, Any]]:
    markers = [m.get("marker") or "" for m in closure_members if m.get("marker")]
    misses = []
    for ev in window_events:
        if sourcetype and ev.get("sourcetype") and ev.get("sourcetype") != sourcetype:
            continue
        msg = ev.get("event_message") or ev.get("raw") or ""
        if not AUTH_LIKE.search(msg):
            continue
        if any(marker and marker in msg for marker in markers):
            continue
        misses.append(
            {
                "event_id": ev.get("event_id") or ev.get("id"),
                "host": ev.get("host"),
                "timestamp": ev.get("timestamp"),
                "snippet": msg[:160],
            }
        )
    return misses


def should_downgrade_license(
    misses: list[dict[str, Any]],
    *,
    threshold: int = 1,
) -> bool:
    """If near-miss count >= threshold, do not emit absent_licensed."""
    return len(misses) >= threshold
