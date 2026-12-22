"""Search-and-write baseline: plan searches → interpret hits → write ticket."""

from __future__ import annotations

import json
from typing import Any

from eval import llm
from systems.common.case import ANALYST_ROLE, TASK_CONTRACT, TICKET_FORMAT, alert_blob


def run_search_and_write(
    matched: list[dict[str, Any]],
    surrounding_logs: list[dict[str, Any]] | None = None,
    seed: int = 0,
) -> dict[str, Any]:
    surrounding_logs = surrounding_logs or []
    alert = alert_blob(matched)
    catalog = [
        {
            "id": i,
            "timestamp": log.get("timestamp"),
            "host": log.get("host"),
            "source_ip": log.get("source_ip"),
            "message": (log.get("event_message") or "")[:240],
        }
        for i, log in enumerate(surrounding_logs[:80])
    ]

    plan = llm.chat_json(
        "Plan up to 3 searches over surrounding auth logs. "
        'Return JSON {"searches":[{"goal":...,"match_any":["substring",...]}]}',
        alert + "\nLog catalog (truncated):\n" + json.dumps(catalog)[:12000],
        seed=seed,
    )
    searches = plan.get("searches") if isinstance(plan, dict) else []
    hits: list[str] = []
    seen: set[str] = set()
    for s in searches or []:
        needles = (s.get("match_any") or []) if isinstance(s, dict) else []
        for log in surrounding_logs:
            msg = log.get("event_message") or ""
            if any(n and n in msg for n in needles) and msg not in seen:
                hits.append(msg)
                seen.add(msg)

    interpreted = llm.chat_json(
        "Interpret search hits for login success / other hosts. "
        'Return JSON {"login_outcome":"succeeded|failed|unknown","notes":"..."}',
        f"ALERT:\n{alert}\n\nHITS:\n" + "\n".join(hits[:30]),
        seed=seed,
    )
    ticket = llm.chat_text(
        ANALYST_ROLE + TASK_CONTRACT + " You may use the search hits below." + TICKET_FORMAT,
        f"ALERT:\n{alert}\n\nHITS:\n"
        + "\n".join(hits[:30])
        + f"\n\nINTERPRETATION:\n{json.dumps(interpreted)}",
        seed=seed,
    )
    return {
        "system": "search_and_write",
        "ticket": ticket,
        "plan": plan,
        "n_hits": len(hits),
        "interpretation": interpreted,
    }
