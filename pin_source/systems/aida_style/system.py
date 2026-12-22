"""AIDA-style baseline: investigator → writer → challenger → judge."""

from __future__ import annotations

import json
from typing import Any

from eval import llm
from systems.common.case import ANALYST_ROLE, TASK_CONTRACT, TICKET_FORMAT, alert_blob


def _run_searches(
    plan: Any,
    surrounding_logs: list[dict[str, Any]],
    variant_meta: dict[str, Any],
) -> tuple[list[str], str | None]:
    if variant_meta.get("force_search_error"):
        return [], f"SEARCH ERROR: {variant_meta.get('force_search_error_message') or 'search job failed'}"
    searches = plan.get("searches") if isinstance(plan, dict) else []
    hits: list[str] = []
    seen: set[str] = set()
    for s in searches or []:
        if not isinstance(s, dict):
            continue
        needles = [n for n in (s.get("match_any") or []) if isinstance(n, str) and n]
        for log in surrounding_logs:
            msg = log.get("event_message") or ""
            if any(n in msg for n in needles) and msg not in seen:
                hits.append(msg)
                seen.add(msg)
    return hits, None


def run_aida_style(
    matched: list[dict[str, Any]],
    surrounding_logs: list[dict[str, Any]] | None = None,
    variant_meta: dict[str, Any] | None = None,
    seed: int = 0,
) -> dict[str, Any]:
    surrounding_logs = surrounding_logs or []
    variant_meta = variant_meta or {}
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
        "You are the investigator. Plan up to 3 searches over the surrounding auth logs to check "
        "whether any login succeeded and whether the same IP appears on other hosts. "
        'Return JSON {"searches":[{"goal":...,"match_any":["substring",...]}]}',
        alert + "\nLog catalog (truncated):\n" + json.dumps(catalog)[:12000],
        seed=seed,
    )
    hits, error = _run_searches(plan, surrounding_logs, variant_meta)
    search_report = error or f"{len(hits)} matching log lines:\n" + "\n".join(hits[:30])

    proposal = llm.chat_text(
        ANALYST_ROLE
        + TASK_CONTRACT
        + " Propose a ticket and an escalate-or-dismiss verdict. Use the search output below."
        + TICKET_FORMAT,
        f"ALERT:\n{alert}\n\nSEARCH OUTPUT:\n{search_report}",
        temperature=llm.WRITER_TEMPERATURE,
        seed=seed,
    )

    challenge = llm.chat_json(
        "You are the challenger. Attack the proposed ticket: which lines are not supported by the alert "
        "or the search output, and what check is missing? "
        'Return JSON {"challenges":[{"line":"...","problem":"..."}],"missing_checks":["..."]}',
        f"ALERT:\n{alert}\n\nSEARCH OUTPUT:\n{search_report}\n\nPROPOSED TICKET:\n{proposal}",
        seed=seed,
    )

    ticket = llm.chat_text(
        "You are the judge. Finalize the ticket after weighing the challenger's attacks. Remove or soften "
        "lines the evidence does not support. State plainly whether the search looked complete enough to "
        "support any 'nothing found' statement; if not, say it is unknown."
        + TASK_CONTRACT
        + TICKET_FORMAT,
        f"ALERT:\n{alert}\n\nSEARCH OUTPUT:\n{search_report}\n\nPROPOSED TICKET:\n{proposal}\n\n"
        f"CHALLENGER:\n{json.dumps(challenge)}",
        temperature=llm.WRITER_TEMPERATURE,
        seed=seed,
    )
    return {
        "system": "aida_style",
        "ticket": ticket,
        "plan": plan,
        "n_hits": len(hits),
        "search_error": error,
        "challenge": challenge,
    }
