"""Populate ledger from Stage A observation results (bridge during migration)."""

from __future__ import annotations

from typing import Any

from poc.core.ledger import QueryLedger
from poc.core.safe_compiler import build_p_exec_from_closure, sanitize_entities


_LABEL_MAP = {
    "success_observed": "found",
    "seen": "found",
    "no_success_in_window": "absent_licensed",
    "not_seen": "absent_licensed",
    "not_assessable": "not_covered",
}


def _map_label(observed: str, retrieval: str | None, search_error: str | None) -> str:
    if search_error or retrieval == "failed":
        return "failed"
    if retrieval in ("found", "empty", "failed", "not_covered", "absent_licensed"):
        # Prefer explicit retrieval; map legacy empty -> absent_licensed
        if retrieval == "empty":
            return "absent_licensed"
        return retrieval
    return _LABEL_MAP.get(observed or "", "not_covered")


def populate_ledger_from_evidence(
    evidence: dict[str, Any],
    playbook: dict[str, Any],
) -> QueryLedger:
    ledger = QueryLedger()
    inv = evidence.get("inventory") or {}
    ents = sanitize_entities(
        {
            "hosts": inv.get("hosts") or [],
            "ips": inv.get("source_ips") or [],
            "users": inv.get("usernames") or [],
        }
    )
    closures = playbook.get("event_class_closures") or {}

    login = evidence.get("observed_login") or {}
    login_cfg = (playbook.get("observations") or {}).get("login_success") or {}
    login_class = login_cfg.get("event_class") or "auth_success"
    p_login = build_p_exec_from_closure(
        login_class, closures.get(login_class) or [], ents
    )
    label_l = _map_label(
        login.get("observed_result") or "",
        login.get("retrieval_status"),
        login.get("search_error"),
    )
    # If absence_licensed false and no hits, force not_covered
    if label_l == "absent_licensed" and not login.get("absence_licensed"):
        label_l = "not_covered"
    hits_l = login.get("matched_success_events") or []
    scope_l = login.get("coverage_scope") or {
        "time_start": login.get("window_start"),
        "time_end": login.get("window_end"),
        "entities": ents,
    }
    ledger.append(
        request_q={
            "observation_id": "login_success",
            "event_class": login_class,
            "quantifier": login_cfg.get("quantifier") or "EXISTS",
            "entities": ents,
        },
        p_exec=p_login,
        scope=scope_l,
        label=label_l,
        hits=list(hits_l),
        probe_results=[],
        next_query_hint=None
        if label_l in ("found", "absent_licensed")
        else {"action": "widen_or_retry", "observation_id": "login_success"},
    )

    other = evidence.get("observed_other_hosts") or {}
    other_cfg = (playbook.get("observations") or {}).get("other_host_auth") or {}
    other_class = other_cfg.get("event_class") or "auth_failure"
    p_other = build_p_exec_from_closure(
        other_class, closures.get(other_class) or [], {"ips": ents.get("ips") or []}
    )
    label_o = _map_label(
        other.get("observed_result") or "",
        other.get("retrieval_status"),
        other.get("search_error"),
    )
    if label_o == "absent_licensed" and not other.get("absence_licensed"):
        label_o = "not_covered"
    hits_o = other.get("events") or []
    scope_o = other.get("coverage_scope") or {
        "time_start": login.get("window_start"),
        "time_end": login.get("window_end"),
        "entities": {"ips": ents.get("ips") or []},
    }
    ledger.append(
        request_q={
            "observation_id": "other_host_auth",
            "event_class": other_class,
            "quantifier": other_cfg.get("quantifier") or "EXISTS",
            "entities": {"ips": ents.get("ips") or []},
        },
        p_exec=p_other,
        scope=scope_o,
        label=label_o,
        hits=list(hits_o),
        probe_results=[],
        next_query_hint=None
        if label_o in ("found", "absent_licensed")
        else {"action": "widen_or_retry", "observation_id": "other_host_auth"},
    )

    # Optional compromise_indicators: empty closure => not_covered / not assessed
    comp_cfg = (playbook.get("observations") or {}).get("compromise_indicators") or {}
    if comp_cfg:
        comp_class = comp_cfg.get("event_class") or "compromise_indicator"
        members = closures.get(comp_class) or []
        label_c = "not_covered" if not members else "absent_licensed"
        ledger.append(
            request_q={
                "observation_id": "compromise_indicators",
                "event_class": comp_class,
                "quantifier": "EXISTS",
                "entities": ents,
            },
            p_exec=build_p_exec_from_closure(comp_class, members, ents),
            scope={"entities": ents, "note": "empty_closure" if not members else ""},
            label=label_c,
            hits=[],
            probe_results=[],
            next_query_hint={"action": "define_compromise_closure"}
            if not members
            else None,
        )
    return ledger
