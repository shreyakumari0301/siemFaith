"""Field-only ticket renderer. Negatives only from absent_licensed ledger entries."""

from __future__ import annotations

from typing import Any

from poc.core.gap_register import build_gap_register
from poc.core.ledger import QueryLedger
from poc.core.negatives import python_negatives_from_ledger, python_positives_from_ledger

# Selection: avoid flooding — one negative per observation_id; prefer mandatory
DEFAULT_MAX_NEGATIVES = 4


def select_negative_entries(ledger: QueryLedger, *, max_n: int = DEFAULT_MAX_NEGATIVES):
    seen_obs: set[str] = set()
    selected = []
    for e in ledger.by_label("absent_licensed"):
        oid = (e.request_q or {}).get("observation_id") or e.entry_id
        if oid in seen_obs:
            continue
        seen_obs.add(str(oid))
        selected.append(e)
        if len(selected) >= max_n:
            break
    return selected


def render_bounded_negative(entry) -> str:
    q = entry.request_q
    scope = entry.scope
    p_exec = entry.p_exec
    return (
        "[FACT] Bounded negative: no event matching the executed predicate "
        f"for observation={q.get('observation_id')} event_class={q.get('event_class')} "
        f"entities={p_exec.get('entities') or scope.get('entities')} "
        f"window={scope.get('time_start')}..{scope.get('time_end')} "
        f"P_exec={p_exec} ledger={entry.entry_id} "
        f"valid_as_of={entry.query_time} "
        "(assuming ingestion integrity within attested scope; not a global 'nothing happened')"
    )


def render_fact_line_from_claim(claim: dict[str, Any]) -> str:
    pol = claim.get("polarity")
    if pol == "negative":
        # Must have been built from ledger; still require ledger ids
        if not claim.get("ledger_entry_ids"):
            raise ValueError("negative claim without ledger_entry_ids")
        return (
            f"[FACT] Bounded negative claim_id={claim.get('claim_id')} "
            f"ledger={claim.get('ledger_entry_ids')} "
            f"P={claim.get('match_predicate')} "
            f"window={claim.get('time_range')} valid_as_of={claim.get('query_time')}"
        )
    if pol == "positive":
        n = len(claim.get("evidence_ids") or [])
        lb = " (lower_bound)" if claim.get("count_is_lower_bound") else ""
        return (
            f"[FACT] Positive: event_class={claim.get('event_class')} n_hits={n}{lb} "
            f"entities={claim.get('entities')} evidence_ids={claim.get('evidence_ids')} "
            f"ledger={claim.get('ledger_entry_ids')}"
        )
    return f"[FACT] {claim.get('claim_id')} polarity={pol}"


def assert_no_orphan_negatives(ticket: str, ledger: QueryLedger) -> None:
    """Property: every Bounded negative line must cite an absent_licensed ledger id."""
    licensed_ids = {e.entry_id for e in ledger.by_label("absent_licensed")}
    for ln in ticket.splitlines():
        if "Bounded negative" not in ln:
            continue
        if "ledger=" not in ln:
            raise AssertionError(f"negative without ledger cite: {ln}")
        # extract ledger ids appearing in line
        found = [eid for eid in licensed_ids if eid in ln]
        if not found:
            # also allow claim ledger= list containing id
            raise AssertionError(
                f"negative line cites no absent_licensed ledger entry: {ln}"
            )


def render_ticket_from_ledger(
    ledger: QueryLedger,
    *,
    inventory_lines: list[str] | None = None,
    interpretation_lines: list[str] | None = None,
    unverified_lines: list[str] | None = None,
    alert_matched_as_entry0: bool = True,
) -> str:
    lines: list[str] = []
    lines.append("[FACT] Inventory")
    for ln in inventory_lines or []:
        lines.append(f"  {ln}")
    if alert_matched_as_entry0:
        lines.append(
            "[FACT] Alert matched events are ledger baseline (entry group alert_matched); "
            "positives must field-match hits."
        )
    for c in python_positives_from_ledger(ledger):
        lines.append(render_fact_line_from_claim(c))
    for e in select_negative_entries(ledger):
        lines.append(render_bounded_negative(e))
    for gap in build_gap_register(ledger):
        lines.append(
            f"[NEXT] Gap {gap['label']} obs={gap.get('observation_id')}: "
            f"{gap['analyst_next_step']} ready_query={gap['ready_query']}"
        )
    for ln in interpretation_lines or []:
        lines.append(ln if ln.startswith("[") else f"[INFER] {ln}")
    for ln in unverified_lines or []:
        lines.append(ln if ln.startswith("[") else f"[UNVERIFIED] {ln}")
    ticket = "\n".join(lines)
    assert_no_orphan_negatives(ticket, ledger)
    return ticket
