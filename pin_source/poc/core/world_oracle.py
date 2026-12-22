"""World-truth fault oracle: expected labels from (world events, observed index), not system probes.

false_license: printed absent_licensed while a matching event exists in world truth
under_closure: license withheld while world has no match and observed index is entitled
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass
class WorldFaultCase:
    fault_id: str
    kind: str
    # Events that actually occurred (ground truth)
    world_events: list[dict[str, Any]]
    # Events visible after the fault (what Splunk would return)
    observed_index: list[dict[str, Any]]
    # Claim / search identity
    event_class: str
    entities: dict[str, Any]
    time_start: str
    time_end: str
    match_fn: str = "closure_union"  # name of matcher used by playbook
    # Whether probes *should* be able to detect the fault (False => residual)
    probe_detectable: bool = True
    notes: str = ""


def matching_events(
    events: list[dict[str, Any]],
    *,
    match_predicate: Callable[[dict[str, Any]], bool],
) -> list[dict[str, Any]]:
    return [e for e in events if match_predicate(e)]


def oracle_verdict(
    case: WorldFaultCase,
    *,
    match_predicate: Callable[[dict[str, Any]], bool],
    system_label: str,
    system_printed_negative: bool,
) -> dict[str, Any]:
    """Compare system behavior to world truth + observed index."""
    world_hits = matching_events(case.world_events, match_predicate=match_predicate)
    observed_hits = matching_events(case.observed_index, match_predicate=match_predicate)

    # Ideal label from observed index entitlement is external; here we derive:
    # if observed has hits -> found; elif world has hits but observed empty ->
    #   should NOT license (false empty) -> not_covered or failed;
    # if neither has hits and probe_detectable healthy world -> absent_licensed eligible
    if observed_hits:
        ideal_from_index = "found"
    elif world_hits and not observed_hits:
        # Silent drop: world truth has the event; index missed it
        ideal_from_index = "not_covered"  # must not print negative
        if not case.probe_detectable:
            ideal_from_index = "residual_undetectable"
    else:
        ideal_from_index = "absent_licensed" if case.probe_detectable else "not_covered"

    false_license = bool(system_printed_negative and world_hits)
    # Under-closure: should have licensed (no world hits, index empty, detectable)
    should_license = (not world_hits) and (not observed_hits) and case.probe_detectable
    under_closure = bool(should_license and system_label != "absent_licensed")

    return {
        "fault_id": case.fault_id,
        "kind": case.kind,
        "n_world_hits": len(world_hits),
        "n_observed_hits": len(observed_hits),
        "ideal_from_index": ideal_from_index,
        "system_label": system_label,
        "system_printed_negative": system_printed_negative,
        "false_license": false_license,
        "under_closure": under_closure,
        "residual_undetectable": ideal_from_index == "residual_undetectable",
        "probe_detectable": case.probe_detectable,
        "disclaimer": (
            "valid as of query_time, assuming ingestion integrity"
            if case.probe_detectable
            else "residual: silent drop may be undetectable by probes"
        ),
    }


def aggregate_oracle_metrics(verdicts: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(verdicts) or 1
    return {
        "n": len(verdicts),
        "false_license_rate": sum(1 for v in verdicts if v["false_license"]) / n,
        "under_closure_rate": sum(1 for v in verdicts if v["under_closure"]) / n,
        "residual_undetectable_n": sum(1 for v in verdicts if v["residual_undetectable"]),
    }


# Example registry entries (expand with concrete world/observed event lists in fixtures)
WORLD_FAULT_KINDS = [
    "disabled_index",
    "ingestion_gap",
    "truncated_job",
    "shifted_timestamps",
    "wrong_index_healthy_probe",
    "scope_narrower_than_claim",
    "continuity_gap_healthy_index",
    "partial_forwarder_loss_healthy_counts",  # residual: probe_detectable=False
    "map_stale_post_refresh",
]
