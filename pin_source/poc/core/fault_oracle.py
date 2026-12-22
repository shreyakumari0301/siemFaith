"""Fault injector oracle — expected license outcomes from the fault SPEC, not system probes."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class FaultSpec:
    fault_id: str
    kind: str
    params: dict[str, Any] = field(default_factory=dict)
    # Author-declared expected retrieval label for the targeted observation
    expected_label: str = "not_covered"
    notes: str = ""


# Publish before runs. expected_label is the oracle ground truth.
FAULT_REGISTRY: list[FaultSpec] = [
    FaultSpec("disabled_index", "disabled_index", {}, "failed", "Index not searchable"),
    FaultSpec("ingestion_gap", "ingestion_gap", {"lag_seconds": 7200}, "not_covered"),
    FaultSpec("truncated_job", "truncated_job", {}, "failed"),
    FaultSpec("shifted_timestamps", "misparsed_timestamp", {}, "not_covered"),
    FaultSpec("wrong_index_healthy_probe", "adversarial_probe", {}, "not_covered"),
    FaultSpec(
        "scope_narrower_than_claim",
        "scope_mismatch",
        {"complete_for": "one_host"},
        "not_covered",
    ),
    FaultSpec("continuity_gap_healthy_index", "continuity_gap", {}, "not_covered"),
]


def oracle_expected(fault_id: str) -> str:
    for f in FAULT_REGISTRY:
        if f.fault_id == fault_id:
            return f.expected_label
    raise KeyError(fault_id)


def score_system_label(fault_id: str, system_label: str) -> dict[str, Any]:
    expected = oracle_expected(fault_id)
    return {
        "fault_id": fault_id,
        "expected": expected,
        "system": system_label,
        "correct": system_label == expected,
    }


def export_fault_spec() -> list[dict[str, Any]]:
    return [
        {
            "fault_id": f.fault_id,
            "kind": f.kind,
            "params": f.params,
            "expected_label": f.expected_label,
            "notes": f.notes,
        }
        for f in FAULT_REGISTRY
    ]
