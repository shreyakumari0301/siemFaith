"""Shared types for the generic path."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class NormalizedEvent:
    event_id: str
    timestamp: str | None
    host: str | None
    source: str
    sourcetype: str
    # Attacker-controlled fields stay opaque data. Never interpreted as instructions.
    data: dict[str, Any] = field(default_factory=dict)
    parse_ok: bool = True
    parse_notes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class QueryPlan:
    """What to look for. Built from the family spec + alert entities only."""

    observation_id: str
    question: str
    source: str
    host: str | None
    window_start: str
    window_end: str
    match: dict[str, Any]
    quantifier: str = "EXISTS"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Receipt:
    """Executor proof for one plan item. Writer and verifier cite this only."""

    plan_id: str
    label: str  # found | absent_licensed | not_covered | failed
    hit_ids: tuple[str, ...]
    coverage: dict[str, Any]
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["hit_ids"] = list(self.hit_ids)
        d["notes"] = list(self.notes)
        return d


@dataclass(frozen=True)
class Claim:
    claim_id: str
    claim_level: str  # fact | interpretation | recommendation
    text: str
    strength: str  # possible | likely | confirmed
    evidence_ids: tuple[str, ...]
    ladder_rung: str | None = None  # attempt | process_effect | compromise

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["evidence_ids"] = list(self.evidence_ids)
        return d
