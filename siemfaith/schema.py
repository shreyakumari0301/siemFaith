from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum


class Ans(str, Enum):
    YES = "yes"
    NO = "no"
    UNKNOWN = "unknown"


class Status(str, Enum):
    OK = "ok"
    NOT_APPLICABLE = "not_applicable"


@dataclass
class Outcome:
    qid: str
    ans: Ans
    receipts: list[str]
    reason: str = ""          # why unknown (search_failed / coverage_incomplete)


@dataclass
class Investigation:
    status: Status
    reason: str = ""
    family: str = ""
    base: dict = field(default_factory=dict)      # count, distinct, host, ...
    outcomes: dict[str, Outcome] = field(default_factory=dict)
    receipts: dict[str, dict] = field(default_factory=dict)
    quarantine: dict = field(default_factory=dict)  # count, reasons

    def answers(self) -> dict[str, str]:
        return {q: o.ans.value for q, o in self.outcomes.items()}


@dataclass
class Ticket:
    status: Status
    reason: str
    lines: list[str]
    answers: dict[str, str]
    rung: str | None
    dropped: list[dict]

    def text(self) -> str:
        return "\n".join(self.lines)
