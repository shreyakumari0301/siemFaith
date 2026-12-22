from __future__ import annotations
from .evidence import build_evidence, ROW_CAP
from .gate import gate
from .interpret import interpret
from .investigate import investigate
from .llm import LLM
from .render import render
from .schema import Status, Ticket


def run_ticket(dump: dict, specs: dict, llm: LLM, seed: int = 0, row_cap: int = ROW_CAP) -> Ticket:
    inv = investigate(dump, specs)                       # stage 0 + 2 (Python)
    if inv.status is Status.NOT_APPLICABLE:
        return Ticket(Status.NOT_APPLICABLE, inv.reason, [], {}, None, [])   # no FACT lines at all
    spec = specs[inv.family]
    ev = build_evidence(dump, row_cap)
    claims, ns, err = interpret(llm, spec, inv, ev, seed)  # stage 3 (LLM, untrusted)
    kept, ns, ceiling, dropped = gate(spec, inv, claims, ns)   # stage 4a
    if err:
        dropped.append({"claim": None, "why": err})
    lines = render(spec, inv, kept, ns)                  # stage 4b
    rung = max([c["rung"] for c in kept], key=spec.rung_index, default=spec.ladder[0])
    return Ticket(Status.OK, "", lines, inv.answers(), rung, dropped)
