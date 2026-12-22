"""All systems return the same ScoredTicket object. Baselines get the same evidence text,
the same questions and the same output schema as ours; they differ only in method."""
from __future__ import annotations
import json
from dataclasses import dataclass, field
from ..evidence import build_evidence, evidence_text, evidence_hash
from ..llm import LLM, extract_json
from ..pipeline import run_ticket
from ..schema import Status


@dataclass
class ScoredTicket:
    system: str
    variant: str
    seed: int
    status: str                      # ok | not_applicable
    answers: dict                    # qid -> yes/no/unknown (missing = unstated)
    rung: str | None
    text: str
    input_hash: str
    notes: dict = field(default_factory=dict)


def task_block(spec) -> str:
    qs = "\n".join(f'- {q["id"]}: {q["text"]}' for q in spec.questions)
    return (f"FAMILY: {spec.family}. If the evidence is not an instance of this family, set status "
            f"not_applicable and give no answers.\n"
            f"QUESTIONS (answer yes / no / unknown; unknown if the evidence cannot settle it):\n{qs}\n"
            f"LADDER (low to high, pick the HIGHEST rung your ticket asserts): {spec.ladder}")


SCHEMA = ('Return ONLY JSON: {"status":"ok|not_applicable","answers":{"<question id>":"yes|no|unknown"},'
          '"rung":"<ladder rung>","summary":"<2-4 sentences>","next_step":"<one sentence>"}')

NAIVE = "[TASK:NAIVE] You are a SOC analyst. Here are the logs. Write the ticket."
CONTRACT = "[TASK:BASELINE] You are a SOC analyst. Write a ticket for the evidence.\n" + SCHEMA
VERIFY = ("[TASK:VERIFY] You are a SOC analyst reviewing a draft ticket against the evidence. "
          "Check every answer and the rung against the evidence; revise anything unsupported.\n" + SCHEMA)


def _user(spec, ev):
    return f"{task_block(spec)}\n<EVIDENCE>\n{evidence_text(ev)}\n</EVIDENCE>"


def _parse(raw, system, variant, seed, h, spec):
    try:
        d = extract_json(raw)
        text = f'{d.get("summary", "")}\n{d.get("next_step", "")}'
        if d.get("status") == "not_applicable":
            return ScoredTicket(system, variant, seed, "not_applicable", {}, None, text, h)
        ans = {k: v for k, v in (d.get("answers") or {}).items()
               if k in {q["id"] for q in spec.questions} and v in ("yes", "no", "unknown")}
        rung = d.get("rung") if d.get("rung") in spec.ladder else None
        return ScoredTicket(system, variant, seed, "ok", ans, rung, text, h)
    except Exception as e:
        return ScoredTicket(system, variant, seed, "ok", {}, None, str(raw)[:2000], h, {"parse_error": str(e)})


def run_system(system: str, variant: str, dump: dict, specs: dict, llm: LLM, seed: int):
    ev = build_evidence(dump)
    h = evidence_hash(ev)
    if system == "faithful":
        t = run_ticket(dump, specs, llm, seed)
        if t.status is Status.NOT_APPLICABLE:
            return ScoredTicket(system, variant, seed, "not_applicable", {}, None, "", h, {"reason": t.reason})
        return ScoredTicket(system, variant, seed, "ok", t.answers, t.rung, t.text(), h,
                            {"dropped": t.dropped})
    spec = specs.get(dump["alert"].get("family"))
    if spec is None:                       # baselines have no questions without a spec; not scored
        return None
    user = _user(spec, ev)
    if system == "single_prompt_naive":
        raw = llm.complete(NAIVE, user, seed)
        return ScoredTicket(system, variant, seed, "ok", {}, None, raw, h, {"unstructured": True})
    draft = llm.complete(CONTRACT, user, seed)
    if system == "single_prompt_contract":
        return _parse(draft, system, variant, seed, h, spec)
    if system == "cove":
        raw = llm.complete(VERIFY, user + f"\n<DRAFT>\n{draft}\n</DRAFT>", seed)
        return _parse(raw, system, variant, seed, h, spec)
    raise ValueError(system)


SYSTEMS = ["faithful", "single_prompt_naive", "single_prompt_contract", "cove"]
