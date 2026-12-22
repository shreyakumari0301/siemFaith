"""Stage 3: the LLM writes readings (INFER) and one next step, as JSON, citing receipt ids.
It never writes FACT lines and its output is untrusted until the gate passes it."""
from __future__ import annotations
import json
from .evidence import evidence_text
from .llm import LLM, extract_json

SYSTEM = """[TASK:INTERPRET]
You assist a SOC analyst. Python has already computed the facts and outcomes below.
Write readings that are supported by them. Return ONLY JSON:
{"claims":[{"rung":"<one ladder rung>","text":"<one sentence>","receipts":["<receipt id>", ...]}],
 "next_step":"<one sentence>"}
Rules: a claim's rung must be justified by the outcomes; cite receipt ids from the list; do not assert anything the outcomes do not show."""


def interpret(llm: LLM, spec, inv, ev: dict, seed: int):
    user = (f"LADDER (low to high): {spec.ladder}\n"
            f"OUTCOMES: {json.dumps(inv.answers())}\n"
            f"BASE: {json.dumps(inv.base)}\n"
            f"RECEIPT IDS: {sorted(inv.receipts)}\n"
            f"<EVIDENCE>\n{evidence_text(ev)}\n</EVIDENCE>")
    try:
        d = extract_json(llm.complete(SYSTEM, user, seed))
        claims = d.get("claims", [])
        claims = [c for c in claims if isinstance(c, dict)] if isinstance(claims, list) else []
        return claims, str(d.get("next_step", "")), None
    except Exception as e:                      # model failure must not break the ticket
        return [], "", f"interpret_failed: {e}"
