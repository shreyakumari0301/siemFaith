"""Stage 4b: Python renders FACT lines from outcomes; LLM text only enters via gated claims."""
from __future__ import annotations


def render(spec, inv, kept, next_step) -> list[str]:
    b, lines = inv.base, []
    if b.get("count") is None:
        lines.append(f"[FACT] {spec.base['label']} events: unverified (search_failed). Target host: {b['host']}")
    else:
        dist = "; ".join(f"{n} distinct {f}(s)" for f, n in b["distinct"].items())
        ip = f"; source IP {b['source_ip']}" if b.get("source_ip") else ""
        lines.append(f"[FACT] {spec.base['label']}: {b['count']} event(s); {dist}; target host {b['host']}{ip} [base]")
    qn = (inv.quarantine or {}).get("count", 0)
    if qn:
        lines.append(f"[FACT] Quarantined rows (unreadable or missing fields): {qn}; "
                     f"no question is answered 'no' over a scope that could contain one")
    for q in spec.questions:
        o = inv.outcomes[q["id"]]
        if o.ans.value == "unknown":
            cite = f" [{', '.join(o.receipts)}]" if o.receipts else ""
            lines.append(f"[FACT] {q['id']}: unknown ({o.reason}){cite}")
        else:
            lines.append(f"[FACT] {q['id']}: {o.ans.value} [{', '.join(o.receipts)}]")
    for c in kept:
        cite = f" [{', '.join(c['receipts'])}]" if c["receipts"] else ""
        lines.append(f"[INFER] ({c['rung']}) {c['text']}{cite}")
    lines.append(f"[NEXT] {next_step}")
    return lines
