"""Family effect lookup. Driven by the playbook, not by the SSH login search.

A row matches when every constraint in playbook["effect"] holds. No effect block means
this family has no adapter question (brute_force uses the SSH lookups instead).
"""

from __future__ import annotations

from typing import Any


def _matches(row: dict[str, Any], spec: dict[str, Any]) -> bool:
    need = spec.get("sourcetype_contains")
    if need and need not in (row.get("sourcetype") or ""):
        return False
    if "status_in" in spec:
        try:
            return int(row.get("status_code")) in {int(x) for x in spec["status_in"]}
        except (TypeError, ValueError):
            return False
    field = spec.get("field")
    blob = str(row.get(field) or "")
    if spec.get("also_message"):
        blob = blob + "\n" + str(row.get("event_message") or "")
    needles = list(spec.get("contains_any") or [])
    if spec.get("contains"):
        needles.append(spec["contains"])
    if needles:
        low = blob.lower()
        return any(str(n).lower() in low for n in needles)
    if field:
        return bool(row.get(field))
    return False


def effect_from_playbook(playbook: dict[str, Any], rows: list[dict[str, Any]]) -> dict[str, Any] | None:
    spec = playbook.get("effect")
    if not isinstance(spec, dict) or not spec.get("question"):
        return None
    matched = [r for r in rows if _matches(r, spec)]
    return {
        "question": spec["question"],
        "observed": bool(matched),
        "n": len(matched),
    }
