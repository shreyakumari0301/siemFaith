"""Stage 0: validate before anything is asserted. Refuse rather than coerce.

Rows the parser could not fully read are quarantined, not dropped: they are counted, and
any `no` whose scope could contain them becomes `unknown` (see investigate). A row with a
valid sourcetype that the spec does not support is not quarantined; it is just out of scope.
"""
from __future__ import annotations
from collections import Counter
from .match import matches, in_scope, ts


def quarantine_reason(r: dict) -> str | None:
    if r.get("quarantine"):
        return f"parse_failed:{r['quarantine']}"
    if not r.get("sourcetype") or r.get("sourcetype") == "unknown":
        return "no_sourcetype"
    if not r.get("host"):
        return "no_host"
    try:
        ts(r["time"])
    except Exception:
        return "bad_time"
    return None


def partition(records: list[dict]) -> tuple[list[dict], list[dict], Counter]:
    clean, quarantined, reasons = [], [], Counter()
    for r in records:
        why = quarantine_reason(r)
        if why:
            quarantined.append(r)
            reasons[why] += 1
        else:
            clean.append(r)
    return clean, quarantined, reasons


def validate(dump: dict, specs: dict):
    """Returns (spec, None) or (None, reason). Reason prefix is the failure class."""
    if not isinstance(dump, dict) or not all(k in dump for k in ("alert", "records", "meta")):
        return None, "bad_schema: need alert, records, meta"
    alert, records, meta = dump["alert"], dump["records"], dump["meta"]
    family = alert.get("family")
    spec = specs.get(family)
    if spec is None:
        return None, f"no_spec: family {family!r}"
    miss = [f for f in spec.required_alert_fields if alert.get(f) in (None, "")]
    if miss:
        return None, f"bad_schema: alert missing {miss}"
    try:
        ts(alert["window"]["start"]); ts(alert["window"]["end"])
    except Exception:
        return None, "bad_schema: unparseable window"
    ids = set()
    for r in records:
        if "id" not in r:
            return None, "bad_schema: record missing id"
        if r["id"] in ids:
            return None, "bad_schema: duplicate record id"
        ids.add(r["id"])
    if meta.get("search_status", "ok") != "ok":
        return spec, None            # nothing record-based to validate; outcomes become unknown
    clean, _, _ = partition(records)
    if not any(r["sourcetype"] in spec.supported_sources for r in clean):
        return None, f"no_supported_source: need one of {spec.supported_sources}"
    b = spec.base
    base = [r for r in clean if r["sourcetype"] in spec.supported_sources
            and in_scope(r, b["scope"], alert) and matches(r, b["match"], alert)]
    if len(base) < b["min_events"]:
        return None, "incoherent: alert family asserts base events but none match"
    for f in b["required_fields"]:
        if not any(r.get(f) not in (None, "") for r in base):
            return None, f"incoherent: base events lack required field {f!r}"
    return spec, None
