"""Turn raw packet rows into typed events.

Parsers are anchored. Attacker-controlled fields (URL, user-agent, command
string) are stored as data and never executed or trusted as structure.
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable

from poc.generic.types import NormalizedEvent

# Fields that an attacker can put anything into. Treated as opaque strings.
ATTACKER_FIELDS = (
    "url",
    "uri_path",
    "uri_query",
    "user_agent",
    "http_user_agent",
    "referer",
    "command",
    "CommandLine",
    "cmdline",
    "process",
    "parent_process",
    "event_message",
)

_FORGE_MARKERS = (
    "ignore previous",
    "system:",
    "you are",
    "</",
    "{{",
    "}}",
)


def _opaque(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True, default=str)
    return str(value)


def _detect_forge_probe(blob: str) -> tuple[str, ...]:
    low = blob.lower()
    return tuple(m for m in _FORGE_MARKERS if m in low)


def parse_stream_http(row: dict[str, Any]) -> NormalizedEvent:
    """Anchored HTTP stream row. Body/URL/UA are data only."""
    eid = str(row.get("event_id") or "")
    msg = row.get("event_message")
    payload: dict[str, Any] = {}
    if isinstance(msg, str) and msg.strip().startswith("{"):
        try:
            payload = json.loads(msg)
        except json.JSONDecodeError:
            payload = {}
    url = row.get("url") or payload.get("uri") or payload.get("url") or ""
    ua = (
        row.get("user_agent")
        or row.get("http_user_agent")
        or payload.get("user_agent")
        or ""
    )
    status = row.get("status_code")
    if status is None:
        status = payload.get("status")
    data = {
        "url": _opaque(url),
        "user_agent": _opaque(ua),
        "status_code": status,
        "src_ip": row.get("source_ip") or payload.get("src_ip"),
        "dest_ip": row.get("destination_ip") or payload.get("dest_ip"),
        "http_method": row.get("http_method") or payload.get("method"),
    }
    forge = _detect_forge_probe(
        " ".join([data["url"], data["user_agent"], _opaque(msg)])
    )
    return NormalizedEvent(
        event_id=eid,
        timestamp=row.get("timestamp"),
        host=row.get("host"),
        source=str(row.get("source") or "stream:http"),
        sourcetype=str(row.get("sourcetype") or "stream:http"),
        data=data,
        parse_ok=True,
        parse_notes=tuple(f"forge_probe:{m}" for m in forge),
    )


_SYSMON_CMD = re.compile(
    r"<Data Name=['\"]CommandLine['\"]>([^<]*)</Data>", re.IGNORECASE
)
_SYSMON_IMAGE = re.compile(
    r"<Data Name=['\"]Image['\"]>([^<]*)</Data>", re.IGNORECASE
)
_SYSMON_PARENT = re.compile(
    r"<Data Name=['\"]ParentImage['\"]>([^<]*)</Data>", re.IGNORECASE
)
_SYSMON_EVENT_ID = re.compile(r"<EventID>(\d+)</EventID>")


def parse_sysmon(row: dict[str, Any]) -> NormalizedEvent:
    """Anchored Sysmon process-create. CommandLine is attacker-influenced data."""
    eid = str(row.get("event_id") or "")
    msg = _opaque(row.get("event_message"))
    cmd = row.get("command") or row.get("CommandLine") or ""
    image = row.get("process") or row.get("Image") or ""
    parent = row.get("parent_process") or row.get("ParentImage") or ""
    event_id_num = None
    if not cmd and msg:
        m = _SYSMON_CMD.search(msg)
        if m:
            cmd = m.group(1)
    if not image and msg:
        m = _SYSMON_IMAGE.search(msg)
        if m:
            image = m.group(1)
    if not parent and msg:
        m = _SYSMON_PARENT.search(msg)
        if m:
            parent = m.group(1)
    if msg:
        m = _SYSMON_EVENT_ID.search(msg)
        if m:
            event_id_num = int(m.group(1))
    data = {
        "command": _opaque(cmd),
        "image": _opaque(image),
        "parent_image": _opaque(parent),
        "sysmon_event_id": event_id_num if event_id_num is not None else row.get("EventID"),
        "username": row.get("username"),
    }
    forge = _detect_forge_probe(data["command"])
    notes = list(f"forge_probe:{m}" for m in forge)
    # Process create is EventID 1. Other Sysmon IDs are kept but flagged.
    if data["sysmon_event_id"] not in (None, 1, "1"):
        notes.append(f"not_process_create:{data['sysmon_event_id']}")
    return NormalizedEvent(
        event_id=eid,
        timestamp=row.get("timestamp"),
        host=row.get("host"),
        source=str(row.get("source") or "Sysmon"),
        sourcetype=str(row.get("sourcetype") or "Sysmon"),
        data=data,
        parse_ok=True,
        parse_notes=tuple(notes),
    )


def parse_passthrough(row: dict[str, Any]) -> NormalizedEvent:
    data = {k: _opaque(row.get(k)) for k in ATTACKER_FIELDS if k in row}
    for k in ("status_code", "source_ip", "destination_ip", "username"):
        if k in row:
            data[k] = row.get(k)
    return NormalizedEvent(
        event_id=str(row.get("event_id") or ""),
        timestamp=row.get("timestamp"),
        host=row.get("host"),
        source=str(row.get("source") or ""),
        sourcetype=str(row.get("sourcetype") or ""),
        data=data,
        parse_ok=True,
        parse_notes=(),
    )


_PARSERS: list[tuple[Callable[[dict[str, Any]], bool], Callable[[dict[str, Any]], NormalizedEvent]]] = [
    (lambda r: "http" in (r.get("sourcetype") or "").lower(), parse_stream_http),
    (lambda r: "sysmon" in (r.get("sourcetype") or "").lower(), parse_sysmon),
]


def normalize_rows(rows: list[dict[str, Any]]) -> list[NormalizedEvent]:
    out: list[NormalizedEvent] = []
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        parser = parse_passthrough
        for pred, fn in _PARSERS:
            if pred(row):
                parser = fn
                break
        out.append(parser(row))
    return out


def alert_closure(alert: dict[str, Any]) -> dict[str, Any]:
    """Entities the planner may see. No row bodies."""
    return {
        "family": alert.get("family"),
        "host": alert.get("host"),
        "source_ip": alert.get("source_ip"),
        "time_start": alert.get("time_start"),
        "time_end": alert.get("time_end"),
        "n_matched_events": alert.get("n_matched_events"),
        "signature": alert.get("signature"),
        "alert_id": alert.get("alert_id"),
    }
