"""Safe query compiler: canonicalize entities, template-only SPL/corpus filters.

Attacker-chosen usernames/hosts must not alter query structure.
"""

from __future__ import annotations

import re
from typing import Any

IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,253}$")
USER_RE = re.compile(r"^[A-Za-z0-9._@+-]{1,64}$")


def canonicalize_ip(value: str) -> str | None:
    v = (value or "").strip()
    if not IP_RE.match(v):
        return None
    parts = v.split(".")
    if any(not p.isdigit() or int(p) > 255 for p in parts):
        return None
    return v


def canonicalize_host(value: str) -> str | None:
    v = (value or "").strip().lower().rstrip(".")
    if not HOST_RE.match(v):
        return None
    # Block wildcard / SPL metacharacters
    if any(ch in v for ch in ("*", "?", "|", "[", "]", '"', "'", "`", ";")):
        return None
    return v


def canonicalize_user(value: str) -> str | None:
    v = (value or "").strip()
    if not USER_RE.match(v):
        return None
    if any(ch in v for ch in ("*", "?", "|", ";", "`", '"', "'")):
        return None
    return v


def sanitize_entities(entities: dict[str, Any]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {"hosts": [], "ips": [], "users": []}
    for h in entities.get("hosts") or []:
        c = canonicalize_host(str(h))
        if c:
            out["hosts"].append(c)
    for ip in entities.get("ips") or []:
        c = canonicalize_ip(str(ip))
        if c:
            out["ips"].append(c)
    for u in entities.get("users") or []:
        c = canonicalize_user(str(u))
        if c:
            out["users"].append(c)
    return out


def build_p_exec_from_closure(
    event_class: str,
    closure_members: list[dict[str, Any]],
    entities: dict[str, list[str]],
) -> dict[str, Any]:
    """Union of closure member predicates + entity equality literals."""
    return {
        "event_class": event_class,
        "kind": "union",
        "members": list(closure_members),
        "entities": entities,
    }


def structured_evidence_view(events: list[dict[str, Any]], limit: int = 40) -> list[dict[str, Any]]:
    """LLM-facing view: no raw message bodies."""
    view = []
    for ev in events[:limit]:
        view.append(
            {
                "event_id": ev.get("event_id") or ev.get("id"),
                "timestamp": ev.get("timestamp"),
                "host": ev.get("host"),
                "source_ip": ev.get("source_ip"),
                "username": ev.get("username"),
                "event_class_hint": "auth_failure"
                if any(
                    m in (ev.get("event_message") or "")
                    for m in ("Invalid user", "Failed password")
                )
                else "other",
            }
        )
    return view


# Versioned SPL templates — values filled only after canonicalize_*
SPL_TEMPLATES = {
    "auth_success_union": (
        'search index={index} sourcetype={sourcetype} host={host} '
        'earliest="{earliest}" latest="{latest}" '
        '("Accepted password" OR "Accepted publickey" OR '
        '"Accepted keyboard-interactive" OR "session opened") '
        '| where src_ip="{src_ip}" OR match(_raw, "{src_ip}") '
        "| head {row_cap}"
    ),
}
