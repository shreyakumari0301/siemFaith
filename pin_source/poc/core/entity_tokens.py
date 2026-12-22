"""Entity tokenization: LLM sees U1/IP2/H3; renderer substitutes raw values."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


@dataclass
class EntityTable:
    """Bidirectional map between tokens and canonical raw values."""

    raw_to_token: dict[str, str] = field(default_factory=dict)
    token_to_raw: dict[str, str] = field(default_factory=dict)
    _counts: dict[str, int] = field(default_factory=lambda: {"U": 0, "IP": 0, "H": 0})

    def register(self, kind: str, raw: str) -> str:
        key = f"{kind}:{raw}"
        if key in self.raw_to_token:
            return self.raw_to_token[key]
        self._counts[kind] = self._counts.get(kind, 0) + 1
        token = f"{kind}{self._counts[kind]}"
        self.raw_to_token[key] = token
        self.token_to_raw[token] = raw
        return token

    def tokenize_entities(self, entities: dict[str, list[str]]) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {"hosts": [], "ips": [], "users": []}
        for h in entities.get("hosts") or []:
            out["hosts"].append(self.register("H", h))
        for ip in entities.get("ips") or []:
            out["ips"].append(self.register("IP", ip))
        for u in entities.get("users") or []:
            out["users"].append(self.register("U", u))
        return out

    def detokenize_text(self, text: str) -> str:
        out = text
        # Longer tokens first
        for tok in sorted(self.token_to_raw.keys(), key=len, reverse=True):
            out = out.replace(tok, self.token_to_raw[tok])
        return out


def escape_spl_literal(value: str) -> str:
    """Exact-match quoting for SPL: escape backslash and double-quote."""
    return value.replace("\\", "\\\\").replace('"', '\\"')


def quoted_equality(field: str, value: str) -> str:
    return f'{field}="{escape_spl_literal(value)}"'


def cap_and_charset(value: str, *, max_len: int = 128) -> str:
    v = value[:max_len]
    # Allow domain\user and user@corp; strip control chars / null
    v = re.sub(r"[\x00-\x1f\x7f]", "", v)
    return v


def structured_view_for_llm(
    events: list[dict[str, Any]],
    table: EntityTable,
    *,
    limit: int = 40,
) -> list[dict[str, Any]]:
    view = []
    for ev in events[:limit]:
        host = ev.get("host") or ""
        ip = ev.get("source_ip") or ""
        user = ev.get("username") or ""
        view.append(
            {
                "event_id": ev.get("event_id") or ev.get("id"),
                "timestamp": ev.get("timestamp"),
                "host_token": table.register("H", host) if host else None,
                "ip_token": table.register("IP", ip) if ip else None,
                "user_token": table.register("U", user) if user else None,
                "event_class_hint": ev.get("event_class_hint") or "other",
            }
        )
    return view
