"""Executed-query ledger: immutable bridge from searches to the renderer.

Cite AIDA-style ledgers as infrastructure; this ledger is the only path from
search outcomes into ticket facts (especially Python-authored negatives).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


def _hash_obj(obj: Any) -> str:
    blob = json.dumps(obj, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()[:24]


@dataclass(frozen=True)
class LedgerEntry:
    entry_id: str
    request_q: dict[str, Any]
    p_exec: dict[str, Any]
    scope: dict[str, Any]
    label: str  # found | failed | not_covered | absent_licensed
    hits: tuple[dict[str, Any], ...]
    probe_results: tuple[dict[str, Any], ...]
    query_time: str
    content_hash: str
    next_query_hint: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["hits"] = list(self.hits)
        d["probe_results"] = list(self.probe_results)
        return d


class QueryLedger:
    def __init__(self) -> None:
        self._entries: list[LedgerEntry] = []

    def append(
        self,
        *,
        request_q: dict[str, Any],
        p_exec: dict[str, Any],
        scope: dict[str, Any],
        label: str,
        hits: list[dict[str, Any]],
        probe_results: list[dict[str, Any]] | None = None,
        query_time: str | None = None,
        next_query_hint: dict[str, Any] | None = None,
    ) -> LedgerEntry:
        qt = query_time or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        payload = {
            "request_q": request_q,
            "p_exec": p_exec,
            "scope": scope,
            "label": label,
            "hits": hits,
            "probe_results": probe_results or [],
            "query_time": qt,
            "next_query_hint": next_query_hint,
        }
        content_hash = _hash_obj(payload)
        entry_id = f"led_{len(self._entries)+1:04d}_{content_hash[:8]}"
        entry = LedgerEntry(
            entry_id=entry_id,
            request_q=request_q,
            p_exec=p_exec,
            scope=scope,
            label=label,
            hits=tuple(hits),
            probe_results=tuple(probe_results or []),
            query_time=qt,
            content_hash=content_hash,
            next_query_hint=next_query_hint,
        )
        self._entries.append(entry)
        return entry

    def get(self, entry_id: str) -> LedgerEntry | None:
        for e in self._entries:
            if e.entry_id == entry_id:
                return e
        return None

    def all(self) -> list[LedgerEntry]:
        return list(self._entries)

    def by_label(self, label: str) -> list[LedgerEntry]:
        return [e for e in self._entries if e.label == label]

    def to_list(self) -> list[dict[str, Any]]:
        return [e.to_dict() for e in self._entries]
