"""Cached coverage map + positive controls for closure members."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass
class CoverageMapEntry:
    index: str
    sourcetype: str
    host: str
    bucket_counts: dict[str, int] = field(default_factory=dict)
    lag_p50: float = 0.0
    lag_p95: float = 0.0
    field_extraction_rates: dict[str, float] = field(default_factory=dict)
    refreshed_at: str = ""
    age_seconds: float = 0.0


class CoverageMap:
    def __init__(self) -> None:
        self._map: dict[tuple[str, str, str], CoverageMapEntry] = {}

    def upsert(self, entry: CoverageMapEntry) -> None:
        key = (entry.index, entry.sourcetype, entry.host)
        self._map[key] = entry

    def get(self, index: str, sourcetype: str, host: str) -> CoverageMapEntry | None:
        return self._map.get((index, sourcetype, host))

    DEFAULT_TTL_SECONDS = 300.0

    def license_inputs(
        self,
        index: str,
        sourcetype: str,
        host: str,
        *,
        max_age_seconds: float | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ttl = self.DEFAULT_TTL_SECONDS if max_age_seconds is None else max_age_seconds
        e = self.get(index, sourcetype, host)
        if not e:
            return {"available": False, "reason": "no_cached_map"}
        age = e.age_seconds
        if e.refreshed_at and now is not None:
            try:
                refreshed = datetime.fromisoformat(e.refreshed_at.replace("Z", "+00:00"))
                age = (now - refreshed).total_seconds()
            except ValueError:
                pass
        if age > ttl:
            return {"available": False, "reason": "map_stale_ttl", "age_seconds": age, "ttl": ttl}
        return {
            "available": True,
            "bucket_counts": e.bucket_counts,
            "lag_p95": e.lag_p95,
            "field_extraction_rates": e.field_extraction_rates,
            "refreshed_at": e.refreshed_at,
            "age_seconds": age,
            "ttl": ttl,
        }


def run_positive_controls(
    closure_members: list[dict[str, Any]],
    known_positive_samples: list[dict[str, Any]],
    match_fn,
) -> list[dict[str, Any]]:
    """Inject/check known-positive samples per closure member; return pass/fail."""
    results = []
    for member in closure_members:
        mid = member.get("id") or member.get("marker") or str(member)
        samples = [
            s for s in known_positive_samples if s.get("closure_member_id") == mid
        ]
        if not samples:
            results.append({"member": mid, "ok": False, "reason": "no_sample"})
            continue
        ok = all(match_fn(member, s) for s in samples)
        results.append({"member": mid, "ok": ok, "n_samples": len(samples)})
    return results


def marker_match(member: dict[str, Any], sample: dict[str, Any]) -> bool:
    marker = member.get("marker") or ""
    msg = sample.get("event_message") or sample.get("raw") or ""
    return bool(marker) and marker in msg
