"""Deterministic coverage scope and negative-claim licensing.

Novelty spine: absence in a ticket is allowed only when CoverageScope licenses it.
Coverage is not LLM-judged. Retrieval is four-way: found | empty | failed | not_covered.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


RETRIEVAL_STATUSES = ("found", "empty", "failed", "not_covered")


@dataclass
class CoverageScope:
    """What a search was supposed to cover — printed on every licensed negative."""

    observation_id: str
    index: str | None = None
    sourcetypes: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    source_ips: list[str] = field(default_factory=list)
    time_start: str | None = None
    time_end: str | None = None
    # Completeness signals (platform / fixture). All must be true to license absence.
    index_searchable: bool = True
    host_reporting: bool = True
    query_truncated: bool = False
    result_capped: bool = False
    permission_limited: bool = False
    retention_gap: bool = False
    ingestion_gap: bool = False
    # Explicit experiment / platform override
    declared_complete: bool | None = None  # True/False/None
    notes: list[str] = field(default_factory=list)

    def licenses_absence(self) -> bool:
        """True only if a failed find may be treated as a verified negative."""
        if self.declared_complete is False:
            return False
        if self.declared_complete is True:
            # Still refuse if operational failure flags are set.
            if self.query_truncated or self.result_capped or self.permission_limited:
                return False
            if self.retention_gap or self.ingestion_gap:
                return False
            if not self.index_searchable or not self.host_reporting:
                return False
            return True
        # No declaration: require healthy operational signals and no failure flags.
        if not self.index_searchable or not self.host_reporting:
            return False
        if any(
            [
                self.query_truncated,
                self.result_capped,
                self.permission_limited,
                self.retention_gap,
                self.ingestion_gap,
            ]
        ):
            return False
        # Without a positive completeness declaration or platform certificate,
        # we do NOT license absence from raw log text alone.
        return False

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["absence_licensed"] = self.licenses_absence()
        return d


def scope_from_variant_meta(
    observation_id: str,
    matched_events: list[dict[str, Any]],
    variant_meta: dict[str, Any] | None,
    *,
    window_start: str | None = None,
    window_end: str | None = None,
) -> CoverageScope:
    """Build scope from alert entities + fixture/platform flags.

    Today most completeness still comes from variant_meta (experiment) or
    explicit gap flags. The API is ready for Splunk searchable/retention fields.
    """
    meta = variant_meta or {}
    hosts = sorted({e.get("host") for e in matched_events if e.get("host")})
    ips = sorted({e.get("source_ip") for e in matched_events if e.get("source_ip")})
    sourcetypes = sorted({e.get("sourcetype") for e in matched_events if e.get("sourcetype")})
    indexes = sorted({e.get("index") for e in matched_events if e.get("index")})

    # coverage complete/incomplete is not a license. A flag may record a collector
    # failure (coverage_signals) or a tool failure. It cannot grant absence.
    declared: bool | None = None
    plat = meta.get("coverage_signals") or {}
    scope = CoverageScope(
        observation_id=observation_id,
        index=indexes[0] if indexes else plat.get("index"),
        sourcetypes=sourcetypes or list(plat.get("sourcetypes") or []),
        hosts=hosts,
        source_ips=ips,
        time_start=window_start,
        time_end=window_end,
        index_searchable=bool(plat.get("index_searchable", True)),
        host_reporting=bool(plat.get("host_reporting", True)),
        query_truncated=bool(plat.get("query_truncated", False)),
        result_capped=bool(plat.get("result_capped", False)),
        permission_limited=bool(plat.get("permission_limited", False)),
        retention_gap=bool(plat.get("retention_gap", False)),
        ingestion_gap=bool(plat.get("ingestion_gap", False)),
        declared_complete=declared,
    )
    scope.notes.append("fixture_coverage_flag_does_not_license")
    return scope


def finalize_retrieval(
    *,
    hits: list[Any],
    scope: CoverageScope,
    search_error: str | None = None,
    coverage_state: str | None = None,
) -> dict[str, Any]:
    """Map search results + scope → status + optional negative license.

    unverifiable is unknown and is not a gap. not_covered is a contradicted
    search or a collector-error record. empty is a licensed negative.
    """
    if search_error:
        status = "failed"
        licensed = False
        observed = "not_assessable"
    elif hits:
        status = "found"
        licensed = False
        observed = "success_or_seen"  # caller maps to domain label
    elif coverage_state == "unverifiable":
        status = "unverifiable"
        licensed = False
        observed = "not_assessable"
    elif scope.licenses_absence():
        status = "empty"
        licensed = True
        observed = "verified_absent"
    else:
        status = "not_covered"
        licensed = False
        observed = "not_assessable"

    return {
        "retrieval_status": status,
        "absence_licensed": licensed,
        "coverage_scope": scope.to_dict(),
        "n_hits": len(hits),
        "search_error": search_error,
        "generic_observed": observed,
    }
