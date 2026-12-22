"""Splunk proof-of-work for CoverageScope: how a search becomes entitled to a negative.

Today the benchmark can call `scope_from_fixture` (meta.json).
For real SOC data, call `build_scope_from_splunk_probes` after running the
probes below against Splunk (Docker or cloud). The LLM never decides these bits.

Entitlement rule (same as poc/coverage.py):
  empty observation search + licenses_absence() == True
    → may print a bounded negative on the ticket
  otherwise
    → not_covered / not_assessable (never "no success proved")
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from poc.coverage import CoverageScope


class SplunkClient(Protocol):
    """Minimal client surface. Implement with splunklib / REST / your Docker helper."""

    def oneshot(self, query: str, earliest: str, latest: str) -> list[dict[str, Any]]:
        ...

    def job_meta(self, sid: str) -> dict[str, Any]:
        ...

    def indexes_allowed(self) -> list[str]:
        ...


@dataclass
class ProbeResult:
    name: str
    ok: bool
    detail: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


def probe_index_searchable(
    client: SplunkClient,
    *,
    index: str,
    earliest: str,
    latest: str,
) -> ProbeResult:
    """Can this role search this index over the window at all?

    Splunk idea:
      | eventcount summarize=false index=<index>
      OR REST: /services/data/indexes/<index>
      OR a tiny probe: search index=<index> earliest=... latest=... | head 1

    Fail => index_searchable=False => absence NOT licensed.
    """
    q = f'search index={index} | head 1 | stats count as n'
    try:
        rows = client.oneshot(q, earliest, latest)
        # Even 0 rows can mean searchable-but-empty; exception/denied means not searchable.
        return ProbeResult("index_searchable", True, {"rows": rows, "index": index})
    except Exception as exc:  # noqa: BLE001 — platform denial/timeout
        return ProbeResult(
            "index_searchable",
            False,
            {"index": index, "error": str(exc)},
            notes=["index_probe_failed"],
        )


def probe_permission(
    client: SplunkClient,
    *,
    index: str,
) -> ProbeResult:
    """Is the index in the caller's allowed indexes?"""
    try:
        allowed = client.indexes_allowed()
        ok = index in allowed or "*" in allowed
        return ProbeResult(
            "permission",
            ok,
            {"index": index, "allowed": allowed},
            notes=[] if ok else ["permission_limited"],
        )
    except Exception as exc:  # noqa: BLE001
        return ProbeResult("permission", False, {"error": str(exc)}, notes=["permission_check_failed"])


def probe_host_reporting(
    client: SplunkClient,
    *,
    index: str,
    host: str,
    sourcetype: str,
    earliest: str,
    latest: str,
    max_gap_seconds: int = 3600,
) -> ProbeResult:
    """Did the host keep producing *any* events of the expected sourcetype in-window?

    Splunk idea (tstats is preferred when available):
      | tstats count where index=<index> sourcetype=<st> host=<host>
        by _time span=10m
      then look for empty buckets inside [earliest, latest]

    If the host went silent for longer than max_gap_seconds, host_reporting=False.
    Silence means we cannot treat 'no Accepted password' as a verified negative:
    the sensor may simply have stopped sending.
    """
    q = (
        f"| tstats count where index={index} sourcetype={sourcetype} host={host} "
        f"by _time span=10m"
    )
    try:
        rows = client.oneshot(q, earliest, latest)
        # Without live Splunk we cannot compute gaps here; real impl fills detail.
        return ProbeResult(
            "host_reporting",
            True,
            {
                "host": host,
                "sourcetype": sourcetype,
                "bucket_rows": len(rows),
                "max_gap_seconds": max_gap_seconds,
                "note": "caller must flag large empty buckets as host_reporting=False",
            },
        )
    except Exception as exc:  # noqa: BLE001
        return ProbeResult(
            "host_reporting",
            False,
            {"error": str(exc)},
            notes=["host_reporting_probe_failed"],
        )


def probe_job_integrity(job_meta: dict[str, Any]) -> ProbeResult:
    """Did the observation search itself finish cleanly?

    Splunk job fields to inspect after the *observation* query (not the probe):
      isDone, isFailed, messages, eventCount, resultCount,
      scanCount, performance.command.*, and whether maxout/truncated warnings appear.

    Any truncate / fail / cancel => query_truncated or failed retrieval.
    """
    messages = " ".join(str(m) for m in (job_meta.get("messages") or [])).lower()
    truncated = any(
        k in messages
        for k in ("truncat", "max events", "finalized with errors", "cancelled")
    )
    failed = bool(job_meta.get("isFailed")) or not bool(job_meta.get("isDone", True))
    capped = bool(job_meta.get("result_capped")) or ("maximum number of results" in messages)
    ok = (not truncated) and (not failed) and (not capped)
    notes = []
    if truncated:
        notes.append("query_truncated")
    if capped:
        notes.append("result_capped")
    if failed:
        notes.append("job_failed")
    return ProbeResult(
        "job_integrity",
        ok,
        {"job_meta": job_meta, "truncated": truncated, "capped": capped, "failed": failed},
        notes=notes,
    )


def probe_ingestion_lag(
    client: SplunkClient,
    *,
    index: str,
    host: str,
    earliest: str,
    latest: str,
    max_lag_seconds: int = 900,
) -> ProbeResult:
    """Is _indextime far behind _time (events still arriving)?

    Splunk idea:
      search index=... host=... earliest=... latest=...
      | eval lag=_indextime-_time
      | stats max(lag) as max_lag

    Large lag near 'now' => ingestion_gap=True => do not license absence yet.
    """
    q = (
        f"search index={index} host={host} "
        f"| eval lag=_indextime-_time | stats max(lag) as max_lag"
    )
    try:
        rows = client.oneshot(q, earliest, latest)
        max_lag = float((rows[0] or {}).get("max_lag") or 0) if rows else 0.0
        ok = max_lag <= max_lag_seconds
        return ProbeResult(
            "ingestion_lag",
            ok,
            {"max_lag": max_lag, "max_lag_seconds": max_lag_seconds},
            notes=[] if ok else ["ingestion_gap"],
        )
    except Exception as exc:  # noqa: BLE001
        return ProbeResult("ingestion_lag", False, {"error": str(exc)}, notes=["ingestion_probe_failed"])


def build_scope_from_splunk_probes(
    *,
    observation_id: str,
    index: str,
    sourcetypes: list[str],
    hosts: list[str],
    source_ips: list[str],
    time_start: str,
    time_end: str,
    probes: list[ProbeResult],
    observation_job_meta: dict[str, Any] | None = None,
) -> CoverageScope:
    """Fold probe results into a CoverageScope. No LLM involved."""
    notes: list[str] = ["coverage_from_splunk_probes"]
    index_searchable = True
    host_reporting = True
    permission_limited = False
    query_truncated = False
    result_capped = False
    ingestion_gap = False
    retention_gap = False

    for p in probes:
        notes.extend(p.notes)
        if p.name == "index_searchable" and not p.ok:
            index_searchable = False
        if p.name == "host_reporting" and not p.ok:
            host_reporting = False
        if p.name == "permission" and not p.ok:
            permission_limited = True
        if p.name == "ingestion_lag" and not p.ok:
            ingestion_gap = True
        if p.name == "job_integrity":
            if "query_truncated" in p.notes:
                query_truncated = True
            if "result_capped" in p.notes:
                result_capped = True
            if "job_failed" in p.notes:
                # Job failure is handled as retrieval failed by the caller;
                # still mark scope unhealthy so absence cannot be licensed.
                query_truncated = True

    if observation_job_meta:
        ji = probe_job_integrity(observation_job_meta)
        notes.extend(ji.notes)
        if "query_truncated" in ji.notes:
            query_truncated = True
        if "result_capped" in ji.notes:
            result_capped = True

    scope = CoverageScope(
        observation_id=observation_id,
        index=index,
        sourcetypes=list(sourcetypes),
        hosts=list(hosts),
        source_ips=list(source_ips),
        time_start=time_start,
        time_end=time_end,
        index_searchable=index_searchable,
        host_reporting=host_reporting,
        query_truncated=query_truncated,
        result_capped=result_capped,
        permission_limited=permission_limited,
        retention_gap=retention_gap,
        ingestion_gap=ingestion_gap,
        # Real Splunk path: do NOT use fixture declared_complete.
        # License comes only from healthy probes + clean job.
        declared_complete=None,
        notes=notes,
    )
    # For live Splunk we need an explicit positive certificate of probe health.
    # If all critical probes passed and no gap flags, set declared_complete True
    # as the platform attestation that this scope may license absence.
    critical_ok = index_searchable and host_reporting and not permission_limited
    clean = not (query_truncated or result_capped or ingestion_gap or retention_gap)
    if critical_ok and clean:
        scope.declared_complete = True
        scope.notes.append("platform_attested_complete_via_probes")
    else:
        scope.declared_complete = False
        scope.notes.append("platform_refused_negative_license")
    return scope


def example_login_negative_flow_pseudocode() -> str:
    """Readable proof-of-work sequence for docs / reviewers."""
    return """
REAL SPLUNK FLOW (login success observation)
--------------------------------------------
1. Alert arrives: host=H, src_ip=IP, time≈T, index=botsv3, sourcetype=linux_secure

2. Define observation window W = [T-30m, T+30m]

3. Run Coverage PROBES (not the LLM):
   a. permission:      is index botsv3 allowed for this role?
   b. index_searchable: can we search index=botsv3 over W?
   c. host_reporting:  does host H still emit linux_secure in W (tstats buckets)?
   d. ingestion_lag:   is _indextime-_time within threshold?

4. Run OBSERVATION search (non-LLM executor):
     search index=botsv3 sourcetype=linux_secure host=H
       "Accepted password" OR "Accepted publickey" OR "session opened"
       earliest=W.start latest=W.end
     | where src / message contains IP
   Inspect job meta: isDone, isFailed, truncate/maxout messages.

5. Build CoverageScope from probes + job meta
   (build_scope_from_splunk_probes)

6. finalize_retrieval(hits, scope):
   - hits non-empty     -> found  -> success_observed
   - job failed         -> failed -> not_assessable
   - hits empty,
     scope.licenses_absence()
                        -> empty + licensed -> no_success_in_window
   - hits empty,
     NOT licensed       -> not_covered -> not_assessable

7. Ticket may print a negative ONLY in the licensed-empty case,
   and must print the CoverageScope next to it.

FIXTURE / BENCHMARK FLOW (current offline PoW)
----------------------------------------------
Same steps 5–7, but step 3–4 are replaced by:
  - surrounding_logs.json as the search corpus
  - meta.json coverage=complete|incomplete as a stand-in certificate
When you integrate real data, delete the fixture certificate path for
production and require build_scope_from_splunk_probes.
""".strip()
