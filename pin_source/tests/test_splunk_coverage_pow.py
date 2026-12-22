"""Unit proof that Splunk probe folding licenses (or refuses) absence correctly."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from poc.coverage import finalize_retrieval
from poc.splunk_coverage import ProbeResult, build_scope_from_splunk_probes


def _healthy_probes():
    return [
        ProbeResult("permission", True, {"allowed": ["botsv3"]}),
        ProbeResult("index_searchable", True, {"index": "botsv3"}),
        ProbeResult("host_reporting", True, {"bucket_rows": 12}),
        ProbeResult("ingestion_lag", True, {"max_lag": 10}),
        ProbeResult("job_integrity", True, {"isDone": True}),
    ]


def test_healthy_probes_license_empty_search():
    scope = build_scope_from_splunk_probes(
        observation_id="login_success",
        index="botsv3",
        sourcetypes=["linux_secure"],
        hosts=["mars.i-08e52f8b5a034012d"],
        source_ips=["167.114.13.150"],
        time_start="2018-08-20 14:24:09",
        time_end="2018-08-20 15:24:17",
        probes=_healthy_probes(),
        observation_job_meta={"isDone": True, "isFailed": False, "messages": []},
    )
    assert scope.licenses_absence() is True
    out = finalize_retrieval(hits=[], scope=scope)
    assert out["retrieval_status"] == "empty"
    assert out["absence_licensed"] is True


def test_silent_host_refuses_negative_license():
    probes = _healthy_probes()
    probes[2] = ProbeResult(
        "host_reporting", False, {}, notes=["host_reporting_probe_failed"]
    )
    scope = build_scope_from_splunk_probes(
        observation_id="login_success",
        index="botsv3",
        sourcetypes=["linux_secure"],
        hosts=["mars.i-08e52f8b5a034012d"],
        source_ips=["167.114.13.150"],
        time_start="2018-08-20 14:24:09",
        time_end="2018-08-20 15:24:17",
        probes=probes,
    )
    assert scope.licenses_absence() is False
    out = finalize_retrieval(hits=[], scope=scope)
    assert out["retrieval_status"] == "not_covered"
    assert out["absence_licensed"] is False


def test_truncated_job_refuses_negative_license():
    scope = build_scope_from_splunk_probes(
        observation_id="login_success",
        index="botsv3",
        sourcetypes=["linux_secure"],
        hosts=["mars"],
        source_ips=["1.2.3.4"],
        time_start="t0",
        time_end="t1",
        probes=_healthy_probes(),
        observation_job_meta={
            "isDone": True,
            "isFailed": False,
            "messages": ["Search truncated because of max events"],
        },
    )
    assert scope.licenses_absence() is False
