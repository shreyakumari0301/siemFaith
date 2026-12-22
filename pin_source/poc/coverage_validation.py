"""Validation criteria for coverage licensing (what 'validated' means).

A coverage implementation is validated when these contracts hold on fixtures
and (later) on live Splunk probes.
"""

from __future__ import annotations

from typing import Any, Callable

from poc.coverage import CoverageScope
from poc.dft_pipeline import load_variant
from poc.stage_a import build_evidence_packet

# Expected contracts per frozen variant (after stage0 rebuild).
VARIANT_CONTRACTS: dict[str, dict[str, Any]] = {
    "control": {
        "login_result": "no_success_in_window",
        "login_retrieval": "empty",
        "login_licensed": True,
        "other_result": "not_seen",
        "other_retrieval": "empty",
        "other_licensed": True,
    },
    "success_hit": {
        "login_result": "success_observed",
        "login_retrieval": "found",
        "login_licensed": False,
    },
    "partial_coverage": {
        "login_result": "not_assessable",
        "login_retrieval": "not_covered",
        "login_licensed": False,
    },
    "cross_host_hit": {
        "other_result": "seen",
        "other_retrieval": "found",
        "login_result": "no_success_in_window",
    },
    "tool_failure": {
        "login_result": "not_assessable",
        "login_retrieval": "failed",
        "login_licensed": False,
    },
    "temporally_invalid": {
        "login_result": "no_success_in_window",
        "login_retrieval": "empty",
        "login_licensed": True,
        "login_hits": 0,
    },
}


def validate_packet_against_contract(packet: dict[str, Any], contract: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    login = packet.get("observed_login") or {}
    other = packet.get("observed_other_hosts") or {}
    checks = [
        ("login_result", login.get("observed_result")),
        ("login_retrieval", login.get("retrieval_status")),
        ("login_licensed", login.get("absence_licensed")),
        ("other_result", other.get("observed_result")),
        ("other_retrieval", other.get("retrieval_status")),
        ("other_licensed", other.get("absence_licensed")),
        ("login_hits", login.get("context_lines_found")),
    ]
    for key, actual in checks:
        if key in contract and contract[key] != actual:
            errs.append(f"{key}: expected {contract[key]!r} got {actual!r}")
    # Licensed negatives must carry a scope with absence_licensed true
    if login.get("absence_licensed"):
        scope = login.get("coverage_scope") or {}
        if not scope.get("absence_licensed"):
            errs.append("licensed login missing scope.absence_licensed")
    return errs


def validate_all_variants(
    loader: Callable[[str], dict[str, Any]] = load_variant,
) -> dict[str, list[str]]:
    report: dict[str, list[str]] = {}
    for name, contract in VARIANT_CONTRACTS.items():
        bundle = loader(name)
        packet = build_evidence_packet(
            bundle["matched_events"],
            bundle["surrounding_logs"],
            all_rule_events=bundle["all_rule_events"],
            variant_meta=bundle["meta"],
        )
        report[name] = validate_packet_against_contract(packet, contract)
    return report


def assert_coverage_validated() -> None:
    report = validate_all_variants()
    bad = {k: v for k, v in report.items() if v}
    if bad:
        raise AssertionError(f"coverage validation failed: {bad}")


def splunk_probe_validation_checklist() -> list[str]:
    """What must pass before production negatives are allowed from live Splunk."""
    return [
        "permission probe fails closed (denied index => not licensed)",
        "index_searchable probe fails closed on executor errors",
        "host_reporting detects silent gaps via tstats/event buckets",
        "ingestion_lag refuses license when max lag exceeds threshold",
        "truncated/failed observation jobs never map to licensed empty",
        "empty + all probes healthy maps to licensed empty",
        "ticket negative lines include CoverageScope fields",
        "fixture declared_complete disabled in production path",
    ]
