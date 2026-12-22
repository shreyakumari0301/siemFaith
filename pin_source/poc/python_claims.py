"""Seed required observation claims from Python evidence (cannot be dropped by LLM omission)."""

from __future__ import annotations

from typing import Any


def seed_python_observation_claims(evidence: dict[str, Any]) -> list[dict[str, Any]]:
    """Always-emitted observation claims derived only from Python packet fields."""
    inv = evidence.get("inventory") or {}
    login = evidence.get("observed_login") or {}
    other = evidence.get("observed_other_hosts") or {}
    claims: list[dict[str, Any]] = []

    claims.append(
        {
            "claim_id": "py_counts",
            "text": (
                f"{inv.get('n_failed_auth_events', 0)} authentication-failure events "
                f"were observed involving {inv.get('n_distinct_usernames', 0)} "
                f"distinct usernames from source IP "
                f"{(inv.get('source_ips') or ['unknown'])[0]} against "
                f"{(inv.get('hosts') or ['unknown'])[0]}."
            ),
            "claim_level": "observation",
            "self_assessment": "supported",
            "evidence_ids": list(inv.get("event_ids") or []),
            "evidence_quotes": [],
            "assumptions": [],
            "contradictory_evidence": [],
            "sufficient_evidence": True,
            "unknowns": [],
            "kind": "python_count_observation",
            "verification": {"final": "accepted", "source": "python_seed"},
        }
    )

    lo = login.get("observed_result")
    if lo == "success_observed":
        ids = [e.get("event_id") for e in login.get("matched_success_events") or [] if e.get("event_id")]
        text = (
            "A successful authentication from the alert source IP to the target host "
            "was observed in the investigation window."
        )
        unknowns: list[str] = []
    elif lo == "no_success_in_window":
        ids = []
        text = (
            "No successful authentication from the alert source IP to the target host "
            "was observed in the covered investigation window. This is a bounded "
            "observation, not a declaration that the host is safe."
        )
        unknowns = []
    else:
        ids = []
        text = (
            "Whether a successful authentication occurred is not assessable because "
            "investigation corpus coverage is incomplete."
        )
        unknowns = ["successful authentication outside available corpus"]
    claims.append(
        {
            "claim_id": "py_login",
            "text": text,
            "claim_level": "observation",
            "self_assessment": "supported" if lo != "not_assessable" else "not_assessable",
            "evidence_ids": [str(x) for x in ids],
            "evidence_quotes": [
                e.get("event_message")
                for e in login.get("matched_success_events") or []
                if e.get("event_message")
            ][:3],
            "assumptions": ["coverage completeness as marked in evidence packet"]
            if lo == "no_success_in_window"
            else [],
            "contradictory_evidence": [],
            "sufficient_evidence": lo != "not_assessable",
            "unknowns": unknowns,
            "kind": "python_login_observation",
            "verification": {"final": "accepted", "source": "python_seed"},
        }
    )

    oh = other.get("observed_result")
    hosts = other.get("hosts") or []
    oids = [e.get("event_id") for e in other.get("events") or [] if e.get("event_id")]
    if oh == "seen":
        text = (
            "Authentication events (not necessarily successful logins) from the same "
            f"source IP were also observed against other host(s): {', '.join(hosts)}."
        )
        assessment = "supported"
        unknowns = ["whether any other-host authentication succeeded"]
    elif oh == "not_seen":
        text = (
            "No authentication events from the same source IP were observed against "
            "other hosts in the covered investigation window."
        )
        assessment = "supported"
        unknowns = []
    else:
        text = (
            "Whether the same source IP authenticated against other hosts is not "
            "assessable because investigation corpus coverage is incomplete."
        )
        assessment = "not_assessable"
        unknowns = ["other-host authentication activity outside available corpus"]
    claims.append(
        {
            "claim_id": "py_other_hosts",
            "text": text,
            "claim_level": "observation",
            "self_assessment": assessment,
            "evidence_ids": [str(x) for x in oids],
            "evidence_quotes": [
                e.get("event_message")
                for e in other.get("events") or []
                if e.get("event_message")
            ][:3],
            "assumptions": [],
            "contradictory_evidence": [],
            "sufficient_evidence": oh != "not_assessable",
            "unknowns": unknowns,
            "kind": "python_other_host_observation",
            "verification": {"final": "accepted", "source": "python_seed"},
        }
    )
    return claims
