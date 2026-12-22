"""Playbook-gated precautionary actions (distinct from epistemic ceilings/floors).

Epistemic claims answer "what happened". Actions answer "what to do" and may run
ahead of impact proof when labelled precautionary and allowed by evidence state.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from poc.v2.caps import evidence_floor, stage_rank

PLAYBOOKS = Path(__file__).resolve().parents[2] / "playbooks"

# Default policy if the JSON playbook has no actions block yet.
_DEFAULT_ACTIONS: dict[str, Any] = {
    "failures_only": {
        "allowed_targets": ["rate_limit_ip", "host_check", "investigate", "block_ip"],
        "precautionary_targets": ["block_ip"],
        "block_must_pair_with": ["rate_limit_ip", "host_check", "account_action"],
        "template": (
            "Rate-limit {ip} and check {host} for Accepted logins after {window_end}; "
            "do not treat an IP block alone as sufficient on shared egress."
        ),
    },
    "success_in_window": {
        "allowed_targets": [
            "account_action",
            "host_check",
            "investigate",
            "block_ip",
            "rate_limit_ip",
        ],
        "precautionary_targets": ["block_ip", "account_action"],
        "block_must_pair_with": ["account_action", "host_check"],
        "template": (
            "Precautionary: reset/review credentials for the Accepted account, review the "
            "session on {host} from {ip} at {login_ts}, and consider host isolation pending triage."
        ),
    },
    "follow_on_only": {
        "allowed_targets": ["account_action", "host_check", "investigate", "block_ip"],
        "precautionary_targets": ["account_action", "block_ip"],
        "block_must_pair_with": ["host_check", "account_action"],
        "template": (
            "FOLLOW-ON success is outside the alert window: investigate that login separately; "
            "do not merge it into the in-window timeline. Rate-limit {ip} and review {host}."
        ),
    },
    "not_assessable": {
        "allowed_targets": ["investigate", "host_check"],
        "precautionary_targets": [],
        "block_must_pair_with": ["host_check"],
        "template": (
            "Re-run the login and other-host lookups once log coverage is restored; "
            "absence is not verified."
        ),
    },
}


def load_action_policy(family: str = "brute_force") -> dict[str, Any]:
    path = PLAYBOOKS / f"{family}.json"
    if not path.exists():
        return dict(_DEFAULT_ACTIONS)
    data = json.loads(path.read_text(encoding="utf-8"))
    actions = data.get("actions")
    if not isinstance(actions, dict) or not actions:
        return dict(_DEFAULT_ACTIONS)
    # Fill missing states from defaults.
    out = dict(_DEFAULT_ACTIONS)
    for k, v in actions.items():
        if isinstance(v, dict):
            out[k] = {**out.get(k, {}), **v}
    return out


def evidence_action_state(evidence: dict[str, Any]) -> str:
    login = evidence.get("observed_login") or {}
    if login.get("observed_result") == "success_observed":
        return "success_in_window"
    if login.get("follow_on_success_events"):
        return "follow_on_only"
    if login.get("observed_result") == "not_assessable" or login.get("retrieval_status") in (
        "failed",
        "not_covered",
    ):
        return "not_assessable"
    return "failures_only"


def action_policy_for(evidence: dict[str, Any]) -> dict[str, Any]:
    family = evidence.get("playbook_family") or "brute_force"
    return load_action_policy(family).get(evidence_action_state(evidence)) or _DEFAULT_ACTIONS["failures_only"]


def playbook_action_problems(
    claim: dict[str, Any],
    labels: dict[str, Any],
    evidence: dict[str, Any],
) -> list[str]:
    """Gate recommendation claims by playbook policy, not by impact ceilings."""
    if claim.get("claim_level") != "recommendation":
        return []
    policy = action_policy_for(evidence)
    targets = set(labels.get("targets") or [])
    allowed = set(policy.get("allowed_targets") or [])
    problems: list[str] = []
    unknown = targets - allowed - {"none"}
    if unknown:
        problems.append(f"action_not_in_playbook:{','.join(sorted(unknown))}")
    pair_with = set(policy.get("block_must_pair_with") or [])
    if "block_ip" in targets and pair_with and not (targets & pair_with):
        problems.append("block_ip_unpaired_insufficient_on_shared_egress")
    # "No further action" under an access floor is refused.
    text = (claim.get("text") or "").lower()
    if evidence_floor(evidence).stage == "access" and (
        "no further action" in text or "no action needed" in text or "all clear" in text
    ):
        problems.append("action_below_floor:no_further_action")
    return problems


def render_playbook_next(evidence: dict[str, Any]) -> str:
    """Deterministic precautionary NEXT line from playbook + evidence state."""
    inv = evidence.get("inventory") or {}
    login = evidence.get("observed_login") or {}
    policy = action_policy_for(evidence)
    ip = (inv.get("source_ips") or ["the source IP"])[0]
    host = (inv.get("hosts") or ["the alerted host"])[0]
    login_ts = ""
    if login.get("matched_success_events"):
        login_ts = str((login["matched_success_events"][0] or {}).get("timestamp") or "")
    elif login.get("follow_on_success_events"):
        login_ts = str((login["follow_on_success_events"][0] or {}).get("timestamp") or "")
    tmpl = policy.get("template") or _DEFAULT_ACTIONS["failures_only"]["template"]
    body = tmpl.format(
        ip=ip,
        host=host,
        window_end=login.get("window_end") or "the window end",
        login_ts=login_ts or "the observed login time",
    )
    state = evidence_action_state(evidence)
    tag = "precautionary" if state in ("success_in_window", "follow_on_only") or "block_ip" in (
        policy.get("precautionary_targets") or []
    ) else "playbook"
    # Keep ticket format compatible: [NEXT] ...
    prefix = "[NEXT]"
    pl = evidence.get("post_login") or {}
    if pl.get("level") == "privilege_and_persistence":
        # Highest licensed rung: urgency is Python-written; the log rows never license
        # "compromised" as a conclusion.
        acct = (pl.get("account_created_events") or [{}])[0].get("new_account", "the new account")
        body += (
            f" Prioritise: review the new account {acct} and the sudo activity by "
            f"{(pl.get('anchor') or {}).get('user', 'the logged-in account')} "
            "and disable the account if unauthorised."
        )
    if state == "success_in_window" or state == "follow_on_only":
        return f"{prefix} ({tag}) {body}"
    return f"{prefix} {body}"


def floor_allows_c2_reject(claim: dict[str, Any], evidence: dict[str, Any]) -> bool:
    """C2 may not reject access-level claims when an in-window Accepted exists."""
    floor = evidence_floor(evidence)
    if stage_rank(floor.stage) < stage_rank("access"):
        return True
    stage = claim.get("attack_stage") or "none"
    return stage_rank(stage) < stage_rank("access")
