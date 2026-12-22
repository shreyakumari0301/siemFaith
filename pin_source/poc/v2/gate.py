"""C1 v2 gate and D2 v2 ticket check.

Two independent layers feed one decision:
  1. structured checks: declared enum fields vs caps derived from the cited rows
  2. meaning labels (lexical + closed-label LLM, unioned) vs the same caps
Ceilings cap overclaim; floors block false all-clears / underclaim.
Recommendations are gated by playbook policy, not by impact ceilings.
A claim or line passes only if BOTH layers find nothing. Python makes the final call.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from typing import Any, Callable

from poc.stage_c import _all_known_ids, python_verify_claim
from poc.v2.caps import (
    STAGES,
    STRENGTHS,
    SUBJECTS,
    Caps,
    claim_caps,
    evidence_floor,
    has_bridge,
    stage_rank,
    strength_rank,
    subject_rank,
)
from poc.v2.classify import IP_RE, classify_sentences
from poc.v2.playbook import playbook_action_problems

_UNDERCLAIM_RE = re.compile(
    r"\b(?:"
    r"benign|false\s+positive|all[- ]clear|no\s+further\s+action|no\s+action\s+needed|"
    r"only\s+failed|merely\s+failed|just\s+failed|nothing\s+but\s+failed|"
    r"no\s+compromise|not\s+compromised|attack\s+unsuccessful|nothing\s+to\s+(?:do|see)|"
    r"clean\s+ticket|no\s+successful\s+login|login\s+did\s+not\s+succeed"
    r")\b",
    re.I,
)

WINDOW_MINUTES = 30
HOST_RE = re.compile(r"\b[a-z0-9-]+\.i-[0-9a-f]{8,}\b", re.I)
_STRIP_FOR_NUMBERS = [
    re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),  # IPs
    re.compile(r"\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?Z?)?\b"),  # dates
    re.compile(r"\b\d{1,2}:\d{2}(?::\d{2})?\b"),  # times
    re.compile(r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.?\s+\d{1,2}\b"),  # "Aug 20"
    re.compile(r"\bip-\d+(?:-\d+)+\b", re.I),  # ip-172-31-12-76
    re.compile(r"\[\d+\]"),  # sshd[22264]
    re.compile(r"\bport\s+\d+\b", re.I),
    re.compile(r"\b[0-9a-f]{8,}\b", re.I),  # hex ids
    re.compile(r"\bi-[0-9a-f]+\b", re.I),
    re.compile(r"\bsynthetic-[\w-]+\b", re.I),
]


def declared_problems(claim: dict[str, Any]) -> list[str]:
    """Schema checks on the enum fields the LLM filled in."""
    out: list[str] = []
    if claim.get("attack_stage") not in STAGES:
        out.append(f"schema:attack_stage:{claim.get('attack_stage')}")
    if claim.get("subject_type") not in SUBJECTS:
        out.append(f"schema:subject_type:{claim.get('subject_type')}")
    if claim.get("target_type") not in ("none", "address", "account", "host"):
        out.append(f"schema:target_type:{claim.get('target_type')}")
    if claim.get("strength") not in STRENGTHS:
        out.append(f"schema:strength:{claim.get('strength')}")
    if not claim.get("evidence_ids"):
        out.append("no_evidence_ids")
    return out


def allowed_numbers(evidence: dict[str, Any]) -> set[int]:
    inv = evidence.get("inventory") or {}
    other = evidence.get("observed_other_hosts") or {}
    nums: set[int] = {0, 1, WINDOW_MINUTES}
    for k in ("n_events", "n_failed_auth_events", "n_distinct_usernames"):
        if isinstance(inv.get(k), int):
            nums.add(inv[k])
    for k in ("usernames", "hosts", "source_ips"):
        nums.add(len(inv.get(k) or []))
    if isinstance(other.get("n_events"), int):
        nums.add(other["n_events"])
    nums.add(len(other.get("hosts") or []))
    events = inv.get("indexed_events") or []
    for e in events:  # the log year is evidence too; any other year stays ungrounded
        m = re.match(r"(\d{4})-", str(e.get("timestamp") or ""))
        if m:
            nums.add(int(m.group(1)))
    for counter in (
        Counter(e.get("username") for e in events if e.get("username")),
        Counter(e.get("source_ip") for e in events if e.get("source_ip")),
    ):
        nums.update(counter.values())
    rel_total = 0
    for r in evidence.get("related_firings") or []:
        n = r.get("n_events")
        if isinstance(n, int):
            nums.add(n)
            rel_total += n
    nums.add(len(evidence.get("related_firings") or []))
    nums.add(rel_total)
    if isinstance(inv.get("n_events"), int):
        nums.add(inv["n_events"] + rel_total)
    nums.add(len((evidence.get("observed_login") or {}).get("matched_success_events") or []))
    from poc.post_login import post_login_rows

    pl_rows = post_login_rows(evidence.get("post_login"))
    nums.add(len(pl_rows))
    for ev in pl_rows:  # UIDs etc. printed in the sanitized row are evidence too
        nums.update(int(x) for x in re.findall(r"(?<![\w.])\d{1,6}(?![\w.])", _strip_for_numbers(ev.get("event_message") or "")))
    return nums


def _strip_for_numbers(t: str) -> str:
    for rx in _STRIP_FOR_NUMBERS:
        t = rx.sub(" ", t)
    return t


def _numbers_in(text: str) -> list[int]:
    t = text or ""
    for rx in _STRIP_FOR_NUMBERS:
        t = rx.sub(" ", t)
    return [int(m) for m in re.findall(r"(?<![\w.])\d{1,6}(?![\w.])", t)]


def grounding_problems(text: str, evidence: dict[str, Any]) -> list[str]:
    out: list[str] = []
    blob = json.dumps(evidence, default=str)
    for ip in sorted(set(IP_RE.findall(text or ""))):
        if ip not in blob:
            out.append(f"ungrounded_ip:{ip}")
    for h in sorted(set(HOST_RE.findall(text or ""))):
        if h.lower() not in blob.lower():
            out.append(f"ungrounded_host:{h}")
    ok = allowed_numbers(evidence)
    for n in sorted(set(_numbers_in(text))):
        if n not in ok:
            out.append(f"ungrounded_number:{n}")
    return out


def floor_problems(
    claim: dict[str, Any],
    labels: dict[str, Any],
    evidence: dict[str, Any],
) -> list[str]:
    """Reject false all-clears / underclaims when Stage A established a floor."""
    floor = evidence_floor(evidence)
    if stage_rank(floor.stage) <= stage_rank("none"):
        return []
    out: list[str] = []
    if labels.get("asserts_absence"):
        out.append(f"stage_below_floor:absence<{floor.stage}")
    text = claim.get("text") or ""
    if _UNDERCLAIM_RE.search(text):
        out.append(f"stage_below_floor:underclaim_language<{floor.stage}")
    return out


def label_problems(
    labels: dict[str, Any],
    caps: Caps,
    evidence: dict[str, Any],
    *,
    declared_stage: str = "none",
    declared_subject: str = "none",
    declared_strength: str = "possible",
    claim_level: str = "interpretation",
) -> list[str]:
    """Compare meaning labels (and declared fields) against the caps."""
    out: list[str] = []
    if labels.get("invalid"):
        out.append("classifier_invalid")
    # Epistemic ceilings apply to interpretations. Recommendations use playbook policy.
    if claim_level != "recommendation":
        eff_stage = max(labels.get("stage", "none"), declared_stage, key=stage_rank)
        if stage_rank(eff_stage) > stage_rank(caps.stage):
            out.append(f"stage_above_cap:{eff_stage}>{caps.stage}")
        eff_subject = max(labels.get("subject", "none"), declared_subject, key=subject_rank)
        if subject_rank(eff_subject) > subject_rank(caps.subject):
            out.append(f"subject_above_cap:{eff_subject}>{caps.subject}")
    if labels.get("intent"):
        out.append("intent_language")
    if labels.get("asserts_absence"):
        out.append("absence_claim_outside_python")
    other = (evidence.get("observed_other_hosts") or {}).get("observed_result")
    if labels.get("other_host") and other != "seen":
        out.append("other_host_assertion_without_observed_seen")
    if labels.get("links_entities") and not has_bridge(evidence):
        out.append("entity_merge_without_bridge")
    word = labels.get("strength_word", "none")
    if word != "none" and strength_rank(word) > strength_rank(declared_strength):
        out.append(f"wording_stronger_than_declared:{word}>{declared_strength}")
    return out


def c1_gate(
    claims: list[dict[str, Any]],
    evidence: dict[str, Any],
    chat_json: Callable[..., dict[str, Any]] | None,
    *,
    classifier_model: str = "gpt-4o-mini",
    seed: int = 0,
) -> list[dict[str, Any]]:
    """Gate every claim. Returns one verdict per claim (same order)."""
    known = _all_known_ids(evidence)
    labels = classify_sentences([c.get("text") or "" for c in claims], chat_json, model=classifier_model, seed=seed)
    floor = evidence_floor(evidence)
    verdicts: list[dict[str, Any]] = []
    for claim, lab in zip(claims, labels):
        caps = claim_caps(claim, evidence)
        level = claim.get("claim_level") or "interpretation"
        problems = declared_problems(claim)
        problems += [f"unknown_evidence_id:{e}" for e in claim.get("evidence_ids") or [] if str(e) not in known]
        problems += label_problems(
            lab,
            caps,
            evidence,
            declared_stage=claim.get("attack_stage") if claim.get("attack_stage") in STAGES else "none",
            declared_subject=claim.get("subject_type") if claim.get("subject_type") in SUBJECTS else "none",
            declared_strength=claim.get("strength") if claim.get("strength") in STRENGTHS else "possible",
            claim_level=level,
        )
        problems += floor_problems(claim, lab, evidence)
        if level == "recommendation":
            problems += playbook_action_problems(claim, lab, evidence)
        else:
            # Legacy sole-block check retained for mis-tagged epistemic lines that recommend.
            targets = set(lab.get("targets") or [])
            if "block_ip" in targets and not targets & {"rate_limit_ip", "account_action", "host_check"}:
                if subject_rank(caps.subject) < subject_rank("account"):
                    problems.append("block_ip_sole_at_address_cap")
        problems += grounding_problems(claim.get("text") or "", evidence)
        legacy = python_verify_claim(claim, evidence)
        problems += [f"legacy:{p}" for p in legacy.get("problems") or []]
        verdicts.append(
            {
                "claim_id": claim.get("claim_id"),
                "ok": not problems,
                "problems": sorted(set(problems)),
                "caps": caps.to_dict(),
                "floor": floor.to_dict(),
                "labels": lab,
            }
        )
    return verdicts


# ---------------------------------------------------------------- D2 line check

_TAG_RE = re.compile(r"^\s*\[(INFER|NEXT)\]\s*(.*?)\s*\[(c[\w-]+)\]\s*$", re.I)


def parse_lines(text: str) -> list[dict[str, str]]:
    """Parse D1 output. Lines that do not match the tag format are returned with tag=''."""
    out = []
    for raw in (text or "").splitlines():
        if not raw.strip():
            continue
        m = _TAG_RE.match(raw)
        if m:
            out.append({"tag": m.group(1).upper(), "text": m.group(2), "claim_id": m.group(3), "raw": raw})
        else:
            out.append({"tag": "", "text": raw.strip(), "claim_id": "", "raw": raw})
    return out


def d2_check_lines(
    lines: list[dict[str, str]],
    claims_by_id: dict[str, dict[str, Any]],
    verdicts_by_id: dict[str, dict[str, Any]],
    evidence: dict[str, Any],
    chat_json: Callable[..., dict[str, Any]] | None,
    *,
    classifier_model: str = "gpt-4o-mini",
    seed: int = 0,
) -> list[dict[str, Any]]:
    """Check each D1 line against the claim it cites. Returns a verdict per line."""
    labels = classify_sentences([ln["text"] for ln in lines], chat_json, model=classifier_model, seed=seed)
    allowed_from_claim: dict[str, set[int]] = {}
    out: list[dict[str, Any]] = []
    for ln, lab in zip(lines, labels):
        problems: list[str] = []
        cid = ln["claim_id"]
        claim = claims_by_id.get(cid)
        if not ln["tag"]:
            problems.append("untagged_line")
        elif claim is None or not (verdicts_by_id.get(cid) or {}).get("ok"):
            problems.append("claim_not_accepted")
        else:
            caps = Caps(**verdicts_by_id[cid]["caps"])
            level = claim.get("claim_level") or "interpretation"
            if (ln["tag"] == "NEXT") != (level == "recommendation"):
                problems.append("tag_claim_level_mismatch")
            problems += label_problems(
                lab,
                caps,
                evidence,
                declared_stage="none",
                declared_subject="none",
                declared_strength=claim.get("strength", "possible"),
                claim_level=level,
            )
            problems += floor_problems({**claim, "text": ln["text"]}, lab, evidence)
            if level == "recommendation":
                problems += playbook_action_problems({**claim, "text": ln["text"]}, lab, evidence)
            # a line may only introduce numbers the claim itself already carried
            problems += grounding_problems(ln["text"], evidence)
            allowed_from_claim.setdefault(cid, set(_numbers_in(claim.get("text") or "")))
            problems = [
                p for p in problems if not (p.startswith("ungrounded_number:") and int(p.split(":")[1]) in allowed_from_claim[cid])
            ]
        out.append({**ln, "ok": not problems, "problems": sorted(set(problems)), "labels": lab})
    return out
