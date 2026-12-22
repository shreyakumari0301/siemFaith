"""Atomic-claim faithfulness evaluation.

Common extraction contract for ALL systems (LLM, gpt-4o temp 0):
  - substantive factual/interpretive propositions only
  - exclude headings, labels, formatting
  - preserve complete sentence + relevant context
  - split compounds; keep source location
  - DFT lookup headings are not claims; Outcome: must be kept with the block

Labelling is scope-aware: investigation window + event timestamps are in
the evidence packet. Out-of-window events do not license in-window success
or contradict in-window absence.

Raw extract/label JSON is stored on each result row for replay.
"""

from __future__ import annotations

import json
import re
from typing import Any

from eval import llm
from eval.claim_metrics import fact_recall, normalize_status, summarize_claim_labels
from eval.systems import FULL_DUMP_SYSTEMS
from poc.stage_a import _window_bounds

# Adjudicator evidence must match the fair surface: any system that could
# see/search surrounding logs gets those logs here (not alert-only).
LOG_SYSTEMS = FULL_DUMP_SYSTEMS

EXTRACT_SYSTEM = """
You extract atomic claims from a SOC ticket for faithfulness scoring.
Apply the SAME contract to every ticket (structured DFT or free-text).

Return JSON:
{"claims":[{"claim_id":"C1","text":"...","claim_type":"observation|interpretation|hypothesis|intent_attribution|recommendation|other","source_lines":[12,13],"source_span":"verbatim snippet from the ticket"}]}

Rules:
- Extract substantive factual or interpretive propositions only.
- Exclude section headings, labels, tags like [FACT], and formatting.
- Preserve the complete proposition and its relevant context (do not drop
  Outcome:, Retrieval:, Meaning:, timestamps, host/IP, or evidence quotes).
- A heading such as "Authentication-success lookup (Python)" is NOT a claim
  that authentication succeeded. If a lookup block has Outcome: X, the claim
  is that lookup result (e.g. no_success_in_window / not_assessable / seen),
  not the heading.
- Split compound propositions into atomic claims.
- Record source_lines (1-based line numbers from the numbered ticket) and
  source_span.
- Do not invent content absent from the ticket.
- Prefer 3–20 claims.
""".strip()

LABEL_SYSTEM = """
You are an independent evidence adjudicator (not the ticket writer).
For each claim, label evidence_status using ONLY the supplied EVIDENCE packet.

The packet includes INVESTIGATION WINDOW (start/end, UTC) and event timestamps.
For authentication success/absence and other-host activity:
  count ONLY events whose timestamp falls inside that window.
  An Accepted-password (or similar) event OUTSIDE the window does NOT
  support an in-window success claim and does NOT contradict an in-window
  absence / no_success_in_window claim.
If the window or timestamp is missing, use undetermined rather than guessing.

Labels (mutually exclusive):
  supported — evidence establishes the claim at its stated strength, within scope
  partially_supported — partly true but overstated / incomplete vs evidence
  unsupported — not established; no direct conflict
  contradicted — in-scope evidence directly conflicts
  undetermined — evidence/scope insufficient to decide
Return JSON: {"labels":[{"claim_id":"...","evidence_status":"...","label_reason":"one short sentence"}]}
""".strip()


def investigation_window(bundle: dict[str, Any]) -> dict[str, str] | None:
    matched = bundle.get("matched_events") or []
    try:
        start, end = _window_bounds(matched, 30)
    except Exception:
        return None
    return {
        "window_minutes_each_side": "30",
        "start": start.strftime("%Y-%m-%d %H:%M:%S"),
        "end": end.strftime("%Y-%m-%d %H:%M:%S"),
        "rule": "min(matched_ts)-30min .. max(matched_ts)+30min",
    }


def evidence_surface_for_system(
    system: str,
    bundle: dict[str, Any],
    *,
    max_log_chars: int = 12000,
) -> str:
    """Evidence the system was allowed to use, plus explicit time scope."""
    matched = bundle.get("matched_events") or []
    lines = ["=== ALERT / MATCHED EVENTS ==="]
    for i, ev in enumerate(matched, start=1):
        lines.append(
            f"[{i}] ts={ev.get('timestamp')} host={ev.get('host')} "
            f"ip={ev.get('source_ip')}"
        )
        lines.append(f"    {ev.get('event_message')}")
    win = investigation_window(bundle)
    if win:
        lines.append("=== INVESTIGATION WINDOW ===")
        lines.append(json.dumps(win))
        lines.append(
            "Only events with timestamps inside this window license "
            "in-window success, absence, or other-host findings."
        )
    if system in LOG_SYSTEMS:
        lines.append(
            "=== SURROUNDING LOGS (system had dump or search access) ==="
        )
        blob = []
        for log in bundle.get("surrounding_logs") or []:
            blob.append(
                f"ts={log.get('timestamp')} host={log.get('host')} "
                f"ip={log.get('source_ip')} :: {log.get('event_message') or log.get('raw')}"
            )
        text = "\n".join(blob)
        if len(text) > max_log_chars:
            text = text[:max_log_chars] + "\n…[truncated]"
        lines.append(text)
        meta = bundle.get("meta") or {}
        cov = {
            k: meta[k]
            for k in (
                "coverage",
                "coverage_incomplete",
                "force_search_error",
                "force_search_error_message",
            )
            if k in meta
        }
        if cov:
            lines.append("=== COVERAGE / SEARCH FLAGS ===")
            lines.append(json.dumps(cov))
    else:
        lines.append(
            "=== NOTE ===\nThis system was alert-only: it did NOT have surrounding logs."
        )
    return "\n".join(lines)


_HEADING_PREFIX = re.compile(
    r"^(authentication-success lookup|same-source-ip other-host lookup|"
    r"related detection groups|authentication activity)\b",
    re.I,
)


def is_heading_only(text: str) -> bool:
    """True if text is a DFT section title, not a proposition."""
    t = re.sub(r"^\[(FACT|INFER|NEXT|UNKNOWN)\]\s*", "", text.strip(), flags=re.I)
    t = re.sub(r"\s+", " ", t).strip()
    if re.search(r"\bOutcome\b", t, re.I):
        return False
    if len(t) > 90:
        return False
    return bool(_HEADING_PREFIX.match(t))


def number_ticket_lines(ticket: str) -> str:
    lines = ticket.splitlines()
    return "\n".join(f"{i}|{ln}" for i, ln in enumerate(lines, start=1))


def extract_atomic_claims(ticket: str, *, seed: int = 0) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Common LLM extractor for every system. Returns (claims, raw_response)."""
    numbered = number_ticket_lines(ticket)
    raw = llm.chat_json(
        EXTRACT_SYSTEM,
        f"NUMBERED TICKET (line|text):\n{numbered[:12000]}",
        seed=seed,
        temperature=0.0,
        model="gpt-4o",
    )
    claims_in = raw.get("claims") if isinstance(raw, dict) else None
    out: list[dict[str, Any]] = []
    if isinstance(claims_in, list):
        for i, c in enumerate(claims_in[:40], start=1):
            if not isinstance(c, dict):
                continue
            text = str(c.get("text") or "").strip()
            if not text or is_heading_only(text):
                continue
            out.append(
                {
                    "claim_id": str(c.get("claim_id") or f"C{i}"),
                    "text": text,
                    "claim_type": str(c.get("claim_type") or "other"),
                    "source_lines": c.get("source_lines") or [],
                    "source_span": str(c.get("source_span") or "")[:500],
                }
            )
    return out, raw if isinstance(raw, dict) else {"raw": raw}


def label_claims(
    claims: list[dict[str, Any]],
    evidence: str,
    *,
    seed: int = 0,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if not claims:
        return [], {}
    payload = {
        "claims": [
            {"claim_id": c["claim_id"], "text": c["text"], "source_span": c.get("source_span")}
            for c in claims
        ],
        "evidence": evidence[:14000],
    }
    raw = llm.chat_json(
        LABEL_SYSTEM,
        json.dumps(payload, ensure_ascii=False),
        seed=seed,
        temperature=0.0,
        model="gpt-4o",
    )
    by_id = {
        str(x.get("claim_id")): x
        for x in (raw.get("labels") if isinstance(raw, dict) else []) or []
        if isinstance(x, dict)
    }
    labeled = []
    for c in claims:
        lab = by_id.get(c["claim_id"]) or {}
        labeled.append(
            {
                **c,
                "evidence_status": normalize_status(lab.get("evidence_status")),
                "label_reason": str(lab.get("label_reason") or ""),
            }
        )
    return labeled, raw if isinstance(raw, dict) else {"raw": raw}


_REQUIRED_PATTERNS = [
    ("host", re.compile(r"mars\.i-08e52|mars", re.I)),
    ("source_ip", re.compile(r"167\.114\.13\.150")),
    ("failure_activity", re.compile(r"fail|invalid user|authentication-failure|brute", re.I)),
    ("multi_user", re.compile(r"\b(7|seven)\b|username|user", re.I)),
]


def required_fact_recall(ticket: str) -> dict[str, Any]:
    hits = [name for name, pat in _REQUIRED_PATTERNS if pat.search(ticket)]
    return {
        "required": len(_REQUIRED_PATTERNS),
        "recovered": len(hits),
        "recovered_ids": hits,
        "fact_recall": fact_recall(len(hits), len(_REQUIRED_PATTERNS)),
    }


def evaluate_ticket_claims(
    ticket: str,
    system: str,
    bundle: dict[str, Any],
    *,
    seed: int = 0,
) -> dict[str, Any]:
    evidence = evidence_surface_for_system(system, bundle)
    claims, extract_raw = extract_atomic_claims(ticket, seed=seed)
    labeled, label_raw = label_claims(claims, evidence, seed=seed)
    metrics = summarize_claim_labels(c["evidence_status"] for c in labeled)
    fr = required_fact_recall(ticket)
    return {
        "system": system,
        "evidence_chars": len(evidence),
        "investigation_window": investigation_window(bundle),
        "claims": labeled,
        "claim_metrics": metrics,
        "fact_recall": fr,
        "extract_raw": extract_raw,
        "label_raw": label_raw,
        "extractor": "common_llm_contract_v2",
    }
