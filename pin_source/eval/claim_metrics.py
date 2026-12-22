"""Claim-level faithfulness metrics (DeepFaith / forensic-report / FActScore style).

These metrics are **evidence-conditioned**: each ticket is labelled against the
evidence surface that system was allowed to see. They are NOT a matched-evidence
head-to-head of verification methods (that requires giving CoVe the same logs).

They do NOT credit DFT for having a login-search code path.

Diagnostic rates (automated labels until human kappa):
  faithfulness          = supported / N_sub          (DeepFaith F / GroundingRate)
  unsupported_rate      = unsupported / N_sub
  contradiction_rate    = contradicted / N_sub
  hallucination_rate    = (unsupported + contradicted) / N_sub
  overclaim_rate        = partially_supported / N_sub   (overstated / incomplete)
  fact_recall           = recovered required facts / |required|

N_sub = supported + unsupported + contradicted + partially_supported.
Undetermined and excluded are **out of N_sub** (reported separately).
Login/Other stay OUT of these rates. FactRecall is alert-observable coverage
only (host, IP, failure wording, username mention — not all seven usernames).
"""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any, Iterable

STATUS_ALIASES = {
    "supported": "supported",
    "partially_supported": "partially_supported",
    "partially-supported": "partially_supported",
    "overstated": "partially_supported",
    "incomplete": "partially_supported",
    "unsupported": "unsupported",
    "contradicted": "contradicted",
    "undetermined": "undetermined",
    "not_assessable": "undetermined",
    "excluded": "excluded",
}


def normalize_status(raw: str | None) -> str:
    if not raw:
        return "undetermined"
    key = str(raw).strip().lower().replace(" ", "_")
    return STATUS_ALIASES.get(key, "undetermined")


def summarize_claim_labels(labels: Iterable[str]) -> dict[str, Any]:
    """Aggregate atomic claim evidence_status labels into paper metrics."""
    counts = Counter(normalize_status(x) for x in labels)
    s = counts["supported"]
    u = counts["unsupported"]
    c = counts["contradicted"]
    o = counts["partially_supported"]
    und = counts["undetermined"]
    excl = counts["excluded"]
    n_sub = s + u + c + o
    hard = s + u + c  # FActScore-style binary support denom (no partial)
    return {
        "counts": {
            "supported": s,
            "partially_supported": o,
            "unsupported": u,
            "contradicted": c,
            "undetermined": und,
            "excluded": excl,
        },
        "n_claims": s + u + c + o + und + excl,
        "n_sub": n_sub,
        "faithfulness": (s / n_sub) if n_sub else None,
        "grounding_rate": (s / n_sub) if n_sub else None,
        "unsupported_rate": (u / n_sub) if n_sub else None,
        "contradiction_rate": (c / n_sub) if n_sub else None,
        "hallucination_rate": ((u + c) / n_sub) if n_sub else None,
        "overclaim_rate": (o / n_sub) if n_sub else None,
        # Rubric USR = (unsupported + contradicted) / factual claims
        "unsupported_claim_rate": ((u + c) / n_sub) if n_sub else None,
        "claim_support_precision": (s / hard) if hard else None,
    }


# Planned decision-question coding (not scored in Run C):
#   correct_definite | correct_abstention | unsupported_definite | silent
# Alert-only systems get correct_abstention if they state logs were not checked.
DECISION_QUESTION_CODES = (
    "correct_definite",
    "correct_abstention",
    "unsupported_definite",
    "silent",
)


def fact_recall(recovered: int, required: int) -> float | None:
    if required <= 0:
        return None
    return recovered / required


def aggregate_system_rows(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Pool claim counts across tickets for one system (paper-style pooled rates)."""
    pooled = Counter()
    recall_hits = 0
    recall_req = 0
    n_tickets = 0
    for row in rows:
        n_tickets += 1
        m = row.get("claim_metrics") or {}
        for k, v in (m.get("counts") or {}).items():
            pooled[k] += int(v)
        fr = row.get("fact_recall") or {}
        recall_hits += int(fr.get("recovered") or 0)
        recall_req += int(fr.get("required") or 0)
    summary = summarize_claim_labels(
        [lab for lab, n in pooled.items() for _ in range(n)]
    )
    summary["n_tickets"] = n_tickets
    summary["fact_recall"] = fact_recall(recall_hits, recall_req)
    summary["fact_recall_recovered"] = recall_hits
    summary["fact_recall_required"] = recall_req
    return summary


def group_by_system(ticket_rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    by: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in ticket_rows:
        by[row["system"]].append(row)
    return {sys: aggregate_system_rows(rows) for sys, rows in sorted(by.items())}
