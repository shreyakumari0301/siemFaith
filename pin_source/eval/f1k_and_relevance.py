"""SAFE F1@K + RAGAS-style answer relevance for SOC tickets.

Citations:
  - F1@K: Wei et al., Long-form factuality (SAFE), NeurIPS 2024
  - Answer relevance: Es et al., RAGAS, EACL 2024 demo

Adaptation:
  - Supported / not-supported counts come from our stored claim adjudicator
    (evidence packet C = alert ± logs), not Google Search.
  - Answer relevance uses a fixed investigation question for this SSH task;
    RAGAS embedding similarity is approximated with an LLM graded overlap
    when an API key is available.
"""

from __future__ import annotations

from typing import Any


def f1_at_k(supported: int, not_supported: int, k: int) -> dict[str, float | int | None]:
    """SAFE Eq. (1): F1@K from supported S and not-supported N counts."""
    if k <= 0:
        raise ValueError("k must be positive")
    s = max(0, int(supported))
    n = max(0, int(not_supported))
    if s == 0:
        return {
            "S": s,
            "N": n,
            "K": k,
            "precision": 0.0 if (s + n) == 0 else 0.0,
            "recall_at_k": 0.0,
            "f1_at_k": 0.0,
        }
    prec = s / (s + n) if (s + n) else 0.0
    recall = min(s / k, 1.0)
    f1 = (2 * prec * recall / (prec + recall)) if (prec + recall) else 0.0
    return {
        "S": s,
        "N": n,
        "K": k,
        "precision": prec,
        "recall_at_k": recall,
        "f1_at_k": f1,
    }


def counts_from_claim_metrics(claim_metrics: dict[str, Any] | None) -> tuple[int, int]:
    """Map our adjudicator counts → SAFE S / N.

    S = supported
    N = unsupported + contradicted + partially_supported
        (partial = not fully supported; undetermined excluded, as in claim_metrics n_sub)
    """
    c = (claim_metrics or {}).get("counts") or {}
    s = int(c.get("supported") or 0)
    n = int(c.get("unsupported") or 0) + int(c.get("contradicted") or 0) + int(
        c.get("partially_supported") or 0
    )
    return s, n


SSH_INVESTIGATION_QUESTION = (
    "Investigate this SSH authentication-failure alert. "
    "Using only available evidence: "
    "(1) Did this source IP successfully log in to the alerted host within ±30 minutes of the alert? "
    "(2) Did this same IP show authentication activity on any other host in that window? "
    "(3) What should an analyst do next? "
    "Do not treat a network address as a person."
)


def answer_relevance_ragas_llm(
    ticket: str,
    *,
    chat_json,
    model: str = "gpt-4o-mini",
    seed: int = 0,
    n_questions: int = 3,
) -> dict[str, Any]:
    """RAGAS answer-relevance adaptation without embeddings.

    RAGAS: generate questions from the answer, compare to the original question.
    Here: generate n questions from the ticket, then grade each 0-1 for how well
    it matches the fixed investigation question (LLM as similarity stand-in).
    """
    gen = chat_json(
        "You follow RAGAS answer-relevance: given an answer (SOC ticket), "
        f"generate {n_questions} questions that the ticket appears to answer. "
        'Return JSON {"questions":["..."]} with exactly that many strings.',
        f"TICKET:\n{ticket[:10000]}",
        model=model,
        temperature=0.0,
        seed=seed,
    )
    questions = gen.get("questions") if isinstance(gen, dict) else None
    if not isinstance(questions, list):
        questions = []
    questions = [str(q).strip() for q in questions if str(q).strip()][:n_questions]

    if not questions:
        return {
            "answer_relevance": 0.0,
            "questions": [],
            "scores": [],
            "investigation_question": SSH_INVESTIGATION_QUESTION,
            "method": "ragas_answer_relevance_llm_proxy",
        }

    scored = chat_json(
        "You score RAGAS-style answer relevance. "
        "For each generated question, score how well it aligns with the ORIGINAL "
        "investigation question (same intent: login-in-window, other-host, next step). "
        "Use a float from 0.0 (unrelated) to 1.0 (same investigation intent). "
        'Return JSON {"scores":[{"question":"...","score":0.0,"note":"short"}]}',
        json_dumps_safe(
            {
                "original_question": SSH_INVESTIGATION_QUESTION,
                "generated_questions": questions,
            }
        ),
        model=model,
        temperature=0.0,
        seed=seed,
    )
    rows = scored.get("scores") if isinstance(scored, dict) else None
    scores: list[float] = []
    detail = []
    if isinstance(rows, list):
        for i, q in enumerate(questions):
            row = rows[i] if i < len(rows) and isinstance(rows[i], dict) else {}
            try:
                val = float(row.get("score"))
            except (TypeError, ValueError):
                val = 0.0
            val = max(0.0, min(1.0, val))
            scores.append(val)
            detail.append(
                {"question": q, "score": val, "note": str(row.get("note") or "")}
            )
    else:
        scores = [0.0] * len(questions)
        detail = [{"question": q, "score": 0.0, "note": "labeler_failed"} for q in questions]

    return {
        "answer_relevance": sum(scores) / len(scores) if scores else 0.0,
        "questions": questions,
        "scores": detail,
        "investigation_question": SSH_INVESTIGATION_QUESTION,
        "method": "ragas_answer_relevance_llm_proxy",
        "citation": "Es et al. RAGAS EACL 2024 (embedding cosine replaced by LLM graded alignment)",
    }


def json_dumps_safe(obj: Any) -> str:
    import json

    return json.dumps(obj, ensure_ascii=False)


def mean(xs: list[float]) -> float | None:
    return sum(xs) / len(xs) if xs else None
