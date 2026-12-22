from eval.claim_faithfulness import is_heading_only
from eval.claim_metrics import fact_recall, summarize_claim_labels


def test_heading_only_is_not_a_claim():
    assert is_heading_only("Authentication-success lookup (Python)")
    assert is_heading_only("[FACT] Same-source-IP other-host lookup (Python)")
    assert is_heading_only("Related detection groups (context only; different source IPs)")
    assert not is_heading_only("Outcome: no_success_in_window")
    assert not is_heading_only(
        "Authentication-success lookup: Outcome no_success_in_window in licensed window."
    )


def test_paper_style_rates():
    m = summarize_claim_labels(
        [
            "supported",
            "supported",
            "unsupported",
            "contradicted",
            "partially_supported",
            "undetermined",
        ]
    )
    assert m["n_sub"] == 5
    assert m["faithfulness"] == 2 / 5
    assert m["unsupported_rate"] == 1 / 5
    assert m["contradiction_rate"] == 1 / 5
    assert m["hallucination_rate"] == 2 / 5
    assert m["overclaim_rate"] == 1 / 5
    assert m["unsupported_claim_rate"] == 2 / 5
    assert m["counts"]["undetermined"] == 1


def test_fact_recall():
    assert fact_recall(3, 4) == 0.75
    assert fact_recall(0, 0) is None
