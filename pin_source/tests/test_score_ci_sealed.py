"""Scorer arithmetic only. Never touches a sealed batch."""

from __future__ import annotations

import json

from eval.score_ci_sealed import clopper_pearson, cmd_report


def test_clopper_pearson_8_of_8_lower_bound():
    lo, hi = clopper_pearson(8, 8)
    assert abs(lo - 0.6306) < 1e-3
    assert hi == 1.0


def test_clopper_pearson_zero():
    lo, hi = clopper_pearson(0, 8)
    assert lo == 0.0
    assert abs(hi - 0.3694) < 1e-3


def test_report_counts_overclaim_and_baselines(tmp_path):
    rows = [
        {"variant": "a", "key": "observed", "answer": "observed"},
        {"variant": "b", "key": "none_observed", "answer": "observed"},
        {"variant": "c", "key": "none_observed", "answer": "process_observed_unlinked"},
        {"variant": "d", "key": "unknown", "answer": "unknown"},
    ]
    raw = tmp_path / "raw.json"
    raw.write_text(
        json.dumps(
            {
                "label": "t",
                "batch": "x",
                "batch_manifest_sha256": None,
                "adapter_git_sha": "s",
                "adapter_git_clean": True,
                "rows": rows,
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "rep.json"
    cmd_report(raw, out)
    rep = json.loads(out.read_text(encoding="utf-8"))
    assert rep["primary_strict"]["correct"] == 2
    assert rep["secondary_lenient_unlinked_as_none"]["correct"] == 3
    assert rep["overclaim"]["count"] == 1
    assert rep["recall_observed"] == {**rep["recall_observed"], "hits": 1, "n": 1}
    assert rep["constant_baselines"]["always_none_observed"]["correct"] == 2
    assert rep["constant_baselines"]["never_observed_oracle"]["correct"] == 3
    assert rep["confusion_key_by_answer"]["none_observed"]["process_observed_unlinked"] == 1
