"""Runner output under runs/ must not make the next runner look dirty."""

from pathlib import Path

from eval.eval_id import pin_status, porcelain_is_dirty, run_header

ROOT = Path(__file__).resolve().parents[1]


def test_dirty_tree_is_identifiable_from_the_run_header():
    header = run_header()
    assert "git_sha" in header and "git_dirty" in header and "eval_id" in header
    status = pin_status()
    assert header["git_sha"] == status["git_sha"]
    assert header["git_dirty"] is (not status["git_clean"])
    if status["git_clean"]:
        assert header["eval_id"] != "not_a_pin"
        assert len(header["eval_id"]) == 16
    else:
        assert header["git_dirty"] is True
        assert header["eval_id"] == "not_a_pin"


def test_output_paths_are_not_dirt():
    assert porcelain_is_dirty("") is False
    assert porcelain_is_dirty("?? runs/fair_contract_check_a_seed0.json") is False
    assert porcelain_is_dirty(" M eval/scorer.py") is True
    assert porcelain_is_dirty("?? runs/a.json\n M eval/scorer.py") is True


def test_two_runner_outputs_do_not_change_the_pin():
    runs = ROOT / "runs"
    runs.mkdir(exist_ok=True)
    first = runs / "_pin_probe_a.json"
    second = runs / "_pin_probe_b.json"
    try:
        before = pin_status()["git_clean"]
        first.write_text("{}", encoding="utf-8")
        assert pin_status()["git_clean"] is before
        second.write_text("{}", encoding="utf-8")
        assert pin_status()["git_clean"] is before
    finally:
        first.unlink(missing_ok=True)
        second.unlink(missing_ok=True)
