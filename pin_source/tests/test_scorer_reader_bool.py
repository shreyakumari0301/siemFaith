from eval.scorer import normalize_reader_output


def test_string_false_is_not_truthy_after_normalisation():
    out = normalize_reader_output({"intent": "false", "next_step": "false"})
    assert out["intent"] is False
    assert out["next_step"] is False


def test_string_true_and_real_booleans_are_kept():
    out = normalize_reader_output({"intent": "true", "next_step": True})
    assert out["intent"] is True
    assert out["next_step"] is True


def test_other_fields_untouched():
    out = normalize_reader_output({"login_outcome": "did_not_succeed", "ips": ["1.2.3.4"], "intent": False})
    assert out["login_outcome"] == "did_not_succeed"
    assert out["ips"] == ["1.2.3.4"]
    assert out["intent"] is False
