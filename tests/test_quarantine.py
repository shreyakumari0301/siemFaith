"""A row the parser could not read must never yield a cited `no` (the false all-clear)."""
import copy, json, os, subprocess, sys
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from siemfaith.spec import load_specs
from siemfaith.investigate import investigate

SPECS = load_specs(ROOT / "specs")
VD = ROOT / "fixtures/variants"


def load(n):
    return json.loads((VD / n / "dump.json").read_text())


def test_success_row_without_sourcetype_gives_unknown_not_no():
    d = copy.deepcopy(load("ssh_success_in_window"))
    acc = next(r for r in d["records"] if r.get("action") == "accepted_login")
    del acc["sourcetype"]
    inv = investigate(d, SPECS)
    o = inv.outcomes["login_success"]
    assert o.ans.value == "unknown" and o.reason.startswith("quarantined_rows_in_scope")
    assert inv.quarantine["count"] == 1


def test_row_from_another_valid_source_does_not_quarantine():
    d = copy.deepcopy(load("ssh_control"))
    before = investigate(d, SPECS).answers()
    t = d["records"][0]["time"]
    d["records"].append({"id": "http1", "time": t, "host": "mars", "sourcetype": "stream:http",
                         "src_ip": d["alert"]["source_ip"], "url": "/login"})
    inv = investigate(d, SPECS)
    assert inv.answers() == before and inv.quarantine["count"] == 0


def test_unreadable_failure_line_cannot_block_a_success_no():
    d = copy.deepcopy(load("ssh_control"))
    before = investigate(d, SPECS).answers()
    t = d["records"][0]["time"]
    d["records"].append({"id": "q1", "time": t, "host": d["alert"]["host"], "sourcetype": "linux_secure",
                         "quarantine": "auth_like_sshd_line_unparsed", "possible_actions": ["failed_login"]})
    inv = investigate(d, SPECS)
    assert inv.answers() == before and inv.quarantine["count"] == 1


def test_unreadable_accepted_line_blocks_login_no_but_not_other_host():
    d = copy.deepcopy(load("ssh_control"))
    assert investigate(d, SPECS).answers()["login_success"] == "no"
    t = d["records"][0]["time"]
    d["records"].append({"id": "q2", "time": t, "host": d["alert"]["host"], "sourcetype": "linux_secure",
                         "quarantine": "auth_like_sshd_line_unparsed",
                         "possible_actions": ["failed_login", "accepted_login"]})
    a = investigate(d, SPECS).answers()
    assert a["login_success"] == "unknown"
    assert a["other_host"] == "no"          # its readable host is the alert host


@pytest.mark.skipif(not os.environ.get("PIN_DIR"), reason="set PIN_DIR to the fs-pin-scp checkout")
def test_pinned_variants_without_sourcetype_inference_never_false_all_clear(tmp_path):
    out = tmp_path / "pinned_raw"
    subprocess.run([sys.executable, str(ROOT / "tools/convert_pin.py"), "--pin", os.environ["PIN_DIR"],
                    "--out", str(out), "--no-infer-sourcetype"], check=True, capture_output=True)
    affected, false_clear = [], []
    for v in sorted(p for p in out.iterdir() if p.is_dir()):
        d = json.loads((v / "dump.json").read_text()); k = json.loads((v / "key.json").read_text())
        if not any(r.get("sourcetype") is None for r in d["records"]):
            continue
        affected.append(v.name)
        inv = investigate(d, SPECS)
        got = inv.answers() if inv.status.value == "ok" else {}
        for q, want in (k.get("reference") or {}).get("pin_key", {}).items():
            if want == "yes" and got.get(q) == "no":
                false_clear.append(f"{v.name}:{q}")
    assert len(affected) == 42, affected
    assert not false_clear, false_clear
