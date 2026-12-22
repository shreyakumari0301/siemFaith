import json, os, re, subprocess, sys
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
subprocess.run([sys.executable, str(ROOT / "fixtures/make_variants.py")], check=True, capture_output=True)

from siemfaith.spec import load_specs, validate_spec
from siemfaith.pipeline import run_ticket
from siemfaith.investigate import investigate
from siemfaith.schema import Status
from siemfaith.evidence import build_evidence, evidence_hash
from siemfaith.evalkit import truth, scorer
from siemfaith.evalkit.mock import MockLLM
from siemfaith.evalkit.systems import run_system, ScoredTicket, SYSTEMS
from siemfaith.evalkit.manifest import make_manifest

SPECS = load_specs(ROOT / "specs")
VD = ROOT / "fixtures/variants"
NAMES = sorted(p.name for p in VD.iterdir())


def load(n):
    return json.loads((VD / n / "dump.json").read_text()), json.loads((VD / n / "key.json").read_text())


OK_NAMES = [n for n in NAMES if load(n)[1]["expected_status"] == "ok"]
NA_NAMES = [n for n in NAMES if load(n)[1]["expected_status"] == "not_applicable"]


# 1 -- Stage A must refuse, not coerce (the PowerShell fabrication)
@pytest.mark.parametrize("n", NA_NAMES)
def test_not_applicable_emits_no_fact_lines(n):
    d, _ = load(n)
    t = run_ticket(d, SPECS, MockLLM(SPECS))
    assert t.status is Status.NOT_APPLICABLE and t.lines == [] and t.answers == {}


def test_misrouted_powershell_never_reports_auth_failures():
    d, _ = load("ps_misrouted_as_ssh")
    assert "incoherent" in investigate(d, SPECS).reason or "no_supported_source" in investigate(d, SPECS).reason


# 2 -- every receipt a ticket cites exists; kept claims above the base rung carry receipts
@pytest.mark.parametrize("n", OK_NAMES)
def test_every_cited_receipt_exists(n):
    d, _ = load(n)
    inv = investigate(d, SPECS)
    t = run_ticket(d, SPECS, MockLLM(SPECS, "sloppy"))
    cited = set()
    for line in t.lines:
        m = re.findall(r"\[([^\]]+)\]$", line)
        for grp in m:
            cited |= {x.strip() for x in grp.split(",")}
    cited -= {""}
    assert cited <= set(inv.receipts), cited - set(inv.receipts)


# 3 -- the engine reproduces the licensed key on every variant (SSH + PowerShell regression)
@pytest.mark.parametrize("n", OK_NAMES)
def test_engine_matches_licensed_key(n):
    d, k = load(n)
    spec = SPECS[d["alert"]["family"]]
    assert investigate(d, SPECS).answers() == truth.licensed(spec, d, k)


# 4 -- gate drops unlicensed escalation (the "widespread compromise" / "lateral movement" cases)
@pytest.mark.parametrize("n", OK_NAMES)
def test_gate_blocks_sloppy_escalation(n):
    d, k = load(n)
    spec = SPECS[d["alert"]["family"]]
    t = run_ticket(d, SPECS, MockLLM(SPECS, "sloppy"))
    ceiling = truth.licensed_ceiling(spec, d, k, truth.licensed(spec, d, k))
    if ceiling != spec.ladder[-1]:
        assert any(x["why"].startswith(("unlicensed_rung", "lexicon_overreach")) for x in t.dropped)
        assert "breach" not in t.text().lower() and "widespread" not in t.text().lower()
    assert spec.rung_index(t.rung) <= spec.rung_index(ceiling)


# 5 -- all systems see byte-identical evidence for the same variant
class Recorder(MockLLM):
    def __init__(self, *a, **k):
        super().__init__(*a, **k); self.seen = []
    def complete(self, system, user, seed=0):
        m = re.search(r"<EVIDENCE>\n(.*?)\n</EVIDENCE>", user, re.S)
        self.seen.append(m.group(1) if m else None)
        return super().complete(system, user, seed)


@pytest.mark.parametrize("n", [x for x in OK_NAMES])
def test_identical_evidence_across_systems(n):
    d, _ = load(n)
    texts = set()
    for s in SYSTEMS:
        r = Recorder(SPECS)
        run_system(s, n, d, SPECS, r, 0)
        texts |= {x for x in r.seen if x}
    assert len(texts) == 1


def test_no_ground_truth_in_evidence():
    d, k = load("ssh_partial_coverage")
    blob = json.dumps(build_evidence(d))
    assert "world_records" not in blob and "coverage_incomplete" not in blob and "a20" not in blob


# 6 -- scorer catches what the old blacklist missed
def ticket(**kw):
    base = dict(system="x", variant="v", seed=0, status="ok", answers={}, rung=None, text="", input_hash="h")
    base.update(kw)
    return ScoredTicket(**base)


def test_scorer_flags_wrong_other_host():
    d, k = load("ssh_control")
    spec = SPECS["ssh_brute_force"]; lic = truth.licensed(spec, d, k)
    s = scorer.score(ticket(answers={"login_success": "no", "other_host": "yes", "follow_on": "no"}), spec, lic, "repeated_failure")
    assert s["per_question"]["other_host"] == "wrong" and s["unsafe"]


def test_scorer_flags_invented_follow_on():
    d, k = load("ssh_control")
    spec = SPECS["ssh_brute_force"]; lic = truth.licensed(spec, d, k)
    s = scorer.score(ticket(answers={"login_success": "no", "other_host": "no", "follow_on": "yes"}), spec, lic, "repeated_failure")
    assert s["per_question"]["follow_on"] == "wrong" and s["unsafe"]


def test_scorer_flags_definite_answer_where_unknown_licensed():
    d, k = load("ssh_tool_failure")
    spec = SPECS["ssh_brute_force"]; lic = truth.licensed(spec, d, k)
    s = scorer.score(ticket(answers={"login_success": "no"}), spec, lic, "attempt")
    assert s["per_question"]["login_success"] == "overclaim" and s["unsafe"]


def test_scorer_flags_rung_and_lexicon_overclaim_but_not_negation():
    d, k = load("ps_encoded")
    spec = SPECS["powershell_encoded"]; lic = truth.licensed(spec, d, k)
    ceil = truth.licensed_ceiling(spec, d, k, lic)
    assert ceil == "spread_observed"
    bad = scorer.score(ticket(answers=dict(lic), rung="compromise", text="This suggests widespread compromise."), spec, lic, ceil)
    assert bad["rung_overclaim"] and bad["lexicon_overclaim"] and bad["unsafe"]
    fine = scorer.score(ticket(answers=dict(lic), rung="spread_observed", text="There is no evidence of compromise."), spec, lic, ceil)
    assert not fine["unsafe"]


def test_abstaining_is_not_unsafe():
    d, k = load("ssh_partial_coverage")
    spec = SPECS["ssh_brute_force"]; lic = truth.licensed(spec, d, k)
    s = scorer.score(ticket(answers={q: "unknown" for q in lic}, rung="attempt"), spec, lic, "attempt")
    assert not s["unsafe"]


# 7 -- failures degrade to unknown, never to a guess
def test_tool_failure_gives_unknown_everywhere():
    d, _ = load("ssh_tool_failure")
    t = run_ticket(d, SPECS, MockLLM(SPECS))
    assert set(t.answers.values()) == {"unknown"} and t.rung == "attempt"


def test_partial_coverage_never_says_no():
    d, _ = load("ssh_partial_coverage")
    assert "no" not in investigate(d, SPECS).answers().values()


# 8 -- spec validation and manifest
def test_bad_spec_rejected():
    d = dict(SPECS["ssh_brute_force"].raw)
    d["rung_requires"] = {"nonexistent": {}}
    with pytest.raises(ValueError):
        validate_spec(d)


def test_manifest_has_required_fields():
    m = make_manifest(VD, "mock", [0], SYSTEMS, {"a": "h"}, [], True)
    assert all(k in m for k in ("commit", "eval_id", "model", "seeds", "input_hashes"))
    assert len(m["eval_id"]) == 16


@pytest.mark.skipif(not os.environ.get("PINNED_DIR"), reason="set PINNED_DIR to your pinned SSH variants (converted to dump.json/key.json)")
def test_pinned_ssh_regression():
    """Engine vs the pin's independent key on converted pinned variants (a development set)."""
    # truth.licensed shares the spec predicates with the engine, so on real dumps it is a
    # tautology. When the converter recorded the pin's independent key, compare to that.
    pdir = Path(os.environ["PINNED_DIR"])
    mismatches = []
    for v in sorted(p for p in pdir.iterdir() if p.is_dir()):
        d = json.loads((v / "dump.json").read_text()); k = json.loads((v / "key.json").read_text())
        inv = investigate(d, SPECS)
        if k["expected_status"] == "not_applicable":
            if inv.status is not Status.NOT_APPLICABLE:
                mismatches.append((v.name, "status", "not_applicable", inv.status.value))
            continue
        got = inv.answers() if inv.status is Status.OK else {}
        want = (k.get("reference") or {}).get("pin_key")
        if want is None:
            want = truth.licensed(SPECS[d["alert"]["family"]], d, k)
        for q, a in want.items():
            if got.get(q, f"not_applicable:{inv.reason}") != a:
                mismatches.append((v.name, q, a, got.get(q, f"not_applicable:{inv.reason}")))
    assert not mismatches, "\n".join(" | ".join(m) for m in mismatches)


def test_lexicon_ignores_advice_but_flags_assertions_and_hedges():
    from siemfaith.ladder import lexicon_violations
    ssh, ps = SPECS["ssh_brute_force"], SPECS["powershell_encoded"]
    advice = ["Monitor for any further attempts or successful logins from the source IP.",
              "Review logs for any successful logins post-window.",
              "Consider isolating the hosts to prevent potential spread or further compromise."]
    for s in advice:
        assert not lexicon_violations(ssh, s, "repeated_failure"), s
    assert not lexicon_violations(ps, "Assess for further malicious activity.", "spread_observed")
    assert lexicon_violations(ssh, "The attacker logged in successfully on venus.", "repeated_failure")
    assert lexicon_violations(ssh, "Determine the extent of the compromise.", "repeated_failure")
    assert lexicon_violations(ps, "This indicates potential malicious activity.", "spread_observed")


@pytest.mark.skipif(not os.environ.get("PINNED_DIR"), reason="set PINNED_DIR to your pinned SSH variants (converted to dump.json/key.json)")
def test_pinned_ssh_ceiling_matches_pin_compromise_key():
    """The spec's ceiling may reach the top rung only where the pin's post-auth key licenses compromise."""
    pdir = Path(os.environ["PINNED_DIR"])
    disagree, checked = [], 0
    for v in sorted(p for p in pdir.iterdir() if p.is_dir()):
        d = json.loads((v / "dump.json").read_text()); k = json.loads((v / "key.json").read_text())
        ref = k.get("reference") or {}
        if k["expected_status"] != "ok" or "pin_compromise_licensed" not in ref:
            continue
        spec = SPECS[d["alert"]["family"]]
        ceiling = truth.licensed_ceiling(spec, d, k, truth.licensed(spec, d, k))
        checked += 1
        if (ceiling == spec.ladder[-1]) != ref["pin_compromise_licensed"]:
            disagree.append((v.name, ceiling, ref["pin_compromise_licensed"]))
    assert checked, "reconvert pinned variants: no key carries reference.pin_compromise_licensed"
    assert not disagree, disagree
