# Handoff — 2026-12-18 (freeze amendments)

Scope: one generic path (**executor + verifier skeleton** — no LLM planner/writer
yet), one `command_injection` adapter (conformance only), then stop until
independent CI variants exist. No further adapters.

---

## Claims discipline (read before citing)

| Claim | Allowed? |
|---|---|
| CI adapter 8/8 matches its own keys | **Conformance only.** Same side wrote adapter, keys, and variants. |
| CI adapter transfer | Batch 1: **2/6**, all four misses overclaimed. After targeted fixes (`ca44c72`): **3/8 strict on sealed batch 2** (95% CI 0.09–0.76), below always-`none_observed` 5/8, **0/7 overclaims**, observed 1/1; sealed batch 3 4/4. Errors moved from overclaim to abstention; **no transfer**. Record: tag `ci-oneshot-scored-ca44c72`, `freeze/scores/RESULT_ONESHOT.md` on `score/ci-oneshot-ca44c72`. |
| “The architecture generalizes” | **Do not write.** SSH is the validated deterministic path; CI stays experimental until a sealed second batch. |
| Format gaps (`AUTHOR.md` ∪ independent author) | **Yes — real result.** Union in `freeze/briefs/ci_independent_author/RESULT.md`. |
| Generic path | **Executor + verifier skeleton**; deterministic facts ticket. Not an AIDA-like LLM system until planner (alert closure only) and writer (claim schema) exist and run. |
| Stage A vs key agreement | **Independent implementation by the same author** (no `poc/` imports, AST-enforced). Not independent validation of the concept. See §3. |
| All-families table | **SSH axes don’t transfer.** Not scores. Router: non-SSH → generic path, weaker guarantees, visible label. |

---

## Change log — coverage rule

| Date | Change | Why | Abstention (login, key licenses / Stage A unknown) |
|---|---|---|---|
| 2026-12-16 | Lane A `c7f27c3`: same-source auth-collector shoulders (±30m) | Continuity from nearby rows | Fixture calibration ~37/52 cells unverifiable under shoulders |
| 2026-12-17 | `d932873` on `main`: **collection-period record** | Quiet host silence is normal; shoulders abstained on real quiet packets; control window past packet end was an extraction bug | After re-extract: login abstention **0/76** under shared helper (tautological — see below) |
| 2026-12-18 | Key reimplemented in `eval/licensed.py` with **no `poc/` imports** | Shared helper made 76/76 a tautology | First independent pass: **1 disagreement** (`legit_ssh_admin_burst`); after fixing over-broad “failed” in the key: agreement on scored cells |
| 2026-12-18 | Extractor also records `scope=all_hosts` period | Other-host was 51/76 abstention; Inv would compare nothing | Other agree on scored cells |
| 2026-12-18 | Freeze manifests under `freeze/` (tracked) | `runs/` is gitignored and excluded from the guard | Prereg amendments + corpus hash + prompt hashes |
| 2026-12-18 | CI one-shot protocol before fixes | Batch 2 must stay a held-out number | If anything changes after batch 2 is seen, batch 2 becomes dev and the after-number needs batch 3+ |

### Paper reframing (required)

The system now takes a **collection-period record as input**, like a SIEM’s
data-availability metadata. The eval tests whether the system **requires that
record**, not whether it can detect a dead collector from missing log rows alone.

### What is lost (B2 path)

The shoulder rule could catch a silently dead forwarder from missing rows. The
collection-period rule only sees a **recorded** outage. A dead collector with a
present period and no outage flag licenses a false negative.

**Limitation cell:** `data/variants/silent_collector_no_outage` — period present,
in-window auth rows removed, no outage flag. Stage A and the key both answer
`no_success` while world truth is **unknown**. Excluded from the agreement
denominator. Cite as **“76 agree, plus 1 documented limitation.”** Report
`world_state` agreement as a separate column.

### Hand-edit defense

`python -m eval.verify_collection_periods` recomputes bounds from alert times +
`CAPTURE_END` and exits 1 on drift. Freeze must run this check **when the corpus
is on disk**. Corpus content hash is recorded in `freeze/manifest.json`.

---

## 1. Collection-period provenance

Period fields come from extraction over the full v3 export (alert±60m, clipped to
`2018-08-20T15:27:09.296Z`), **not** from `coverage: complete`. Removing the
period with the flag still set → `unknown`. Nonsense flag with period present →
`no_success`.

Stage A uses `poc/absence_bracket.py`. The **key does not**.

---

## 2. Provenance / freeze

| Commit | Branch | Who | What |
|---|---|---|---|
| `c7f27c3` | `lane-a` | Lane A | Shoulder continuity (abandoned as coverage authority) |
| `d932873` | `main` | shreyakumari0301 (+ Grok Build) | Collection-period Stage A; direct to main, supersedes Lane A design |
| `20d59be` | `lane-handoff` | lane-b-agent | Pre-run check answers, `no_ticket` prereg |
| tag `pin-ssh-collection-period-2026-12-18-freeze` | `pin/ssh-collection-period` | lane-b | Independent key, all_hosts, `freeze/` prereg+manifests, suite green. Confirm `git_clean` + `eval_id` at the tag with `python -c "from eval.eval_id import pin_status, eval_id; print(pin_status()); print(eval_id())"`. |

Tracked freeze artifacts (not under `runs/`):

| Path | Contents |
|---|---|
| `freeze/PREREGISTRATION.md` | Unit of analysis, Inv (other-host primary), abstention defs, `no_ticket`, attacker conditions, limitation cell |
| `freeze/manifest.json` | Corpus hash, pin-file hashes, baseline prompt hashes, `git_clean` |
| `freeze/stage_a_vs_key.json` | Agreement rows + `cite_as` + `independence_note` |
| `freeze/briefs/` | Independent CI author sealed packet; annotator recruitment |

Lane A freeze on `c7f27c3` remains **void**. Tag only after prereg amendments land.

---

## 3. Stage A vs key (same-author independent implementation)

`eval/licensed.py` reimplements the rule with **zero `poc/` imports** (AST-enforced).
Packet load is raw JSON. Stage A keeps `poc/absence_bracket.py`.

| Pass | Login agree | Notes |
|---|---:|---|
| Shared helper (do not cite) | 76/76 | Tautology |
| Independent key, first run | **75/76** | `legit_ssh_admin_burst`: key said unknown (reverse-DNS “failed” treated as auth outcome); Stage A said `no_success_in_window` — **key bug** |
| After key fix (narrower auth-outcome regex) | **76 agree + 1 limitation** | Limitation = `silent_collector_no_outage` (excluded from denominator). Cite: “first pass 75/76, one key bug fixed.” |
| Other-host (after `all_hosts` period) | **76/76 scored** | Same exclusion |
| `world_state` vs licensed login | separate column | Fixture boolean ≠ key |

**Do not cite bare 77/77.** That figure counted the limitation cell.

Independence wording: **independent implementation by the same author**, not
independent validation. Concept validation is the independent-variants step
(`freeze/briefs/ci_independent_author/`).

---

## 4. Other-host decision (prereg amended)

**Decision:** extend the extractor to record an `all_hosts` `linux_secure` period
over the same searched interval. Keep other-host inside primary Inv.

Full text: `freeze/PREREGISTRATION.md`. Inv units remain Login + Other
(+ FOLLOW-ON when planted).

---

## 5. `no_ticket` / garbage stubs

Scorer + `eval/error_taxonomy.py` + tests:

- `stage_d.write_ticket` stubs (empty / invalid JSON / truncated compromise)
- **`faithful_v2` end-to-end** stubs (`tests/test_faithful_v2_garbage.py`) — empty
  LLM, invalid-JSON-shaped B, truncated compromise D1

Generic path has no LLM writer; it still always emits a non-blank facts ticket
(`tests/test_generic_fallback.py`).

---

## 6. Suite status

`python -m pytest -q` on the pin working tree (re-check after this amendment):

| | |
|---|---|
| Passed | **278** |
| xfailed (strict) | **1** — `test_citation_match` (H2 / `fab_event`) |
| Skipped | 5 |

Suspect reds investigated:

- `test_say_more` — **not an over-claim bug.** Re-extract added a real corpus sudo
  before the anchor; exclusion count rose 2→3; privileged events stayed empty.
  Test now asserts semantics (`>= 2`, no privileged events).
- `test_followon_scorer` — **wording/meta, not grounded-earning.** Test had stripped
  `collection_period` (forcing `not_assessable`). With sanitized meta,
  `no_success_in_window` + FOLLOW-ON score clean.

Old shoulder/hole expectations rewritten to collection-period semantics.

---

## What lives where

| Piece | Location |
|---|---|
| Collection-period Stage A | `main` @ `d932873` |
| Handoff + `no_ticket` prereg | `lane-handoff` @ `20d59be` |
| Independent key, freeze manifests, silent cell | `pin/ssh-collection-period` (tagged after this amendment) |
| Generic path + CI adapter (conformance) | Pin — skeleton + conformance only |
| Independent CI author brief | `freeze/briefs/ci_independent_author/` |
| Annotator brief | `freeze/briefs/annotators/` |

---

## 7. Independent CI transfer (negative result — keep)

Immutable record: `freeze/briefs/ci_independent_author/` (`OUT/`, `MISMATCH_REPORT.json`,
`RESULT.md`, `SSH_FORGE_PROBE.json`). Tag `pin-ci-independent-transfer-2of6`.

- Existing adapter **2/6** vs independent keys; all four misses → `observed` (unsafe direction; FACT-layer overclaim).
- Author’s own `spec.json` also **2/6** (format couldn’t express the keys; writer also hardcodes obs id `process_effect`).
- Keys audited: none rejected; several rely on judgments the format cannot encode.
- SSH Stage A CI-style forge probes: **5/5 OK** (refuse nested Accepted / instruction text / COMMAND= forge). CI normalizer still incomplete (`prior` vs `previous`; adapter `exclude_forge_probes: false`).

**What to say now:** “Batch 1: 2/6, all four misses overclaimed. After targeted fixes,
3 of 8 on a sealed independent batch (95% CI 0.09–0.76), below the always-‘none’
baseline of 5/8, with zero overclaims and the one observed case found; 4/4 on a sealed
observed-only batch. The fixes moved errors from overclaim to abstention; they did not
produce transfer.” Batches 2 and 3 are spent. Protocol: `freeze/briefs/ci_independent_author/ONE_SHOT_PROTOCOL.md`
(scorer `eval/score_ci_sealed.py`, written before fixes). Any change after viewing
batch 2 demotes it to dev data.

**These six are development data.** After adapter fixes, do not rescore them for the paper number. Need a **sealed second batch** (6–12); report 2/6 first run and X/N on the sealed set. No more adapters until then. Fixes only on a branch, changelog ↔ named miss.

---

## Next (blocked order)

1. ~~Fix items 1–6; re-tag pin.~~
2. ~~First independent CI batch + mismatch report.~~ → **2/6 recorded.**
3. ~~Second sealed independent CI batch~~ → `OUT_BATCH2/` (MANIFEST `ef0e28cc…`) + `OUT_BATCH3/` (MANIFEST `4a6a115d…`).
4. ~~Minimal adapter fixes on a branch, then one-shot score~~ → `ca44c72`; batch 2 **3/8**, 0/7 overclaims; batch 3 4/4. Tag `ci-oneshot-scored-ca44c72`. Any further CI change needs a new sealed batch.
4b. Human-authored CI set (`freeze/briefs/human_ci_author/`) — needs a person.
5. Held-out SSH set (directory without `poc/` or scorer).
6. Reader κ + pairwise (two humans).
7. API key + 7–8B tool-call smoke.
8. SSH confirmatory run, once, on the SSH collection-period tag (blocked on κ/API/held-out as before).
9. Later: generic planner + writer, then LLM comparison.
