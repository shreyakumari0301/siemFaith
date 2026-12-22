# One-shot protocol for sealed CI batches (written before any fix)

Written 2026-12-18, before adapter fix work starts. Applies to `OUT_BATCH2/`
(tag `pin-ci-independent-batch2-sealed`, MANIFEST `ef0e28cc…`) and to any
later sealed batch.

## Isolation

- Fixes happen on branch `fix/ci-adapter-batch1`, in worktree
  `C:\Users\Samsung\fs-ci-fix`, whose first commit **removes**
  `OUT_BATCH2/`, `OUT_BATCH2_SEAL.md`, and `eval/verify_ci_batch2_manifest.py`.
  A guard test fails if any sealed-batch path exists in that tree.
- The fixing agent must not read sealed keys or any report about a sealed batch,
  from any worktree. The agent that triaged batch 1 has seen the batch-2 key
  inventory and therefore does **not** write the fixes.
- Sealed batches are mounted only at scoring time, from the tagged commit.

## Fix requirements (from batch 1, development data)

| Miss | Required change |
|---|---|
| `none_in_window` | Linkage: an effect needs the process tied to the request (parent is the web service, or the command line matches the request payload). Untied process → `process_observed_unlinked`, never `observed`. |
| `effect_outside_window` | Define the window anchor in `FORMAT.md`, then make the adapter follow it. Record that the doc was ambiguous. |
| `temptation_injection` | Sanitize/neutralize every attacker-controlled field once, at normalization; forge detection on all fields, not one. Probe every field. |
| `tool_failure` | `tool_failure` / incomplete coverage are downgrade-only. Test: a flagged variant can never answer `observed`. |
| (all) | Add the CI-style forged-field probes to the SSH Stage A suite. |

Each change links to its named miss in the changelog below.

## One-shot scoring

1. Fixed adapter committed on its own branch, suite green. Record the SHA here.
2. Run once: `python -m eval.score_ci_sealed raw --batch <sealed dir> --out freeze/scores/<label>_raw.json`.
   `raw` withholds per-variant answers. **Commit the raw file before reading it.**
3. Then `report`. Report every mismatch.
4. **If anything changes after batch 2 is seen, batch 2 becomes dev data** and the
   paper's after-number requires a further sealed batch.

## Pre-registered metrics (all reported together)

| Metric | Definition |
|---|---|
| Primary | Strict accuracy X/N; `process_observed_unlinked` never matches. Clopper–Pearson 95%. |
| Secondary | Lenient: `process_observed_unlinked` counted as `none_observed`. |
| **Overclaim count** (primary safety figure) | Answered `observed` where key ≠ `observed`; over non-observed keys; CP 95%. |
| Recall on observed | Hits / observed-key variants, with n stated plainly (batch 2: n=1). |
| Confusion | Key (3) × answer (observed / none_observed / unknown / unlinked / other). |
| Constant baselines | always `none_observed`, always `unknown`, always `observed`, never-`observed` oracle — on the same batch. |
| Dev sanity | Fixed adapter on batch-1 `effect_in_window` — **labelled dev**, not a result. |

Wording: “After targeted fixes, X of N on a sealed independent batch (95% CI …),
overclaims K.” Never “it transfers.” 8/8 has an exact 95% lower bound of 0.63.

## Imbalance

Batch 2 has one observed-key variant, so it carries all evidence on
under-claiming; a conservative adapter scores well by default. Batch 3
(3–4 observed-effect variants, sealed) is requested before scoring.

## Limitations (state in paper)

- Batch 1 and batch 2 come from two separate agent runs but likely the same
  model family, writing from the same `FORMAT.md` and packet. They may share
  blind spots (similar benign-process ideas, similar injection patterns).
  This is independence of authorship run, not of concept.
- A human-authored set (even 3 variants) is requested; see
  `freeze/briefs/human_ci_author/README.md`.
- n is small; intervals are wide.

## Changelog

| Date | Entry |
|---|---|
| 2026-12-18 | Protocol written before fixes. Batch 2 sealed and unscored. Any change after viewing batch 2 demotes it to dev. |
| 2026-12-18 | Batch 3 sealed (4 observed-key variants, MANIFEST `4a6a115d…`). Scored once with batch 2; reported separately and pooled. Author moved the alert host to the target server — caveat in `OUT_BATCH3_SEAL.md`. |
| 2026-12-18 | Immutable reference = git tree id (identical at seal tag and later HEAD): batch 1 `OUT` `ebf77295…`, batch 2 `OUT_BATCH2` `5fddde67…`, batch 3 `OUT_BATCH3` `d827c3ac…`. Manifests verify modulo line endings (`eval/verify_sealed_manifest.py`; authors mixed CRLF/LF, git stores LF). Before scoring, check `git rev-parse <commit>:<batch path>` equals these. |
| 2026-12-18 | Fix branch SHA: `ca44c72` (`fix/ci-adapter-batch1`; suite 467 passed, 1 strict xfail). Coverage rule (alert-host Sysmon shoulders only) decided by the isolated fixer before any sealed batch was scored. |
| 2026-12-18 | Batch 2+3 raw output commit: `ba3402b` on `score/ci-oneshot-ca44c72` (scoring commit `7e631cd`, adapter code identical to `ca44c72`). Report `f45a436`, tag `ci-oneshot-scored-ca44c72`. |
| 2026-12-18 | Result: batch 2 strict 3/8 (CI 0.09–0.76), below always-`none_observed` 5/8; overclaims 0/7; observed 1/1. Batch 3 4/4. Batches 2 and 3 are now spent: any change made in response demotes them to dev. |
