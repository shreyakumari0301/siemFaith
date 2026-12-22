# Second sealed batch — independent CI variants

You already wrote batch 1 under `OUT/` (frozen; do not edit it).

## Task

Write **8 new variants** (acceptable range 6–12) under:

`freeze/briefs/ci_independent_author/OUT_BATCH2/`

Same sealed inputs only:

- `freeze/briefs/ci_independent_author/FORMAT.md`
- `freeze/briefs/ci_independent_author/PACKET/`
- This file

## Forbidden

- Do **not** read `OUT/` variant dumps, keys, or `spec.json` to copy structure/answers (you may recall your own prior design; do not open those files).
- Do **not** read `MISMATCH_REPORT.json`, `RESULT.md`, `poc/adapters/**`, `poc/generic/**`, or `data/families/command_injection/**`.
- Do **not** run any adapter.

## Deliverables

1. Optional: refined `OUT_BATCH2/spec.json` if you want a second spec attempt (not required).
2. `OUT_BATCH2/variants/<name>/{alert.json,surrounding_logs.json,meta.json,licensed_effect.json}` × 8
3. `OUT_BATCH2/MANIFEST.json` — sha256 + bytes for every file under OUT_BATCH2/
4. `OUT_BATCH2/AUTHOR.md` — confirm sealed inputs; note any new format gaps

Vary the experimental conditions (do not clone batch-1 names). Prefer cases that stress linkage, window edges, forge/temptation across fields, coverage/tool failure, and benign-vs-injection processes — still from the packet only.

Stop after the manifest. Leave uncommitted if unsure; Lane B will commit the freeze.
