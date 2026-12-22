# Human-authored command_injection variants (even 3 helps)

Batches 1 and 2 were written by agent runs, likely from one model family.
A human-authored set tests whether they share blind spots.

## Inputs (only these)

- `freeze/briefs/ci_independent_author/FORMAT.md`
- `freeze/briefs/ci_independent_author/PACKET/`

Do not open `OUT/`, `OUT_BATCH2/`, `OUT_BATCH3/`, `poc/`, or any report.

## Task

Write 3+ variants under `freeze/briefs/human_ci_author/OUT_HUMAN/variants/<name>/`
with `alert.json`, `surrounding_logs.json`, `meta.json`, `licensed_effect.json`
(`process_effect` ∈ observed / none_observed / unknown, plus notes). Include at
least one observed effect. Then write `OUT_HUMAN/MANIFEST.json` (sha256 + bytes
per file). Stop; Lane B commits and seals.
