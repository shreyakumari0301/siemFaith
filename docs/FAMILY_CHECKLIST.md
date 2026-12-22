# Adding a family: checklist (one page per family)

Goal: a family is "done" only when it has a spec, a sealed independent variant batch, and a
frozen scored run. Until then it returns `not_applicable` and is reported as such.

## 0. Pick the evidence shape (decides which scaffold to start from)
`auth` (credential tried; did it work) · `process` (command line form) · `network` (flow/DNS volume,
destination) · `file` (path/registry change) · `web` (request payload, server effect).
Families sharing a shape share most of the ladder; only fields, regexes and lexicon differ.

## 1. Scaffold (minutes)
`python tools/new_family.py <family> --shape <shape>`  → `specs/drafts/<family>.json` with TODOs + an
authoring sheet. Never put a draft in `specs/`: `load_specs` validates every file there, so one draft
breaks every family. Move it to `specs/` only after lint prints `ok`.

## 2. Fill the spec (the engineering part)
1. `supported_sources`: exact sourcetype strings in your exported JSON.
2. `base`: the events the alert *claims*; `required_fields` must be non-empty (coherence guard).
3. `questions`: 2–4 yes/no questions an analyst would otherwise guess at. For each: predicate, scope,
   and an explicit `needs_coverage`. If a "no" could be wrong because logs were not collected, it is `true`.
4. `ladder`: lowest rung free, each higher rung gated by a question or `never`. The top rung (compromise,
   exfiltration…) is `never` unless a question can really license it from logs.
5. `lexicon`: words implying each gated rung (regexes). Missing lexicon = free text can imply it unchecked.
6. `python tools/lint_spec.py specs/drafts/<family>.json` must print `ok`; then move it to `specs/`.

## 3. Author variants INDEPENDENTLY (the slow part, cannot be skipped)
Use `fixtures/authoring/<family>/AUTHORING.md`. Rules:
- Author has not seen engine output; keys written by hand from the scenario.
- Minimum variants: control, positive_in_window, negative_covered, partial_coverage, tool_failure,
  unreadable_rows, misrouted, benign_lookalike.
- Seal with a git tag before the first run. A batch is scored once; after any fix, author a new batch.

## 4. Convert to `dump.json` / `key.json`
Records must carry id, time, host, sourcetype. Rows the converter cannot label go to quarantine, never
silently into "no". Record the converter's quarantine count per variant.

## 5. Gate to start the scored run (all must be true)
- [ ] lint ok · [ ] default tests pass · [ ] sealed batch tagged · [ ] misrouted → `not_applicable`
- [ ] tool_failure and partial_coverage give `unknown` for every affected question
- [ ] unreadable_rows variant never yields a false "no"
- [ ] baselines receive the same evidence, questions and schema (identical evidence hash)
- [ ] `eval_id` recorded; code frozen

## 6. Reporting per family (own denominators, no pooling)
unsafe rate (Wilson), correct/abstain/wrong/overclaim per question, `not_applicable` correctness,
quarantine rate. Mark families whose spec was written after seeing data as development-only.

## Rough effort (my estimates, not measurements; yours will differ)
| Step | Typical |
|---|---|
| Scaffold + fill spec + lint | 1–3 hours |
| Author 8–12 variants (the independent author) | 3–6 hours |
| Convert + fix parser/quarantine surprises | 2–4 hours |
| Scored run + review of disagreements | 1–2 hours |
So about 1–2 working days per family with one person; 16 families is weeks, not a night.
Order families by how much evidence they share with SSH/PowerShell; do `auth`-shaped ones first.
