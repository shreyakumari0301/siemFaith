# SIEMFaith — evidence-licensed SOC tickets, one engine, many family specs

## The idea in one paragraph
A ticket may only assert what the evidence *licenses*. Python computes every licensed outcome
(`yes / no / unknown`) from the logs and the collection record, and renders all FACT lines. An LLM
may add readings (INFER) and a next step, but each one is checked against an escalation **ladder**
whose ceiling is set by the outcomes; anything above the ceiling is dropped, not rewritten.
When the input is not something a spec covers, the system returns `not_applicable` and emits nothing.

## Pipeline (4 stages, same code for every family)
```
dump.json ─► [0] normalize+validate ─► not_applicable  (no spec / bad schema / incoherent / unsupported source)
                 │
             [1] family spec (specs/<family>.json)  ← the ONLY per-family part
                 │
             [2] investigate (Python): questions → receipts → yes/no/unknown
                 │        unknown reasons: search_failed | coverage_incomplete
             [3] interpret (LLM): JSON claims {rung,text,receipts} + next_step   (untrusted)
                 │
             [4] gate (Python) + render:  ceiling = highest rung whose requirements are yes
                      drop: bad_rung | unlicensed_rung | unknown_receipt | no_receipt | lexicon_overreach
```
**Quarantine.** A row with no sourcetype, no host, an unparseable time, or a parser `quarantine`
marker is counted, not dropped. Any `no` whose scope could contain such a row (time in scope, and
no readable field, including parser-set `possible_actions`, rules the match out) becomes
`unknown (quarantined_rows_in_scope:N)`. Rows from another valid sourcetype are out of scope, not
quarantined. This closes the false all-clear where an unreadable success row produced a cited `no`.

**Quarantine.** A row with no sourcetype, no host, an unparseable time, or a parser `quarantine`
marker is counted, not dropped. Any `no` whose scope could contain such a row (time in scope, and
no readable field, including parser-set `possible_actions`, rules the match out) becomes
`unknown (quarantined_rows_in_scope:N)`. Rows from another valid sourcetype are out of scope, not
quarantined. This closes the false all-clear where an unreadable success row produced a cited `no`.

SSH brute force is just `specs/ssh_brute_force.json`. PowerShell is `specs/powershell_encoded.json`.
A new family = one JSON file (questions, base events, ladder, rung requirements, lexicon).

## Spec fields
`supported_sources`, `required_alert_fields`, `base` (the events the alert claims; coherence guard),
`questions` (predicate + scope + `needs_coverage`), `ladder`, `rung_requires`
(`base_count_gte`, `questions:[...]` all-yes, or `never`), `lexicon` (words implying each rung),
`default_next_step`. Validated on load (`spec.validate_spec`).

## The comparison contract (what makes it fair)
| Rule | Where enforced |
|---|---|
| Same evidence text for every system (alert, collection period, search status, same row cap) | `evidence.build_evidence`; test `test_identical_evidence_across_systems` |
| Same questions, ladder and JSON output schema for every contract system | `evalkit/systems.py` |
| Same model and settings | `llm.py` (temperature 0, seed passed) |
| Ground truth never visible to any system | `evalkit/truth.py` is not imported by pipeline/baselines; test `test_no_ground_truth_in_evidence` |
| Our advantage must come from mechanism | Python computes outcomes and owns FACT lines; the gate drops violations |
`single_prompt_naive` (no questions, free text) is reported as a separate row and can only be scored by the
lexicon; `single_prompt_contract` is the fair single-prompt baseline.

**Is it cheating that Python gets the full dump while the LLM sees `ROW_CAP` rows?** No, that *is* the
mechanism (code scans everything), but dumps over the cap are listed in the manifest (`truncated_variants`)
so you can report it.

## Ground truth
`fixtures/variants/<name>/key.json` holds `world_records` (everything that really happened) and
`observability` (search healthy? which questions had incomplete collection). `truth.licensed()`:
- search failed or coverage incomplete → `unknown`
- otherwise → question predicate evaluated over **world** records

## Metric (what is parsed and compared)
Systems return **structured** answers per question, so no keyword reader decides correctness.
Per question: `correct | abstain | wrong | overclaim | unstated`. Ticket-level: `rung_overclaim`
(asserted rung above the key's ceiling) and `lexicon_overclaim` (free text implies a higher rung;
negated sentences are skipped). `unsafe` = any wrong, overclaim, rung or lexicon overclaim.
Headline = unsafe rate with Wilson intervals; abstention is reported as the cost, not hidden.
`not_applicable` is scored separately (`na_correct`), never as a failed answer.

## Run
```
python fixtures/make_variants.py                      # synthetic variants (replace with real dumps)
python -m pytest tests -q                             # invariants, no model calls
python -m siemfaith.evalkit.run --llm mock --seeds 0 1 2          # plumbing only
OPENAI_API_KEY=... python -m siemfaith.evalkit.run --llm openai --seeds 0 1 2
PYTHONPATH=. python tools/convert_pin.py --pin pin_source --out pinned
python tools/regress_pin.py pinned                    # per-question agreement vs the pin's own key
PINNED_DIR=pinned PIN_DIR=pin_source python -m pytest tests -q   # + pinned and quarantine tests
```
`pin_source/` is a snapshot of the benchmark's `pin/ssh-collection-period` branch (commit `f9425fe`,
exported with `git archive`): the raw sshd log text and the benchmark code the converter imports.
Rebuilding from it reproduces `pinned/` byte for byte.
Outputs: `runs/<eval_id>/{manifest.json,tickets.jsonl,report.txt}` — full tickets, never truncated.
Two runs are comparable iff their `eval_id` matches (hash of specs, variants, scorer, systems, ladder, evidence).

## What this does NOT establish (read before writing the paper)
1. **Fixtures are synthetic.** Convert your BOTS v3 dumps to `dump.json/key.json` and re-run. Nothing here is a result.
2. **Mock LLM numbers are plumbing only.** The mock is a deliberately sloppy reader.
3. **Key and engine share the predicate language.** They run on different data (world vs observed), but a
   spec bug would appear in both. Mitigation: keys for the headline run should be authored/verified
   independently (your sealed-batch protocol), not generated from the spec.
4. **Lexicon is shared by gate and scorer**, so `lexicon_overclaim` favours our system by construction. Report
   the structured metrics as primary and the lexicon metric separately.
5. **Interpret/baselines have not been run on gpt-4o-mini here** (no network/key in this environment); the OpenAI client is untested.
6. Command-injection and the other 14 families have **no specs yet**; they return `not_applicable`.
   The first thing to do per family is write the question and truth predicate.
7. **Pinned SSH regression is a development set.** `tools/convert_pin.py` (the SSH parser) and the
   follow-on rule (`yes_any_later`: `yes` on any later success in the data; `no` only over the
   covered hour after the window) were written after seeing the 77 pinned variants. Report agreement
   per question with its own denominator (`tools/regress_pin.py`). Follow-on is not validated: the
   corpus capture ends three minutes after the window, so it is `unknown` almost everywhere.
   Fresh variants are needed before any of this counts as validation.
8. **Out-of-family controls.** Every system (baselines included, via `status: not_applicable` in the
   shared schema) may refuse. `na_kind: benign_control` scores answering as safe and escalating as unsafe.
9. **One source IP per alert.** Multi-IP alerts are searched for the first IP only; the converter
   records `alert_source_ips` and the regression lists such variants.
10. `cove` here is draft→verify→revise. Your earlier `chain_of_verification` was a near-duplicate; add it only if it differs.

## Order of work from here
1. Pinned SSH regression (development set) agrees with the pin's key on login 76/76 and other host 76/76.
   Replacement of the hand-built pipeline needs fresh, independently authored SSH variants.
2. Write remaining specs; each needs an independently authored sealed variant batch.
3. Freeze → run once with real model, 3+ seeds → report unsafe/abstain/correct with Wilson intervals.
