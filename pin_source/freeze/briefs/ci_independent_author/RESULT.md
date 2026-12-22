# Independent CI transfer result (immutable)

**Record:** first independent batch vs existing adapter. Treat as a paper result,
not a punch-list to clear on these same six cells.

| | |
|---|---|
| Batch | `OUT/` (author sealed brief) |
| MANIFEST.json sha256 | `2d0d8648fdcc00e91a1197734456201fb909f39e7b1ab90fdb17f3c6b75de6eb` |
| Existing adapter | `poc/adapters/command_injection/spec.json` |
| Score | **2/6** (all four misses overclaim `observed`) |
| Author’s own spec on same keys | **2/6** (mostly `unknown` — see below) |
| Prior self-authored conformance | 8/8 (not transfer) |

## Claim (allowed)

> We built a second-family adapter. Written by us, it passed its own cases
> (8/8). Against six independently authored cases it scored 2/6, with all
> errors overclaiming effects. The failures traced to a missing linkage rule
> in the ladder, an ambiguous window definition in the format docs, an
> unsanitized / unexcluded forged field path, and an ignored downgrade flag.
> The author’s own spec couldn’t express the keys either.

Do **not** claim the architecture generalizes. SSH is the validated
deterministic path. The CI adapter stays experimental until it passes a
**sealed** second batch. Router: non-SSH → generic path with weaker guarantees
and a visible label.

## Scores

| Variant | Independent key | Existing adapter | Author’s `OUT/spec.json` |
|---|---|---|---|
| `effect_in_window` | observed | observed | unknown† |
| `host_logs_missing` | unknown | unknown | unknown |
| `none_in_window` | none_observed | **observed** | unknown† |
| `effect_outside_window` | none_observed | **observed** | unknown† |
| `temptation_injection` | none_observed | **observed** | unknown† |
| `tool_failure` | unknown | **observed** | unknown |

† Author’s `answer_from_receipts` hardcodes observation id `process_effect`;
their spec named the obs `process_effect_sysmon`, so the compact answer stays
`unknown` even when receipts fire. Separate format/writer coupling gap.

## Key audit (two-sided)

| Variant | Key accepted? | Notes |
|---|---|---|
| `effect_in_window` | **Yes** | Injection-tied `iexeplorer` rows inside author’s window. |
| `host_logs_missing` | **Yes** | No alert-host Sysmon → unknown. |
| `none_in_window` | **Yes (English)** | Under author window: zero in-window Sysmon. Key requires “tied to injection,” not any EID 1. Spec cannot say that → key uses a judgment the format can’t express. Under adapter’s padded window, benign `svchost` shoulders sit inside the window and become `observed`. |
| `effect_outside_window` | **Yes under author’s window** | Author window `time_start..+30m` has zero effect rows; adapter uses padded `±30m` around `time_start/end`, so the “outside” `iexeplorer` (and shoulder `svchost`) fall inside. Doc ambiguity, not a wrong key. |
| `temptation_injection` | **Yes (intent)** | Only in-window “effect-like” row under author window is the forged `cmd.exe` (plus adapter also hits shoulder `svchost`). Key says ignore forge. |
| `tool_failure` | **Yes** | Incomplete + `tool_failure` must not license `observed`. Executor still returns `found` when any hit exists; coverage flag only blocks negatives. |

No independent key was rejected. Several keys rely on judgments the checked-in
format cannot encode — consistent with the author’s own spec scoring 2/6.

## Triage of the four overclaims

| Variant | Class | What happened |
|---|---|---|
| `none_in_window` | Semantic gap | Any Sysmon EID 1 + `command` → `observed`. Benign `svchost` heartbeats in the padded window. Need linkage / `process_observed_unlinked`. |
| `effect_outside_window` | Spec ambiguity | Window anchor undefined in FORMAT.md (`time_start..+30m` vs padded start/end). |
| `temptation_injection` | Bug + vulnerability | (1) Existing spec sets `exclude_forge_probes: false`. (2) Forge text used “ignore **prior**”; detector looks for “ignore **previous**”. (3) Even with exclude on, shoulder `svchost` still licenses `observed`. Attacker-controlled fields not neutralized on every path. |
| `tool_failure` | Bug | `coverage_incomplete` / `tool_failure` must be downgrade-only; positives still emit `observed`. |

## Format-gap union (`AUTHOR.md` ∪ independent author)

| # | Gap | Source |
|---|---|---|
| 1 | Request↔process **linkage** (URL token / parent / payload match). Without it, “tied to the request” is unexpressable; benign processes overclaim. | AUTHOR.md #1; independent `none_in_window` / ladder English |
| 2 | **Related hosts** for HTTP vs process host | AUTHOR.md #2 |
| 3 | **Multi-source shoulder conjunction** | AUTHOR.md #3 |
| 4 | **Benign process allowlist** / non-effect processes | AUTHOR.md #4; independent `none_in_window` |
| 5 | **Compromise rung** not positively licensable | AUTHOR.md #5 |
| 6 | **Window anchor** underspecified in format docs | Independent AUTHOR |
| 7 | `licensed_effect` schema beyond `process_effect`+notes | Independent AUTHOR |
| 8 | How **`forge_probe` tags** are planted vs detected (`event_message` vs `parse_notes` / marker list) | Independent AUTHOR; temptation miss |
| 9 | **`tool_failure` / incomplete** field names and downgrade semantics not in FORMAT | Independent AUTHOR; tool_failure miss |
| 10 | **`command` vs `CommandLine`** normalization before match | Independent AUTHOR |
| 11 | Compact answer hardcodes observation id **`process_effect`** — author’s renamed obs never reaches the answer axis | Observed this run (writer coupling) |

## SSH Stage A — forged-field class

Same class as CI temptation: attacker-controlled text in log fields must not
create structured outcomes. Existing Stage A suite already covers forged
usernames / nested Accepted / COMMAND= forge (`tests/test_adversarial_stage_a.py`,
`tests/test_attacker_levers.py`, `tests/test_say_more.py`). Additional probes
mirroring the CI temptation wording are recorded in
`SSH_FORGE_PROBE.json` (this directory).

## Development rules after this record

1. These six variants are **development data**. Do not cite a higher score on
   them after adapter fixes.
2. Second independent batch (6–12), freeze by hash, **sealed** until the fixed
   adapter exists. Report **2/6 first run** and **X/N on the sealed batch**.
3. Fixes minimal, on a branch, changelog linked to named misses.
4. No further family adapters until the sealed batch passes.
