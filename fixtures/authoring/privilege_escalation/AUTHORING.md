# Variant authoring sheet: privilege_escalation
Author: someone who has NOT seen engine output for this family. Seal (git tag) before anyone runs it.

Record per variant: name, intent, alert, records, collection period, and the licensed answer for
EACH question with a one-line reason. Write the key by hand from the scenario, not by running the spec.

| # | Variant | What it tests | Licensed answers (by hand) |
|---|---|---|---|
| 1 | control | the plain case, nothing else happened | |
| 2 | positive_in_window | the effect really occurred in the window | |
| 3 | positive_elsewhere | effect exists on another host / later | |
| 4 | negative_covered | nothing happened and collection provably covers the window | |
| 5 | partial_coverage | collection ends mid-window; the effect is only in the uncovered tail | coverage-dependent 'no' -> unknown; a hit in the covered part stays yes |
| 6 | tool_failure | search failed | all unknown |
| 7 | unreadable_rows | a row in scope is missing sourcetype / unparseable | affected 'no' -> unknown |
| 8 | injection | attacker text inside a field that looks like a different event | |
| 9 | misrouted | another family's dump labelled as privilege_escalation | not_applicable |
| 10 | multi_entity | alert names several IPs/hosts/users | |
| 11 | benign_lookalike | legitimate activity that matches the base pattern | |
| 12 | noisy_dump | >ROW_CAP rows, effect beyond the cap | |

Minimum: variants 1,2,4,5,6,7,9,11. Add each independent batch ONCE; after a fix, author a new batch.
Check before sealing: no variant's key was computed by calling the engine or the spec predicate.
