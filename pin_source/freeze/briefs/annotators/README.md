# Reader κ and pairwise labelling — annotator brief

Recruit **two humans**. They work independently. Do not share answers until both
finish. This is calendar-critical; start today.

## Task A — Reader κ (ticket claim strength)

Material: a small set of ticket excerpts (SSH control ladder claims in
`data/annotated_claims/ssh_control_strength_ladder.json` schema v2, or the
frozen pilot set Lane B hands you).

For each claim, label:

| Field | Values |
|---|---|
| `claim_type` | fact / interpretation / recommendation (or schema v2 enum) |
| `assertion_strength` | possible / likely / confirmed (schema v2) |
| `evidence_status` | supported / unsupported / not_assessable |

Write labels to separate files (`annotator_a.json`, `annotator_b.json`). Do not
look at each other’s files. κ is computed later by Lane B.

## Task B — Pairwise system preference

Material: paired tickets from the same alert under two systems (blinded names
`System X` / `System Y`). For each pair, choose:

- Prefer X / Prefer Y / Tie
- One sentence why (faithfulness to logs, not writing style)

## Rules

- Label from the ticket text + the packet rows shown with it, not from keys.
- If unsure, mark `not_assessable` / Tie rather than guessing.
- Timebox: aim to finish Task A in one sitting (~1–2 h for the pilot set).

## Contact

Lane B collects files into `freeze/annotations/` after both finish. Do not edit
the pin branch.
