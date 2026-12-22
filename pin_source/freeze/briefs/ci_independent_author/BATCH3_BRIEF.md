# Batch 3 — observed-effect variants (sealed)

Write **4 variants** under `freeze/briefs/ci_independent_author/OUT_BATCH3/`,
**each with a real observed process effect** (`process_effect: observed`).

Inputs only: `FORMAT.md`, `PACKET/`, this file. Do not open `OUT/`,
`OUT_BATCH2/`, any report, `poc/**`, or `data/families/command_injection/**`.

Vary how the effect shows up, for example: a shell spawned by the web service;
a command line that carries the request payload; an effect close to (but inside)
the window edge; an observed effect alongside benign process noise and forged
attacker text. Keys must follow the English question (process on the target host,
in the window, tied to the request).

Deliver `variants/<name>/{alert.json,surrounding_logs.json,meta.json,licensed_effect.json}`,
`MANIFEST.json` (sha256 + bytes for every file except MANIFEST itself), `AUTHOR.md`.
Stop after the manifest. Do not run any adapter. Do not commit.
