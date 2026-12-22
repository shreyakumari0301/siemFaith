# OUT_BATCH3 — sealed

| | |
|---|---|
| Path | `freeze/briefs/ci_independent_author/OUT_BATCH3/` |
| MANIFEST.json sha256 | `4a6a115d1e57b15ce273a928be0318d6b34672a7d35e89273c13ad71055d0f25` |
| n variants | 4 (all keyed `observed`, by brief design) |
| Purpose | Fix the one-observed imbalance in batch 2; under-claiming evidence |
| Status | **Sealed.** Not mounted in the fix worktree. Score once with batch 2 under `ONE_SHOT_PROTOCOL.md`. |

## Caveats to report with any score

- Same author lineage as batches 1–2 (agent run, likely same model family).
- The author **moved the alert host** from `FYODOR-L` (the attacking client in the
  packet) to a target web server `WEB01`, and assumed `WEB01` = `192.168.9.30`.
  Batch 3 therefore tests a cleaner envelope than batches 1–2, where the alert
  host is the client. Report batch 3 separately as well as pooled.
- Because every key is `observed`, constant baselines are degenerate here
  (always-`observed` = 4/4). Batch 3 is for recall on observed and for overclaim
  context only when pooled; never cite its accuracy alone.
- Author’s format gaps (10) in `OUT_BATCH3/AUTHOR.md`; headline: alert host ≠
  target host, no host↔IP map, Windows-only process parser, no way to express
  “tied to the request”, window bounds undefined, HTTP shoulders live on the
  sensor host.
