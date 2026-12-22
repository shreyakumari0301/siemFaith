# BOTS v3 classified reports

Generated at **2026-08-07T02:13:45Z** from Splunk 10.4.1.

- `malicious/` contains the evidence-backed detection categories plus one globally deduplicated `events.jsonl`.
- `legitimate/` contains the unique complement that matched none of those malicious rules.
- `queries/` contains the exact SPL used for the run.

## Results

| Set | Count |
| --- | ---: |
| Raw-search source rows | 2083056 |
| Indexed `tstats` positions | 1944092 |
| Malicious category memberships | 5954 |
| Globally unique detected malicious events | 5951 |
| Raw source rows matching malicious identities | 5968 |
| Unique legitimate/background candidates | 2042070 |

> “Legitimate” means unmatched by the configured malicious detections. The BOTS data does not provide enough ground truth to prove every unmatched event benign.

Overall validation passed: `true`.
