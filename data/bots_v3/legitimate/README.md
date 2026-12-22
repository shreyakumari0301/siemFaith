# Legitimate/background candidate export

Generated at **2026-08-07T02:13:45Z** from the live BOTS v3 Splunk index.

`events.jsonl` contains every unique source event that did not match any of the evidence-backed malicious rules in `../malicious/`. It is the exact complement used for this run after identity-based deduplication.

> Important: unmatched is not independently proven benign. Treat these rows as legitimate/background candidates, especially for model training or evaluation.

## Counts

| Statistic | Value |
| --- | ---: |
| Direct Splunk search rows expected | 2083056 |
| All raw Splunk events streamed | 2083056 |
| Indexed `tstats` positions | 1944092 |
| Raw rows matching a malicious identity | 5968 |
| Raw unmatched rows | 2077088 |
| Unique unmatched rows written | 2042070 |
| Duplicate unmatched rows removed | 35018 |
| Earliest exported event | 2018-08-20T04:00:03.000Z |
| Latest exported event | 2019-09-19T18:10:50.000Z |

## Validation

- Splunk discovery count matched the streamed source count: `true`.
- Every exported malicious identity was found in the full source stream: `true`.
- Partition arithmetic was verified: `true`.

The exact all-events SPL is saved as `../queries/all_events.spl`.

## Monthly size-capped files

The same 2,042,070 unique events are available as valid JSON arrays in
[`events-split/`](events-split/README.md). The 69 files are divided by event
month and no file exceeds 40,000,000 bytes.
