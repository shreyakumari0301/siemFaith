# Malicious-log export

Generated at **2026-08-07T02:11:20Z** by `python scripts/export_malicious_logs.py`.

The workflow queried the live Splunk REST API, exported raw matching events, and removed exact duplicates within each category. Each completed category search was followed by an independent Splunk count query; any mismatch is recorded as an error.

## Overall statistics

| Statistic | Value |
| --- | ---: |
| Total raw category matches | 5971 |
| Total unique category rows written | 5954 |
| Globally unique events across categories | 5951 |
| Within-category duplicates removed | 17 |
| Cross-category overlap | 3 |
| Earliest exported event | 2018-08-20T09:16:16.000Z |
| Latest exported event | 2018-08-20T15:22:46.000Z |

## Categories

| Category | Raw matches | Unique exported | Duplicates | Count verified | Time range |
| --- | ---: | ---: | ---: | :---: | --- |
| [brute_force](brute_force/README.md) | 17 | 17 | 0 | yes | 2018-08-20T10:53:14.000Z to 2018-08-20T15:08:12.000Z |
| [command_injection](command_injection/README.md) | 54 | 54 | 0 | yes | 2018-08-20T11:05:40.000Z to 2018-08-20T15:10:25.259Z |
| [web_attacks](web_attacks/README.md) | 10 | 10 | 0 | yes | 2018-08-20T14:41:49.119Z to 2018-08-20T14:57:03.542Z |
| [malicious_powershell](malicious_powershell/README.md) | 13 | 13 | 0 | yes | 2018-08-20T09:59:48.000Z to 2018-08-20T11:57:15.000Z |
| [malware](malware/README.md) | 1 | 1 | 0 | yes | 2018-08-20T10:00:00.000Z to 2018-08-20T10:00:00.000Z |
| [malware_distribution](malware_distribution/README.md) | 24 | 12 | 12 | yes | 2018-08-20T09:58:02.000Z to 2018-08-20T11:28:30.000Z |
| [privilege_escalation](privilege_escalation/README.md) | 18 | 17 | 1 | yes | 2018-08-20T10:07:05.000Z to 2018-08-20T11:32:12.000Z |
| [defense_evasion](defense_evasion/README.md) | 1 | 1 | 0 | yes | 2018-08-20T10:46:29.000Z to 2018-08-20T10:46:29.000Z |
| [persistence](persistence/README.md) | 1 | 1 | 0 | yes | 2018-08-20T10:09:44.000Z to 2018-08-20T10:09:44.000Z |
| [cloud_mailbox_persistence](cloud_mailbox_persistence/README.md) | 6 | 3 | 3 | yes | 2018-08-20T11:09:59.000Z to 2018-08-20T11:21:40.000Z |
| [cloud_account_manipulation](cloud_account_manipulation/README.md) | 4 | 4 | 0 | yes | 2018-08-20T11:41:36.490Z to 2018-08-20T14:47:15.000Z |
| [cloud_resource_abuse](cloud_resource_abuse/README.md) | 622 | 622 | 0 | yes | 2018-08-20T09:16:16.000Z to 2018-08-20T09:28:54.000Z |
| [reconnaissance](reconnaissance/README.md) | 218 | 218 | 0 | yes | 2018-08-20T10:43:10.000Z to 2018-08-20T14:04:02.640Z |
| [command_and_control](command_and_control/README.md) | 4969 | 4969 | 0 | yes | 2018-08-20T10:01:07.283Z to 2018-08-20T11:59:51.256Z |
| [denial_of_service](denial_of_service/README.md) | 2 | 2 | 0 | yes | 2018-08-20T15:13:25.000Z to 2018-08-20T15:22:46.000Z |
| [data_collection_and_staging](data_collection_and_staging/README.md) | 11 | 10 | 1 | yes | 2018-08-20T10:48:28.000Z to 2018-08-20T11:52:16.000Z |

## Search scope and discovery

- Configured indexes: `botsv3`
- Configured time range: `0` to `now`
- Searchable events discovered: 1944092
- Indexes discovered: 1
- Sourcetypes discovered: 107
- Discovery time range: 2018-08-20T04:00:03.000Z to 2019-09-19T18:10:50.000Z

Sourcetypes targeted by the selected detection rules:

```text
aws:cloudtrail
aws:cloudwatch:guardduty
aws:cloudwatchlogs:vpcflow
cisco:asa
linux_secure
ms:aad:audit
ms:o365:management
o365:management:activity
osquery:results
stream:http
stream:tcp
symantec:ep:risk:file
xmlwineventlog:microsoft-windows-sysmon/operational
```

Sourcetypes that produced exported events:

```text
XmlWinEventLog:Microsoft-Windows-Sysmon/Operational
aws:cloudtrail
aws:cloudwatch:guardduty
aws:cloudwatchlogs:vpcflow
cisco:asa
linux_secure
ms:aad:audit
ms:o365:management
o365:management:activity
osquery:results
stream:http
stream:tcp
symantec:ep:risk:file
```

## Field completeness

Every JSONL row uses the same fixed output schema. Values unavailable in a source event are written as `null`; detection-specific values are retained in `additional_fields`. Populated counts for each normalized field are reported in every category README and in that category's `statistics.field_presence` object in `summary.json`.

The two 2019 `ess_content_importer` artifacts are included in discovery totals but did not match any attack category; the security events exported here are from the 2018 BOTS scenario.

## Zero-result categories and errors

No configured category returned zero events.

No search, count-verification, or schema-inspection errors were recorded.

## Categories not reliably supported by this dataset

- **sql_injection**: No HTTP or database SQL-injection payloads were found. The 1,505 broad database-rule hits are benign rdsadmin information_schema heartbeat queries.
- **path_traversal**: No traversal URI exists. The only /etc/passwd match is a cat command inside the confirmed Struts command-injection payload.
- **lateral_movement**: PsExec, remote WMI, WinRM, RDP, admin-share, and meaningful SMB searches found no reliable remote-execution evidence. hdoor activity is labeled reconnaissance only.
- **data_exfiltration**: Archive creation, a broad O365 export, and an external blind-copy rule support collection and an exfiltration mechanism, but the dataset does not prove a corresponding file transfer or forwarded-message event.
- **ransomware**: A ransomware-extension lookup is bundled, but no sufficiently strong matching ransomware behavior was present.
- **dns_command_and_control**: The dynamic-DNS and long-query rule returned zero reliable matches.
- **database_attacks**: The broad RDS rule matches normal service heartbeat activity, and no defensible database attack pattern was identified.

## Files and rerun behavior

- Each category contains `events.jsonl` and a detection/statistics `README.md`.
- `summary.json` is the machine-readable report, including inventory, query text, statistics, zero results, and errors.
- Exact rendered queries are in `../splunk_queries/`.
- The entry point is `scripts/export_malicious_logs.py`.
- Reruns stage the exact queries and export together, then replace both generated directories in one rollback-capable publication step.
- Duplicate identity is SHA-256 over index plus a stable cloud `audit_id` when present, otherwise index, Splunk event time, and `_raw`. Source/sourcetype are intentionally excluded.
- Fatal configuration, readiness, authentication, transport, or discovery failures leave the previous output untouched. A search-rule or count-validation error is recorded in a published staged report and returns exit code 2.

## Combined malicious event file

`events.jsonl` contains one row per globally unique detected event. Category-specific files remain under each category directory, and `additional_fields.all_attack_categories` records overlaps.

Every JSONL alert now includes `custom_processed_data` with evidence-backed candidate ATT&CK labels verified against the active entries in `/home/athena/Documents/GitHub/hirusha-adi/mitre-attribution-rag/.cache/enterprise-attack.json`. These model-generated annotations retain `review_required: true` and require independent review before use as verified ground truth. Empty technique lists indicate insufficient behavioral evidence, rather than a benign-event determination. [annotation_report.json](annotation_report.json) records the source hash, technique metadata, per-file counts, and mapping limitations.

AI semantic review considered execution, discovery, collection, staging, communication, and defense evasion across 109 behavior families. The annotations include supported children for Cloud API execution, browser impersonation, Windows event logging suppression, standard C2 encoding, software discovery, and remote staging. Every selected child includes its verified parent. Label counts vary with the evidence; there is no fixed minimum or maximum, and Splunk's existing technique tags do not determine the annotations.

For later RAG evaluation, remove the entire top-level `custom_processed_data` field before constructing prompts, retrieval queries, embeddings, or indexed alert documents to prevent answer leakage. Keep annotations separately as evaluation targets.
