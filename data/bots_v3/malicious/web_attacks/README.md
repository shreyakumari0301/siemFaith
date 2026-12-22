# PHP web-shell capability probes

**Status:** Complete

HTTP requests attempting to execute a PHP die(md5(...)) expression across likely web-shell paths.

## Detection rule

```spl
search (index="botsv3") earliest=0 latest=now sourcetype=stream:http "cmd=die(md5"
| eval timestamp=strftime(_time,"%Y-%m-%dT%H:%M:%S.%3QZ"), source_ip=src_ip, destination_ip=dest_ip, source_port=src_port, destination_port=dest_port, url=site . uri_path . if(isnotnull(uri_query) AND uri_query!="","?" . uri_query,""), signature="PHP arbitrary-code-execution capability probe", attack_category="web_attacks", mitre_techniques="T1190,T1595.002", tactics="reconnaissance,initial-access", severity="medium"
| fields _raw _time timestamp index source sourcetype host source_ip destination_ip source_port destination_port src_ip dest_ip src_port dest_port http_method url uri_path uri_query status http_user_agent signature attack_category mitre_techniques tactics severity site bytes bytes_in bytes_out
| sort 0 _time
```

### Why this indicates malicious or attack-related activity

The payload is a common active probe for arbitrary PHP execution rather than normal application input. All matching BOTS responses are 404, so these are labeled attack attempts rather than successful compromise.

- Severity: `medium`
- MITRE ATT&CK techniques: `T1190`, `T1595.002`
- Tactics: `reconnaissance`, `initial-access`
- Indexes searched: `botsv3`
- Indexes producing matches: `botsv3`
- Sourcetypes searched by this rule: `stream:http`
- Sourcetypes producing matches: `stream:http`

## Exported data

Events are in `events.jsonl`, one JSON object per line. `event_message` contains the original Splunk `_raw` event. The stable `event_id` is a SHA-256 of index plus a cloud audit ID when available, otherwise index, event time, and raw content; `additional_fields` preserves detection-specific fields.

Core fields exported:

`event_id`, `timestamp`, `index`, `source`, `sourcetype`, `host`, `source_ip`, `destination_ip`, `source_port`, `destination_port`, `username`, `http_method`, `url`, `uri_path`, `status_code`, `command`, `process`, `parent_process`, `signature`, `attack_category`, `mitre_techniques`, `tactics`, `severity`, `event_message`, `additional_fields`

## Statistics

| Statistic | Value |
| --- | ---: |
| Raw Splunk result events | 10 |
| Unique events written | 10 |
| Exact duplicates removed | 0 |
| Unique source IPs | 2 |
| Unique destination IPs | 1 |
| Unique users | 0 |
| Unique hosts / affected systems | 1 |
| Unique commands | 0 |
| Unique URLs | 5 |
| Earliest timestamp | 2018-08-20T14:41:49.119Z |
| Latest timestamp | 2018-08-20T14:57:03.542Z |
| Sum of exported `bytes` fields | 6494 |

### Signature counts

| Signature | Unique events |
| --- | ---: |
| PHP arbitrary-code-execution capability probe | 10 |

### Field availability

| Field | Events populated |
| --- | ---: |
| `event_id` | 10 |
| `timestamp` | 10 |
| `index` | 10 |
| `source` | 10 |
| `sourcetype` | 10 |
| `host` | 10 |
| `source_ip` | 10 |
| `destination_ip` | 10 |
| `source_port` | 10 |
| `destination_port` | 10 |
| `username` | 0 |
| `http_method` | 10 |
| `url` | 10 |
| `uri_path` | 10 |
| `status_code` | 10 |
| `command` | 0 |
| `process` | 0 |
| `parent_process` | 0 |
| `signature` | 10 |
| `attack_category` | 10 |
| `mitre_techniques` | 10 |
| `tactics` | 10 |
| `severity` | 10 |

## Known false positives and limitations

- The 404 status indicates the tested paths were not found; do not use these rows as successful web-shell ground truth.
- Only the exact PHP capability-probe family present in the dataset is covered.
