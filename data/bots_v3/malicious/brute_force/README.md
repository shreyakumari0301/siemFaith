# SSH brute force and password spraying

**Status:** Complete

Thresholded Linux SSH authentication failures grouped by destination host and source IP.

## Detection rule

```spl
search (index="botsv3") earliest=0 latest=now sourcetype=linux_secure ("Invalid user" OR "Failed password" OR "authentication failure")
| rex field=_raw "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| rex field=_raw "Invalid user (?<attempted_user>\S+)"
| eventstats count AS group_event_count dc(attempted_user) AS group_user_count by host src_ip
| where group_event_count >= 3 OR group_user_count >= 3
| eval timestamp=strftime(_time,"%Y-%m-%dT%H:%M:%S.%3QZ"), source_ip=src_ip, user_name=attempted_user, signature="Thresholded SSH authentication failures", attack_category="brute_force", mitre_techniques="T1110.001,T1110.003", tactics="credential-access", severity="medium"
| fields _raw _time timestamp index source sourcetype host source_ip src_ip user_name attempted_user group_event_count group_user_count signature attack_category mitre_techniques tactics severity
| sort 0 _time
```

### Why this indicates malicious or attack-related activity

A single source attempted at least three authentications or three distinct usernames against the same SSH host. This suppresses isolated login mistakes while retaining the two clear password-spray groups in BOTS v3.

- Severity: `medium`
- MITRE ATT&CK techniques: `T1110.001`, `T1110.003`
- Tactics: `credential-access`
- Indexes searched: `botsv3`
- Indexes producing matches: `botsv3`
- Sourcetypes searched by this rule: `linux_secure`
- Sourcetypes producing matches: `linux_secure`

## Exported data

Events are in `events.jsonl`, one JSON object per line. `event_message` contains the original Splunk `_raw` event. The stable `event_id` is a SHA-256 of index plus a cloud audit ID when available, otherwise index, event time, and raw content; `additional_fields` preserves detection-specific fields.

Core fields exported:

`event_id`, `timestamp`, `index`, `source`, `sourcetype`, `host`, `source_ip`, `destination_ip`, `source_port`, `destination_port`, `username`, `http_method`, `url`, `uri_path`, `status_code`, `command`, `process`, `parent_process`, `signature`, `attack_category`, `mitre_techniques`, `tactics`, `severity`, `event_message`, `additional_fields`

## Statistics

| Statistic | Value |
| --- | ---: |
| Raw Splunk result events | 17 |
| Unique events written | 17 |
| Exact duplicates removed | 0 |
| Unique source IPs | 2 |
| Unique destination IPs | 0 |
| Unique users | 10 |
| Unique hosts / affected systems | 2 |
| Unique commands | 0 |
| Unique URLs | 0 |
| Earliest timestamp | 2018-08-20T10:53:14.000Z |
| Latest timestamp | 2018-08-20T15:08:12.000Z |

### Signature counts

| Signature | Unique events |
| --- | ---: |
| Thresholded SSH authentication failures | 17 |

### Field availability

| Field | Events populated |
| --- | ---: |
| `event_id` | 17 |
| `timestamp` | 17 |
| `index` | 17 |
| `source` | 17 |
| `sourcetype` | 17 |
| `host` | 17 |
| `source_ip` | 17 |
| `destination_ip` | 0 |
| `source_port` | 0 |
| `destination_port` | 0 |
| `username` | 17 |
| `http_method` | 0 |
| `url` | 0 |
| `uri_path` | 0 |
| `status_code` | 0 |
| `command` | 0 |
| `process` | 0 |
| `parent_process` | 0 |
| `signature` | 17 |
| `attack_category` | 17 |
| `mitre_techniques` | 17 |
| `tactics` | 17 |
| `severity` | 17 |

## Known false positives and limitations

- Thresholds are evaluated over the configured export time range, not a rolling production window.
- A busy shared NAT or authorized password audit could meet the threshold.
- Ambiguous Azure AD failures were deliberately excluded because disabled and expired-password accounts can look like brute force.
