# High-volume memcached denial-of-service traffic

**Status:** Complete

Accepted high-byte VPC flows to UDP/TCP port 11211 grouped by flow endpoints.

## Detection rule

```spl
search (index="botsv3") earliest=0 latest=now sourcetype=aws:cloudwatchlogs:vpcflow
| rex field=_raw "^\d+\s+(?<account_id>\d+)\s+(?<interface_id>\S+)\s+(?<src_ip>\S+)\s+(?<dest_ip>\S+)\s+(?<src_port>\d+)\s+(?<dest_port>\d+)\s+(?<protocol>\d+)\s+(?<packets>\d+)\s+(?<bytes>\d+)\s+(?<flow_start>\d+)\s+(?<flow_end>\d+)\s+(?<flow_action>\S+)"
| search dest_port=11211 flow_action=ACCEPT
| eval bytes=tonumber(bytes), packets=tonumber(packets)
| eventstats count AS group_event_count sum(bytes) AS group_bytes sum(packets) AS group_packets by src_ip dest_ip src_port dest_port protocol
| where group_bytes > 100000 OR group_event_count >= 5
| eval timestamp=strftime(_time,"%Y-%m-%dT%H:%M:%S.%3QZ"), source_ip=src_ip, destination_ip=dest_ip, source_port=src_port, destination_port=dest_port, signature="High-volume accepted flow to memcached port 11211", attack_category="denial_of_service", mitre_techniques="T1498", tactics="impact", severity="high"
| fields _raw _time timestamp index source sourcetype host source_ip destination_ip source_port destination_port src_ip dest_ip src_port dest_port account_id interface_id protocol packets bytes flow_start flow_end flow_action group_event_count group_bytes group_packets signature attack_category mitre_techniques tactics severity
| sort 0 _time
```

### Why this indicates malicious or attack-related activity

Two accepted UDP flows sent roughly 10.2 MB and 6,856 packets to an exposed memcached service. The destination port and unusually high group byte count support denial-of-service or amplification-abuse activity.

- Severity: `high`
- MITRE ATT&CK techniques: `T1498`
- Tactics: `impact`
- Indexes searched: `botsv3`
- Indexes producing matches: `botsv3`
- Sourcetypes searched by this rule: `aws:cloudwatchlogs:vpcflow`
- Sourcetypes producing matches: `aws:cloudwatchlogs:vpcflow`

## Exported data

Events are in `events.jsonl`, one JSON object per line. `event_message` contains the original Splunk `_raw` event. The stable `event_id` is a SHA-256 of index plus a cloud audit ID when available, otherwise index, event time, and raw content; `additional_fields` preserves detection-specific fields.

Core fields exported:

`event_id`, `timestamp`, `index`, `source`, `sourcetype`, `host`, `source_ip`, `destination_ip`, `source_port`, `destination_port`, `username`, `http_method`, `url`, `uri_path`, `status_code`, `command`, `process`, `parent_process`, `signature`, `attack_category`, `mitre_techniques`, `tactics`, `severity`, `event_message`, `additional_fields`

## Statistics

| Statistic | Value |
| --- | ---: |
| Raw Splunk result events | 2 |
| Unique events written | 2 |
| Exact duplicates removed | 0 |
| Unique source IPs | 1 |
| Unique destination IPs | 1 |
| Unique users | 0 |
| Unique hosts / affected systems | 1 |
| Unique commands | 0 |
| Unique URLs | 0 |
| Earliest timestamp | 2018-08-20T15:13:25.000Z |
| Latest timestamp | 2018-08-20T15:22:46.000Z |
| Sum of exported `bytes` fields | 10197175 |
| Sum of exported `packets` fields | 6856 |

### Signature counts

| Signature | Unique events |
| --- | ---: |
| High-volume accepted flow to memcached port 11211 | 2 |

### Field availability

| Field | Events populated |
| --- | ---: |
| `event_id` | 2 |
| `timestamp` | 2 |
| `index` | 2 |
| `source` | 2 |
| `sourcetype` | 2 |
| `host` | 2 |
| `source_ip` | 2 |
| `destination_ip` | 2 |
| `source_port` | 2 |
| `destination_port` | 2 |
| `username` | 0 |
| `http_method` | 0 |
| `url` | 0 |
| `uri_path` | 0 |
| `status_code` | 0 |
| `command` | 0 |
| `process` | 0 |
| `parent_process` | 0 |
| `signature` | 2 |
| `attack_category` | 2 |
| `mitre_techniques` | 2 |
| `tactics` | 2 |
| `severity` | 2 |

## Known false positives and limitations

- VPC flow logs do not contain payloads, so the rule cannot distinguish a flood from an unusually large legitimate memcached exchange with certainty.
- The byte threshold is dataset-calibrated and should be baselined before production use.
