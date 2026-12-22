# Command-and-control and reverse-shell traffic

**Status:** Complete

Network and process telemetry tied to the incident C2 IP, including HTTPS beaconing, port 3333 traffic, and a netcat reverse shell on port 8088.

## Detection rule

```spl
| multisearch
    [ search (index="botsv3") earliest=0 latest=now (sourcetype=stream:tcp OR sourcetype=stream:http) (src_ip="45.77.53.176" OR dest_ip="45.77.53.176")
      | eval source_ip=src_ip, destination_ip=dest_ip, source_port=src_port, destination_port=dest_port, signature=case(src_port=8088 OR dest_port=8088,"Reverse-shell C2 stream on TCP/8088",src_port=3333 OR dest_port=3333,"C2 stream on TCP/3333",true(),"Incident C2 IP stream telemetry"), mitre_techniques="T1071.001", severity="critical" ]
    [ search (index="botsv3") earliest=0 latest=now sourcetype=osquery:results "45.77.53.176" "8088"
      | spath path=columns.path output=process_path
      | spath path=columns.cmdline output=command_line
      | spath path=decorations.username output=process_user
      | where match(process_path,"(?i)/nc(?:\.|$)") AND match(command_line,"45\.77\.53\.176.*8088")
      | eval user_name=process_user, destination_ip="45.77.53.176", destination_port=8088, process=process_path, command=command_line, signature="Netcat reverse-shell process to incident C2", mitre_techniques="T1059.004", severity="critical" ]
    [ search (index="botsv3") earliest=0 latest=now sourcetype=cisco:asa "45.77.53.176/8088" ("Built outbound TCP connection" OR "Teardown TCP connection")
      | rex field=_raw "outside:(?<external_ip>\d+\.\d+\.\d+\.\d+)/(?<external_port>\d+)"
      | rex field=_raw "inside:(?<internal_ip>\d+\.\d+\.\d+\.\d+)/(?<internal_port>\d+)"
      | rex field=_raw "bytes (?<bytes>\d+)"
      | eval source_ip=internal_ip, destination_ip=external_ip, source_port=internal_port, destination_port=external_port, signature="Firewall-observed reverse-shell C2 connection", mitre_techniques="T1059.004", severity="critical" ]
| eval timestamp=strftime(_time,"%Y-%m-%dT%H:%M:%S.%3QZ"), url=if(isnotnull(uri_path),site . uri_path,null()), attack_category="command_and_control", tactics="command-and-control,execution"
| fields _raw _time timestamp index source sourcetype host source_ip destination_ip source_port destination_port src_ip dest_ip src_port dest_port user_name process_user process command process_path command_line http_method url uri_path status http_user_agent signature attack_category mitre_techniques tactics severity bytes packets protocol site external_ip external_port internal_ip internal_port
| sort 0 _time
```

### Why this indicates malicious or attack-related activity

The external IP is recovered from the injected reverse-shell command and appears in sustained stream telemetry from compromised endpoints. Osquery records netcat connecting to the same host/port, and ASA records the matching outbound connection lifecycle.

- Severity: `critical`
- MITRE ATT&CK techniques: `T1071.001`, `T1059.004`
- Tactics: `command-and-control`, `execution`
- Indexes searched: `botsv3`
- Indexes producing matches: `botsv3`
- Sourcetypes searched by this rule: `stream:tcp`, `stream:http`, `osquery:results`, `cisco:asa`
- Sourcetypes producing matches: `cisco:asa`, `osquery:results`, `stream:http`, `stream:tcp`

## Exported data

Events are in `events.jsonl`, one JSON object per line. `event_message` contains the original Splunk `_raw` event. The stable `event_id` is a SHA-256 of index plus a cloud audit ID when available, otherwise index, event time, and raw content; `additional_fields` preserves detection-specific fields.

Core fields exported:

`event_id`, `timestamp`, `index`, `source`, `sourcetype`, `host`, `source_ip`, `destination_ip`, `source_port`, `destination_port`, `username`, `http_method`, `url`, `uri_path`, `status_code`, `command`, `process`, `parent_process`, `signature`, `attack_category`, `mitre_techniques`, `tactics`, `severity`, `event_message`, `additional_fields`

## Statistics

| Statistic | Value |
| --- | ---: |
| Raw Splunk result events | 4969 |
| Unique events written | 4969 |
| Exact duplicates removed | 0 |
| Unique source IPs | 4 |
| Unique destination IPs | 2 |
| Unique users | 1 |
| Unique hosts / affected systems | 4 |
| Unique commands | 1 |
| Unique URLs | 1 |
| Earliest timestamp | 2018-08-20T10:01:07.283Z |
| Latest timestamp | 2018-08-20T11:59:51.256Z |
| Sum of exported `bytes` fields | 18883793 |

### Signature counts

| Signature | Unique events |
| --- | ---: |
| C2 stream on TCP/3333 | 2 |
| Firewall-observed reverse-shell C2 connection | 3 |
| Incident C2 IP stream telemetry | 4958 |
| Netcat reverse-shell process to incident C2 | 2 |
| Reverse-shell C2 stream on TCP/8088 | 4 |

### Field availability

| Field | Events populated |
| --- | ---: |
| `event_id` | 4969 |
| `timestamp` | 4969 |
| `index` | 4969 |
| `source` | 4969 |
| `sourcetype` | 4969 |
| `host` | 4969 |
| `source_ip` | 4964 |
| `destination_ip` | 4969 |
| `source_port` | 4964 |
| `destination_port` | 4966 |
| `username` | 2 |
| `http_method` | 1 |
| `url` | 2 |
| `uri_path` | 2 |
| `status_code` | 3 |
| `command` | 2 |
| `process` | 2 |
| `parent_process` | 0 |
| `signature` | 4969 |
| `attack_category` | 4969 |
| `mitre_techniques` | 4969 |
| `tactics` | 4969 |
| `severity` | 4969 |

## Known false positives and limitations

- The rule is an incident-specific IOC match and must be refreshed for other datasets.
- Layered stream telemetry can represent the same connection at TCP and HTTP levels; those are retained as distinct source events.
- IP reassignment could make this IOC stale outside the historical dataset.
