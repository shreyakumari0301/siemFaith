# External and internal reconnaissance

**Status:** Complete

GuardDuty port-probe evidence, high-volume external HTTP enumeration, and hdoor.exe internal port scanning.

## Detection rule

```spl
search (index="botsv3") earliest=0 latest=now sourcetype=aws:cloudwatch:guardduty
| spath path=detail.type output=finding_type
| spath path=detail.title output=finding_title
| spath path=detail.severity output=finding_severity
| spath path=detail.service.action.portProbeAction.portProbeDetails{}.remoteIpDetails.ipAddressV4 output=remote_ip
| spath path=detail.service.action.portProbeAction.portProbeDetails{}.localPortDetails.port output=local_port
| spath path=detail.resource.instanceDetails.networkInterfaces{}.privateIpAddress output=private_ip
| eval source_ip=remote_ip, destination_ip=private_ip, destination_port=local_port, signature="GuardDuty unprotected-port probe", mitre_techniques="T1595.002", severity="medium"
| append
    [ search (index="botsv3") earliest=0 latest=now sourcetype=stream:http http_user_agent="__main__/0.2"
      | eventstats count AS scanner_event_count dc(uri_path) AS scanner_unique_paths by src_ip dest_ip site http_user_agent
      | where scanner_event_count >= 50 AND scanner_unique_paths >= 8
      | eval source_ip=src_ip, destination_ip=dest_ip, source_port=src_port, destination_port=dest_port, signature="High-volume external HTTP scanner", mitre_techniques="T1595.002", severity="medium" ]
| append
    [ search (index="botsv3") earliest=0 latest=now sourcetype=xmlwineventlog:microsoft-windows-sysmon/operational hdoor.exe
      | rex field=_raw "<EventID>(?<event_id>\d+)</EventID>"
      | rex field=_raw "<Data Name='Image'>(?<process_path>[^<]+)"
      | rex field=_raw "<Data Name='CommandLine'>(?<command_line>[^<]+)"
      | rex field=_raw "<Data Name='User'>(?<process_user>[^<]+)"
      | rex field=_raw "<Data Name='SourceIp'>(?<source_ip>[^<]+)"
      | rex field=_raw "<Data Name='SourcePort'>(?<source_port>[^<]+)"
      | rex field=_raw "<Data Name='DestinationIp'>(?<destination_ip>[^<]+)"
      | rex field=_raw "<Data Name='DestinationPort'>(?<destination_port>[^<]+)"
      | where event_id IN ("1","3") AND match(process_path,"(?i)hdoor[.]exe$")
      | eval user_name=process_user, process=process_path, command=command_line, signature=if(event_id="1","hdoor internal range-scan process","hdoor internal port-scan connection"), mitre_techniques="T1046", severity="high" ]
| eval timestamp=strftime(_time,"%Y-%m-%dT%H:%M:%S.%3QZ"), url=if(isnotnull(uri_path),site . uri_path,null()), attack_category="reconnaissance", tactics="reconnaissance,discovery"
| fields _raw _time timestamp index source sourcetype host source_ip destination_ip source_port destination_port src_ip dest_ip src_port dest_port user_name process_user process command process_path command_line event_id http_method url uri_path status http_user_agent scanner_event_count scanner_unique_paths finding_type finding_title finding_severity remote_ip local_port private_ip signature attack_category mitre_techniques tactics severity bytes packets site
| sort 0 _time
```

### Why this indicates malicious or attack-related activity

GuardDuty explicitly classified an unprotected-port probe; one external scanner user agent enumerated ten paths at high volume; and hdoor.exe launched a range scan followed by connections to six internal systems across ten service ports.

- Severity: `medium`
- MITRE ATT&CK techniques: `T1595.002`, `T1046`
- Tactics: `reconnaissance`, `discovery`
- Indexes searched: `botsv3`
- Indexes producing matches: `botsv3`
- Sourcetypes searched by this rule: `aws:cloudwatch:guardduty`, `stream:http`, `xmlwineventlog:microsoft-windows-sysmon/operational`
- Sourcetypes producing matches: `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`, `aws:cloudwatch:guardduty`, `stream:http`

## Exported data

Events are in `events.jsonl`, one JSON object per line. `event_message` contains the original Splunk `_raw` event. The stable `event_id` is a SHA-256 of index plus a cloud audit ID when available, otherwise index, event time, and raw content; `additional_fields` preserves detection-specific fields.

Core fields exported:

`event_id`, `timestamp`, `index`, `source`, `sourcetype`, `host`, `source_ip`, `destination_ip`, `source_port`, `destination_port`, `username`, `http_method`, `url`, `uri_path`, `status_code`, `command`, `process`, `parent_process`, `signature`, `attack_category`, `mitre_techniques`, `tactics`, `severity`, `event_message`, `additional_fields`

## Statistics

| Statistic | Value |
| --- | ---: |
| Raw Splunk result events | 218 |
| Unique events written | 218 |
| Exact duplicates removed | 0 |
| Unique source IPs | 3 |
| Unique destination IPs | 8 |
| Unique users | 1 |
| Unique hosts / affected systems | 3 |
| Unique commands | 1 |
| Unique URLs | 10 |
| Earliest timestamp | 2018-08-20T10:43:10.000Z |
| Latest timestamp | 2018-08-20T14:04:02.640Z |
| Sum of exported `bytes` fields | 4214378 |

### Signature counts

| Signature | Unique events |
| --- | ---: |
| GuardDuty unprotected-port probe | 1 |
| High-volume external HTTP scanner | 197 |
| hdoor internal port-scan connection | 19 |
| hdoor internal range-scan process | 1 |

### Field availability

| Field | Events populated |
| --- | ---: |
| `event_id` | 218 |
| `timestamp` | 218 |
| `index` | 218 |
| `source` | 218 |
| `sourcetype` | 218 |
| `host` | 218 |
| `source_ip` | 217 |
| `destination_ip` | 217 |
| `source_port` | 216 |
| `destination_port` | 217 |
| `username` | 20 |
| `http_method` | 197 |
| `url` | 197 |
| `uri_path` | 197 |
| `status_code` | 197 |
| `command` | 1 |
| `process` | 20 |
| `parent_process` | 0 |
| `signature` | 218 |
| `attack_category` | 218 |
| `mitre_techniques` | 218 |
| `tactics` | 218 |
| `severity` | 218 |

## Known false positives and limitations

- GuardDuty and scanner signatures are vendor/scenario dependent.
- Authorized vulnerability scanners can produce the same HTTP and port-scan patterns.
- hdoor network connections show scanning, not successful lateral movement.
