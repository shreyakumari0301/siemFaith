# Encoded and hidden malicious PowerShell

**Status:** Complete

Sysmon process-creation events where powershell.exe itself runs encoded, hidden, non-interactive, IEX, download, AMSI-bypass, or script-block-bypass content.

## Detection rule

```spl
search (index="botsv3") earliest=0 latest=now sourcetype=xmlwineventlog:microsoft-windows-sysmon/operational powershell
| rex field=_raw "<EventID>(?<event_id>\d+)</EventID>"
| rex field=_raw "<Data Name='Image'>(?<process_path>[^<]+)"
| rex field=_raw "<Data Name='CommandLine'>(?<command_line>[^<]+)"
| rex field=_raw "<Data Name='ParentImage'>(?<parent_process_path>[^<]+)"
| rex field=_raw "<Data Name='User'>(?<process_user>[^<]+)"
| rex field=_raw "<Data Name='ProcessId'>(?<process_id>[^<]+)"
| where event_id="1" AND match(process_path,"(?i)powershell(?:_ise)?[.]exe$") AND match(command_line,"(?i)(?:\s-(?:enc|encodedcommand|nop|noni)(?:\s|$)|\s-w(?:indowstyle)?\s+hidden(?:\s|$)|\biex\b|downloadstring|amsiutils|scriptblocklogging)")
| eval timestamp=strftime(_time,"%Y-%m-%dT%H:%M:%S.%3QZ"), user_name=process_user, process=process_path, command=command_line, parent_process=parent_process_path, signature="Encoded/hidden PowerShell or Empire-style stager", attack_category="malicious_powershell", mitre_techniques="T1059.001,T1027,T1562.001", tactics="execution,defense-evasion", severity="high"
| fields _raw _time timestamp index source sourcetype host user_name process_user process command parent_process process_path command_line parent_process_path process_id event_id signature attack_category mitre_techniques tactics severity
| sort 0 _time
```

### Why this indicates malicious or attack-related activity

Requiring Sysmon Event ID 1, a PowerShell image, and its own suspicious command line removes the broad XML namespace overmatch in the bundled alert. The retained commands are Empire-style encoded stagers and bypass behavior on three affected endpoints.

- Severity: `high`
- MITRE ATT&CK techniques: `T1059.001`, `T1027`, `T1562.001`
- Tactics: `execution`, `defense-evasion`
- Indexes searched: `botsv3`
- Indexes producing matches: `botsv3`
- Sourcetypes searched by this rule: `xmlwineventlog:microsoft-windows-sysmon/operational`
- Sourcetypes producing matches: `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`

## Exported data

Events are in `events.jsonl`, one JSON object per line. `event_message` contains the original Splunk `_raw` event. The stable `event_id` is a SHA-256 of index plus a cloud audit ID when available, otherwise index, event time, and raw content; `additional_fields` preserves detection-specific fields.

Core fields exported:

`event_id`, `timestamp`, `index`, `source`, `sourcetype`, `host`, `source_ip`, `destination_ip`, `source_port`, `destination_port`, `username`, `http_method`, `url`, `uri_path`, `status_code`, `command`, `process`, `parent_process`, `signature`, `attack_category`, `mitre_techniques`, `tactics`, `severity`, `event_message`, `additional_fields`

## Statistics

| Statistic | Value |
| --- | ---: |
| Raw Splunk result events | 13 |
| Unique events written | 13 |
| Exact duplicates removed | 0 |
| Unique source IPs | 0 |
| Unique destination IPs | 0 |
| Unique users | 4 |
| Unique hosts / affected systems | 3 |
| Unique commands | 8 |
| Unique URLs | 0 |
| Earliest timestamp | 2018-08-20T09:59:48.000Z |
| Latest timestamp | 2018-08-20T11:57:15.000Z |

### Signature counts

| Signature | Unique events |
| --- | ---: |
| Encoded/hidden PowerShell or Empire-style stager | 13 |

### Field availability

| Field | Events populated |
| --- | ---: |
| `event_id` | 13 |
| `timestamp` | 13 |
| `index` | 13 |
| `source` | 13 |
| `sourcetype` | 13 |
| `host` | 13 |
| `source_ip` | 0 |
| `destination_ip` | 0 |
| `source_port` | 0 |
| `destination_port` | 0 |
| `username` | 13 |
| `http_method` | 0 |
| `url` | 0 |
| `uri_path` | 0 |
| `status_code` | 0 |
| `command` | 13 |
| `process` | 13 |
| `parent_process` | 13 |
| `signature` | 13 |
| `attack_category` | 13 |
| `mitre_techniques` | 13 |
| `tactics` | 13 |
| `severity` | 13 |

## Known false positives and limitations

- Encoded PowerShell can be used legitimately by administration and deployment tools; endpoint context remains important.
- The rule does not decode payloads during export and may miss obfuscation that avoids the selected switches and API names.
