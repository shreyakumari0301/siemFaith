# Host firewall disabled

**Status:** Complete

Sysmon process creation for a command disabling every Windows Firewall profile.

## Detection rule

```spl
search (index="botsv3") earliest=0 latest=now sourcetype=xmlwineventlog:microsoft-windows-sysmon/operational (netsh OR Set-MpPreference OR WinDefend)
| rex field=_raw "<EventID>(?<event_id>\d+)</EventID>"
| rex field=_raw "<Data Name='Image'>(?<process_path>[^<]+)"
| rex field=_raw "<Data Name='CommandLine'>(?<command_line>[^<]+)"
| rex field=_raw "<Data Name='ParentImage'>(?<parent_process_path>[^<]+)"
| rex field=_raw "<Data Name='User'>(?<process_user>[^<]+)"
| where event_id="1" AND match(command_line,"(?i)(?:netsh(?:\.exe)?\"?\s+advfirewall\s+set\s+allprofiles\s+state\s+off|Set-MpPreference.*DisableRealtimeMonitoring|sc(?:\.exe)?\"?\s+stop\s+WinDefend|Stop-Service\s+WinDefend)")
| eval timestamp=strftime(_time,"%Y-%m-%dT%H:%M:%S.%3QZ"), user_name=process_user, process=process_path, command=command_line, parent_process=parent_process_path, signature="Windows host firewall or Defender disabled", attack_category="defense_evasion", mitre_techniques="T1562.004", tactics="defense-evasion", severity="critical"
| fields _raw _time timestamp index source sourcetype host user_name process_user process command parent_process process_path command_line parent_process_path event_id signature attack_category mitre_techniques tactics severity
| sort 0 _time
```

### Why this indicates malicious or attack-related activity

The exact netsh command sets all firewall profiles to off during the compromise sequence, directly weakening a security control.

- Severity: `critical`
- MITRE ATT&CK techniques: `T1562.004`
- Tactics: `defense-evasion`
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
| Raw Splunk result events | 1 |
| Unique events written | 1 |
| Exact duplicates removed | 0 |
| Unique source IPs | 0 |
| Unique destination IPs | 0 |
| Unique users | 1 |
| Unique hosts / affected systems | 1 |
| Unique commands | 1 |
| Unique URLs | 0 |
| Earliest timestamp | 2018-08-20T10:46:29.000Z |
| Latest timestamp | 2018-08-20T10:46:29.000Z |

### Signature counts

| Signature | Unique events |
| --- | ---: |
| Windows host firewall or Defender disabled | 1 |

### Field availability

| Field | Events populated |
| --- | ---: |
| `event_id` | 1 |
| `timestamp` | 1 |
| `index` | 1 |
| `source` | 1 |
| `sourcetype` | 1 |
| `host` | 1 |
| `source_ip` | 0 |
| `destination_ip` | 0 |
| `source_port` | 0 |
| `destination_port` | 0 |
| `username` | 1 |
| `http_method` | 0 |
| `url` | 0 |
| `uri_path` | 0 |
| `status_code` | 0 |
| `command` | 1 |
| `process` | 1 |
| `parent_process` | 1 |
| `signature` | 1 |
| `attack_category` | 1 |
| `mitre_techniques` | 1 |
| `tactics` | 1 |
| `severity` | 1 |

## Known false positives and limitations

- Administrators may temporarily disable the firewall for troubleshooting, so production use should correlate change authorization and duration.
