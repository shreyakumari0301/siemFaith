# Web command injection

**Status:** Complete

High-confidence Apache Struts OGNL command execution, matching endpoint attacker-tool processes, and NAS/IoT shell-command injection payloads.

## Detection rule

```spl
| multisearch
    [ search (index="botsv3") earliest=0 latest=now sourcetype=stream:http uri_path="/frothlyinventory/integration/saveGangster.action" form_data="*#cmd=*"
      | rex field=_raw "\(#cmd='(?<injected_command>[^']+)"
      | eval signature="Apache Struts OGNL command injection", mitre_techniques="T1190,T1059.004", severity="critical" ]
    [ search (index="botsv3") earliest=0 latest=now sourcetype=stream:http uri_path="/maker/snwrite.cgi" "cmd=raid_setup" wget chmod
      | eval injected_command=coalesce(uri_query,form_data), signature="NAS/IoT wget-chmod command injection attempt", mitre_techniques="T1190,T1059.004", severity="high" ]
    [ search (index="botsv3") earliest=0 latest=now sourcetype=xmlwineventlog:microsoft-windows-sysmon/operational "showcase.action"
      | rex field=_raw "<EventID>(?<event_id>\d+)</EventID>"
      | rex field=_raw "<Data Name='Image'>(?<process_path>[^<]+)"
      | rex field=_raw "<Data Name='CommandLine'>(?<command_line>[^<]+)"
      | rex field=_raw "<Data Name='ParentImage'>(?<parent_process_path>[^<]+)"
      | rex field=_raw "<Data Name='User'>(?<process_user>[^<]+)"
      | where event_id="1" AND match(process_path,"(?i)\\\\Windows\\\\Temp\\\\unziped\\\\lsof-master\\\\iexeplorer[.]exe$") AND match(command_line,"(?i)/frothlyinventory/showcase[.]action")
      | eval injected_command=command_line, signature="Attacker tool executing commands through vulnerable Struts endpoint", mitre_techniques="T1190,T1059.004", severity="critical" ]
| eval timestamp=strftime(_time,"%Y-%m-%dT%H:%M:%S.%3QZ"), source_ip=src_ip, destination_ip=dest_ip, source_port=src_port, destination_port=dest_port, user_name=process_user, process=process_path, parent_process=parent_process_path, command=coalesce(injected_command,command_line), url=site . uri_path . if(isnotnull(uri_query) AND uri_query!="","?" . uri_query,""), attack_category="command_injection", tactics="initial-access,execution"
| fields _raw _time timestamp index source sourcetype host source_ip destination_ip source_port destination_port src_ip dest_ip src_port dest_port user_name process_user process parent_process process_path parent_process_path command_line event_id http_method url uri_path uri_query status http_user_agent command injected_command signature attack_category mitre_techniques tactics severity bytes bytes_in bytes_out site
| sort 0 _time
```

### Why this indicates malicious or attack-related activity

The Struts requests carry OGNL #cmd expressions that instantiate a shell and include discovery, account creation, payload staging, and a reverse shell. Sysmon independently records the incident attacker binary invoking the vulnerable showcase endpoint with the same remote-command family. The NAS requests contain a raid_setup command parameter with wget, chmod, and execution steps.

- Severity: `critical`
- MITRE ATT&CK techniques: `T1190`, `T1059.004`
- Tactics: `initial-access`, `execution`
- Indexes searched: `botsv3`
- Indexes producing matches: `botsv3`
- Sourcetypes searched by this rule: `stream:http`, `xmlwineventlog:microsoft-windows-sysmon/operational`
- Sourcetypes producing matches: `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`, `stream:http`

## Exported data

Events are in `events.jsonl`, one JSON object per line. `event_message` contains the original Splunk `_raw` event. The stable `event_id` is a SHA-256 of index plus a cloud audit ID when available, otherwise index, event time, and raw content; `additional_fields` preserves detection-specific fields.

Core fields exported:

`event_id`, `timestamp`, `index`, `source`, `sourcetype`, `host`, `source_ip`, `destination_ip`, `source_port`, `destination_port`, `username`, `http_method`, `url`, `uri_path`, `status_code`, `command`, `process`, `parent_process`, `signature`, `attack_category`, `mitre_techniques`, `tactics`, `severity`, `event_message`, `additional_fields`

## Statistics

| Statistic | Value |
| --- | ---: |
| Raw Splunk result events | 54 |
| Unique events written | 54 |
| Exact duplicates removed | 0 |
| Unique source IPs | 4 |
| Unique destination IPs | 4 |
| Unique users | 1 |
| Unique hosts / affected systems | 5 |
| Unique commands | 31 |
| Unique URLs | 1 |
| Earliest timestamp | 2018-08-20T11:05:40.000Z |
| Latest timestamp | 2018-08-20T15:10:25.259Z |
| Sum of exported `bytes` fields | 68281 |

### Signature counts

| Signature | Unique events |
| --- | ---: |
| Apache Struts OGNL command injection | 17 |
| Attacker tool executing commands through vulnerable Struts endpoint | 34 |
| NAS/IoT wget-chmod command injection attempt | 3 |

### Field availability

| Field | Events populated |
| --- | ---: |
| `event_id` | 54 |
| `timestamp` | 54 |
| `index` | 54 |
| `source` | 54 |
| `sourcetype` | 54 |
| `host` | 54 |
| `source_ip` | 20 |
| `destination_ip` | 20 |
| `source_port` | 20 |
| `destination_port` | 20 |
| `username` | 34 |
| `http_method` | 17 |
| `url` | 17 |
| `uri_path` | 20 |
| `status_code` | 15 |
| `command` | 54 |
| `process` | 34 |
| `parent_process` | 34 |
| `signature` | 54 |
| `attack_category` | 54 |
| `mitre_techniques` | 54 |
| `tactics` | 54 |
| `severity` | 54 |

## Known false positives and limitations

- HTTP 200 responses support successful Struts execution but do not independently prove every injected command completed.
- HTTP and Sysmon rows are layered telemetry for the same exploitation sequence and are intentionally retained as distinct source events.
- The NAS signatures identify exploit attempts; target compromise is not established.
- The rule is intentionally payload-specific and will not find unrelated command-injection syntax.
