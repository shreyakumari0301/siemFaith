# Data collection and staging

**Status:** Complete

Local archive creation and the complete setup, start, export, and viewing chain for broad Office 365 mailbox and SharePoint searches.

## Detection rule

```spl
search (index="botsv3") earliest=0 latest=now sourcetype=xmlwineventlog:microsoft-windows-sysmon/operational (tar.exe OR archive.tar)
| rex field=_raw "<EventID>(?<event_id>\d+)</EventID>"
| rex field=_raw "<Data Name='Image'>(?<process_path>[^<]+)"
| rex field=_raw "<Data Name='CommandLine'>(?<command_line>[^<]+)"
| rex field=_raw "<Data Name='ParentImage'>(?<parent_process_path>[^<]+)"
| rex field=_raw "<Data Name='User'>(?<process_user>[^<]+)"
| where event_id="1" AND match(process_path,"(?i)(?:tar|7z|rar|winrar)[.]exe$") AND match(command_line,"(?i)(?:archive[.]tar|[.]zip|[.]7z|[.]rar|\s-c?v?z?f?\s)")
| eval user_name=process_user, process=process_path, command=command_line, parent_process=parent_process_path, signature="Archive creation on compromised endpoint", mitre_techniques="T1560.001", severity="high"
| append
    [ search (index="botsv3") earliest=0 latest=now (sourcetype=ms:o365:management OR sourcetype=o365:management:activity) UserId="fyodor@froth.ly" "SOX" (Operation=New-MailboxSearch OR Operation=Start-MailboxSearch OR Operation=SearchCreated OR Operation=SearchStarted OR Operation=SearchExported OR Operation=ViewedSearchExported)
      | spath path=Operation output=operation
      | spath path=UserId output=user_name
      | spath path=ClientIP output=client_ip_with_port
      | rex field=client_ip_with_port ":(?<src_port>\d+)$"
      | spath path=Workload output=workload
      | spath path=ObjectId output=object_id
      | spath path=Query output=search_query
      | spath path=ExchangeLocations output=exchange_locations
      | spath path=SharepointLocations output=sharepoint_locations
      | spath path=ResultStatus output=result_status
      | spath path=Parameters{} output=parameters
      | spath path=Id output=audit_id
      | where isnull(result_status) OR result_status="" OR lower(result_status)="true"
      | eval source_ip=replace(client_ip_with_port,":\\d+$",""), signature=case(operation="SearchExported" OR operation="ViewedSearchExported","Office 365 broad compliance-search export",operation="New-MailboxSearch" OR operation="Start-MailboxSearch","Office 365 sensitive-term mailbox search created or started",true(),"Office 365 all-mailbox and SharePoint compliance search created or started"), mitre_techniques="T1114,T1213.002", severity="high" ]
| eval timestamp=strftime(_time,"%Y-%m-%dT%H:%M:%S.%3QZ"), attack_category="data_collection_and_staging", tactics="collection"
| fields _raw _time timestamp index source sourcetype host source_ip src_port client_ip_with_port user_name process_user process command parent_process process_path command_line parent_process_path event_id operation workload object_id search_query exchange_locations sharepoint_locations result_status parameters audit_id signature attack_category mitre_techniques tactics severity
| sort 0 _time
```

### Why this indicates malicious or attack-related activity

PowerShell launches tar to archive the current directory on a compromised endpoint, while the compromised cloud identity searches all mailboxes and SharePoint for sensitive terms, starts the search, and creates and views its export. Together these are strong collection/staging signals, though not proof of network egress.

- Severity: `high`
- MITRE ATT&CK techniques: `T1560.001`, `T1114`, `T1213.002`
- Tactics: `collection`
- Indexes searched: `botsv3`
- Indexes producing matches: `botsv3`
- Sourcetypes searched by this rule: `xmlwineventlog:microsoft-windows-sysmon/operational`, `ms:o365:management`, `o365:management:activity`
- Sourcetypes producing matches: `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`, `ms:o365:management`, `o365:management:activity`

## Exported data

Events are in `events.jsonl`, one JSON object per line. `event_message` contains the original Splunk `_raw` event. The stable `event_id` is a SHA-256 of index plus a cloud audit ID when available, otherwise index, event time, and raw content; `additional_fields` preserves detection-specific fields.

Core fields exported:

`event_id`, `timestamp`, `index`, `source`, `sourcetype`, `host`, `source_ip`, `destination_ip`, `source_port`, `destination_port`, `username`, `http_method`, `url`, `uri_path`, `status_code`, `command`, `process`, `parent_process`, `signature`, `attack_category`, `mitre_techniques`, `tactics`, `severity`, `event_message`, `additional_fields`

## Statistics

| Statistic | Value |
| --- | ---: |
| Raw Splunk result events | 11 |
| Unique events written | 10 |
| Exact duplicates removed | 1 |
| Unique source IPs | 1 |
| Unique destination IPs | 0 |
| Unique users | 2 |
| Unique hosts / affected systems | 3 |
| Unique commands | 1 |
| Unique URLs | 0 |
| Earliest timestamp | 2018-08-20T10:48:28.000Z |
| Latest timestamp | 2018-08-20T11:52:16.000Z |

### Signature counts

| Signature | Unique events |
| --- | ---: |
| Archive creation on compromised endpoint | 1 |
| Office 365 all-mailbox and SharePoint compliance search created or started | 2 |
| Office 365 broad compliance-search export | 5 |
| Office 365 sensitive-term mailbox search created or started | 2 |

### Field availability

| Field | Events populated |
| --- | ---: |
| `event_id` | 10 |
| `timestamp` | 10 |
| `index` | 10 |
| `source` | 10 |
| `sourcetype` | 10 |
| `host` | 10 |
| `source_ip` | 2 |
| `destination_ip` | 0 |
| `source_port` | 2 |
| `destination_port` | 0 |
| `username` | 10 |
| `http_method` | 0 |
| `url` | 0 |
| `uri_path` | 0 |
| `status_code` | 0 |
| `command` | 1 |
| `process` | 1 |
| `parent_process` | 1 |
| `signature` | 10 |
| `attack_category` | 10 |
| `mitre_techniques` | 10 |
| `tactics` | 10 |
| `severity` | 10 |

## Known false positives and limitations

- Archive creation and compliance exports have legitimate administrative uses.
- No direct outbound transfer or download bytes are proven, so this category must not be treated as confirmed network exfiltration.
- The cloud filter is tied to the incident actor and SOX search/export object discovered in BOTS v3.
- One mailbox-search creation audit ID is ingested under both Office 365 sourcetypes and is deduplicated.
