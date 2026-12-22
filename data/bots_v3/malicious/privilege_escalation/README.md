# Account, role, and UAC privilege escalation

**Status:** Complete

Local Windows administrator creation, Azure AD Company Administrator assignment, a UID-0 Linux account created through the web exploit, and two complete fodhelper UAC-bypass chains.

## Detection rule

```spl
| multisearch
    [ search (index="botsv3") earliest=0 latest=now sourcetype=xmlwineventlog:microsoft-windows-sysmon/operational ("net.exe" AND (" user /add " OR " localgroup administrators "))
      | rex field=_raw "<EventID>(?<event_id>\d+)</EventID>"
      | rex field=_raw "<Data Name='Image'>(?<process_path>[^<]+)"
      | rex field=_raw "<Data Name='CommandLine'>(?<command_line>[^<]+)"
      | rex field=_raw "<Data Name='ParentImage'>(?<parent_process_path>[^<]+)"
      | rex field=_raw "<Data Name='User'>(?<process_user>[^<]+)"
      | rex field=command_line "(?i)\buser\s+/add\s+(?<created_user>\S+)"
      | rex field=command_line "(?i)\blocalgroup\s+administrators\s+(?<admin_user>\S+)"
      | eval user_name=coalesce(created_user,admin_user), signature="Local account creation or Administrators membership", mitre_techniques="T1136.001,T1098", severity="critical" ]
    [ search (index="botsv3") earliest=0 latest=now sourcetype=ms:aad:audit ("Add member to role" OR "Add eligible member to role")
      | spath path=activity output=activity
      | spath path=actor.userPrincipalName output=actor_user
      | spath path=targets{}.userPrincipalName output=target_user
      | spath path=targets{}.modifiedProperties{}.newValue output=role_values
      | eval user_name=target_user, signature="Azure AD administrator role membership added", mitre_techniques="T1098.003", severity="critical" ]
    [ search (index="botsv3") earliest=0 latest=now sourcetype=stream:http uri_path="/frothlyinventory/integration/saveGangster.action" form_data="*#cmd=*"
      | rex field=_raw "\(#cmd='(?<injected_command>[^']+)"
      | where match(injected_command,"(?i)useradd\s+-ou\s+0")
      | rex field=injected_command "(?i)useradd.*?\s+(?<created_user>[A-Za-z0-9._-]+)\s+-p"
      | eval source_ip=src_ip, destination_ip=dest_ip, user_name=created_user, signature="UID-0 Linux account created through web exploit", mitre_techniques="T1136.001", severity="critical" ]
    [ search (index="botsv3") earliest=0 latest=now (sourcetype=ms:o365:management OR sourcetype=o365:management:activity) UserId="fyodor@froth.ly" Operation=Update-RoleGroupMember ObjectId="Discovery Management" "bstoll;fyodor;klagerfield"
      | spath path=UserId output=actor_user
      | spath path=ClientIP output=client_ip_with_port
      | rex field=client_ip_with_port ":(?<src_port>\d+)$"
      | spath path=ObjectId output=target_role
      | spath path=Operation output=operation
      | spath path=ResultStatus output=result_status
      | spath path=Parameters{} output=parameters
      | spath path=Id output=audit_id
      | where lower(result_status)="true"
      | eval source_ip=replace(client_ip_with_port,":\\d+$",""), user_name=actor_user, signature="Compromised identity added members to Discovery Management", mitre_techniques="T1098.003", tactics="persistence,privilege-escalation", severity="critical" ]
    [ search (index="botsv3") earliest=0 latest=now sourcetype=xmlwineventlog:microsoft-windows-sysmon/operational ("ms-settings\\Shell\\Open\\command" OR fodhelper.exe)
      | rex field=_raw "<EventID>(?<event_id>\d+)</EventID>"
      | rex field=_raw "<Data Name='Image'>(?<process_path>[^<]+)"
      | rex field=_raw "<Data Name='CommandLine'>(?<command_line>[^<]+)"
      | rex field=_raw "<Data Name='ParentImage'>(?<parent_process_path>[^<]+)"
      | rex field=_raw "<Data Name='User'>(?<process_user>[^<]+)"
      | rex field=_raw "<Data Name='TargetObject'>(?<registry_target>[^<]+)"
      | rex field=_raw "<Data Name='Details'>(?<registry_details>[^<]+)"
      | where (event_id="13" AND match(registry_target,"(?i)\\\\ms-settings\\\\Shell\\\\Open\\\\command\\\\(?:\(Default\)|DelegateExecute)$")) OR (event_id="1" AND ((match(process_path,"(?i)\\\\fodhelper[.]exe$") AND match(parent_process_path,"(?i)\\\\powershell[.]exe$")) OR (match(process_path,"(?i)\\\\powershell[.]exe$") AND match(parent_process_path,"(?i)\\\\fodhelper[.]exe$"))))
      | eval user_name=process_user, signature=case(event_id="13","UAC bypass ms-settings registry command configured",match(process_path,"(?i)\\\\fodhelper[.]exe$"),"fodhelper launched by PowerShell for UAC bypass",true(),"Elevated PowerShell launched by fodhelper"), mitre_techniques="T1548.002", tactics="privilege-escalation,defense-evasion", severity="critical" ]
| eval timestamp=strftime(_time,"%Y-%m-%dT%H:%M:%S.%3QZ"), process=process_path, command=coalesce(command_line,injected_command), parent_process=parent_process_path, attack_category="privilege_escalation", tactics=coalesce(tactics,"persistence,privilege-escalation")
| fields _raw _time timestamp index source sourcetype host source_ip destination_ip src_ip dest_ip src_port user_name created_user admin_user process_user actor_user target_user target_role role_values activity operation result_status parameters audit_id client_ip_with_port process command parent_process process_path command_line injected_command parent_process_path registry_target registry_details event_id signature attack_category mitre_techniques tactics severity http_method uri_path status
| sort 0 _time
```

### Why this indicates malicious or attack-related activity

The account events grant durable elevated privileges: svcvnc is added to local Administrators, an Azure AD user is added to Company Administrator, and the injected useradd command creates a UID-0 account. The paired ms-settings registry writes and PowerShell-to-fodhelper process chains are precise evidence of Windows UAC bypass.

- Severity: `critical`
- MITRE ATT&CK techniques: `T1136.001`, `T1098`, `T1098.003`, `T1548.002`
- Tactics: `persistence`, `privilege-escalation`, `defense-evasion`
- Indexes searched: `botsv3`
- Indexes producing matches: `botsv3`
- Sourcetypes searched by this rule: `xmlwineventlog:microsoft-windows-sysmon/operational`, `ms:aad:audit`, `stream:http`, `ms:o365:management`, `o365:management:activity`
- Sourcetypes producing matches: `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`, `ms:aad:audit`, `ms:o365:management`, `stream:http`

## Exported data

Events are in `events.jsonl`, one JSON object per line. `event_message` contains the original Splunk `_raw` event. The stable `event_id` is a SHA-256 of index plus a cloud audit ID when available, otherwise index, event time, and raw content; `additional_fields` preserves detection-specific fields.

Core fields exported:

`event_id`, `timestamp`, `index`, `source`, `sourcetype`, `host`, `source_ip`, `destination_ip`, `source_port`, `destination_port`, `username`, `http_method`, `url`, `uri_path`, `status_code`, `command`, `process`, `parent_process`, `signature`, `attack_category`, `mitre_techniques`, `tactics`, `severity`, `event_message`, `additional_fields`

## Statistics

| Statistic | Value |
| --- | ---: |
| Raw Splunk result events | 18 |
| Unique events written | 17 |
| Exact duplicates removed | 1 |
| Unique source IPs | 2 |
| Unique destination IPs | 1 |
| Unique users | 5 |
| Unique hosts / affected systems | 4 |
| Unique commands | 7 |
| Unique URLs | 0 |
| Earliest timestamp | 2018-08-20T10:07:05.000Z |
| Latest timestamp | 2018-08-20T11:32:12.000Z |

### Signature counts

| Signature | Unique events |
| --- | ---: |
| Azure AD administrator role membership added | 1 |
| Compromised identity added members to Discovery Management | 1 |
| Elevated PowerShell launched by fodhelper | 2 |
| Local account creation or Administrators membership | 4 |
| UAC bypass ms-settings registry command configured | 4 |
| UID-0 Linux account created through web exploit | 1 |
| fodhelper launched by PowerShell for UAC bypass | 4 |

### Field availability

| Field | Events populated |
| --- | ---: |
| `event_id` | 17 |
| `timestamp` | 17 |
| `index` | 17 |
| `source` | 17 |
| `sourcetype` | 17 |
| `host` | 17 |
| `source_ip` | 2 |
| `destination_ip` | 1 |
| `source_port` | 2 |
| `destination_port` | 0 |
| `username` | 13 |
| `http_method` | 1 |
| `url` | 0 |
| `uri_path` | 1 |
| `status_code` | 1 |
| `command` | 11 |
| `process` | 14 |
| `parent_process` | 10 |
| `signature` | 17 |
| `attack_category` | 17 |
| `mitre_techniques` | 17 |
| `tactics` | 17 |
| `severity` | 17 |

## Known false positives and limitations

- Account and role changes can be legitimate administration; the malicious label depends on the surrounding BOTS incident context and command details.
- Sysmon logs both net.exe and its net1.exe helper, so both process events are preserved as distinct telemetry.
- One UID-0 event also appears in command_injection, and two elevated PowerShell child events also appear in malicious_powershell, creating intentional cross-category overlap.
- The Discovery Management role-group change is duplicated across two Office 365 sourcetypes and is collapsed by audit ID.
- The UAC-bypass branch is specific to the fodhelper ms-settings technique and does not cover every UAC-bypass method.
