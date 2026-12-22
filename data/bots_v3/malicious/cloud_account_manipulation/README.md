# Cloud account manipulation

**Status:** Complete

Successful password resets and account-disable actions performed by the compromised cloud identity.

## Detection rule

```spl
| multisearch
    [ search (index="botsv3") earliest=0 latest=now sourcetype=ms:aad:audit
      | spath path=actor.userPrincipalName output=actor_user
      | spath path=actor.ipAddress output=actor_ip
      | spath path=activity output=activity
      | spath path=activityResultStatus output=result_status
      | spath path=targets{}.userPrincipalName output=target_user
      | spath path=targets{}.modifiedProperties{} output=modified_properties
      | spath path=id output=audit_id
      | where actor_user="fyodor@froth.ly" AND (activity="Reset user password" OR activity="Disable account") AND lower(result_status)="success"
      | eval source_ip=if(actor_ip="<null>",null(),actor_ip), user_name=target_user, signature=case(activity="Reset user password","Cloud user password reset by compromised identity",activity="Disable account","Azure AD account disabled by compromised identity",true(),"Cloud account changed by compromised identity"), mitre_techniques=if(activity="Disable account","T1531","T1098"), tactics=if(activity="Disable account","defense-evasion,impact","persistence") ]
    [ search (index="botsv3") earliest=0 latest=now (sourcetype=ms:o365:management OR sourcetype=o365:management:activity) UserId="fyodor@froth.ly" Operation=Set-Mailbox ObjectId="bgist" "AccountDisabled" "True"
      | spath path=UserId output=actor_user
      | spath path=ClientIP output=client_ip_with_port
      | rex field=client_ip_with_port ":(?<src_port>\d+)$"
      | spath path=ObjectId output=target_user
      | spath path=Operation output=activity
      | spath path=ResultStatus output=result_status
      | spath path=Parameters{} output=modified_properties
      | spath path=Id output=audit_id
      | where lower(result_status)="true"
      | eval source_ip=replace(replace(client_ip_with_port,":\\d+$",""),"^\\[|\\]$",""), user_name=target_user, signature="Exchange mailbox account disabled by compromised identity", mitre_techniques="T1531", tactics="defense-evasion,impact" ]
| eval timestamp=strftime(_time,"%Y-%m-%dT%H:%M:%S.%3QZ"), attack_category="cloud_account_manipulation", severity="high"
| fields _raw _time timestamp index source sourcetype host source_ip src_port client_ip_with_port user_name actor_user target_user activity result_status modified_properties audit_id signature attack_category mitre_techniques tactics severity
| sort 0 _time sourcetype
```

### Why this indicates malicious or attack-related activity

The incident actor reset the future administrator account twice shortly before its role assignment, then disabled another user in both Azure AD and Exchange. The exact actor, targets, successful results, and compromise timeline support account manipulation and account-access removal.

- Severity: `high`
- MITRE ATT&CK techniques: `T1098`, `T1531`
- Tactics: `persistence`, `defense-evasion`, `impact`
- Indexes searched: `botsv3`
- Indexes producing matches: `botsv3`
- Sourcetypes searched by this rule: `ms:aad:audit`, `ms:o365:management`, `o365:management:activity`
- Sourcetypes producing matches: `ms:aad:audit`, `ms:o365:management`

## Exported data

Events are in `events.jsonl`, one JSON object per line. `event_message` contains the original Splunk `_raw` event. The stable `event_id` is a SHA-256 of index plus a cloud audit ID when available, otherwise index, event time, and raw content; `additional_fields` preserves detection-specific fields.

Core fields exported:

`event_id`, `timestamp`, `index`, `source`, `sourcetype`, `host`, `source_ip`, `destination_ip`, `source_port`, `destination_port`, `username`, `http_method`, `url`, `uri_path`, `status_code`, `command`, `process`, `parent_process`, `signature`, `attack_category`, `mitre_techniques`, `tactics`, `severity`, `event_message`, `additional_fields`

## Statistics

| Statistic | Value |
| --- | ---: |
| Raw Splunk result events | 4 |
| Unique events written | 4 |
| Exact duplicates removed | 0 |
| Unique source IPs | 1 |
| Unique destination IPs | 0 |
| Unique users | 3 |
| Unique hosts / affected systems | 2 |
| Unique commands | 0 |
| Unique URLs | 0 |
| Earliest timestamp | 2018-08-20T11:41:36.490Z |
| Latest timestamp | 2018-08-20T14:47:15.000Z |

### Signature counts

| Signature | Unique events |
| --- | ---: |
| Azure AD account disabled by compromised identity | 1 |
| Cloud user password reset by compromised identity | 2 |
| Exchange mailbox account disabled by compromised identity | 1 |

### Field availability

| Field | Events populated |
| --- | ---: |
| `event_id` | 4 |
| `timestamp` | 4 |
| `index` | 4 |
| `source` | 4 |
| `sourcetype` | 4 |
| `host` | 4 |
| `source_ip` | 1 |
| `destination_ip` | 0 |
| `source_port` | 1 |
| `destination_port` | 0 |
| `username` | 4 |
| `http_method` | 0 |
| `url` | 0 |
| `uri_path` | 0 |
| `status_code` | 0 |
| `command` | 0 |
| `process` | 0 |
| `parent_process` | 0 |
| `signature` | 4 |
| `attack_category` | 4 |
| `mitre_techniques` | 4 |
| `tactics` | 4 |
| `severity` | 4 |

## Known false positives and limitations

- Password resets and account disablement can be legitimate help-desk or administrative work; this rule is tied to the known incident actor and targets.
- The Azure AD disable and Exchange mailbox disable are separate audit events for the same victim and are retained as layered telemetry.
- The rule does not recover the replacement password or prove subsequent authentication with it.
