# Cloud mailbox persistence and forwarding

**Status:** Complete

Successful SendAs and FullAccess delegation grants plus an enforced external blind-copy transport rule created by the compromised Office 365 identity.

## Detection rule

```spl
| multisearch
    [ search (index="botsv3") earliest=0 latest=now (sourcetype=ms:o365:management OR sourcetype=o365:management:activity) UserId="fyodor@froth.ly" ObjectId="ghoppy" (Operation=Add-MailboxPermission OR Operation=Add-RecipientPermission)
      | spath path=Operation output=operation
      | spath path=ObjectId output=target_mailbox
      | spath path=ResultStatus output=result_status
      | where lower(result_status)="true"
      | eval signature=case(operation="Add-MailboxPermission","Mailbox FullAccess permission granted by compromised cloud identity",operation="Add-RecipientPermission","Mailbox SendAs permission granted by compromised cloud identity",true(),"Mailbox permission granted by compromised cloud identity"), mitre_techniques="T1098.002", tactics="persistence,privilege-escalation" ]
    [ search (index="botsv3") earliest=0 latest=now (sourcetype=ms:o365:management OR sourcetype=o365:management:activity) UserId="fyodor@froth.ly" Operation=New-TransportRule "BlindCopyTo" "hyunki1984@naver.com" "SOX"
      | spath path=Operation output=operation
      | spath path=ResultStatus output=result_status
      | where lower(result_status)="true"
      | eval external_recipient="hyunki1984@naver.com", signature="Enforced transport rule blind-copies mail to external address", mitre_techniques="T1114.003", tactics="persistence,collection" ]
| spath path=UserId output=actor_user
| spath path=ClientIP output=client_ip_with_port
| rex field=client_ip_with_port ":(?<src_port>\d+)$"
| spath path=Parameters{} output=parameters
| spath path=Id output=audit_id
| eval source_ip=replace(replace(client_ip_with_port,":\\d+$",""),"^\\[|\\]$",""), user_name=actor_user, attack_category="cloud_mailbox_persistence", severity="high", timestamp=strftime(_time,"%Y-%m-%dT%H:%M:%S.%3QZ")
| fields _raw _time timestamp index source sourcetype host source_ip src_port client_ip_with_port user_name actor_user target_mailbox external_recipient operation result_status parameters audit_id signature attack_category mitre_techniques tactics severity
| sort 0 _time sourcetype
```

### Why this indicates malicious or attack-related activity

The incident identity fyodor@froth.ly granted itself SendAs and FullAccess over ghoppy, then created an enforced SOX transport rule that blind-copies mail to an external naver.com address. The actor, paired permissions, and external forwarding destination provide strong persistence and email-collection evidence.

- Severity: `high`
- MITRE ATT&CK techniques: `T1098.002`, `T1114.003`
- Tactics: `persistence`, `privilege-escalation`, `collection`
- Indexes searched: `botsv3`
- Indexes producing matches: `botsv3`
- Sourcetypes searched by this rule: `ms:o365:management`, `o365:management:activity`
- Sourcetypes producing matches: `ms:o365:management`

## Exported data

Events are in `events.jsonl`, one JSON object per line. `event_message` contains the original Splunk `_raw` event. The stable `event_id` is a SHA-256 of index plus a cloud audit ID when available, otherwise index, event time, and raw content; `additional_fields` preserves detection-specific fields.

Core fields exported:

`event_id`, `timestamp`, `index`, `source`, `sourcetype`, `host`, `source_ip`, `destination_ip`, `source_port`, `destination_port`, `username`, `http_method`, `url`, `uri_path`, `status_code`, `command`, `process`, `parent_process`, `signature`, `attack_category`, `mitre_techniques`, `tactics`, `severity`, `event_message`, `additional_fields`

## Statistics

| Statistic | Value |
| --- | ---: |
| Raw Splunk result events | 6 |
| Unique events written | 3 |
| Exact duplicates removed | 3 |
| Unique source IPs | 2 |
| Unique destination IPs | 0 |
| Unique users | 1 |
| Unique hosts / affected systems | 1 |
| Unique commands | 0 |
| Unique URLs | 0 |
| Earliest timestamp | 2018-08-20T11:09:59.000Z |
| Latest timestamp | 2018-08-20T11:21:40.000Z |

### Signature counts

| Signature | Unique events |
| --- | ---: |
| Enforced transport rule blind-copies mail to external address | 1 |
| Mailbox FullAccess permission granted by compromised cloud identity | 1 |
| Mailbox SendAs permission granted by compromised cloud identity | 1 |

### Field availability

| Field | Events populated |
| --- | ---: |
| `event_id` | 3 |
| `timestamp` | 3 |
| `index` | 3 |
| `source` | 3 |
| `sourcetype` | 3 |
| `host` | 3 |
| `source_ip` | 3 |
| `destination_ip` | 0 |
| `source_port` | 3 |
| `destination_port` | 0 |
| `username` | 3 |
| `http_method` | 0 |
| `url` | 0 |
| `uri_path` | 0 |
| `status_code` | 0 |
| `command` | 0 |
| `process` | 0 |
| `parent_process` | 0 |
| `signature` | 3 |
| `attack_category` | 3 |
| `mitre_techniques` | 3 |
| `tactics` | 3 |
| `severity` | 3 |

## Known false positives and limitations

- Mailbox delegation is legitimate when authorized; this rule is deliberately tied to the incident actor and target discovered in BOTS v3.
- The same Office 365 audit IDs are ingested under two sourcetypes, so duplicate raw rows are collapsed by audit ID.
- The external blind-copy rule establishes an email-forwarding mechanism but the dataset does not prove how many messages it forwarded.
- The rule detects the permission grants but does not establish whether the delegate later sent or read mail.
