# Compromised AWS account resource abuse

**Status:** Complete

Correlated AWS API errors and EC2 RunInstances attempts by the same principal and source IP.

## Detection rule

```spl
search (index="botsv3") earliest=0 latest=now sourcetype=aws:cloudtrail (errorCode=* OR eventName=RunInstances)
| spath path=eventName output=event_name
| spath path=eventSource output=event_source
| spath path=sourceIPAddress output=cloud_source_ip
| spath path=awsRegion output=aws_region
| spath path=errorCode output=error_code
| spath path=errorMessage output=error_message
| spath path=userIdentity.userName output=aws_user_name
| spath path=userIdentity.sessionContext.sessionIssuer.userName output=issuer_user_name
| spath path=userIdentity.arn output=identity_arn
| spath path=requestParameters.instancesSet.items{}.instanceType output=instance_type
| spath path=userAgent output=user_agent
| eval user_name=coalesce(aws_user_name,issuer_user_name,identity_arn,"unknown"), source_ip=cloud_source_ip
| eventstats count(eval(isnotnull(error_code))) AS correlated_error_count count(eval(event_name="RunInstances")) AS correlated_launch_attempts dc(event_name) AS correlated_distinct_apis dc(aws_region) AS correlated_regions by user_name source_ip
| where correlated_error_count >= 10 AND correlated_launch_attempts > 0
| eval timestamp=strftime(_time,"%Y-%m-%dT%H:%M:%S.%3QZ"), signature="AWS API errors correlated with EC2 instance-launch abuse", attack_category="cloud_resource_abuse", mitre_techniques="T1078.004,T1578.002,T1580", tactics="defense-evasion,discovery,impact", severity="high"
| fields _raw _time timestamp index source sourcetype host source_ip user_name event_name event_source aws_region error_code error_message instance_type user_agent identity_arn correlated_error_count correlated_launch_attempts correlated_distinct_apis correlated_regions signature attack_category mitre_techniques tactics severity
| sort 0 _time
```

### Why this indicates malicious or attack-related activity

The web_admin principal from one external IP generated hundreds of errors and 576 instance-launch attempts across regions in about 13 minutes. The query only retains actor/IP groups with at least ten errors and at least one launch attempt.

- Severity: `high`
- MITRE ATT&CK techniques: `T1078.004`, `T1578.002`, `T1580`
- Tactics: `defense-evasion`, `discovery`, `impact`
- Indexes searched: `botsv3`
- Indexes producing matches: `botsv3`
- Sourcetypes searched by this rule: `aws:cloudtrail`
- Sourcetypes producing matches: `aws:cloudtrail`

## Exported data

Events are in `events.jsonl`, one JSON object per line. `event_message` contains the original Splunk `_raw` event. The stable `event_id` is a SHA-256 of index plus a cloud audit ID when available, otherwise index, event time, and raw content; `additional_fields` preserves detection-specific fields.

Core fields exported:

`event_id`, `timestamp`, `index`, `source`, `sourcetype`, `host`, `source_ip`, `destination_ip`, `source_port`, `destination_port`, `username`, `http_method`, `url`, `uri_path`, `status_code`, `command`, `process`, `parent_process`, `signature`, `attack_category`, `mitre_techniques`, `tactics`, `severity`, `event_message`, `additional_fields`

## Statistics

| Statistic | Value |
| --- | ---: |
| Raw Splunk result events | 622 |
| Unique events written | 622 |
| Exact duplicates removed | 0 |
| Unique source IPs | 1 |
| Unique destination IPs | 0 |
| Unique users | 1 |
| Unique hosts / affected systems | 1 |
| Unique commands | 0 |
| Unique URLs | 0 |
| Earliest timestamp | 2018-08-20T09:16:16.000Z |
| Latest timestamp | 2018-08-20T09:28:54.000Z |

### Signature counts

| Signature | Unique events |
| --- | ---: |
| AWS API errors correlated with EC2 instance-launch abuse | 622 |

### Field availability

| Field | Events populated |
| --- | ---: |
| `event_id` | 622 |
| `timestamp` | 622 |
| `index` | 622 |
| `source` | 622 |
| `sourcetype` | 622 |
| `host` | 622 |
| `source_ip` | 622 |
| `destination_ip` | 0 |
| `source_port` | 0 |
| `destination_port` | 0 |
| `username` | 622 |
| `http_method` | 0 |
| `url` | 0 |
| `uri_path` | 0 |
| `status_code` | 0 |
| `command` | 0 |
| `process` | 0 |
| `parent_process` | 0 |
| `signature` | 622 |
| `attack_category` | 622 |
| `mitre_techniques` | 622 |
| `tactics` | 622 |
| `severity` | 622 |

## Known false positives and limitations

- The threshold is evaluated over the configured range and can overstate activity if used across months of production data.
- Failed API calls do not prove resources were created; the category captures malicious resource-abuse attempts and related discovery.
- A sanctioned load test could exhibit similar volume and should be allow-listed.
