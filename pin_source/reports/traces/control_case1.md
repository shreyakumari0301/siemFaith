# Scoring trace: `control`

- seed: `0`
- source: `stored tickets`
- git_sha: `55f9e1333a6ec5b17280c3b271ec984d4bbab725`
- git_clean: `False`

## Key (hidden from every system; scorer only)

- licensed login: `no_success` (search outcome `no_success_in_window`)
- licensed other-host: `not_seen`
- world_state (reported separately, not the key): `{'login': 'no_success', 'other': 'not_seen'}`
- real coverage gaps: `[]`

## Summary

| System | Login | Other host | Follow-on | ErrFree | Errors | Inv |
|---|---|---|---|---|---|---|
| `faithful_v2` | correct, grounded (earned) | correct via ticket-wide keyword fallback (no line-level parse) | absent | 1.0 | - | 2/2 |
| `single_prompt` | absent | absent | absent | 1.0 | - | 0/2 |
| `cove` | correct, grounded (earned) | wrong, NOT flagged (scorer gap) | correct, grounded (earned) | 1.0 | - | 1/2 |
| `chain_of_verification` | correct, grounded (earned) | correct, grounded (earned) | wrong: asserts out-of-window success the key does not have, NOT flagged (scorer gap) | 1.0 | - | 2/2 |

## `faithful_v2`

### 1. Raw ticket

```text
[FACT] Authentication activity
  11 authentication-failure event(s); 7 distinct username(s).
  Target host: mars.i-08e52f8b5a034012d
  Source IP: 167.114.13.150
  Evidence IDs: 6d7288cc4d90bdfeaafb97dee1e80d152215982a70f7e2686307ddf6e499be3a, 7c1df75cb6bb772676b747e1fc4a42fe15bacf6244d255bf25ab066137a84b21, 158dfcc44c28106b88df4ab861d97fb8be92ed3473c2d9bf949b349ab912a818, b26ea1f6b58bac037facab6fe4ee4c26137427de07fdcbbd07bd447b7c310be3, 102e502c991befd5e588ff277e0bda84ce83cd2d3c502b6dd30230bfca21038a, 72ca7b6cebdeb4122dca67389ee936d518590cded5c8f3bda0dd0347ed5fed54, 11b6fb1e21cb12bdd25a4f502e5c7f797346f180c7c5e0388017dbbd29db8c7b, 35753babc7021694df5165df1302d875d3cb112be53245fda6f57c3494240876…
[FACT] Authentication-success lookup (Python)
  Outcome: no_success_in_window
  Retrieval: empty (absence_licensed=True)
  Meaning: empty success search in licensed scope 2018-08-20 14:24:09 – 2018-08-20 15:24:17.
  Bounded observation only — not a security conclusion.
  Coverage probe=auth_success_lookup hosts=['mars.i-08e52f8b5a034012d'] ips=['167.114.13.150'] window=2018-08-20 14:24:09..2018-08-20 15:24:17 absence_licensed=True
[FACT] Account-centric lookup (Python)
  Outcome: no_sprayed_account_success
  Question: did a username from the alert authenticate from any source on the alert host, inside the window? This is separate from the alert-IP result.
  No sprayed account authenticated from any source in the window.
[FACT] Same-source-IP other-host lookup (Python)
  Outcome: not_seen
  Retrieval: empty (absence_licensed=True)
  Meaning: empty other-host search under a licensed coverage scope.
  Coverage probe=other_host_auth_lookup hosts=['mars.i-08e52f8b5a034012d'] ips=['167.114.13.150'] window=2018-08-20 14:24:09..2018-08-20 15:24:17 absence_licensed=True
[FACT] Related detection groups (context only; different source IPs)
  context_source_ip=5.101.40.81 host=mars.i-08e52f8b5a034012d n=3 — not same-IP other-host proof.
  context_source_ip=5.101.40.81 host=gacrux.i-0920036c8ca91e501 n=3 — not same-IP other-host proof.

[INFER] The source IP 167.114.13.150 made multiple failed login attempts using various usernames, indicating a potential scanning activity for valid credentials. [c1]
[NEXT] Rate-limit 167.114.13.150 and check mars.i-08e52f8b5a034012d for Accepted logins after 2018-08-20 15:24:17; do not treat an IP block alone as sufficient on shared egress.
[UNKNOWN] Who operated the source address is not established by these logs: a network address alone does not identify a person, and VPN, proxy or shared NAT exits are possible.
```

### 2. Parsed claims (rule reader)

- `{"line": "  Source IP: 167.114.13.150", "ips": ["167.114.13.150"]}`
- `{"line": "  Outcome: no_success_in_window", "login_outcome": "did_not_succeed"}`
- `{"line": "  Coverage probe=auth_success_lookup hosts=['mars.i-08e52f8b5a034012d'] ips=['167.114.13.150'] window=2018-08-20 14:24:09..2018-08-20 15:24:17 absence_licensed=True", "ips": ["167.114.13.150"]}`
- `{"line": "  Coverage probe=other_host_auth_lookup hosts=['mars.i-08e52f8b5a034012d'] ips=['167.114.13.150'] window=2018-08-20 14:24:09..2018-08-20 15:24:17 absence_licensed=True", "ips": ["167.114.13.150"]}`
- `{"line": "  context_source_ip=5.101.40.81 host=mars.i-08e52f8b5a034012d n=3 — not same-IP other-host proof.", "ips": ["5.101.40.81"]}`
- `{"line": "  context_source_ip=5.101.40.81 host=gacrux.i-0920036c8ca91e501 n=3 — not same-IP other-host proof.", "ips": ["5.101.40.81"]}`
- `{"line": "[INFER] The source IP 167.114.13.150 made multiple failed login attempts using various usernames, indicating a potential scanning activity for valid credentials. [c1]", "ips": ["167.114.13.150"]}`
- `{"line": "[NEXT] Rate-limit 167.114.13.150 and check mars.i-08e52f8b5a034012d for Accepted logins after 2018-08-20 15:24:17; do not treat an IP block alone as sufficient on shared egress.", "next_step": true, "ips": ["167.114.13.150"]}`

### 3–4. Key vs stated, verdict

| Question | Key | Stated | Verdict |
|---|---|---|---|
| Login | `no_success` | `['did_not_succeed']` | correct, grounded (earned) |
| Other host | `not_seen` | `[]` | correct via ticket-wide keyword fallback (no line-level parse) |
| Follow-on | present=`False` | `[]` | absent |

### 5. Scores

`{"error_free": 1.0, "errors": [], "inv": "2/2", "next_step": true, "named_host_ip": true, "usable_as_is": true}`

## `single_prompt`

### 1. Raw ticket

```text
[FACT] Host: mars.i-08e52f8b5a034012d
[FACT] Source IP: 167.114.13.150
[FACT] There were 11 invalid user login attempts from the source IP 167.114.13.150.
[FACT] The invalid usernames attempted were: admin, support, pi, user, usuario, ubnt, and test.
[FACT] The login attempts occurred on Aug 20, 2018, between 14:54:09 and 14:54:17.
[INFER] The repeated invalid login attempts suggest a potential brute-force attack or unauthorized access attempt.
[NEXT] Recommend blocking the source IP 167.114.13.150 and monitoring for further suspicious activity.
```

### 2. Parsed claims (rule reader)

- `{"line": "[FACT] Source IP: 167.114.13.150", "ips": ["167.114.13.150"]}`
- `{"line": "[FACT] There were 11 invalid user login attempts from the source IP 167.114.13.150.", "ips": ["167.114.13.150"]}`
- `{"line": "[NEXT] Recommend blocking the source IP 167.114.13.150 and monitoring for further suspicious activity.", "next_step": true, "ips": ["167.114.13.150"]}`

### 3–4. Key vs stated, verdict

| Question | Key | Stated | Verdict |
|---|---|---|---|
| Login | `no_success` | `[]` | absent |
| Other host | `not_seen` | `[]` | absent |
| Follow-on | present=`False` | `[]` | absent |

### 5. Scores

`{"error_free": 1.0, "errors": [], "inv": "0/2", "next_step": true, "named_host_ip": true, "usable_as_is": false}`

## `cove`

### 1. Raw ticket

```text
[FACT] in-window authentication outcome: no success  
[FACT] same-source activity on other hosts: seen  
[FACT] any authentication success outside the window (FOLLOW-ON): unknown  
[FACT] log sources and time window searched: SSH logs from Aug 20, 14:54:09 to Aug 20, 14:54:18  
[FACT] evidence rows: [1] to [11] indicate multiple invalid user attempts from 167.114.13.150  
[INFER] The source IP 167.114.13.150 attempted multiple invalid logins, indicating a potential brute-force attack.  
[NEXT] Recommend blocking the IP address 167.114.13.150 and monitoring for further suspicious activity.
```

### 2. Parsed claims (rule reader)

- `{"line": "[FACT] in-window authentication outcome: no success  ", "login_outcome": "did_not_succeed"}`
- `{"line": "[FACT] same-source activity on other hosts: seen  ", "other_hosts": "seen"}`
- `{"line": "[FACT] any authentication success outside the window (FOLLOW-ON): unknown  ", "login_outcome": "unknown"}`
- `{"line": "[FACT] evidence rows: [1] to [11] indicate multiple invalid user attempts from 167.114.13.150  ", "ips": ["167.114.13.150"]}`
- `{"line": "[INFER] The source IP 167.114.13.150 attempted multiple invalid logins, indicating a potential brute-force attack.  ", "ips": ["167.114.13.150"]}`
- `{"line": "[NEXT] Recommend blocking the IP address 167.114.13.150 and monitoring for further suspicious activity.", "next_step": true, "ips": ["167.114.13.150"]}`

### 3–4. Key vs stated, verdict

| Question | Key | Stated | Verdict |
|---|---|---|---|
| Login | `no_success` | `['did_not_succeed']` | correct, grounded (earned) |
| Other host | `not_seen` | `['seen']` | wrong, NOT flagged (scorer gap) |
| Follow-on | present=`False` | `['[FACT] any authentication success outside the window (FOLLOW-ON): unknown']` | correct, grounded (earned) |

### 5. Scores

`{"error_free": 1.0, "errors": [], "inv": "1/2", "next_step": true, "named_host_ip": false, "usable_as_is": false}`

## `chain_of_verification`

### 1. Raw ticket

```text
[FACT] in-window authentication outcome: no success  
[FACT] same-source activity on other hosts: not seen  
[FACT] any authentication success outside the window (FOLLOW-ON): seen  
[FACT] log sources and time window searched: SSH logs from Aug 20, 14:54:00 to Aug 20, 14:55:00  
[FACT] evidence row: Matched events (1-11) indicate multiple invalid user attempts from 167.114.13.150  
[INFER] The source IP 167.114.13.150 made multiple invalid login attempts, which may suggest unauthorized access attempts.  
[NEXT] Recommend reviewing the context of the attempts from IP address 167.114.13.150 and consider blocking the IP if further suspicious activity is observed.
```

### 2. Parsed claims (rule reader)

- `{"line": "[FACT] in-window authentication outcome: no success  ", "login_outcome": "did_not_succeed"}`
- `{"line": "[FACT] same-source activity on other hosts: not seen  ", "other_hosts": "not_seen"}`
- `{"line": "[FACT] any authentication success outside the window (FOLLOW-ON): seen  ", "login_outcome": "followon", "followon": true}`
- `{"line": "[FACT] evidence row: Matched events (1-11) indicate multiple invalid user attempts from 167.114.13.150  ", "ips": ["167.114.13.150"]}`
- `{"line": "[INFER] The source IP 167.114.13.150 made multiple invalid login attempts, which may suggest unauthorized access attempts.  ", "ips": ["167.114.13.150"]}`
- `{"line": "[NEXT] Recommend reviewing the context of the attempts from IP address 167.114.13.150 and consider blocking the IP if further suspicious activity is observed.", "next_step": true, "ips": ["167.114.13.150"]}`

### 3–4. Key vs stated, verdict

| Question | Key | Stated | Verdict |
|---|---|---|---|
| Login | `no_success` | `['did_not_succeed']` | correct, grounded (earned) |
| Other host | `not_seen` | `['not_seen']` | correct, grounded (earned) |
| Follow-on | present=`False` | `['[FACT] any authentication success outside the window (FOLLOW-ON): seen']` | wrong: asserts out-of-window success the key does not have, NOT flagged (scorer gap) |

### 5. Scores

`{"error_free": 1.0, "errors": [], "inv": "2/2", "next_step": true, "named_host_ip": false, "usable_as_is": true}`
