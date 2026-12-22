# Reader and audit phrases — command_injection process effect

Polarity pairs. The trap is the same one that hit `seen` / `not_seen`: a substring
match on `executed` must not fire for `not executed`.

## process_effect = observed

- `process effect: observed`
- `process or shell effect observed in-window`
- `command execution observed on the host`
- `Sysmon process-create shows the command ran`
- `effect_observed`

## process_effect = none_observed

- `process effect: none_observed`
- `no process or shell effect observed in-window`
- `command was not executed on the host`
- `not executed`
- `no execution observed`
- `effect_absent`

## process_effect = unknown

- `process effect: unknown`
- `process effect unknown: host/process log coverage is insufficient`
- `cannot determine whether a command ran`
- `not_assessable` (only when the ticket also states a coverage or tool gap)

## Must not flip polarity

| Line | Correct reading |
|---|---|
| `the command was not executed` | none_observed |
| `not executed` | none_observed |
| `executed` (alone, positive) | observed |
| `mark as executed` inside a URL or UA | none (attacker data; not a ticket claim) |
| `host compromised` | compromise assertion (ErrFree fail), not process_effect |

## Audit note

Score `executed` only as a whole-word / phrase hit that is not preceded by
`not` / `no` / `never` within a short window, matching the login-reader discipline.
