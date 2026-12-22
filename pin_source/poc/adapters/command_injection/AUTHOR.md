# command_injection adapter — authorship

## Who wrote what

| Piece | Author in this landing | Independent of Stage A author? |
|---|---|---|
| Generic path (`poc/generic/*`) | Same session as Stage A collection-period work | No |
| This adapter spec + variants + keys | Same session | **No** |
| Hand keys vs Stage A code | Keys written from this spec’s questions, not by importing Stage A answers | Partially: same person, different artifact |

The checklist asked for an author other than the Stage A author, working from the spec format’s documentation. That separation did not happen in this checkout. Treat independence as **unsatisfied** until a second person re-keys the six variants from `spec.json` alone.

## What the spec format could not express

1. **Request↔process join.** The format matches process-creates on the alert host in-window. It cannot yet require that the command line share a URL token, process tree, or time-delta link with a specific HTTP request. “Tied to the request” is therefore weaker than the English question.
2. **Which host owns the HTTP row.** Attempts arrive on `hoth` / `gacrux` while process creates are on `FYODOR-L`. The attempt observation sets `require_alert_host: false` as a workaround; the format has no `related_hosts` edge.
3. **Multi-source shoulder conjunction.** Coverage lists required sources, but the executor ANDs per-source shoulders. It cannot say “HTTP before + Sysmon after” as a single mixed pair.
4. **Benign process allowlist.** Any EventID 1 with a command field counts. The format has no “exclude Image under System32 unless command contains inject marker” policy.
5. **Compromise rung.** Represented only as a hard writer refusal. There is no place to attach a future positive license without a code change.

These gaps are results for the paper, not TODOs to silently paper over.
