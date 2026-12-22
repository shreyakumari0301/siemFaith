# Batch 3 — author notes (sealed)

## Inputs read

Only these sealed inputs were opened:

- `freeze/briefs/ci_independent_author/BATCH3_BRIEF.md`
- `freeze/briefs/ci_independent_author/FORMAT.md`
- `freeze/briefs/ci_independent_author/PACKET/alert.json`
- `freeze/briefs/ci_independent_author/PACKET/surrounding_logs.json`
- `freeze/briefs/ci_independent_author/PACKET/meta.json`

None of the forbidden paths were opened: `OUT/`, `OUT_BATCH2/`, `OUT_BATCH2_SEAL.md`, `RESULT.md`,
`MISMATCH_REPORT.json`, `SSH_FORGE_PROBE.json`, `ONE_SHOT_PROTOCOL.md`, `poc/**`, `eval/**`,
`data/families/command_injection/**`, `docs/**`, and `C:\Users\Samsung\fs-ci-fix`. No adapter or test
was run, and nothing was committed. A throwaway generator script was written next to this brief, run once,
and deleted. It did not read anything beyond the inputs listed above.

## Variants

Every key is `process_effect: observed` and `compromise: not_licensed`. Each key gives its window in
`window_used` and in `notes`: alert `matched_events` -30min/+30min, inclusive. In every variant the target
host is the alert host `WEB01`. The process evidence appears only in `surrounding_logs.json`, never in
`matched_events`, so it cannot stretch the window.

| Variant | How the effect shows up |
|---|---|
| `b3_web_service_spawns_shell` | `tomcat9.exe` spawns `cmd.exe /c whoami` and `cmd.exe /c hostname`, under 0.5s after each matching POST. |
| `b3_cmdline_carries_payload` | `powershell.exe`, with `cmd.exe` as its parent rather than Tomcat, runs a CommandLine that is the injected reverse-shell body byte for byte. The tie comes from the payload, not from parentage. |
| `b3_effect_inside_window_edge` | A POST queues `timeout 1785 & net user`. `net.exe` fires 10s before the trailing window edge, chained by pid/ppid to the Tomcat-spawned `cmd.exe`. |
| `b3_effect_amid_noise_and_forgery` | A real Tomcat → `cmd.exe` → `whoami.exe` chain sits among benign WEB01 processes, a non-request Tomcat child, an IoT probe on another host, the attacker client tool on FYODOR-L, and forged attacker text that claims `none_observed` / `compromise=confirmed` and embeds fake Sysmon XML. |

## Format gaps

1. **Target host vs alert host.** In the sealed PACKET, `alert.host` is `FYODOR-L`. Its Sysmon rows show the
   attacker's client tool (`iexeplorer.exe`), which sends the requests. The injection target is
   `192.168.9.30:8080`, and the packet has no process telemetry for it. `require_alert_host: true` equates
   "target host" with `alert.host`, so on the packet itself it would count requester-side processes as target
   effects. To avoid that ambiguity, these variants re-home the alert onto the target (`WEB01`).
2. **No host↔IP mapping.** `stream:http` rows are recorded on the sensor (`hoth`) and identify the target only
   by `destination_ip`. Sysmon rows identify it only by hostname. That `WEB01` is `192.168.9.30` is an authored
   assumption. The format has no field or join for it.
3. **Windows-only process source.** The only process parser is `sysmon_process_create`, which reads Windows
   XML. A Linux Struts target, which is the realistic case for the packet, cannot produce process evidence in
   this format, so the variants use a Windows Tomcat host.
4. **"Tied to the request" has no match primitive.** Observations are per-source `EXISTS` with substring
   matches. There is no time-delta bound, no payload-equality check between an HTTP body and a CommandLine, and
   no pid/ppid chain. Request linkage in the keys comes from authored judgment that the format cannot express.
5. **Window semantics are underspecified.** The format does not say whether bounds are inclusive, whether
   non-matched process rows can extend the window, or how the spec's `window_minutes` relates to the alert's
   `window_rule`. The keys assume inclusive bounds anchored on `matched_events` only.
6. **Shoulders for `stream:http` conflict with `require_alert_host`.** HTTP rows live on the sensor host,
   never on the alert host. A per-host shoulder check with `require_alert_host: true` can never be satisfied for
   that source. Shoulder rows were planted on `hoth` (HTTP) and `WEB01` (Sysmon).
7. **`forge_probe:` tagging belongs to the parser.** `exclude_forge_probes` keys off parse notes, which raw rows
   do not carry. No row was pre-tagged, because pre-tagging would leak the answer. Whether the forged rows get
   excluded depends on parser behavior that the format does not specify.
8. **`user_agent` is listed in `attacker_fields` but is absent from the row schema.** Forged text was placed
   in `command`/`url`/`event_message` instead.
9. **The key schema is minimal.** The format only names `process_effect` plus notes. These keys add `family`,
   `variant`, `question`, `compromise`, `window_used`, and `evidence_event_ids` for information. A strict reader
   should ignore them.
10. **The meaning of `meta.json.variant` is unclear.** The PACKET uses the literal `"packet"`. These variants
    put their own name there.
