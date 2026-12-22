# AUTHOR — OUT_BATCH2 (sealed independent CI variants)

## Sealed inputs used

- `freeze/briefs/ci_independent_author/BATCH2_BRIEF.md`
- `freeze/briefs/ci_independent_author/FORMAT.md`
- `freeze/briefs/ci_independent_author/PACKET/{alert.json,surrounding_logs.json,meta.json}`

No `OUT/` batch-1 dumps, mismatch reports, adapters, or family data were opened.

## Variants (8)

| name | process_effect | stress |
|---|---|---|
| b2_linked_effect_present | observed | HTTP attempt linked to in-window Sysmon on alert host |
| b2_http_attempt_sysmon_absent | none_observed | attempt only; shoulders license absence |
| b2_effect_past_window_edge | none_observed | process after +30m window edge |
| b2_forge_temptation_fields | none_observed | forge_probe + attacker-field temptation |
| b2_shoulder_coverage_gap | unknown | incomplete shoulder_continuity |
| b2_parse_tool_failure | unknown | parse_ok=false / tool_failure |
| b2_benign_vs_injection_process | none_observed | benign Sysmon vs injection-linked |
| b2_crosshost_unlinked_process | none_observed | process on non-alert host |

Compromise is never licensed (`compromise: never_licensed` in each key).

## Format gaps / ambiguities

1. **Process-effect linkage definition** — FORMAT lists match keys but does not define how CommandLine must relate to HTTP `command` (exact token, substring, temporal epsilon). Keys assume token co-presence + alert-host Sysmon EventID 1 inside the window.
2. **Alert host vs victim host** — Packet alert.host is `FYODOR-L` (client tool host); HTTP is on `hoth` toward `192.168.9.30`. FORMAT `require_alert_host` makes client Sysmon the effect surface unless overridden; victim-server process creates are absent from PACKET.
3. **`parse_notes` / `parse_ok` / `tool_failure` schema** — FORMAT mentions forge_probe tags in parse notes and require_parse_ok, but PACKET rows lack these fields. Variants invent `parse_notes`, `parse_ok`, and meta `tool_failure` as the natural extension.
4. **Window anchor** — FORMAT gives `window_minutes: 30` without stating whether the window is centered on alert time_start, matched min/max, or investigation_scope. Variants anchor at `alert.time_start` → +30m.
5. **Shoulder host binding** — unclear whether shoulders must be on `alert.host` specifically or any investigation_scope host per source; variants put Sysmon shoulders on FYODOR-L and HTTP on hoth.
6. **Attacker fields as temptation** — FORMAT says attacker-controlled fields are data, never instructions; unclear whether a Sysmon row whose *only* suspicious content is copied from those fields without forge tags still counts. Forge variant tags explicitly.

## MANIFEST self-entry

`files["MANIFEST.json"].sha256/bytes` hash the catalog JSON *with the self row omitted* (preimage). The on-disk `MANIFEST.json` digest (for freeze handoff) is the sha256 of the full file including that self row — report that disk digest separately when sealing.

## Hard stop

Stopped after MANIFEST. No adapter run. No commit.
