# FaithfulSIEM — architecture map (read this first)

## Two words that were confusing

**Who owns evidence** = who is allowed to look at logs and decide what was *found*.

**Who owns meaning** = who is allowed to decide what those findings *allow the ticket to say*
(how far the attack got, whether “no login” is allowed, whether “block the IP” is allowed).

In Faithful v2, **Python owns both for hard facts**. The LLM may propose wording; Python may reject it.

| Step | File | Owns evidence? | Owns meaning? |
| --- | --- | --- | --- |
| Load alert bundle | `systems/common/case.py` → `data/variants/<name>/` | n/a (loads fixtures) | n/a |
| Lookups (±30 min login / other host) | `poc/stage_a.py` | **Python** | **Python** (found / empty / failed / not covered) |
| Fact block on the ticket | `poc/stage_d.py` `render_python_facts` | Python | Python |
| Propose claims | `poc/v2/pipeline.py` (B) | LLM reads packet | LLM proposes; not final |
| Caps / gate / line check | `poc/v2/caps.py`, `gate.py`, `classify.py` | — | **Python** |
| Ticket lines | `poc/v2/pipeline.py` (D1/D2) | — | LLM writes; Python verifies |
| Fixed identity line | `poc/v2/pipeline.py` `IDENTITY_LINE` | — | **Python** |

You are “the lord” of the ticket only if you use **Faithful v2** (or DFT).  
In single prompt / CoVe, the LLM owns both. In AIDA / search-and-write, the LLM owns meaning; Python only runs the substrings the LLM asked for.

---

## Base going forward

**Base building = Faithful v2** (`systems/faithful_v2/` + core in `poc/v2/`).  
**Foundation floor (do not demolish)** = `poc/stage_a.py` + Python fact block.  
**Frozen next door** = DFT (`systems/dft/` → `poc/dft_pipeline.py`). Do not edit for new experiments.  
**Neighbors for compare** = folders under `systems/` (single_prompt, cove, aida_style, search_and_write).

Rule: change **one** module → rerun the same 6 variants → record the delta.

---

## What happens when you feed a brute-force alert bundle

Bundle on disk (example: `control`):

```text
data/alert.json                          # 11 SSH failure events (shared)
data/all_rule_events.json                # related detections
data/variants/control/
  surrounding_logs.json                  # logs around the alert
  meta.json                              # gold labels for scoring only
```

### Faithful v2 flow (the one we build on)

```text
1. systems/faithful_v2/run.py
      load_ssh_variant("control")
         │
2. poc/stage_a.build_evidence_packet(...)
      Python searches surrounding_logs:
        • same IP + host, ±30 min, success markers?  → login result
        • same IP, other host, auth markers?         → other-host result
      Output: evidence packet (rows + observed_result + coverage)
         │
3. poc/v2/pipeline.run_faithful_v2(...)
      B   gpt-4o-mini proposes JSON claims (cite row IDs)
      C1  Python gate (caps + sentence labels) keeps/drops
      C2  gpt-4o-mini keep/weaken/reject (benign check)
      D1  gpt-4o-mini writes [INFER]/[NEXT] lines
      D2  Python re-checks each line; fallback = claim text
         │
4. Ticket = Python FACT block + gated lines + [UNKNOWN] identity line
      saved under systems/faithful_v2/runs/
```

Gold in `meta.json` is **not** shown to the pipeline. It is only for the scorer later.

### Single prompt flow (neighbor)

```text
load alert → gpt-4o-mini writes ticket from alert text only → done
(no surrounding_logs, no gate)
```

### CoVe flow (neighbor)

```text
draft → plan questions → answer questions without draft → revise ticket
(alert only)
```

### Search-and-write flow (neighbor)

```text
LLM plans substrings → Python finds matching log lines → LLM interprets → LLM ticket
(no caps/gate)
```

### AIDA-style flow (neighbor)

```text
investigator plans search → Python runs it → writer → challenger → judge ticket
(no caps/gate; judge guesses completeness)
```

---

## Folder contract (copy-paste rule)

Each system lives in **one folder**. To reuse elsewhere: copy that folder + `systems/common/`.

| Folder | Role |
| --- | --- |
| `systems/common/` | Load SSH / corpus packets |
| `systems/faithful_v2/` | **Ours — base** |
| `systems/dft/` | Frozen DFT runner (reference only) |
| `systems/single_prompt/` | Baseline |
| `systems/cove/` | CoVe baseline |
| `systems/aida_style/` | AIDA-style baseline |
| `systems/search_and_write/` | Search agent baseline |
| `eval/` | Lab: scorers, batch grids, metrics (not the product face) |
| `poc/v2/` | Faithful v2 core modules (imported by `systems/faithful_v2`) |
| `poc/stage_a.py` | Shared foundation lookups |
| `runs/` | Historical bench artifacts (keep; do not “clean” casually) |
| `splunk-ai-assistant_240/` | Vendor app for comparison (not our product) |

`eval/systems.py` still works for old batch grids. Prefer `python -m systems.<name>.run` for day-to-day use.
