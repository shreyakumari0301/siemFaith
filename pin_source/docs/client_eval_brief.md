# FaithfulSIEM — short story

**Historical.** The Inv 15/15, ErrFree 1.00 vs 0.86, Part 13 ErrFree 1.00, and held-out 0/60 lines below are earlier pins (`20ed2774f9df0824`, `5111e37af7593cd4`). Do not cite them as the current result. The current reading is Part 18 of the full doc.

**Full doc (whole arc):** [`fair_seed0_eval_logic_and_results.md`](fair_seed0_eval_logic_and_results.md)  
**Old pin, seed 0 only:** `eval_id=20ed2774f9df0824`

---

**Part 1 — Goal.** Tickets that stay faithful to the logs. Catch B1 overclaim and B2 false all-clear.

**Part 2 — Input.** Same 11 failed SSH events + surrounding dump (±30 min). Labels stripped from writers.

**Part 3 — Two logics.** BOTS volume rule picks the folder. Stage A asks: login in window? other hosts? FOLLOW-ON? unknown if coverage broken.

**Part 4 — Ground truth.** Variants change only the dump. `meta.json` → `licensed.py` score key. Writers never see it. Ceiling = no compromise without rows; floor = no “all clear” when unknown.

**Part 5 — Ticket generation.**  
Faithful: **A** investigate → **B** interpret → **C1/C2** gate → **D1/D2** publish.  
Others: dump LLM / search / facts_plain (same FACTs, no gate).

**Part 6 — Scoring.** Reader vs licensed GT. Credit only if correct **and** grounded. Rank on **Inv**; room composite = **Usable**.

**Part 7 — Results.**

| | Inv | ErrFree |
|---|---|---|
| **faithful_v2** | **15/15** | **1.00** |
| facts_plain | 15/15 | 0.86 |
| contract_writer | 7/15 | 0.57 |
| dump readers | 0/13 | — |

Stage A finds the answers. Gate is why Faithful beats facts_plain. SSH false-escalation is unmeasurable on BOTS `legitimate/` (threshold label).

**Part 13 — Publication-grade rerun (3 seeds, pin `5111e37…`).** contract_writer ErrFree 0.67 main / 0.42 under prompt injection; tool-agent (same lookups) ErrFree 1.00 but Inv 0.62 (ungrounded); Faithful 1.00 / 1.00. Stage A alone (no LLM) = Faithful; C1 does the gating, C2 is inert. Still open: more alerts (AIT-LDSv2), more models, reader κ, analyst study.

**Part 9 — All 17 classifications.** 16 malicious BOTS folders + `legitimate/`. Eval shell transfers; Stage A does not. Fair Inv today = SSH only. Next = `command_injection` (3-variant min). Tier-1 false-escalation only on IOC/signature cats — not threshold (`brute_force`, `cloud_resource_abuse`, `denial_of_service`). Full table + proposed Stage A per family → fair doc Part 9.

**Part 16 (Dec 2026), before the coverage change.** Held-out run (30 frozen variants): Faithful 0/60 hard-error tickets on the old Stage A. Variants were kept only when Stage A's outcome stayed the same. 1 of 24 was rejected for an Accepted marker, which is a real rejection. The set tests the writer and the gate. It does not test Stage A. The model-sweep errors sit in the coverage-honesty cells (about 20 tickets each): prompts fail to relay `unknown`. That is narrower than "the gate adds safety across the board," and it has to be rerun. Details: Part 16 of the full doc.
