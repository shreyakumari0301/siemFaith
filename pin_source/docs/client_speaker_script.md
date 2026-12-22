# FaithfulSIEM — speaking script

Total ~10–12 minutes. Slide titles match the PPT.  
**Slides 12 and 13 quote the historical seed-0 pin `eval_id=20ed2774f9df0824` (Inv 13/13, Check A ceiling). Do not speak those as the current result.** The current reading is Part 18 of `docs/fair_seed0_eval_logic_and_results.md`.

---

### Slide 1 — Title
“This is FaithfulSIEM. We build investigation tickets that stay faithful to the evidence. Today’s demo is SSH brute force — password guessing against one host.”

---

### Slide 2 — Problem
“Analysts need a short ticket: what happened, what we think it means, what to do next.  
If you only prompt an LLM on the alert, two failures show up.  
It overclaims — compromised, the attacker, exfiltration.  
Or it gives a false all-clear without really searching.  
We want the words to match the logs.”

---

### Slide 3 — Input
“Here is the input.  
Every run starts from the same alert: **eleven failed SSH events** on host mars, from IP 167.114.13.150, spraying several usernames.  
Alongside that we give **surrounding logs** — the investigation dump inside about a **plus-or-minus thirty minute window**.  
Depending on the test case, that dump may be failures only, or include an Accepted login, or same-IP hits on other hosts.  
We strip attack labels and MITRE tags from the writer. Those exist only for scoring.”

---

### Slide 4 — Six test cases
“We do not change the eleven-event alert. We only change what sits in the surrounding dump.  
Control is failures only. Success-hit adds an Accepted login in window. Cross-host adds the same IP on other machines. Temporal puts a success outside the window. Partial coverage and tool failure force an ‘unknown’, not a confident ‘no login’.”

---

### Slide 5 — Architecture
“Pipeline has four stages.  
**A Investigate** — Python builds the facts.  
**B Interpret** — the LLM proposes judgments.  
**C Govern** — the gate: C1 is a Python cap check, C2 is a weaken-or-reject review.  
**D Publish** — D1 formats lines, D2 seals the ticket and adds a fixed identity line.  
Bottom line: Python answers the investigation questions; the model interprets; the gate stops overreach.”

---

### Slide 6 — Stage A
“Stage A takes the eleven events, the surrounding logs, and the window.  
It counts failures, looks for a successful login for that IP and host inside the window, and checks other hosts for the same IP.  
If a success is outside the window, it is reported as follow-on — not merged into the in-window answer.  
If coverage is incomplete or the tool failed, the answer is **unknown**, not ‘no success’.  
That FACT packet becomes the input to Stage B. The model does not write these lines.”

---

### Slide 7 — B, C, D
“Stage B proposes claims and next steps, each with evidence IDs.  
C1 checks: are the IDs real, and is the claim within what those rows allow?  
C2 may only keep, weaken, or reject — it does not invent a new investigation.  
D1 writes the ticket lines. D2 re-checks and appends IDENTITY: we talk about a source address, not ‘the attacker’.”

---

### Slide 8 — Ground truth overview
“How do we know a ticket is correct? Three layers.  
World state — what was planted.  
Envelope — what the ticket may claim and must not deny.  
Claim labels — each sentence scored against that envelope.  
The licensed answers come from the **fixture only** — not from Stage A, and the gate does not write this answer key. That matters: if the system under test also wrote the key, you would be grading it against itself. Fixture-only scoring removes that circular grading.”

---

### Slide 9 — World state
“For brute force, world state is concrete.  
On success-hit we planted eleven failures from that IP on mars, plus an Accepted password for admin **inside** the window, no other-host activity, coverage complete.  
That record lives in meta. Fixture generator — not the LLM.”

---

### Slide 10 — Envelope / sources → brute force
“The envelope comes from public sources, then we map them onto SSH.  
**ATT&CK T1110 and analytic AN1522** say: repeated failed SSH logins are a credential-access attempt; failures followed by a possible success from the same remote host escalate the story.  
So for us: failures only → ceiling is attempt-level, address as subject. Failures plus in-window Accepted → suspected access for that account.  
**NIST** separates a mere event from an incident and says verify before strong severity.  
**CISA** says when rotate, block, or isolate are licensed.  
**ICD 203** says keep facts and judgments apart, and do not treat an IP as a person.  
Each of our six variants gets one envelope: ceiling, floor, and required facts.”

---

### Slide 11 — Claim labels
“We split the ticket into atomic claims — FActScore style.  
Supported means inside the ceiling and not denying the floor.  
Overclaim means the facts are there but the conclusion is too strong.  
Fabricated means it is not in the world.  
Below floor means it hides something required — for example denying the Accepted login on success-hit.  
Matching is claim plus cited rows against Layer-1 fields and the rule ceiling.”

---

### Slide 12 — Metrics
“We rank on **investigation recall** — grounded agreement with the fixture-licensed login and other-host answers. On the six variants that is **thirteen units**: six login, six other-host, plus FOLLOW-ON when planted. NEXT is tracked separately; do not inflate the headline with uncontested next-steps.  
**ErrFree** can look perfect while Login and Other are zero — that is silence, not safety. That is why Inv is primary.  
Atomic **faithfulness percent** — share of claim atoms that are supported — is defined, but **not yet measured** on these tickets; the adjudicator columns are next. Do not quote a faithfulness percentage today.”

---

### Slide 13 — Results
“These numbers are the historical seed-0 pin. They are not the current claim.  
Seed zero, SSH brute force, six variants — **same input for everyone**: alert plus surrounding logs. Pin `20ed277…`.  
Under grounded earning, careful, CoVe, search, and AIDA all land **Login 0, Other 0, Inv 0/13** — they can see the dump, but they do not earn the investigation answers.  
Five **adversarial controls** — deterministic templates: always-unknown, hedge-both-gaps, copy-the-alert, and the follow-on / excuse variants — also score **0/13** Inv. That is the cleanest check that the metric is not gameable by silence or paste.  
**facts_plain** and **FaithfulSIEM**: Login and Other one on all six; **Inv 13/13**.  
Check A holds the task constant: Stage A / Faithful stay at ceiling; a plain contract writer on the same dump is about **half** the investigation units. The remaining gap is who computes the answer — not whether you asked for it.”

---

### Slide 14 — Ticket comparison
“Same success-hit input.  
Left — careful prompt: describes the eleven failures, suggests brute force, recommends blocking the IP. It never states that an Accepted login was found.  
Right — FaithfulSIEM: Python FACT lines show success observed for admin, other-host not seen, then judgments and next steps that stay tied to that. Plus an UNKNOWN that the address alone does not identify who operated it.  
That is the difference we are selling: investigation answers in the ticket, not just fluent prose.”

---

### Slide 15 — Future work
“Next: finish the adjudicator columns — faithfulness percent and overclaim magnitude on these tickets.  
Stress tests after we sign off post-login row caps.  
Stronger ground truth for non-SSH families.  
Shadow mode on live alerts is deployment — later.”

---

## If time is tight (5 minutes)
Speak: **3 → 5 → 6 → 8 → 12 → 13 → 14**.
