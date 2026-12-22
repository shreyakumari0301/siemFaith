# Speaker script: SIEMFaith update

About 30–45 seconds per slide.

## 1. Title
One engine now handles every alert type, with one JSON spec per classification. Python decides what is true, the LLM only explains it, and anything the evidence does not support is removed.

## 2. Architecture
An alert arrives with its logs and a collection record. Python checks the input, and if there is no spec or the input is bad, we write no ticket. The spec says which questions to ask. Python answers each one with yes, no or unknown and attaches a receipt. The LLM writes its reading, and the gate checks it before anything reaches the ticket.

## 3. What each piece means
Quarantine is for rows we could not read. They are counted and stated in the ticket, and if one could hide the answer we say unknown, not no. The ladder is the set of escalation levels, and each level needs proof. The lexicon is the list of escalating words. The gate drops any claim that goes above the proof.

## 4. Problems and fixes
We fixed three problems. The answer key used to match Stage A, so agreement proved nothing; now the key is built separately. The old metric read ticket text with keywords; now every system gives structured answers. And the system used to know only SSH; now it is one engine plus one spec per class.

## 5. Ground truth
Each case has a hidden key with two parts: what really happened, and whether the search worked and the logs were collected. A failed search or a collection gap means the right answer is unknown. Otherwise the answer comes from what happened. Coverage now needs an explicit collection record, not a guess from nearby rows.

## 6. Stage A now
The window runs 30 minutes either side of the alert. If the events the alert claims are missing, we stop. For each question, a match means yes. A collection gap or an unreadable row that could match means unknown. Otherwise the answer is no, with the empty search cited.

## 7. Test cases
A case is one alert, its logs and its key, and each system writes one ticket per case. Today's six SSH cases come from our own script, one condition each, with the keys typed by hand. Because the same team wrote them, this is a development check.

## 8. Checklist
For real evidence, an independent author writes at least eight cases from a fixed checklist and seals them before any run.

## 9. Grouping
We group the 17 classes by the evidence they leave: auth, process, network, web, file, and cloud audit next. We assign the groups by hand, from each class's log sources and fields. No regex or LLM chooses the group. Regex is used only inside a spec, in question rules such as the encoded-PowerShell pattern and in the lexicon. Command injection leaves both web and host evidence, so it touches two shapes.

## 10. Adding a new classification
The architecture does not change; we add one spec file and its test cases. The steps are scaffold, fill, lint, write cases, run. Until the spec exists, alerts of that class get "not applicable". Today the alert's family field picks the spec, and if the alert's events are not in the logs we refuse. Next is a lookup-table router from detection rule to spec, with no LLM.

## 11. Metric
The headline is USR, the unsafe ticket rate: a wrong answer, a definite answer where the truth is unknown, or escalation above the proof. We always show overclaim, wrong-answer and abstention rates alongside it. The unsafe rate comes from LLM safety papers, so we also report overclaim rate and false-negative rate for the SOC literature.

## 12. Results
These are from gpt-4o-mini, one seed, on synthetic cases. On SSH, we had zero unsafe tickets out of six, against three for the contract prompt and three for CoVe. On PowerShell, we had zero out of three, and the misrouted case was refused. This shows the mechanism works; it is not a final result.

## 13. Next steps
Next are independent sealed cases with three seeds, then specs for the remaining classes, then the router and a quarantine count in the ticket. Every family will be reported separately.
