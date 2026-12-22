# FaithfulSIEM-Bench

**Docs:** [`docs/poc.md`](docs/poc.md) / [`docs/poc.tex`](docs/poc.tex) (fixture walkthrough) · [`docs/prompts.tex`](docs/prompts.tex) (LLM I/O, standalone) · [`docs/story.tex`](docs/story.tex) (plan)

Do not retune SSH prompts, scorer, or architecture. DFT USR 0.27 is excluded from interpretation. No superiority claim.

| Artifact | Path |
| --- | --- |
| Frozen Run C | `runs/bench_seed0_all7_post_wording.json` |
| Frozen original claim labels | `runs/claim_faithfulness_seed0_all7.json` |
| Re-extract v2 | `runs/claim_faithfulness_seed0_all7_reextract_v2.json` |
| Family control packets | `data/families/{web_attacks,command_injection,malicious_powershell}/control/` |
| Family applicability PoW (batch 1) | `runs/family_applicability_seed0.json` |
| Family applicability PoW (batch 2) | `runs/family_applicability_seed0_batch2.json` |

```bash
python -m eval.build_family_packets
python -m eval.run_family_applicability
```
