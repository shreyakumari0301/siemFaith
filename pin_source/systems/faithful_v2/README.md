# Faithful v2 (ours — base building)

Three stages:

1. **Evidence** — Python (`poc/stage_a.py`): ±30 min login + other-host lookups  
2. **Claims + gate** — LLM proposes JSON claims; Python caps/gate/benign review  
3. **Ticket** — LLM lines; Python line-check + FACT block + `[UNKNOWN]` identity line

Core code lives in `poc/v2/` (do not fork casually). This folder is the **entry point**.

```bash
python -m systems.faithful_v2.run --variant control --seed 0
python -m systems.faithful_v2.run --variant success_hit --seed 0
```

Output: `systems/faithful_v2/runs/`
