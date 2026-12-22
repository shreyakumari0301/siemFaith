# Search-and-write baseline (neighbor — not ours)

LLM plans up to 3 substring searches → Python finds matching lines → LLM interprets → LLM ticket.

No claim gate. No Python success-marker lookups (unlike Faithful v2 Stage A).

```bash
python -m systems.search_and_write.run --variant control --seed 0
```

Copy this folder + `systems/common/` to reuse elsewhere.
