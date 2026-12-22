# FActScore + SAFE-style scoring (adapted)

Official repos (method lineage):
- https://github.com/shmsw25/FActScore
- https://github.com/google-deepmind/long-form-factuality

**Adaptation:** knowledge source \(C\) = alert (± surrounding logs for DFT), **not** Wikipedia or Google Search (those cannot verify BOTS SSH tickets).

```bash
python -m systems.eval_factscore_safe.run --from-fresh --variant control --seed 0
```

Same model for writers + atomic judge: `gpt-4o-mini`.
