# Single prompt (baseline)

One LLM call → SOC ticket from the alert only.

```bash
python -m systems.single_prompt.run --variant control --seed 0
python -m systems.single_prompt.run --variant control --seed 0 --careful
```
