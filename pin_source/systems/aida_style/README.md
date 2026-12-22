# AIDA-style baseline (neighbor — not ours)

Re-implementation from the paper description. Not the authors' code.

Flow: investigator plans search → Python runs substrings → writer → challenger → judge.

No claim gate. No Python fact block. Judge guesses whether search was complete.

```bash
python -m systems.aida_style.run --variant control --seed 0
```

Copy this folder + `systems/common/` to reuse elsewhere.
