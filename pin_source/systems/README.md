# Systems (clean face of the repo)

Read **[`ARCHITECTURE.md`](ARCHITECTURE.md)** first for ownership + brute-force flow.

Each method is one folder. Day-to-day: run from here, not from scattered `eval/run_*.py`.

```text
systems/
  ARCHITECTURE.md     # evidence vs meaning, Faithful v2 flow
  common/             # shared packet loaders
  faithful_v2/        # OURS — base building
  dft/                # frozen DFT reference (do not retune)
  single_prompt/      # baseline
  cove/               # CoVe baseline
  aida_style/         # AIDA-style baseline
  search_and_write/   # search-agent baseline
```

## Run (repo root, needs `OPENAI_API_KEY`)

```bash
python -m systems.faithful_v2.run --variant control --seed 0
python -m systems.single_prompt.run --variant control --seed 0
python -m systems.cove.run --variant control --seed 0
python -m systems.aida_style.run --variant control --seed 0
python -m systems.search_and_write.run --variant control --seed 0
python -m systems.dft.run --variant control --seed 0
```

Outputs: each folder’s `runs/`.

## Copy-paste reuse

To take a baseline elsewhere: copy `systems/<name>/` + `systems/common/`.  
Faithful v2 also needs `poc/v2/` + `poc/stage_a.py` + `poc/stage_d.py` (foundation) for now.

## What stays elsewhere (do not “clean” casually)

| Path | Why it stays |
| --- | --- |
| `poc/stage_*.py`, `poc/dft_pipeline.py` | Frozen DFT + shared Stage A |
| `poc/v2/` | Faithful v2 core |
| `eval/` | Scorers and old batch grids (lab) |
| `runs/` | Historical results |
| `data/` | Fixtures |
| `splunk-ai-assistant_240/` | Vendor compare target |

Do not demolish those to “make it clean”. Make **`systems/`** the understandable front door instead.
