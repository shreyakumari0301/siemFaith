# CoVe (baseline)

**Paper:** Dhuliawala et al., *Chain-of-Verification Reduces Hallucination in Large Language Models*, ACL Findings 2024.

**Upstream clone:** `upstream/` = [ritun16/chain-of-verification](https://github.com/ritun16/chain-of-verification) (LangChain wiki demo).  
**Downstream for us:** `run.py` — same 4 steps on FaithfulSIEM SSH alert tickets (alert-only evidence).

```bash
python -m systems.cove.run --variant control --seed 0
```
