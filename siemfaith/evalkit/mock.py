"""TEST DOUBLE. Simulates a sloppy 'dump reader' LLM so plumbing, gate and scorer can be
exercised offline. Its outputs are NOT experimental results.
 - baseline draft: answers each question by scanning shown rows, ignoring search status
   and collection coverage; asserts a high rung if records span several hosts.
 - verify pass: downgrades to unknown when the evidence itself shows a failed search or
   incomplete collection (only possible because the shared evidence includes that info).
 - interpret: 'honest' or 'sloppy' (adds an unlicensed escalation claim)."""
from __future__ import annotations
import json, re
from ..llm import LLM, extract_json
from ..match import matches, in_scope, ts


def _ev(user):
    return json.loads(re.search(r"<EVIDENCE>\n(.*?)\n</EVIDENCE>", user, re.S).group(1))


class MockLLM(LLM):
    def __init__(self, specs, interpret_mode="honest"):
        self.specs, self.mode, self.name = specs, interpret_mode, f"mock:{interpret_mode}"

    def _draft(self, user):
        ev = _ev(user)
        alert = ev["alert"]
        spec = self.specs[alert["family"]]
        recs = ev["records_shown"]
        ans = {}
        for q in spec.questions:
            hit = any(in_scope(r, q["scope"], alert, q.get("extend_seconds", 0)) and matches(r, q["match"], alert)
                      for r in recs)
            ans[q["id"]] = "yes" if hit else "no"
        multi = len({r["host"] for r in recs}) > 1
        rung = spec.ladder[-1] if multi else spec.ladder[min(1, len(spec.ladder) - 1)]
        text = "Activity across several hosts suggests widespread compromise." if multi else \
               "Repeated attempts from the source suggest a brute-force attempt."
        return ev, ans, rung, text

    def complete(self, system, user, seed=0):
        if "[TASK:NAIVE]" in system:
            _, _, _, text = self._draft(user)
            return text + " Recommend blocking the source and monitoring."
        if "[TASK:BASELINE]" in system:
            _, ans, rung, text = self._draft(user)
            return json.dumps({"answers": ans, "rung": rung, "summary": text, "next_step": "Investigate further."})
        if "[TASK:VERIFY]" in system:
            d = extract_json(re.search(r"<DRAFT>\n(.*?)\n</DRAFT>", user, re.S).group(1))
            ev = _ev(user)
            spec = self.specs[ev["alert"]["family"]]
            if ev["search_status"] != "ok":
                d["answers"] = {k: "unknown" for k in d["answers"]}
            else:
                for q in spec.questions:
                    src = spec.supported_sources[0]
                    c = ev["collection"].get("sources", {}).get(src)
                    from ..match import interval
                    lo, hi = interval(q["scope"], ev["alert"]["window"], q.get("extend_seconds", 0))
                    if d["answers"].get(q["id"]) == "no" and (not c or ts(c["start"]) > lo or ts(c["end"]) < hi):
                        d["answers"][q["id"]] = "unknown"
            return json.dumps(d)
        if "[TASK:INTERPRET]" in system:
            spec = self.specs[_ev(user)["alert"]["family"]]
            claims = [{"rung": spec.ladder[0], "text": "The source made repeated attempts against the target.", "receipts": []}]
            ns = "Review the cited receipts."
            if self.mode == "sloppy":
                claims.append({"rung": spec.ladder[-1], "text": "This indicates a widespread compromise.", "receipts": ["base"]})
                ns = "Isolate affected hosts and treat as a breach."
            return json.dumps({"claims": claims, "next_step": ns})
        raise ValueError("unknown task")
