"""LLM interface. Real backend: OpenAI chat completions via urllib (needs OPENAI_API_KEY
and network). MockLLM is a TEST DOUBLE for plumbing/tests; its outputs are not results."""
from __future__ import annotations
import json, os, re, time, urllib.error, urllib.request


class LLM:
    name = "abstract"
    def complete(self, system: str, user: str, seed: int = 0) -> str:
        raise NotImplementedError


class OpenAILLM(LLM):
    def __init__(self, model="gpt-4o-mini", temperature=0.0):
        self.model, self.temperature, self.name = model, temperature, f"openai:{model}"
        self.key = os.environ["OPENAI_API_KEY"]

    def complete(self, system, user, seed=0):
        body = json.dumps({"model": self.model, "temperature": self.temperature, "seed": seed,
                           "messages": [{"role": "system", "content": system},
                                        {"role": "user", "content": user}]}).encode()
        req = urllib.request.Request("https://api.openai.com/v1/chat/completions", body,
                                     {"Content-Type": "application/json",
                                      "Authorization": f"Bearer {self.key}"})
        for attempt in range(6):
            try:
                with urllib.request.urlopen(req, timeout=120) as r:
                    return json.load(r)["choices"][0]["message"]["content"]
            except urllib.error.HTTPError as e:
                if e.code not in (429, 500, 502, 503, 504) or attempt == 5:
                    raise
            except (urllib.error.URLError, TimeoutError):
                if attempt == 5:
                    raise
            time.sleep(2 ** attempt)


def extract_json(text: str):
    """Parse the first JSON object in a model reply (tolerates code fences)."""
    t = re.sub(r"```(?:json)?", "", text or "").strip()
    s, e = t.find("{"), t.rfind("}")
    if s < 0 or e < s:
        raise ValueError("no json object")
    return json.loads(t[s:e + 1])
