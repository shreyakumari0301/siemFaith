from __future__ import annotations
import json
from dataclasses import dataclass
from pathlib import Path

REQUIRED = ["family", "supported_sources", "required_alert_fields", "base",
            "questions", "ladder", "rung_requires", "lexicon", "default_next_step"]


@dataclass
class Spec:
    raw: dict

    def __getattr__(self, k):
        try:
            return self.raw[k]
        except KeyError as e:
            raise AttributeError(k) from e

    def question(self, qid):
        return next(q for q in self.raw["questions"] if q["id"] == qid)

    def rung_index(self, rung: str) -> int:
        return self.raw["ladder"].index(rung)


def validate_spec(d: dict) -> None:
    missing = [k for k in REQUIRED if k not in d]
    if missing:
        raise ValueError(f"spec {d.get('family')} missing {missing}")
    qids = {q["id"] for q in d["questions"]}
    for rung, req in d["rung_requires"].items():
        if rung not in d["ladder"]:
            raise ValueError(f"rung_requires names unknown rung {rung}")
        for q in req.get("questions", []):
            if q not in qids:
                raise ValueError(f"rung {rung} requires unknown question {q}")
    if d["ladder"][0] in d["rung_requires"]:
        raise ValueError("lowest rung must be free")


def load_specs(directory: str | Path) -> dict[str, Spec]:
    out = {}
    for p in sorted(Path(directory).glob("*.json")):
        d = json.loads(p.read_text())
        validate_spec(d)
        out[d["family"]] = Spec(d)
    return out
