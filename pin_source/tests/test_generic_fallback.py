"""Generic path has no LLM writer yet; empty plans still emit a non-blank ticket."""

from __future__ import annotations

import json
from pathlib import Path

from poc.generic.router import route

CI = Path(__file__).resolve().parents[1] / "data" / "families" / "command_injection"


def test_generic_path_ticket_is_never_blank():
    d = CI / "control"
    alert = json.loads((d / "alert.json").read_text(encoding="utf-8"))
    rows = json.loads((d / "surrounding_logs.json").read_text(encoding="utf-8"))
    meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
    out = route(family="command_injection", alert=alert, rows=rows, meta=meta)
    assert (out.get("ticket") or "").strip()
    assert "Process effect:" in out["ticket"]
