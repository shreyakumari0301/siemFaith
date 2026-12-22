"""Router: family adapter when present, else the generic path alone.

Today only command_injection has a dedicated adapter spec. Everything else
still gets the generic path with a minimal passthrough spec so the packet
produces receipts instead of SSH not_assessable noise.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from poc.generic.pipeline import run_generic

ROOT = Path(__file__).resolve().parents[2]
ADAPTER_SPECS = ROOT / "poc" / "adapters"
PLAYBOOKS = ROOT / "playbooks"

# Families with a checked-in adapter spec. Grow this one family at a time.
ADAPTERS = {
    "command_injection": ADAPTER_SPECS / "command_injection" / "spec.json",
}


def load_spec(family: str) -> dict[str, Any]:
    path = ADAPTERS.get(family)
    if path and path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    # Minimal generic fallback: no observations → empty receipts, honest unknown.
    pb = PLAYBOOKS / f"{family}.json"
    if pb.exists():
        raw = json.loads(pb.read_text(encoding="utf-8"))
        return {
            "family": family,
            "path": "generic_fallback",
            "window_minutes": 30,
            "coverage": {"rule": "shoulder_continuity", "required_sources": []},
            "observations": [],
            "ladder": ["compromise"],
            "playbook_effect": raw.get("effect"),
        }
    return {
        "family": family,
        "path": "generic_fallback",
        "window_minutes": 30,
        "coverage": {"rule": "shoulder_continuity", "required_sources": []},
        "observations": [],
        "ladder": ["compromise"],
    }


def route(
    *,
    family: str,
    alert: dict[str, Any],
    rows: list[dict[str, Any]],
    meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    spec = load_spec(family)
    adapter = family in ADAPTERS and ADAPTERS[family].exists()
    out = run_generic(spec=spec, alert=alert, rows=rows, meta=meta)
    out["route"] = "adapter" if adapter else "generic"
    out["family"] = family
    return out
