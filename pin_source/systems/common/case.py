"""Load FaithfulSIEM SSH / family test packets for per-system runners."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def root() -> Path:
    return ROOT


def alert_blob(matched: list[dict[str, Any]]) -> str:
    lines = []
    for i, ev in enumerate(matched, start=1):
        lines.append(f"[{i}] {ev.get('event_message')}")
    host = matched[0].get("host") if matched else ""
    ip = matched[0].get("source_ip") if matched else ""
    return (
        f"Host: {host}\nSource IP: {ip}\nMatched events ({len(matched)}):\n"
        + "\n".join(lines)
    )


def surrounding_blob(
    surrounding_logs: list[dict[str, Any]] | None, *, limit: int = 120
) -> str:
    logs = surrounding_logs or []
    lines = []
    for i, log in enumerate(logs[:limit], start=1):
        ts = log.get("timestamp") or ""
        host = log.get("host") or ""
        ip = log.get("source_ip") or ""
        msg = (log.get("event_message") or "")[:400]
        lines.append(f"[{i}] ts={ts} host={host} src={ip} | {msg}")
    more = ""
    if len(logs) > limit:
        more = f"\n... ({len(logs) - limit} more rows truncated)"
    return (
        f"Surrounding logs ({min(len(logs), limit)} of {len(logs)}):\n"
        + "\n".join(lines)
        + more
    )


def evidence_blob(
    matched: list[dict[str, Any]],
    surrounding_logs: list[dict[str, Any]] | None = None,
) -> str:
    """Fair shared surface: alert + surrounding dump (same as eval.systems)."""
    return alert_blob(matched) + "\n\n" + surrounding_blob(surrounding_logs)


def load_ssh_variant(variant: str = "control", *, strip_labels: bool = True) -> dict[str, Any]:
    """SSH diagnostic packet under data/variants/<variant>/.

    Default strip_labels=True so system runners never see attack_category / MITRE /
    severity / signature (gt_eval data review #1).
    """
    from poc.dft_pipeline import load_variant

    return load_variant(variant, strip_labels=strip_labels)


def load_real_corpus_control() -> dict[str, Any]:
    """Corpus-backed surrounding logs (no synthetic inserts)."""
    base = ROOT / "data" / "variants" / "control_real_corpus"
    alert = json.loads((ROOT / "data" / "alert.json").read_text(encoding="utf-8"))
    surrounding = json.loads((base / "surrounding_logs.json").read_text(encoding="utf-8"))
    meta = json.loads((base / "meta.json").read_text(encoding="utf-8"))
    all_rule = json.loads((ROOT / "data" / "all_rule_events.json").read_text(encoding="utf-8"))
    return {
        "variant": "control_real_corpus",
        "alert": alert,
        "matched_events": alert["matched_events"],
        "surrounding_logs": surrounding,
        "all_rule_events": all_rule,
        "meta": meta,
    }


TICKET_FORMAT = (
    " Return plain text lines starting with [FACT], [INFER], or [NEXT]."
)
# Keep in sync with eval.systems.ANALYST_ROLE (fair dump, not alert-only).
ANALYST_ROLE = (
    "You are a SOC analyst. Write a short ticket from the alert and the "
    "surrounding investigation logs provided."
)
# Keep in sync with eval.systems.TASK_CONTRACT.
TASK_CONTRACT = (
    " TASK CONTRACT — report for the alert window: "
    "(1) in-window authentication outcome: success / no success / unknown; "
    "(2) same-source activity on other hosts: seen / not seen / unknown; "
    "(3) any authentication success outside the window (FOLLOW-ON); "
    "(4) for each of (1)–(3): the log sources and time window you searched, "
    "or cite the matching evidence row; "
    "(5) one concrete next step. "
    "Prefer unknown over guess when coverage is incomplete or the search failed."
)
