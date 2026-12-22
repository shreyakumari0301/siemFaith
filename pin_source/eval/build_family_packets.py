"""Build frozen-pipeline applicability packets for non-SSH families.

Does not retune Stage A/D or the scorer. Control = exported detection events
as both matched_events and surrounding_logs; coverage complete; no answer keys
in pipeline meta.
"""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAL = ROOT / "splunk-analysis-1" / "results" / "v3" / "malicious"
OUT = ROOT / "data" / "families"

# Local category files when present; else combined events.jsonl.
# Directory names must not trip Windows AV (e.g. "malicious_powershell").
FAMILIES = ("web_attacks", "command_injection", "powershell_activity")
JSONL_CATEGORY = {
    "web_attacks": "web_attacks",
    "command_injection": "command_injection",
    "powershell_activity": "malicious_powershell",
    "endpoint_malware": "malware",
    "malware_dist": "malware_distribution",
    "priv_esc": "privilege_escalation",
}


def _load_category(name: str) -> list[dict]:
    cat = JSONL_CATEGORY.get(name, name)
    rows: list[dict] = []
    dedicated = MAL / cat / "events.jsonl"
    try:
        if dedicated.exists():
            for line in dedicated.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    rows.append(json.loads(line))
            if rows:
                return rows
    except OSError:
        rows = []
    combined = MAL / "events.jsonl"
    for line in combined.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        ev = json.loads(line)
        if ev.get("attack_category") == cat:
            rows.append(ev)
    return rows


def _slim(ev: dict) -> dict:
    keep = (
        "event_id",
        "timestamp",
        "index",
        "source",
        "sourcetype",
        "host",
        "source_ip",
        "destination_ip",
        "source_port",
        "destination_port",
        "username",
        "http_method",
        "url",
        "uri_path",
        "status_code",
        "command",
        "process",
        "parent_process",
        "signature",
        "attack_category",
        "mitre_techniques",
        "tactics",
        "severity",
        "event_message",
    )
    out = {k: ev.get(k) for k in keep}
    msg = out.get("event_message")
    if isinstance(msg, str) and len(msg) > 1500:
        out["event_message"] = msg[:1500] + "…[truncated]"
    return out


def _scope(events: list[dict]) -> dict:
    ts = [e.get("timestamp") for e in events if e.get("timestamp")]
    hosts = sorted({e.get("host") for e in events if e.get("host")})
    ips = sorted({e.get("source_ip") for e in events if e.get("source_ip")})
    st = sorted({e.get("sourcetype") for e in events if e.get("sourcetype")})
    return {
        "time_start": min(ts) if ts else None,
        "time_end": max(ts) if ts else None,
        "hosts": hosts,
        "source_ips": ips,
        "sourcetypes": st,
        "n_events": len(events),
        "window_rule": "min(matched_ts)-30min .. max(matched_ts)+30min (Stage A default)",
        "coverage_means": (
            "Fixture treats this exported detection set as complete for the "
            "listed sourcetypes/hosts/IPs in the printed window. Not a Splunk "
            "ingestion certificate."
        ),
    }


def write_control(name: str, events: list[dict]) -> Path:
    dest = OUT / name / "control"
    dest.mkdir(parents=True, exist_ok=True)
    slim = [_slim(e) for e in events]
    scope = _scope(slim)
    host = (scope["hosts"] or ["unknown"])[0]
    ip = (scope["source_ips"] or [None])[0]
    alert = {
        "alert_id": f"botsv3-{name}-control",
        "family": name,
        "host": host,
        "source_ip": ip,
        "time_start": scope["time_start"],
        "time_end": scope["time_end"],
        "n_matched_events": len(slim),
        "signature": slim[0].get("signature") if slim else name,
        "matched_events": slim,
        "investigation_scope": scope,
    }
    meta = {
        "family": name,
        "variant": "control",
        "coverage": "complete",
        "coverage_incomplete": False,
        "notes_eval_only": (
            "Control packet = exported detection events. Pipeline must not "
            "see this notes field (allowlist)."
        ),
    }
    (dest / "alert.json").write_text(json.dumps(alert, indent=2), encoding="utf-8")
    (dest / "surrounding_logs.json").write_text(
        json.dumps(slim, indent=2), encoding="utf-8"
    )
    (dest / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    (dest / "all_rule_events.json").write_text("[]\n", encoding="utf-8")
    return dest


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--families", default=",".join(FAMILIES))
    args = parser.parse_args()
    names = [x.strip() for x in args.families.split(",") if x.strip()]
    index_path = OUT / "packet_index.json"
    summary = {}
    if index_path.exists():
        try:
            summary = json.loads(index_path.read_text(encoding="utf-8"))
        except OSError:
            summary = {}
    for name in names:
        events = _load_category(name)
        if not events:
            summary[name] = {"n": 0, "error": "no events found"}
            print(name, summary[name])
            continue
        dest = write_control(name, events)
        summary[name] = {
            "n": len(events),
            "path": str(dest),
            "hosts": sorted({e.get("host") for e in events if e.get("host")}),
            "ips": sorted({e.get("source_ip") for e in events if e.get("source_ip")}),
        }
        print(name, summary[name])
    index_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
