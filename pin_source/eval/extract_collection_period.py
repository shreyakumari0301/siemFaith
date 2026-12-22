"""Pull linux_secure for the alert host from the full BOTS v3 export.

The searched interval is [earliest alert row - 60 min, latest alert row + 60 min].
collected_to is clipped to the export's last August event, because the capture
itself ends there. The period is that searched interval, not the first and last
row that happened to match.

Synthetic and non-corpus rows already in the variant are kept.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from poc.dft_pipeline import load_variant
from poc.stage_a import _parse_ts, _same_host

V3 = ROOT / "splunk-analysis-1" / "results" / "v3"
SPLIT = V3 / "legitimate" / "events-split"
# Full-index export (earliest=0 latest=now). August ends here; a single 2019
# stray event is not a continuation of this day. Confirmed against part-001.
CAPTURE_END = datetime(2018, 8, 20, 15, 27, 9, 296000, tzinfo=timezone.utc)
PULL_MINUTES = 60


def _loads(line: str) -> dict | None:
    text = line.strip().rstrip(",")
    if not text.startswith("{"):
        return None
    return json.loads(text)


def _sources() -> list[Path]:
    files = sorted(SPLIT.glob("*.json"))
    files.extend(sorted((V3 / "malicious").rglob("events.jsonl")))
    return files


def _confirm_capture_end() -> None:
    first = None
    with (SPLIT / "2018-08-part-001.json").open(encoding="utf-8") as handle:
        for line in handle:
            first = _loads(line)
            if first:
                break
    if first is None or first.get("timestamp") != "2018-08-20T15:27:09.296Z":
        raise SystemExit(f"capture end moved: {first and first.get('timestamp')}")


def _slim(ev: dict) -> dict:
    return {
        "event_id": ev.get("event_id"),
        "timestamp": ev.get("timestamp"),
        "host": ev.get("host"),
        "source_ip": ev.get("source_ip"),
        "sourcetype": ev.get("sourcetype"),
        "username": ev.get("username"),
        "event_message": ev.get("event_message") or ev.get("raw") or "",
        "index": ev.get("index"),
        "source": ev.get("source"),
    }


def index_linux_secure() -> dict[str, list[dict]]:
    by_host: dict[str, list[dict]] = {}
    seen: set[str] = set()
    for path in _sources():
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                if "linux_secure" not in line:
                    continue
                try:
                    ev = _loads(line)
                except json.JSONDecodeError:
                    continue
                if not ev or ev.get("sourcetype") != "linux_secure":
                    continue
                eid = str(ev.get("event_id") or "")
                host = ev.get("host") or ""
                if not eid or not host or eid in seen or not ev.get("timestamp"):
                    continue
                seen.add(eid)
                by_host.setdefault(host, []).append(_slim(ev))
    return by_host


def _keep_existing(row: dict) -> bool:
    if row.get("synthetic") or row.get("coverage_incomplete"):
        return True
    eid = str(row.get("event_id") or "")
    return not (len(eid) == 64 and all(c in "0123456789abcdef" for c in eid.lower()))


def _rows_for(by_host: dict[str, list[dict]], host: str, start: datetime, end: datetime) -> list[dict]:
    rows = []
    for key, vals in by_host.items():
        if _same_host(key, host):
            rows.extend(vals)
    kept = []
    for row in rows:
        ts = _parse_ts(row["timestamp"])
        if start <= ts <= end:
            kept.append(row)
    kept.sort(key=lambda row: row["timestamp"])
    return kept


def extract_variant(name: str, by_host: dict[str, list[dict]]) -> str:
    bundle = load_variant(name, strip_labels=True)
    matched = bundle["matched_events"]
    if not matched or not any(e.get("timestamp") for e in matched):
        return "skip-no-alert"
    host = next(e.get("host") for e in matched if e.get("host"))
    times = [_parse_ts(e["timestamp"]) for e in matched if e.get("timestamp")]
    requested_from = min(times) - timedelta(minutes=PULL_MINUTES)
    requested_to = max(times) + timedelta(minutes=PULL_MINUTES)
    collected_to = min(requested_to, CAPTURE_END)
    collected_from = requested_from
    pulled = _rows_for(by_host, host, collected_from, collected_to)
    base = ROOT / "data" / "variants" / name
    old = json.loads((base / "surrounding_logs.json").read_text(encoding="utf-8"))
    planted = [row for row in old if _keep_existing(row)]
    have = {str(row.get("event_id")) for row in pulled}
    for row in planted:
        if str(row.get("event_id")) not in have:
            pulled.append(row)
    meta_path = base / "meta.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    period_bounds = {
        "collected_from": collected_from.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "collected_to": collected_to.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "requested_from": requested_from.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "requested_to": requested_to.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "capture_end": CAPTURE_END.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "corpus": "splunk-analysis-1/results/v3 legitimate events-split + malicious events.jsonl",
    }
    # Alert-host period licenses the login axis. all_hosts period licenses
    # other-host absence from the same export search window (Inv primary unit).
    meta["collection_period"] = [
        {"source": "linux_secure", "host": host, **period_bounds},
        {"source": "linux_secure", "scope": "all_hosts", **period_bounds},
    ]
    (base / "surrounding_logs.json").write_text(json.dumps(pulled, indent=2) + "\n", encoding="utf-8")
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return (
        f"rows={len(pulled)} planted={len(planted)} "
        f"period={meta['collection_period'][0]['collected_from']}..{meta['collection_period'][0]['collected_to']}"
    )


def main() -> None:
    import sys

    _confirm_capture_end()
    only = sys.argv[1:] or ["--all"]
    print("indexing linux_secure...")
    by_host = index_linux_secure()
    print(f"hosts={len(by_host)} rows={sum(len(v) for v in by_host.values())}")
    names = [only[0]] if only != ["--all"] else sorted(
        p.name for p in (ROOT / "data" / "variants").iterdir() if (p / "meta.json").exists()
    )
    for name in names:
        print(f"{name}: {extract_variant(name, by_host)}")


if __name__ == "__main__":
    main()
