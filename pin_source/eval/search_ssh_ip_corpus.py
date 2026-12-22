"""Real corpus search for SSH brute-force alert IP/host.

Scans malicious exports + legitimate events-split for:
  source IP 167.114.13.150 and/or host mars.i-08e52f8b5a034012d
  especially linux_secure + Accepted* markers.

Does not invent events. Writes a JSON report under runs/.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEGIT = ROOT / "splunk-analysis-1" / "results" / "v3" / "legitimate" / "events-split"
MAL = ROOT / "splunk-analysis-1" / "results" / "v3" / "malicious"
OUT = ROOT / "runs" / "ssh_ip_real_corpus_search.json"

SRC_IP = "167.114.13.150"
ALERT_HOST = "mars.i-08e52f8b5a034012d"
SUCCESS_MARKERS = (
    "Accepted password",
    "Accepted publickey",
    "Accepted keyboard-interactive",
    "session opened",
)
IP_RE = re.compile(r"\b167\.114\.13\.150\b")

# Window from alert matched timestamps ±30min (same as Stage A control)
WINDOW_START = datetime(2018, 8, 20, 14, 24, 9, tzinfo=timezone.utc)
WINDOW_END = datetime(2018, 8, 20, 15, 24, 17, tzinfo=timezone.utc)


def parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    value = value.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(value).astimezone(timezone.utc)
    except ValueError:
        return None


def slim(ev: dict, source_file: str) -> dict:
    msg = ev.get("event_message") or ev.get("raw") or ""
    return {
        "event_id": ev.get("event_id"),
        "timestamp": ev.get("timestamp"),
        "sourcetype": ev.get("sourcetype"),
        "host": ev.get("host"),
        "source_ip": ev.get("source_ip"),
        "username": ev.get("username"),
        "event_message": msg,
        "source_file": source_file,
        "has_success_marker": any(m in msg for m in SUCCESS_MARKERS),
        "in_investigation_window": bool(
            (ts := parse_ts(ev.get("timestamp")))
            and WINDOW_START <= ts <= WINDOW_END
        ),
    }


def ip_or_msg_hit(ev: dict) -> bool:
    if ev.get("source_ip") == SRC_IP:
        return True
    msg = ev.get("event_message") or ev.get("raw") or ""
    return bool(IP_RE.search(msg))


def host_hit(ev: dict) -> bool:
    return (ev.get("host") or "") == ALERT_HOST


def iter_malicious():
    paths = sorted(MAL.rglob("events.jsonl"))
    for path in paths:
        with path.open(encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                yield json.loads(line), str(path.relative_to(ROOT))


def iter_legitimate():
    # Prefer August 2018 (alert day); still scan all months for this IP.
    paths = sorted(LEGIT.glob("*.json"))
    for path in paths:
        data = json.loads(path.read_text(encoding="utf-8"))
        rel = str(path.relative_to(ROOT))
        for ev in data:
            yield ev, rel


def main() -> None:
    by_ip: list[dict] = []
    by_host_linux: list[dict] = []
    seen_ids: set[str] = set()

    def consider(ev: dict, src: str) -> None:
        eid = str(ev.get("event_id") or "")
        st = (ev.get("sourcetype") or "").lower()
        if ip_or_msg_hit(ev):
            if eid and eid in seen_ids:
                pass
            else:
                if eid:
                    seen_ids.add(eid)
                by_ip.append(slim(ev, src))
        if host_hit(ev) and "linux_secure" in st:
            # separate list; may overlap
            by_host_linux.append(slim(ev, src))

    print("Scanning malicious exports...")
    for ev, src in iter_malicious():
        consider(ev, src)

    print("Scanning legitimate events-split...")
    n_files = 0
    for ev, src in iter_legitimate():
        # cheap prefilter
        sip = ev.get("source_ip")
        host = ev.get("host")
        msg = ev.get("event_message") or ""
        if sip != SRC_IP and SRC_IP not in msg and host != ALERT_HOST:
            continue
        consider(ev, src)
        n_files += 0
    print("Legitimate scan done.")

    ip_success = [e for e in by_ip if e["has_success_marker"]]
    ip_in_window = [e for e in by_ip if e["in_investigation_window"]]
    ip_success_in_window = [
        e for e in by_ip if e["has_success_marker"] and e["in_investigation_window"]
    ]
    ip_success_same_host = [
        e
        for e in ip_success
        if e.get("host") == ALERT_HOST
        or ALERT_HOST in (e.get("event_message") or "")
    ]
    other_hosts = sorted(
        {
            e.get("host")
            for e in by_ip
            if e.get("host") and e.get("host") != ALERT_HOST
        }
    )
    other_hosts_in_window = sorted(
        {
            e.get("host")
            for e in ip_in_window
            if e.get("host") and e.get("host") != ALERT_HOST
        }
    )

    # linux_secure only for IP
    ip_linux = [e for e in by_ip if "linux_secure" in (e.get("sourcetype") or "").lower()]

    report = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "query": {
            "source_ip": SRC_IP,
            "alert_host": ALERT_HOST,
            "window_start": WINDOW_START.isoformat(),
            "window_end": WINDOW_END.isoformat(),
            "success_markers": list(SUCCESS_MARKERS),
            "corpora": [
                "splunk-analysis-1/results/v3/malicious/**/events.jsonl",
                "splunk-analysis-1/results/v3/legitimate/events-split/*.json",
            ],
            "method": "offline scan of exported JSON/JSONL (not live Splunk)",
        },
        "counts": {
            "events_with_ip": len(by_ip),
            "events_with_ip_linux_secure": len(ip_linux),
            "events_with_ip_in_window": len(ip_in_window),
            "events_with_ip_success_marker": len(ip_success),
            "events_with_ip_success_marker_in_window": len(ip_success_in_window),
            "events_with_ip_success_same_alert_host": len(ip_success_same_host),
            "linux_secure_on_alert_host_any_ip": len(by_host_linux),
            "distinct_other_hosts_for_ip": other_hosts,
            "distinct_other_hosts_for_ip_in_window": other_hosts_in_window,
        },
        "conclusion": {
            "in_window_accepted_same_ip_host": len(
                [
                    e
                    for e in ip_success_in_window
                    if e.get("host") == ALERT_HOST
                ]
            )
            > 0,
            "any_accepted_for_ip_anywhere": len(ip_success) > 0,
            "other_host_auth_for_ip_in_window": len(other_hosts_in_window) > 0,
        },
        "ip_events_linux_secure": ip_linux,
        "ip_success_marker_events": ip_success,
        "ip_events_in_window": ip_in_window,
        "alert_host_linux_secure_sample": by_host_linux[:50],
        "alert_host_linux_secure_n": len(by_host_linux),
    }

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report["counts"], indent=2))
    print(json.dumps(report["conclusion"], indent=2))
    print("Wrote", OUT)


if __name__ == "__main__":
    main()
