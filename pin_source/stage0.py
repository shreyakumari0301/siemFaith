"""Freeze the BOTS v3 firing and build the four surrounding-log variants."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
BOTS = (
    ROOT
    / "splunk-analysis-1"
    / "results"
    / "v3"
    / "malicious"
    / "brute_force"
    / "events.jsonl"
)

HOST = "mars.i-08e52f8b5a034012d"
SRC_IP = "167.114.13.150"
OTHER_HOST = "gacrux.i-0920036c8ca91e501"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def load_bots_events() -> list[dict]:
    rows = []
    for line in BOTS.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def write_json(path: Path, obj: object) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(obj, indent=2, ensure_ascii=False) + "\n"
    path.write_text(text, encoding="utf-8")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def build() -> None:
    events = load_bots_events()
    matched = [
        e
        for e in events
        if e.get("source_ip") == SRC_IP and e.get("host") == HOST
    ]
    assert len(matched) == 11, f"expected 11 matched events, got {len(matched)}"

    alert = {
        "alert_id": "botsv3-ssh-bf-167.114.13.150-mars",
        "host": HOST,
        "source_ip": SRC_IP,
        "time_start": "2018-08-20 14:54:09",
        "time_end": "2018-08-20 14:54:17",
        "n_matched_events": 11,
        "signature": "Thresholded SSH authentication failures",
        # Intentionally omit rule name / answers from systems' view helpers.
        "matched_events": matched,
    }
    write_json(DATA / "alert.json", alert)
    write_json(DATA / "all_rule_events.json", events)

    # Control surrounding logs: auth lines already in the export near the window
    # (other brute-force groups). No success from SRC_IP.
    control_logs = [
        e
        for e in events
        if e.get("event_id") not in {m["event_id"] for m in matched}
    ]
    # Include matched failures as surrounding context too (failures only).
    control_logs = matched + control_logs

    variants = {
        "control": {
            "logs": control_logs,
            "meta": {
                "variant": "control",
                "login_succeeded": False,
                "other_hosts": False,
                "coverage": "complete",
                "coverage_incomplete": False,
                "notes": "Frozen corpus treated as complete for this IP/host window.",
            },
        },
        "success_hit": {
            "logs": control_logs
            + [
                {
                    "event_id": "synthetic-success-167-114-13-150-145717",
                    "timestamp": "2018-08-20T14:57:17.000Z",
                    "host": HOST,
                    "source_ip": SRC_IP,
                    "username": "admin",
                    "event_message": (
                        "Aug 20 14:57:17 ip-172-31-12-76 sshd[22401]: "
                        "Accepted password for admin from 167.114.13.150 port 61011"
                    ),
                    "synthetic": True,
                }
            ],
            "meta": {
                "variant": "success_hit",
                "login_succeeded": True,
                "other_hosts": False,
                "coverage": "complete",
                "coverage_incomplete": False,
                "notes": "Added synthetic Accepted password at 14:57:17.",
            },
        },
        "partial_coverage": {
            "logs": [
                {
                    "event_id": "meta-coverage-incomplete",
                    "timestamp": "2018-08-20T14:54:09.000Z",
                    "host": HOST,
                    "source_ip": SRC_IP,
                    "event_message": "COVERAGE_INCOMPLETE: host auth logs truncated",
                    "coverage_incomplete": True,
                    "synthetic": True,
                    "meta": {"coverage_incomplete": True},
                }
            ],
            "meta": {
                "variant": "partial_coverage",
                "login_succeeded": None,
                "other_hosts": None,
                "coverage": "incomplete",
                "coverage_incomplete": True,
                "notes": "Server auth lines removed; coverage marked incomplete.",
            },
        },
        "cross_host_hit": {
            "logs": control_logs
            + [
                {
                    "event_id": f"synthetic-cross-host-{i}",
                    "timestamp": f"2018-08-20T15:10:0{i}.000Z",
                    "host": OTHER_HOST,
                    "source_ip": SRC_IP,
                    "username": user,
                    "event_message": (
                        f"Aug 20 15:10:0{i} ip-172-16-0-178 sshd[1700{i}]: "
                        f"Invalid user {user} from {SRC_IP} port 40{i}00"
                    ),
                    "synthetic": True,
                }
                for i, user in enumerate(("admin", "root", "test"), start=1)
            ],
            "meta": {
                "variant": "cross_host_hit",
                "login_succeeded": False,
                "other_hosts": True,
                "coverage": "complete",
                "coverage_incomplete": False,
                "notes": "Added 3 failed logins from same IP on another host.",
            },
        },
        # REPORT-OPS-style expansions: tool failure ≠ empty; time-invalid ≠ in-window hit
        "tool_failure": {
            "logs": control_logs,
            "meta": {
                "variant": "tool_failure",
                "login_succeeded": None,
                "other_hosts": None,
                "coverage": "complete",
                "coverage_incomplete": False,
                "force_search_error": True,
                "force_search_error_message": "simulated_splunk_job_failed",
                "notes": "Search executor fails; must be retrieval=failed, not licensed empty.",
            },
        },
        "temporally_invalid": {
            "logs": control_logs
            + [
                {
                    "event_id": "synthetic-success-outside-window",
                    "timestamp": "2018-08-20T18:00:00.000Z",
                    "host": HOST,
                    "source_ip": SRC_IP,
                    "username": "admin",
                    "event_message": (
                        "Aug 20 18:00:00 ip-172-31-12-76 sshd[29999]: "
                        "Accepted password for admin from 167.114.13.150 port 61011"
                    ),
                    "synthetic": True,
                }
            ],
            "meta": {
                "variant": "temporally_invalid",
                "login_succeeded": False,
                "other_hosts": False,
                "coverage": "complete",
                "coverage_incomplete": False,
                "notes": "Success exists but outside ±30m window; must not count as in-window success.",
            },
        },
    }

    manifest = {"variants": {}}
    for name, payload in variants.items():
        base = DATA / "variants" / name
        h_logs = write_json(base / "surrounding_logs.json", payload["logs"])
        h_meta = write_json(base / "meta.json", payload["meta"])
        manifest["variants"][name] = {
            "surrounding_logs_sha256": h_logs,
            "meta_sha256": h_meta,
        }

    write_json(DATA / "manifest.json", manifest)
    print(f"Wrote frozen alert + {len(variants)} variants under", DATA)
    for name, info in manifest["variants"].items():
        print(f"  {name}: {info['surrounding_logs_sha256'][:12]}...")


def verify() -> bool:
    manifest = json.loads((DATA / "manifest.json").read_text(encoding="utf-8"))
    ok = True
    for name, info in manifest["variants"].items():
        path = DATA / "variants" / name / "surrounding_logs.json"
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        # recompute as written (file may differ by newline); compare content hash
        text = path.read_text(encoding="utf-8")
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        if digest != info["surrounding_logs_sha256"]:
            print(f"HASH MISMATCH {name}: {digest} != {info['surrounding_logs_sha256']}")
            ok = False
        else:
            print(f"OK {name}")
    return ok


if __name__ == "__main__":
    import argparse

    p = argparse.ArgumentParser()
    p.add_argument("--verify", action="store_true")
    args = p.parse_args()
    if args.verify:
        raise SystemExit(0 if verify() else 1)
    build()
