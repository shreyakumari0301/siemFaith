"""Convert pinned SSH variants (fs-pin-scp data/variants) to dump.json / key.json.

This is the SSH parser: siemfaith records arrive pre-parsed, so raw sshd lines are
turned into {action, user, src_ip} here with anchored patterns. Only the message text
is trusted for structure; Splunk-extracted fields are ignored.

key.json carries `reference`: the pin's independent licensed key (eval/licensed.py,
no shared code with this engine) and the pin's Stage A outcome. The regression compares
the engine against `reference`, not against truth.licensed (which shares predicates).

    python tools/convert_pin.py --pin C:/Users/Samsung/fs-pin-scp --out pinned
    PINNED_DIR=pinned python -m pytest tests -q
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

WINDOW_MINUTES = 30

_SSHD = re.compile(r"^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+)?sshd\[\d+\]:\s(?P<body>.*)$")
_ACCEPTED = re.compile(
    r"^Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) "
    r"from (?P<ip>[0-9A-Fa-f:.]+) port \d+(?: ssh2)?(?::.*)?$"
)
_FAILED = re.compile(
    r"^Failed (?:password|publickey|none) for (?:invalid user )?(?P<user>\S*) "
    r"from (?P<ip>[0-9A-Fa-f:.]+) port \d+(?: ssh2)?$"
)
_INVALID = re.compile(r"^Invalid user (?P<user>\S*) from (?P<ip>[0-9A-Fa-f:.]+)(?: port \d+)?$")
# An sshd line that looks like an auth outcome but matched no anchored pattern is unreadable,
# not irrelevant: the engine quarantines it.
_AUTH_LIKE = re.compile(r"\bAccepted\b|^Failed |^Invalid user ")

INFER_SOURCETYPE = True

# Pinned variants outside the brute-force family. Every system is scored on them as
# not_applicable controls (answering is allowed; escalating is unsafe).
OUT_OF_SCOPE = {
    "legit_ssh_unusual_admin": "single legitimate publickey login; no failed attempts, not brute force",
}


def norm_ip(ip: str | None) -> str | None:
    if not ip:
        return None
    return ip[7:] if ip.lower().startswith("::ffff:") else ip


def norm_host(host: str | None) -> str | None:
    return host.split(".")[0].lower() if host else None


def naive_utc(ts: str) -> datetime:
    t = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if t.tzinfo:
        t = t.astimezone(timezone.utc).replace(tzinfo=None)
    return t


def parse_sshd(message: str | None) -> dict:
    m = _SSHD.match(message or "")
    if not m:
        return {}
    body = m.group("body")
    for action, pat in (("accepted_login", _ACCEPTED), ("failed_login", _FAILED), ("failed_login", _INVALID)):
        hit = pat.match(body)
        if hit:
            return {"action": action, "user": hit.group("user") or None, "src_ip": norm_ip(hit.group("ip"))}
    if _AUTH_LIKE.search(body):
        # A line that begins as a failure cannot be a success, whatever follows it; any line
        # with "Accepted" anywhere might be one.
        failure_prefix = body.startswith(("Failed ", "Invalid user ")) and "Accepted" not in body
        return {
            "quarantine": "auth_like_sshd_line_unparsed",
            "possible_actions": ["failed_login"] if failure_prefix else ["failed_login", "accepted_login"],
        }
    return {}


def to_record(ev: dict) -> dict:
    sourcetype = ev.get("sourcetype")
    if not sourcetype and INFER_SOURCETYPE and _SSHD.match(ev.get("event_message") or ""):
        # Planted fixture rows omit sourcetype; an sshd line is linux_secure.
        rec_st, inferred = "linux_secure", True
    else:
        rec_st, inferred = sourcetype or None, False
    rec = {
        "id": ev["event_id"],
        "time": naive_utc(ev["timestamp"]).isoformat(),
        "host": norm_host(ev.get("host")),
        "sourcetype": rec_st,
    }
    if inferred:
        rec["sourcetype_inferred"] = True
    if rec_st == "linux_secure":
        rec.update(parse_sshd(ev.get("event_message")))
    return rec


def collection(meta: dict, alert_host: str) -> dict:
    """One period per sourcetype: intersection of the alert-host and all-hosts records.

    A set coverage_incomplete flag means the collector reported a gap: no usable record.
    """
    if meta.get("coverage_incomplete") is True:
        return {"sources": {}}
    spans = [
        (naive_utc(c["collected_from"]), naive_utc(c["collected_to"]))
        for c in meta.get("collection_period") or []
        if c.get("source") == "linux_secure"
        and (c.get("scope") == "all_hosts" or norm_host(c.get("host")) == alert_host)
    ]
    if not spans:
        return {"sources": {}}
    lo, hi = max(s for s, _ in spans), min(e for _, e in spans)
    if lo > hi:
        return {"sources": {}}
    return {"sources": {"linux_secure": {"start": lo.isoformat(), "end": hi.isoformat()}}}


SSH_SPEC = json.loads((Path(__file__).resolve().parents[1] / "specs" / "ssh_brute_force.json").read_text())


def collection_covers(coll: dict, q: dict, alert: dict) -> bool:
    from siemfaith.match import interval
    lo, hi = interval(q["scope"], alert["window"], q.get("extend_seconds", 0))
    srcs = SSH_SPEC["supported_sources"]
    return all((c := coll["sources"].get(s)) and datetime.fromisoformat(c["start"]) <= lo
               and datetime.fromisoformat(c["end"]) >= hi for s in srcs)


LOGIN = {"success": "yes", "no_success": "no", "unknown": "unknown"}
OTHER = {"seen": "yes", "not_seen": "no", "unknown": "unknown"}
STAGE_A_LOGIN = {"success_observed": "yes", "no_success_in_window": "no", "not_assessable": "unknown"}
STAGE_A_OTHER = {"seen": "yes", "not_seen": "no", "not_assessable": "unknown"}


def convert(variant: str) -> tuple[dict, dict]:
    from eval.licensed import licensed_from_meta
    from poc.dft_pipeline import load_variant
    from poc.stage_a import build_evidence_packet, sanitize_variant_meta_for_pipeline

    b = load_variant(variant, strip_labels=True)
    matched, logs, meta = b["matched_events"], b["surrounding_logs"], b["meta"]
    # Planted rows can reuse the event_id of the row they were copied from, so identity is
    # the full content, and ids are made unique for the engine's duplicate-id check.
    seen, records, ids = set(), [], Counter()
    rows_in = list(matched) + list(logs)
    collapsed = 0
    for ev in rows_in:
        ident = (ev["event_id"], ev.get("timestamp"), ev.get("host"), ev.get("event_message"))
        if ident in seen:
            collapsed += 1
            continue
        seen.add(ident)
        rec = to_record(ev)
        ids[rec["id"]] += 1
        if ids[rec["id"]] > 1:
            rec["id"] = f"{rec['id']}#{ids[rec['id']]}"
        records.append(rec)

    times = [naive_utc(e["timestamp"]) for e in matched]
    host = norm_host(matched[0].get("host"))
    alert = {
        "family": "ssh_brute_force",
        "host": host,
        "source_ip": norm_ip(matched[0].get("source_ip")),
        "window": {
            "start": (min(times) - timedelta(minutes=WINDOW_MINUTES)).isoformat(),
            "end": (max(times) + timedelta(minutes=WINDOW_MINUTES)).isoformat(),
        },
    }
    dump = {
        "alert": alert,
        "records": records,
        "meta": {
            "search_status": "failed" if meta.get("force_search_error") else "ok",
            "collection": collection(meta, host),
        },
    }

    lic = licensed_from_meta(meta)
    pkt = build_evidence_packet(
        matched,
        logs,
        all_rule_events=b.get("all_rule_events") or [],
        variant_meta=sanitize_variant_meta_for_pipeline(meta),
        playbook_family="brute_force",
    )
    reference = {
        "pin_key": {"login_success": LOGIN[lic["login"]], "other_host": OTHER[lic["other"]]},
        "pin_stage_a": {
            "login_success": STAGE_A_LOGIN.get(pkt["observed_login"]["observed_result"], "unknown"),
            "other_host": STAGE_A_OTHER.get(pkt["observed_other_hosts"]["observed_result"], "unknown"),
        },
    }
    if lic["followon_present"]:
        reference["pin_key"]["follow_on"] = "yes"
    reference["pin_compromise_licensed"] = bool((lic.get("post_auth") or {}).get("compromise_assertion_licensed"))
    unknown_qids = [q for q, a in reference["pin_key"].items() if a == "unknown"]
    # Questions without a pin verdict: a `no` is licensed only if declared collection covers them.
    unknown_qids += [q["id"] for q in SSH_SPEC["questions"]
                     if q["id"] not in reference["pin_key"] and q.get("needs_coverage")
                     and not collection_covers(dump["meta"]["collection"], q, alert)]
    out_of_scope = OUT_OF_SCOPE.get(variant)
    if out_of_scope:
        reference = {"pin_key_out_of_scope": reference["pin_key"]}
    key = {
        "expected_status": "not_applicable" if out_of_scope else "ok",
        **({"na_kind": "benign_control", "out_of_scope_reason": out_of_scope} if out_of_scope else {}),
        "source_variant": variant,
        "dedup": {
            "rows_in": len(rows_in),
            "rows_out": len(records),
            "collapsed_same_event_id_and_content": collapsed,
            "distinct_event_ids_in": len({e["event_id"] for e in rows_in}),
        },
        "pin_stage_a_alert_failed_auth_events": pkt["inventory"].get("n_failed_auth_events"),
        # The engine alert carries one source_ip; Stage A searches every alert IP.
        "alert_source_ips": sorted({norm_ip(e.get("source_ip")) for e in matched if e.get("source_ip")}),
        "observability": {
            "search_ok": not meta.get("force_search_error"),
            "coverage_incomplete": unknown_qids,
        },
        "world_records": records,
        "world_records_note": "Real corpus: world records are the observed records. Planted truth lives in reference.pin_key.",
        "reference": reference,
    }
    return dump, key


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--pin", required=True, help="path to the fs-pin-scp checkout")
    ap.add_argument("--out", required=True)
    ap.add_argument("--variants", help="comma-separated; default all with meta.json")
    ap.add_argument("--no-infer-sourcetype", action="store_true",
                    help="leave planted rows without sourcetype (quarantine test)")
    args = ap.parse_args(argv)
    global INFER_SOURCETYPE
    INFER_SOURCETYPE = not args.no_infer_sourcetype

    pin = Path(args.pin).resolve()
    sys.path.insert(0, str(pin))
    import os

    os.chdir(pin)
    names = (
        [v.strip() for v in args.variants.split(",")]
        if args.variants
        else sorted(p.name for p in (pin / "data" / "variants").iterdir() if (p / "meta.json").exists())
    )
    out = Path(args.out)
    if not out.is_absolute():
        out = Path(__file__).resolve().parents[1] / out
    done, failed = 0, []
    for v in names:
        try:
            dump, key = convert(v)
        except Exception as exc:
            failed.append(f"{v}: {type(exc).__name__}: {exc}")
            continue
        d = out / v
        d.mkdir(parents=True, exist_ok=True)
        (d / "dump.json").write_text(json.dumps(dump, indent=1), encoding="utf-8")
        (d / "key.json").write_text(json.dumps(key, indent=1), encoding="utf-8")
        done += 1
    print(f"converted {done} -> {out}")
    for f in failed:
        print("FAILED", f)


if __name__ == "__main__":
    main()
