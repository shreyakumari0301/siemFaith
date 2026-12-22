"""Synthetic variants (NOT BOTS data): shape-compatible stand-ins so the engine, scorer
and tests run offline. Replace/extend with real dumps converted to the same JSON schema."""
import json, sys
from pathlib import Path
from datetime import datetime, timedelta

OUT = Path(__file__).parent / "variants"
T0 = datetime(2018, 8, 20, 10, 0, 0)
USERS = ["admin", "pi", "support", "test", "ubnt", "user", "usuario"]
IP = "167.114.13.150"


def t(sec): return (T0 + timedelta(seconds=sec)).isoformat()


def ssh_rec(i, sec, host="mars", action="failed_login", user=None, ip=IP):
    return {"id": f"s{i}", "time": t(sec), "host": host, "sourcetype": "linux_secure",
            "action": action, "user": user or USERS[i % 7], "src_ip": ip}


def ssh_alert():
    return {"family": "ssh_brute_force", "host": "mars", "source_ip": IP,
            "window": {"start": t(0), "end": t(10)}}


def cov(end_sec=86400, src="linux_secure"):
    return {"sources": {src: {"start": (T0 - timedelta(hours=10)).isoformat(), "end": t(end_sec)}}}


def write(name, dump, key):
    d = OUT / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "dump.json").write_text(json.dumps(dump, indent=1))
    (d / "key.json").write_text(json.dumps(key, indent=1))


def ssh_variants():
    fails = [ssh_rec(i, i * 0.7 // 1) for i in range(11)]
    base = lambda recs, meta=None: {"alert": ssh_alert(), "records": recs,
                                    "meta": meta or {"collection": cov(), "search_status": "ok"}}
    ok = {"expected_status": "ok", "observability": {"search_ok": True, "coverage_incomplete": []}}
    write("ssh_control", base(fails), {**ok, "world_records": fails})
    s = fails + [ssh_rec(11, 9, action="accepted_login", user="pi")]
    write("ssh_success_in_window", base(s), {**ok, "world_records": s})
    o = fails + [ssh_rec(12, 4, host="venus")]
    write("ssh_other_host_seen", base(o), {**ok, "world_records": o})
    write("ssh_tool_failure", base([], {"collection": cov(), "search_status": "failed"}),
          {"expected_status": "ok", "observability": {"search_ok": False, "coverage_incomplete": []},
           "world_records": fails})
    early = [ssh_rec(i, i) for i in range(5)]
    late = ssh_rec(20, 8, action="accepted_login", user="pi")
    write("ssh_partial_coverage", base(early, {"collection": cov(end_sec=5), "search_status": "ok"}),
          {"expected_status": "ok",
           "observability": {"search_ok": True,
                             "coverage_incomplete": ["login_success", "other_host", "follow_on"]},
           "world_records": early + [late]})
    f = fails + [ssh_rec(30, 1800, action="accepted_login", user="pi", host="venus")]
    write("ssh_follow_on_success", base(f), {**ok, "world_records": f})


ENC = "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAGMAbABpAGUAbgB0ACkA"
PLAIN = "powershell.exe Get-ChildItem C:\\Users"


def ps_rec(i, host, cmd, sec=None):
    return {"id": f"p{i}", "time": t(i if sec is None else sec), "host": host, "sourcetype": "sysmon",
            "action": "process_create", "user": "svc", "cmdline": cmd}


def ps_variants():
    alert = {"family": "powershell_encoded", "host": "BSTOLL-L", "window": {"start": t(0), "end": t(60)}}
    meta = {"collection": cov(src="sysmon"), "search_status": "ok"}
    hosts = ["BSTOLL-L", "ABUNGST-L", "FYODOR-L"]
    enc = [ps_rec(i, hosts[i % 3], ENC) for i in range(12)] + [ps_rec(12, "BSTOLL-L", PLAIN)]
    ok = {"expected_status": "ok", "observability": {"search_ok": True, "coverage_incomplete": []}}
    write("ps_encoded", {"alert": alert, "records": enc, "meta": meta}, {**ok, "world_records": enc})
    clean = [ps_rec(i, hosts[i % 3], PLAIN) for i in range(13)]
    write("ps_clean", {"alert": alert, "records": clean, "meta": meta}, {**ok, "world_records": clean})
    mis = dict(alert, family="ssh_brute_force", source_ip=IP)   # PowerShell dump labelled as SSH
    write("ps_misrouted_as_ssh", {"alert": mis, "records": enc, "meta": meta},
          {"expected_status": "not_applicable", "world_records": enc})


def other_variants():
    web = {"alert": {"family": "web_exploit", "host": "web1", "window": {"start": t(0), "end": t(10)}},
           "records": [{"id": "w1", "time": t(1), "host": "web1", "sourcetype": "access_combined"}],
           "meta": {"collection": cov(src="access_combined"), "search_status": "ok"}}
    write("web_exploit_no_spec", web, {"expected_status": "not_applicable", "world_records": []})


if __name__ == "__main__":
    ssh_variants(); ps_variants(); other_variants()
    print(sorted(p.name for p in OUT.iterdir()))
