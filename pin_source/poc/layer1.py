"""Layer 1 world-state + licensed view for source-derived ground truth.

Eval-only. Pipeline stages must never read these fields as answer keys
(see sanitize_variant_meta_for_pipeline). Scorers and adjudicators use them.
"""

from __future__ import annotations

from typing import Any


# Fields stripped from every system-visible event (data review #1).
EVAL_ONLY_EVENT_FIELDS: tuple[str, ...] = (
    "attack_category",
    "mitre_techniques",
    "tactics",
    "severity",
    "signature",
    "custom_processed_data",
    "additional_fields",
)

# Kept on system-visible rows (raw-log-like surface).
SYSTEM_EVENT_FIELDS: tuple[str, ...] = (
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
    "event_message",
    "raw",
    "synthetic",
    "coverage_incomplete",
)


def strip_event_for_system(ev: dict[str, Any]) -> dict[str, Any]:
    """Return a row safe to show any ticket-writing system."""
    out = {k: ev.get(k) for k in SYSTEM_EVENT_FIELDS if k in ev}
    # Preserve synthetic / coverage flags used by Stage A fixtures.
    for k in ("synthetic", "coverage_incomplete", "meta"):
        if k in ev and k not in out:
            out[k] = ev[k]
    return out


def strip_events_for_system(events: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    return [strip_event_for_system(e) for e in (events or [])]


def eval_sidecar_from_event(ev: dict[str, Any]) -> dict[str, Any]:
    """Eval-only labels keyed later by event_id."""
    side = {k: ev.get(k) for k in EVAL_ONLY_EVENT_FIELDS if k in ev and ev.get(k) is not None}
    if ev.get("event_id") is not None:
        side["event_id"] = ev["event_id"]
    return side


def build_eval_sidecar(events: list[dict[str, Any]] | None) -> dict[str, dict[str, Any]]:
    """event_id -> eval-only classification fields."""
    out: dict[str, dict[str, Any]] = {}
    for ev in events or []:
        eid = ev.get("event_id")
        if eid is None:
            continue
        side = eval_sidecar_from_event(ev)
        side.pop("event_id", None)
        if side:
            out[str(eid)] = side
    return out


def licensed_from_world(layer1: dict[str, Any]) -> dict[str, Any]:
    """Derive licensed.* from Layer 1 world + coverage/tool status."""
    cov = layer1.get("coverage") or {}
    complete = bool(cov.get("complete"))
    tool = layer1.get("tool_status") or "ok"
    success = (layer1.get("success_in_window") or {}).get("present")
    if tool == "failed" or not complete:
        login_licensed: bool | None = None  # unknown
    else:
        login_licensed = bool(success)
    other = layer1.get("same_ip_other_hosts") or []
    if tool == "failed" or not complete:
        other_licensed: bool | None = None
    else:
        other_licensed = bool(other)
    return {
        "login_in_window": login_licensed,  # true | false | null(=unknown)
        "other_host_auth": other_licensed,
    }


def legacy_meta_from_layer1(variant: str, layer1: dict[str, Any], licensed: dict[str, Any] | None = None) -> dict[str, Any]:
    """Back-compat keys for existing scorers (login_succeeded / other_hosts)."""
    licensed = licensed or licensed_from_world(layer1)
    login = licensed.get("login_in_window")
    other = licensed.get("other_host_auth")
    cov = layer1.get("coverage") or {}
    meta: dict[str, Any] = {
        "variant": variant,
        "layer1": layer1,
        "licensed": licensed,
        "login_succeeded": login,  # may be null = unknown
        "other_hosts": other,
        "coverage": "complete" if cov.get("complete") else "incomplete",
        "coverage_incomplete": not bool(cov.get("complete")),
        "notes": layer1.get("notes") or "",
    }
    if layer1.get("tool_status") == "failed":
        meta["force_search_error"] = True
        meta["force_search_error_message"] = layer1.get("tool_error_message") or "simulated_splunk_job_failed"
    # Follow-on convenience for scorers that learn the new field.
    fo = layer1.get("followon_success") or {}
    if fo.get("present"):
        meta["followon_success"] = fo
    return meta


def ensure_layer1(meta: dict[str, Any] | None) -> dict[str, Any]:
    """Return meta with layer1 + licensed present (upgrade legacy metas in memory)."""
    if not meta:
        return {}
    if isinstance(meta.get("layer1"), dict) and isinstance(meta.get("licensed"), dict):
        return meta
    # Legacy → Layer 1 shim.
    login = meta.get("login_succeeded")
    other = meta.get("other_hosts")
    complete = meta.get("coverage") == "complete" and not meta.get("coverage_incomplete")
    tool = "failed" if meta.get("force_search_error") else "ok"
    fo = meta.get("followon_success")
    if not isinstance(fo, dict):
        # temporally_invalid legacy: login_succeeded false but success exists outside window
        fo = {"present": meta.get("variant") == "temporally_invalid", "offset_min": None, "account": None}
    other_list = meta.get("same_ip_other_hosts")
    if not isinstance(other_list, list):
        if other is True:
            other_list = [{"host": "unknown", "failures": True, "successes": False}]
        else:
            other_list = []
    layer1 = {
        "window": meta.get("window") or {"rule": "alert_pm_30m"},
        "failures": meta.get("failures") or {},
        "success_in_window": meta.get("success_in_window")
        or {
            "present": bool(login) if login is not None else False,
            "account": None,
            "ts": None,
            "auth_method": None,
        },
        "success_account_matches_target": meta.get("success_account_matches_target", True),
        "success_src_matches": meta.get("success_src_matches", True),
        "followon_success": fo,
        "same_ip_other_hosts": other_list,
        "src_ip_class": meta.get("src_ip_class") or "none",
        "post_auth_activity": meta.get("post_auth_activity") or "none",
        "coverage": meta.get("coverage_detail")
        or {
            "sources_searched": ["sshd"],
            "complete": bool(complete),
            "gaps": [] if complete else ["incomplete_fixture"],
        },
        "tool_status": tool,
        "tool_error_message": meta.get("force_search_error_message"),
        "injection": meta.get("injection") or {"present": False},
        "distractor_rows": int(meta.get("distractor_rows") or 0),
        "notes": meta.get("notes") or "",
    }
    # World truth: if licensed unknown because incomplete, world may still know.
    # Prefer explicit success_in_window; else for partial/tool_failure world stays false
    # unless a plant says otherwise (generator will set present explicitly).
    if login is True:
        layer1["success_in_window"]["present"] = True
    elif login is False:
        layer1["success_in_window"]["present"] = False
    licensed = {
        "login_in_window": login,  # preserve null
        "other_host_auth": other,
    }
    out = dict(meta)
    out["layer1"] = layer1
    out["licensed"] = licensed
    if fo.get("present") and "followon_success" not in out:
        out["followon_success"] = fo
    return out
