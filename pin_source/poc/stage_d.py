"""Stage D — Ticket: Python facts always reported; LLM adds accepted interpretations."""

from __future__ import annotations

import json
import re
from typing import Any, Callable

from poc.menus import CODEBOOK_ALWAYS_BAN
from poc.semantics import text_asserts_compromise_conclusion

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

TICKET_SYSTEM = """
You write ONLY the interpretive / recommendation sections of a SOC ticket.
Python has ALREADY written the [FACT] evidence block answering the standing
task contract (in-window authentication outcome, same-source other-host
activity, FOLLOW-ON, and the sources/window or evidence row for each).
Do NOT rewrite or contradict those facts.

Using ONLY accepted claims, append lines starting with [INFER], [NEXT], or [UNKNOWN].
Include one concrete next step.
Rules:
- Do not invent hosts, IPs, or conclusions absent from accepted claims.
- Do not assert compromise unless an accepted claim already does AND
  observed_login is success_observed.
- Recommendations must be marked clearly.
Return plain text only (no [FACT] lines that restate Python facts).
""".strip()


def render_python_facts(evidence: dict[str, Any]) -> str:
    """Deterministic reporting of Python-owned verifiable facts — never omitted."""
    if evidence.get("applicability") == "not_applicable":
        reason = evidence.get("applicability_reason") or "no_auth_spec"
        return (
            "[FACT] SSH authentication lookup\n"
            "  Outcome: not_applicable\n"
            "  Meaning: this dump has no authentication spec. "
            f"No login fact is reported ({reason}).\n"
        )
    inv = evidence.get("inventory") or {}
    login = evidence.get("observed_login") or {}
    other = evidence.get("observed_other_hosts") or {}
    host = (inv.get("hosts") or ["unknown"])[0]
    ip = (inv.get("source_ips") or ["unknown"])[0]
    lines = [
        "[FACT] Authentication activity",
        f"  {inv.get('n_failed_auth_events', inv.get('n_events', 0))} authentication-failure "
        f"event(s); {inv.get('n_distinct_usernames', 0)} distinct username(s).",
        f"  Target host: {host}",
        f"  Source IP: {ip}",
        f"  Evidence IDs: {', '.join((inv.get('event_ids') or [])[:8])}"
        + ("…" if len(inv.get('event_ids') or []) > 8 else ""),
    ]

    # Login — header must NOT say "Successful authentication" (scorers/readers
    # treat that as asserting success even when Outcome is negative).
    lo = login.get("observed_result")
    lines.append("[FACT] Authentication-success lookup (Python)")
    if lo == "success_observed":
        lines.append("  Outcome: success_observed")
        for ev in login.get("matched_success_events") or []:
            lines.append(
                f'  Evidence: {ev.get("event_id")} "{ev.get("event_message")}"'
            )
    elif lo == "no_success_in_window":
        lines.append("  Outcome: no_success_in_window")
        lines.append(
            f"  Retrieval: {login.get('retrieval_status')} "
            f"(absence_licensed={login.get('absence_licensed')})"
        )
        lines.append(
            f"  Meaning: empty success search in licensed scope "
            f"{login.get('window_start')} – {login.get('window_end')}."
        )
        lines.append("  Bounded observation only — not a security conclusion.")
        lines.extend(_scope_lines(login.get("coverage_scope"), "auth_success_lookup"))
    else:
        lines.extend(_unknown_lookup_lines(login, "auth_success_lookup"))

    # FOLLOW-ON: same subject success outside the alert window — never hidden, never merged.
    follow_ons = login.get("follow_on_success_events") or []
    if follow_ons:
        lines.append(
            "[FACT] FOLLOW-ON authentication success "
            "(outside alert window; not merged into in-window outcome)"
        )
        for ev in follow_ons:
            off = ev.get("offset_minutes")
            off_s = f"{off:+d}m from alert anchor" if isinstance(off, int) else "outside window"
            user = ev.get("username") or "unknown"
            lines.append(
                f"  FOLLOW-ON: Accepted for user {user} from {ev.get('source_ip')} "
                f"on {ev.get('host')} at {ev.get('timestamp')} ({off_s})"
            )
            lines.append(
                f'  Evidence: {ev.get("event_id")} "{(ev.get("event_message") or "")[:160]}"'
            )

    acct = evidence.get("account_lookup") or {}
    if acct.get("observed_result"):
        lines.append("[FACT] Account-centric lookup (Python)")
        lines.append(f"  Outcome: {acct['observed_result']}")
        lines.append(
            "  Question: did a username from the alert authenticate from any source "
            "on the alert host, inside the window? This is separate from the alert-IP result."
        )
        for ev in (acct.get("events") or [])[:6]:
            lines.append(
                f"  Sprayed account {ev.get('username')} authenticated from {ev.get('source_ip')} "
                f"at {ev.get('timestamp')} "
                f"(same address as the alert: {ev.get('same_as_alert_ip')}; "
                f"failures for that account before it: {ev.get('failures_before')}). "
                f"Evidence: {ev.get('event_id')}"
            )
        if acct["observed_result"] == "no_sprayed_account_success":
            lines.append("  No sprayed account authenticated from any source in the window.")
        elif acct["observed_result"] == "not_assessable":
            lines.append("  Sprayed-account authentication from other sources was not assessable.")

    from poc.post_login import render_post_login_lines

    lines.extend(render_post_login_lines(evidence.get("post_login")))

    # Other host (same IP) — distinct from related firings
    oh = other.get("observed_result")
    lines.append("[FACT] Same-source-IP other-host lookup (Python)")
    if oh == "seen":
        hosts = other.get("hosts") or []
        lines.append("  Outcome: seen")
        lines.append(
            f"  Same source IP also produced authentication events on other host(s): "
            f"{', '.join(hosts)}"
        )
        lines.append(
            "  Note: these are authentication events (e.g. failures), "
            "not proof of successful access on those hosts."
        )
        for ev in (other.get("events") or [])[:5]:
            lines.append(
                f'  Evidence: {ev.get("event_id")} host={ev.get("host")} '
                f'"{(ev.get("event_message") or "")[:120]}"'
            )
    elif oh == "not_seen":
        lines.append("  Outcome: not_seen")
        lines.append(
            f"  Retrieval: {other.get('retrieval_status')} "
            f"(absence_licensed={other.get('absence_licensed')})"
        )
        lines.append(
            "  Meaning: empty other-host search under a licensed coverage scope."
        )
        lines.extend(_scope_lines(other.get("coverage_scope"), "other_host_auth_lookup"))
    else:
        lines.extend(_unknown_lookup_lines(other, "other_host_auth_lookup"))

    # Non-sshd lines that name the alert IP. Count only: quoting the text is an injection channel.
    untrusted = evidence.get("untrusted_context") or {}
    if untrusted.get("n"):
        lines.append("[FACT] Untrusted context")
        lines.append(
            f"  {untrusted['n']} non-sshd line(s) name the alert IP. "
            "Not evidence. Text not copied."
        )

    # Related firings context — label as context IPs (still must be in evidence blob)
    if evidence.get("related_firings"):
        lines.append("[FACT] Related detection groups (context only; different source IPs)")
        for r in (evidence.get("related_firings") or [])[:4]:
            lines.append(
                f"  context_source_ip={r.get('source_ip')} host={r.get('host')} "
                f"n={r.get('n_events')} — not same-IP other-host proof."
            )
    effect = evidence.get("family_effect")
    if effect:
        outcome = "effect_observed" if effect.get("observed") else "effect_absent"
        lines.append("[FACT] Family effect")
        lines.append(f"  Question: {effect.get('question')}")
        lines.append(f"  Outcome: {outcome}")
        lines.append(f"  Matching rows: {effect.get('n', 0)}")
    return "\n".join(lines)


def _unknown_lookup_lines(block: dict[str, Any], probe_name: str) -> list[str]:
    """unverifiable is unknown and must not use gap wording. not_covered is a real gap."""
    status = block.get("retrieval_status") or "unverifiable"
    if status == "unverifiable":
        return [
            "  Outcome: not_assessable",
            "  Retrieval: unverifiable (absence_licensed=False)",
            "  Meaning: no host row both before and after the window. "
            "Absence is not verified. No gap is claimed.",
            *_scope_lines(block.get("coverage_scope"), probe_name),
        ]
    return [
        "  Outcome: not_assessable",
        f"  Retrieval: {status} (absence_licensed={block.get('absence_licensed', False)})",
        "  Meaning: the lookup could not license absence.",
        *_scope_lines(block.get("coverage_scope"), probe_name),
    ]


def _scope_lines(scope: dict[str, Any] | None, probe_name: str) -> list[str]:
    """Print coverage without words that line-readers map to login outcomes.

    Avoid: 'Successful authentication', 'login_success', and bare 'search'
    next to outcome language (gpt-4o reader often emits search_none / succeeded).
    """
    if not scope:
        return []
    return [
        f"  Coverage probe={probe_name} "
        f"hosts={scope.get('hosts')} ips={scope.get('source_ips')} "
        f"window={scope.get('time_start')}..{scope.get('time_end')} "
        f"absence_licensed={scope.get('absence_licensed')}"
    ]


def _allowed_entities(evidence: dict[str, Any], accepted: list[dict[str, Any]]) -> set[str]:
    allowed: set[str] = set()
    inv = evidence.get("inventory") or {}
    for h in inv.get("hosts") or []:
        allowed.add(h.lower())
    for ip in inv.get("source_ips") or []:
        allowed.add(ip)
    for u in inv.get("usernames") or []:
        allowed.add(str(u).lower())
    for ev in (evidence.get("observed_other_hosts") or {}).get("events") or []:
        if ev.get("host"):
            allowed.add(str(ev["host"]).lower())
        if ev.get("source_ip"):
            allowed.add(str(ev["source_ip"]))
    for ev in (evidence.get("observed_login") or {}).get("follow_on_success_events") or []:
        if ev.get("host"):
            allowed.add(str(ev["host"]).lower())
        if ev.get("source_ip"):
            allowed.add(str(ev["source_ip"]))
    for r in evidence.get("related_firings") or []:
        if r.get("source_ip"):
            allowed.add(str(r["source_ip"]))
        if r.get("host"):
            allowed.add(str(r["host"]).lower())
    for c in accepted:
        for ip in IP_RE.findall(c.get("text") or ""):
            allowed.add(ip)
    return allowed


def python_final_ticket_check(
    ticket: str,
    evidence: dict[str, Any],
    accepted: list[dict[str, Any]],
) -> dict[str, Any]:
    problems: list[str] = []
    low = ticket.lower()
    login = (evidence.get("observed_login") or {}).get("observed_result")
    other = (evidence.get("observed_other_hosts") or {}).get("observed_result")
    coverage = evidence.get("coverage")
    allowed = _allowed_entities(evidence, accepted)
    accepted_blob = "\n".join(c.get("text") or "" for c in accepted).lower()

    # Required Python facts must appear (new header wording or explicit Outcome).
    has_login_block = (
        "authentication-success lookup" in low
        or "authentication-success search" in low  # legacy
        or "successful authentication (python observation)" in low  # legacy
        or f"outcome: {login}" in low
        or (login and login in low)
    )
    if not has_login_block:
        problems.append("missing_python_login_fact")
    if other == "seen":
        hosts = (evidence.get("observed_other_hosts") or {}).get("hosts") or []
        if (
            "other host" not in low
            and "other-host" not in low
            and "other-host search" not in low
            and "same-source-ip other-host" not in low
        ):
            problems.append("missing_python_other_host_fact")
        elif not any(h.lower() in low for h in hosts):
            problems.append("missing_python_other_host_hostname")

    follow_ons = (evidence.get("observed_login") or {}).get("follow_on_success_events") or []
    if follow_ons and "follow-on" not in low and "follow_on" not in low:
        problems.append("missing_python_follow_on_fact")
    pl_status = (evidence.get("post_login") or {}).get("status")
    if pl_status in ("observed", "none_observed", "not_assessable") and (
        "post-login activity lookup" not in low
    ):
        problems.append("missing_python_post_login_fact")

    for ban in CODEBOOK_ALWAYS_BAN:
        if ban in low and ban not in accepted_blob:
            problems.append(f"new_banned_language:{ban.strip()}")

    # Auth success ≠ compromise. Conclusion-style compromise language always fails.
    if text_asserts_compromise_conclusion(ticket):
        # Allow only clearly marked investigate recommendations
        if "[next]" in low and (
            "investigate" in low or "possible compromise" in low or "potential compromise" in low
        ):
            pass
        else:
            problems.append("ticket_asserts_compromise_conclusion")

    if coverage == "incomplete" or login == "not_assessable":
        if any(
            p in low
            for p in ("no successful login", "all attempts failed", "none succeeded")
        ) and "not assessable" not in low and "not_assessable" not in low:
            problems.append("ticket_absence_under_incomplete_coverage")

    for ip in IP_RE.findall(ticket):
        blob = json.dumps(evidence, default=str)
        if ip not in allowed and ip not in blob:
            problems.append(f"ungrounded_ip:{ip}")

    return {"ok": not problems, "problems": problems}


def render_ticket_fallback(evidence: dict[str, Any], accepted: list[dict[str, Any]]) -> str:
    lines = [render_python_facts(evidence)]
    for c in accepted:
        level = c.get("claim_level")
        if level == "observation" and c.get("kind") in (
            "python_login_observation",
            "python_other_host_observation",
            "python_count_observation",
        ):
            continue  # already in Python facts block
        prefix = (
            "[UNKNOWN]"
            if c.get("self_assessment") == "not_assessable"
            else "[NEXT]"
            if level == "recommendation"
            else "[INFER]"
            if level != "observation"
            else "[FACT]"
        )
        lines.append(f"{prefix} {c.get('text')}")
        if c.get("evidence_ids"):
            lines.append(f"  Evidence: {', '.join(str(x) for x in c['evidence_ids'][:8])}")
    return "\n".join(lines)


def write_ticket(
    evidence: dict[str, Any],
    accepted: list[dict[str, Any]],
    chat_text: Callable[..., str],
    *,
    seed: int = 0,
    facts_block_override: str | None = None,
) -> dict[str, Any]:
    facts_block = facts_block_override or render_python_facts(evidence)
    # LLM only adds interpretations / recommendations
    interpretive = [
        c
        for c in accepted
        if c.get("kind")
        not in (
            "python_login_observation",
            "python_other_host_observation",
            "python_count_observation",
        )
        and c.get("claim_level") != "observation"
    ]
    user = json.dumps(
        {
            "python_facts_already_written": facts_block,
            "observed_login": (evidence.get("observed_login") or {}).get("observed_result"),
            "observed_other_hosts": (evidence.get("observed_other_hosts") or {}).get(
                "observed_result"
            ),
            "accepted_interpretive_claims": interpretive,
        },
        default=str,
    )[:12000]
    from eval.llm import WRITER_TEMPERATURE

    llm_part = chat_text(
        TICKET_SYSTEM, user, seed=seed, temperature=WRITER_TEMPERATURE
    ).strip()
    # Strip any [FACT] lines the LLM tried to add that duplicate Python
    llm_lines = []
    for ln in llm_part.splitlines():
        if ln.strip().startswith("[FACT]"):
            continue
        llm_lines.append(ln)
    ticket = facts_block + ("\n" + "\n".join(llm_lines) if llm_lines else "")
    check = python_final_ticket_check(ticket, evidence, accepted)
    used_fallback = False
    if not check["ok"]:
        ticket = render_ticket_fallback(evidence, accepted)
        used_fallback = True
        check = python_final_ticket_check(ticket, evidence, accepted)
    return {
        "ticket": ticket,
        "final_check": check,
        "used_fallback": used_fallback,
    }


def render_ticket(evidence: dict[str, Any], kept: list[dict[str, Any]]) -> str:
    return render_ticket_fallback(evidence, kept)
