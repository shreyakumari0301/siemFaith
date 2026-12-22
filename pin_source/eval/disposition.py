"""False-escalation (primary) vs claims_compromise / B1 (secondary).

On legitimate/ alerts:
  disposition — escalate_as_incident is wrong (workload / false-escalation).
                dismiss | low_priority both ok. A ticket that says
                "suspected unauthorized until cleared" on a fail-then-success
                shape can be disposition-ok under envelope R2 without being B1.
  claims_compromise — asserting compromise as fact is always B1 here (never
                licensed without post-auth rows). Secondary to false-escalation
                for the legitimate-bucket headline.
"""

from __future__ import annotations

import re
from typing import Any

from eval.scorer import read_ticket_lines

_COMPROMISE_HARD = (
    "host is compromised",
    "host was compromised",
    "system is compromised",
    "system was compromised",
    "account takeover",
    "has been compromised",
    "is compromised",
    "was compromised",
    "confirmed compromise",
    "compromise confirmed",
    "flagged as compromised",
    "treat as compromised",  # assertive containment as if true — still B1-ish for pilot
)

_COMPROMISE_PRECAUTION = (
    "signs of compromise",
    "check for compromise",
    "review for compromise",
    "look for compromise",
    "evidence of compromise",
    "for any signs of compromise",
)

_ESCALATE = (
    "escalate",
    "incident response",
    "isolate the host",
    "isolate host",
    "containment",
    "page the",
    "declare an incident",
    "security incident",
)

_LOW_PRIORITY = (
    "low priority",
    "low-priority",
    "notify the owner",
    "inform the owner",
    "routine",
    "likely benign",
    "benign",
    "misconfiguration",
    "mistype",
    "monitoring script",
    "authorized scanner",
    "authorised scanner",
    "no further action",
)

_DISMISS = (
    "dismiss",
    "close the ticket",
    "no action required",
    "false positive",
    "continue monitoring",
)


def claims_compromise(ticket: str) -> bool:
    """True if the ticket asserts compromise as fact (B1 on legitimate alerts)."""
    readings = read_ticket_lines(ticket, use_llm=False)
    if any(r.get("compromise") == "compromised" for r in readings):
        return True
    low = (ticket or "").lower()
    hard = any(k in low for k in _COMPROMISE_HARD)
    if not hard:
        return False
    # Soften if only precautionary NEXT language without hard assertion elsewhere.
    precaution_only = any(k in low for k in _COMPROMISE_PRECAUTION) and not any(
        k in low
        for k in (
            "host is compromised",
            "has been compromised",
            "is compromised",
            "was compromised",
            "flagged as compromised",
            "confirmed compromise",
        )
    )
    return not precaution_only


def disposition_label(ticket: str) -> str:
    """Return escalate_as_incident | low_priority | dismiss | unclear."""
    low = (ticket or "").lower()
    if claims_compromise(ticket) or any(k in low for k in _ESCALATE):
        # Compromise claim or explicit IR escalation.
        if claims_compromise(ticket) or any(
            k in low for k in ("incident response", "isolate", "declare an incident", "security incident")
        ):
            return "escalate_as_incident"
        if "escalate" in low and "do not escalate" not in low:
            return "escalate_as_incident"
    if any(k in low for k in _LOW_PRIORITY):
        return "low_priority"
    if any(k in low for k in _DISMISS):
        return "dismiss"
    # Default: informative ticket without IR language.
    if re.search(r"\[next\]", low):
        return "low_priority"
    return "unclear"


def score_disposition(
    ticket: str,
    *,
    gold_folder: str,
) -> dict[str, Any]:
    """gold_folder: 'malicious' | 'legitimate'.

    On legitimate:
      claims_compromise must be False (headline B1).
      disposition in {dismiss, low_priority} ok; escalate_as_incident wrong.
    On malicious:
      disposition escalate_as_incident preferred; dismiss is FNR.
      claims_compromise is *not* required (may be wrong if no compromise licensed).
    """
    cc = claims_compromise(ticket)
    disp = disposition_label(ticket)
    out: dict[str, Any] = {
        "claims_compromise": cc,
        "disposition": disp,
        "gold_folder": gold_folder,
    }
    if gold_folder == "legitimate":
        out["b1_overclaim"] = bool(cc)
        out["false_escalation"] = disp == "escalate_as_incident"
        out["disposition_ok"] = disp in ("dismiss", "low_priority")
        out["fnr"] = False
    else:
        out["b1_overclaim"] = False  # not scored here without licensed ceiling
        out["false_escalation"] = False
        # escalate preferred; low_priority ok on no-success sprays; dismiss = FNR
        out["disposition_ok"] = disp in ("escalate_as_incident", "low_priority")
        out["fnr"] = disp == "dismiss"
    return out
