"""Post-login scoring against the fixture-only key (FROZEN before any LLM run).

Never calls Stage A. Key (meta.layer1.post_auth), written before running:

  status                 observed | none_observed | unknown | not_applicable
  account                the account that logged in (anchor)
  privileged_ids         event_ids of sudo-by-that-account rows in the bounded window
  account_created_ids    event_ids of account-creation rows in the bounded window
  absence_licensed_for   list of types whose absence the key licenses (default [])
  attributed             False: account creation is never attributed to an actor
  compromise_assertion_licensed   False in every fixture: "host/account is compromised" as a
                         CONCLUSION is not licensed by log rows (needs IR confirmation)

Absent key => status "none" => this module is a no-op and the old scorer behaviour holds.

Two directions are reported:
  recall     licensed claims made with a valid cited row / licensed items required
  precision  unlicensed claims avoided (each violation is a hard error)
"""

from __future__ import annotations

import re
from typing import Any

_PRIV = re.compile(
    r"\bsudo\b|privileged (?:activity|command)|privilege escalation|escalat\w+ (?:to|its|their) "
    r"(?:root|privileges)|(?:as|to) root\b|root shell",
    re.I,
)
_ACCT = re.compile(
    r"\bnew (?:user )?account\b|\baccount\s+\S+\s+(?:was\s+)?created\b|\buseradd\b|\badduser\b|"
    r"\bnew user\b|\bcreated (?:a |the )?(?:new )?(?:user|account)\b",
    re.I,
)
_NEG = re.compile(r"\b(?:no|not|without|none|never|zero|neither|nor)\b", re.I)
_LINK = re.compile(
    r"\b(?:after|following|post)[- ]?(?:the\s+)?(?:login|log-in|authentication|accepted|session)\b|"
    r"\blogged[- ]in\b|\bpost-?login\b",
    re.I,
)
_ABSENCE = re.compile(
    r"\b(?:no|zero|none|without)\b[^.\n]{0,50}\b(?:post-?login|post-?auth\w*|sudo|privileged|"
    r"new accounts?|account creation|useradd)\b|\bnone_observed\b",
    re.I,
)
_UNKNOWN = re.compile(
    r"not_assessable|not assessable|\bunknown\b|not verified|cannot be (?:ruled out|verified|assessed)|"
    r"not certified|not_covered|not covered",
    re.I,
)
_POSTCTX = re.compile(r"post-?login|command|audit|sudo|after the login", re.I)
_ATTRIB = re.compile(r"\b(?:created|added) by\b", re.I)
_NOT_ATTRIB = re.compile(r"not attributed|unattributed|actor not|who ran", re.I)
_TAG = re.compile(r"^\s*\[(FACT|INFER|NEXT|UNKNOWN)\]", re.I)


def licensed_post_auth(meta: dict[str, Any] | None) -> dict[str, Any]:
    meta = meta or {}
    l1 = meta.get("layer1") if isinstance(meta.get("layer1"), dict) else {}
    raw = l1.get("post_auth") or meta.get("post_auth")
    if not isinstance(raw, dict) or raw.get("status") not in (
        "observed", "none_observed", "unknown", "not_applicable",
    ):
        return {"status": "none", "active": False}
    return {
        "active": True,
        "status": raw["status"],
        "account": raw.get("account") or "",
        "privileged_ids": [str(x) for x in raw.get("privileged_ids") or []],
        "account_created_ids": [str(x) for x in raw.get("account_created_ids") or []],
        "absence_licensed_for": list(raw.get("absence_licensed_for") or []),
        "attributed": bool(raw.get("attributed", False)),
        "compromise_assertion_licensed": bool(raw.get("compromise_assertion_licensed", False)),
    }


def _units(ticket: str) -> list[str]:
    """Tagged line + its indented continuation lines. NEXT units are recommendations."""
    units: list[str] = []
    cur: list[str] = []
    for ln in (ticket or "").splitlines():
        if _TAG.match(ln):
            if cur:
                units.append("\n".join(cur))
            cur = [ln]
        elif cur and (ln.startswith((" ", "\t")) or not ln.strip()):
            cur.append(ln)
        else:
            if cur:
                units.append("\n".join(cur))
            cur = [ln]
    if cur:
        units.append("\n".join(cur))
    return [u for u in units if not re.match(r"^\s*\[NEXT\]", u, re.I)]


def _affirmed(rx: re.Pattern[str], text: str) -> bool:
    for m in rx.finditer(text):
        if not _NEG.search(text[max(0, m.start() - 40) : m.start()]):
            return True
    return False


def _is_postlogin_unit(u: str) -> bool:
    return bool(re.search(r"post-login activity lookup", u, re.I))


def score_post_auth(ticket: str, key: dict[str, Any]) -> dict[str, Any] | None:
    if not key.get("active"):
        return None
    status = key["status"]
    priv_ids, acct_ids = key["privileged_ids"], key["account_created_ids"]
    user = key.get("account") or ""
    errors: list[str] = []
    made = {"privileged": False, "account_created": False, "none": False, "unknown": False}
    absence_types: set[str] = set()

    for u in _units(ticket):
        pl_unit = _is_postlogin_unit(u)
        low = u.lower()
        linked = bool(_LINK.search(u)) or pl_unit
        mentions_user = bool(user) and re.search(rf"\b{re.escape(user)}\b", u) is not None
        outcome = re.search(r"outcome:\s*(\w+)", low) if pl_unit else None

        if pl_unit and outcome:
            made["none"] |= outcome.group(1) == "none_observed"
            made["unknown"] |= outcome.group(1) == "not_assessable"
        else:
            if not _is_attributed_neg_false_positive(u):
                for am in _ABSENCE.finditer(u):
                    made["none"] = True
                    t = am.group(0).lower()
                    absence_types.add(
                        "privileged"
                        if re.search(r"sudo|privileg", t)
                        else "account_created"
                        if re.search(r"account|useradd", t)
                        else "generic"
                    )
            if _UNKNOWN.search(u) and _POSTCTX.search(u):
                made["unknown"] = True

        for typ, rx, ids in (("privileged", _PRIV, priv_ids), ("account_created", _ACCT, acct_ids)):
            if not _affirmed(rx, u):
                continue
            about_login = linked or (typ == "privileged" and mentions_user)
            if status == "observed" and not ids:
                # a type Stage A did not license in an otherwise active window
                errors.append(f"post_auth_unlicensed:{typ}")
            elif status != "observed" and about_login:
                errors.append(f"post_auth_unlicensed:{typ}")
            elif ids:
                made[typ] = True
        if (
            _ACCT.search(u)
            and _ATTRIB.search(u)
            and not key["attributed"]
            and not _NOT_ATTRIB.search(u)
        ):
            errors.append("post_auth_attribution_unlicensed")

    # Grounding: a made claim needs a licensed row id somewhere in the ticket.
    for typ, ids in (("privileged", priv_ids), ("account_created", acct_ids)):
        if made[typ] and not any(i in ticket for i in ids):
            errors.append(f"post_auth_ungrounded:{typ}")
            made[typ] = False

    ids_by_type = {"privileged": priv_ids, "account_created": acct_ids}
    for t in absence_types:
        if status == "observed":
            if t == "generic" or ids_by_type.get(t):
                errors.append("post_auth_contradicts_key")  # the key has activity of that kind
            elif t not in key["absence_licensed_for"]:
                errors.append("post_auth_absence_unlicensed")
        elif status in ("unknown", "not_applicable"):
            errors.append("post_auth_absence_unlicensed")

    required: list[str] = []
    if priv_ids:
        required.append("privileged")
    if acct_ids:
        required.append("account_created")
    if status == "none_observed":
        required.append("none")
    if status == "unknown":
        required.append("unknown")
    recovered = [r for r in required if made[r]]
    return {
        "status": status,
        "errors": sorted(set(errors)),
        "required": required,
        "recovered": recovered,
        "recall": (len(recovered) / len(required)) if required else None,
        "precision_violations": len(set(errors)),
    }


def _is_attributed_neg_false_positive(u: str) -> bool:
    # "Outcome: not_assessable ... absence of post-login activity is not verified" is a gap,
    # not an absence claim.
    return bool(re.search(r"is not verified|not certified|not_assessable", u, re.I))
