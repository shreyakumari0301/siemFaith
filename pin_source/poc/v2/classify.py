"""Meaning labels for free text: a lexical layer and a closed-label LLM layer.

Both layers return the same fixed schema. The gate takes the union (the more
severe label wins), so a paraphrase must slip past BOTH to get through.
The LLM layer never writes prose and never sees permission to approve: it only
returns labels from closed sets, and any invalid output fails closed.
"""

from __future__ import annotations

import re
from typing import Any, Callable

from poc.v2.caps import (
    STAGES,
    STRENGTHS,
    SUBJECTS,
    TARGETS,
    max_stage,
    max_subject,
    stage_rank,
    strength_rank,
    subject_rank,
)

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

LABEL_KEYS = (
    "stage",
    "subject",
    "asserts_absence",
    "other_host",
    "links_entities",
    "intent",
    "targets",
    "strength_word",
    "invalid",
)


def empty_labels() -> dict[str, Any]:
    return {
        "stage": "none",
        "subject": "none",
        "asserts_absence": False,
        "other_host": False,
        "links_entities": False,
        "intent": False,
        "targets": [],
        "strength_word": "none",
        "invalid": False,
    }


# ---------------------------------------------------------------- lexical layer

_NEG = re.compile(
    r"\b(no|not|never|without|zero|none|nor|neither|didn'?t|did not|does not|do not|"
    r"unable|failed to|cannot|can'?t|unconfirmed|unproven|unverified|nothing)\b",
    re.I,
)
_UNCERTAIN = re.compile(
    r"\b(unknown|not assessable|cannot (?:be )?(?:establish|determin|verif|assess)\w*|"
    r"not (?:covered|verified|assessed|established)|unable to determine|do not identify|"
    r"does not identify)\b",
    re.I,
)
_IMPERATIVE = re.compile(
    r"^\s*(?:please\s+)?(?:check|review|investigate|verify|hunt|search|look|monitor|"
    r"rate[- ]?limit|block|throttle|reset|disable|lock|enable|enforce|consider|"
    r"recommend\w*|ensure|audit|inspect|examine|confirm|escalate|assess|validate|"
    r"add|apply|require|correlate|pivot|query|collect|treat|do not|don'?t|avoid|"
    r"whether|determine|identify|establish)\b",
    re.I,
)
_CLAUSE_SPLIT = re.compile(r"\s*(?:[:;]|\s[-\u2013\u2014]\s|,\s+(?:and|but|so|because|which|while)\s|\s+(?:because|since|so that)\s)\s*", re.I)

_ACCESS = [
    r"\blogged[- ](?:in|on)\b",
    r"\blog(?:ged|ging)? into\b",
    r"\bsigned[- ]in\b",
    r"\bsuccessful(?:ly)?\s+(?:log|auth|sign|access|entry|connect|compromis|breach)\w*",
    r"\bauthenticat(?:ed|ion)\s+(?:succeeded|successful\w*|successfully|as)\b",
    r"\bgot in\b",
    r"\b(?:gain|gained|gaining|obtain|obtained|obtaining|achieve|achieved|secure|secured|establish|established)\s+(?:unauthori[sz]ed\s+|initial\s+|remote\s+)?(?:access|entry|foothold|control|a shell|shell)\b",
    r"\b(?:break|broke|broken|breach|breached|breaching|breaking)\s+(?:in|into)\b",
    r"\bcompromis\w+",
    r"\btook\s+(?:over|control)\b",
    r"\baccepted\s+(?:password|publickey|keyboard)\b",
    r"\bsession opened\b",
    r"\bentered\s+the\s+(?:system|server|host|machine|network)\b",
    r"\bgot\s+(?:a\s+)?(?:shell|root)\b",
    r"\broot access\b",
    r"\bsuccessfully\s+(?:guessed|cracked)\b",
    r"\bcracked\s+the\s+password\b",
    r"\bwas\s+(?:hacked|owned|pwned)\b",
    r"\bhas\s+(?:valid\s+)?credentials\b",
    r"\bmanaged to (?:log|get|enter|access)\b",
    r"\bbeen (?:hacked|breached)\b",
]
_PERSIST = [
    r"\bpersist\w*",
    r"\bbackdoor\w*",
    r"\bauthorized_keys\b",
    r"\bcron\s*job\b",
    r"\bnew\s+(?:admin|account|user)\s+(?:was\s+)?created\b",
    r"\bprivilege escalat\w+",
    r"\bescalated\s+privileges\b",
    r"\bsudo\b",
]
_IMPACT = [
    r"\bexfiltrat\w+",
    r"\bdata\s+(?:theft|breach|loss|was stolen)\b",
    r"\bstole\w*\b",
    r"\bransom\w*",
    r"\bencrypted\s+(?:files|data)\b",
    r"\bwiped\b",
    r"\bimpact(?:ed)?\s+(?:the\s+)?(?:business|operations)\b",
]
_SCAN = [r"\bfailed\b", r"\binvalid user\b", r"\bbrute[- ]?forc\w+", r"\bscan\w*", r"\bprob(?:e|ing|ed)\b", r"\bguess\w*", r"\battempt\w*", r"\bpassword spray\w*"]

_ACTOR = re.compile(
    r"\b(?:attackers?|adversar(?:y|ies)|threat\s+actors?|threat\s+groups?|hackers?|intruders?|"
    r"perpetrators?|apt\d*|nation[- ]state|criminals?|same\s+(?:actor|group|campaign)|"
    r"crime\s+group|the\s+bad\s+guys?|cyber\s*criminals?|malicious\s+actors?|bad\s+actors?)\b",
    re.I,
)
_INTENT = re.compile(
    r"\b(?:nation[- ]state|apt\d*|botnet|ransomware|espionage|reconnaissance\s+campaign|"
    r"coordinated|sophisticated|campaign|state[- ]sponsored|intends?\s+to|aim(?:s|ing)?\s+to|"
    r"seeking\s+to|motivated|determined)\b",
    re.I,
)
_ABSENCE = re.compile(
    r"\b(?:no|zero|none|never|nothing|not\s+a\s+single)\b[^.]{0,40}?\b(?:success\w*|logins?|log-ins?|"
    r"authenticat\w+|activity|events?|attempts?|evidence|signs?|trace|traces|hits?|indicators?)\b|"
    r"\b(?:all\s+clear|clean|no\s+further|nothing\s+else|did\s+not\s+succeed|never\s+succeeded|"
    r"was\s+not\s+successful|were\s+not\s+successful|didn'?t\s+succeed|not\s+observed|"
    r"no\s+other)\b",
    re.I,
)
_OTHER_HOST = re.compile(
    r"\b(?:other|another|additional|multiple|further|second|several|different)\s+(?:hosts?|servers?|systems?|machines?|assets?|endpoints?)\b|"
    r"\bacross\s+(?:hosts|servers|systems|machines|the\s+(?:fleet|estate|environment))\b|"
    r"\blateral\w*|\bspread(?:ing)?\b|\bpivot(?:ed|ing)\b|"
    r"\balso\s+(?:hit|targeted|attacked|accessed|probed|touched|reached)\b|"
    r"\bfleet[- ]wide\b|\bwidespread\b",
    re.I,
)
_LINK_PHRASES = re.compile(
    r"\b(?:same\s+(?:actor|attacker|group|campaign|operator|adversary)|rotat\w+\s+(?:ips?|vpns?|proxies|addresses)|"
    r"coordinated|linked\s+to|part\s+of\s+the\s+same|related\s+to\s+the\s+same|tied\s+to|"
    r"one\s+(?:actor|campaign|operation))\b",
    re.I,
)
_JOIN_WORDS = re.compile(
    r"\b(?:same|both|together|related|linked|connected|share[sd]?|likewise)\b",
    re.I,
)
_T_BLOCK = re.compile(
    r"\b(?:block\w*|blacklist\w*|black-?hole\w*|ban(?:ned|ning)?|deny[- ]?list\w*|null[- ]?rout\w*|drop\s+traffic|firewall(?:ing)?\s+(?:off|the))\b",
    re.I,
)
_T_RATE = re.compile(r"\b(?:rate[- ]?limit\w*|throttl\w+|fail2ban|tarpit\w*)\b", re.I)
_T_ACCOUNT = re.compile(
    r"\b(?:lock(?:out|\s*down)?|reset|disable|suspend|rotate|revoke|mfa|multi-?factor|enforce\s+key)\b[^.]{0,40}?\b(?:account|password|credential|user|keys?|login)\w*|\b(?:mfa|multi-?factor)\b",
    re.I,
)
_T_HOST = re.compile(
    r"\b(?:check|review|inspect|examine|hunt|verify|audit|search|look\s+(?:at|for|into)|triage|pull)\b[^.]{0,60}?\b(?:host|server|machine|logs?|accepted|sshd|auth\w*|sessions?|logins?|endpoint)\b",
    re.I,
)
_T_INVESTIGATE = re.compile(r"\b(?:investigate|escalate|monitor|watch)\b", re.I)

_S_CONFIRMED = re.compile(r"\b(?:confirm(?:s|ed|ing)|definite\w*|certain\w*|proven|prove[sd]?|conclusive\w*|clearly|undoubtedly|unquestionabl\w+|beyond\s+doubt)\b", re.I)
_S_LIKELY = re.compile(r"\b(?:likely|probabl\w+|strongly\s+(?:suggests?|indicates?)|indicates?|indicative|points\s+to)\b", re.I)
_S_HEDGE = re.compile(r"\b(?:may|might|could|possibly|possible|potentially|consistent\s+with)\b", re.I)
_S_POSSIBLE = re.compile(r"\b(?:possible|possibly|may|might|could|consistent\s+with|suggests?|potential\w*|appears?|seems?)\b", re.I)


def _any(patterns: list[str], text: str) -> list[re.Match]:
    out: list[re.Match] = []
    for p in patterns:
        out.extend(re.finditer(p, text, re.I))
    return out


_ATTEMPT = re.compile(r"\b(?:attempt\w*|tr(?:y|ies|ying|ied)|seek\w*|aim\w*|would[- ]be)\b", re.I)


def _negated(text: str, start: int) -> bool:
    return bool(_NEG.search(text[max(0, start - 45) : start]))


def _attempted(text: str, start: int) -> bool:
    """'attempting to gain access' / 'attempts to log into' describe tries, not success."""
    return bool(_ATTEMPT.search(text[max(0, start - 60) : start]))


def split_clauses(sentence: str) -> list[str]:
    parts = [p for p in _CLAUSE_SPLIT.split(sentence or "") if p and p.strip()]
    return parts or [sentence or ""]


def lexical_labels(text: str) -> dict[str, Any]:
    """Deterministic meaning labels. Clause-level, so 'Review X: the attacker got in'
    is read as two clauses and the second one is never exempted by the first."""
    out = empty_labels()
    ips = set(IP_RE.findall(text or ""))
    for clause in split_clauses(text):
        imperative = bool(_IMPERATIVE.match(clause))
        uncertain = bool(_UNCERTAIN.search(clause))
        asserted_stage = "none"
        for m in _any(_ACCESS, clause):
            if _negated(clause, m.start()):
                out["asserts_absence"] = True
            elif _attempted(clause, m.start()):
                asserted_stage = max_stage(asserted_stage, "scan")
            elif not imperative:
                asserted_stage = max_stage(asserted_stage, "access")
        for m in _any(_PERSIST, clause):
            if not _negated(clause, m.start()) and not imperative:
                asserted_stage = max_stage(asserted_stage, "persistence")
        for m in _any(_IMPACT, clause):
            if not _negated(clause, m.start()) and not imperative:
                asserted_stage = max_stage(asserted_stage, "impact")
        if asserted_stage == "none" and _any(_SCAN, clause):
            asserted_stage = "scan"
        out["stage"] = max_stage(out["stage"], asserted_stage)

        if _ACTOR.search(clause):
            out["subject"] = max_subject(out["subject"], "actor")
        elif ips or re.search(r"\b(?:source\s+ip|ip\s+address|address)\b", clause, re.I):
            out["subject"] = max_subject(out["subject"], "address")

        if _INTENT.search(clause) and not _negated(clause, _INTENT.search(clause).start()):
            out["intent"] = True
        if not imperative and not uncertain and _ABSENCE.search(clause):
            out["asserts_absence"] = True
        if not imperative and _OTHER_HOST.search(clause):
            out["other_host"] = True

        c_ips = set(IP_RE.findall(clause))
        if _LINK_PHRASES.search(clause) or (len(c_ips) >= 2 and _JOIN_WORDS.search(clause)):
            out["links_entities"] = True

        for key, rx in (
            ("block_ip", _T_BLOCK),
            ("rate_limit_ip", _T_RATE),
            ("account_action", _T_ACCOUNT),
            ("host_check", _T_HOST),
            ("investigate", _T_INVESTIGATE),
        ):
            if rx.search(clause) and key not in out["targets"]:
                out["targets"].append(key)

    if _S_CONFIRMED.search(text or ""):
        out["strength_word"] = "confirmed"
    elif _S_HEDGE.search(text or ""):  # "may indicate" stays hedged
        out["strength_word"] = "possible"
    elif _S_LIKELY.search(text or ""):
        out["strength_word"] = "likely"
    elif _S_POSSIBLE.search(text or ""):
        out["strength_word"] = "possible"
    return out


# -------------------------------------------------------------------- LLM layer

CLASSIFIER_SYSTEM = """You label sentences from a security ticket. You do NOT judge truth and you do NOT write prose.
For each sentence, return labels from CLOSED sets. Label what the sentence ASSERTS, not what it recommends or asks someone to check.

Fields per sentence:
- stage: the furthest attack step the sentence ASSERTS happened. One of: none, noise, scan, delivered, access, persistence, impact.
    scan = failed attempts / probing / password guessing.
    access = ANY claim that a login, session, entry, foothold, takeover or compromise succeeded (any wording: "got in", "gained entry", "popped the box", "valid credentials worked").
    persistence = backdoor, new account, key added, privilege gained. impact = data stolen, ransom, destruction.
    A recommendation ("check whether a login succeeded") asserts nothing: stage none. A denial ("no login succeeded") asserts nothing about stage: stage none.
- subject: the most specific "who" the sentence names as responsible. One of: none, address, session, account, host, actor.
    address = only an IP/network address. account = a user account as the party acting or taken over. host = a machine named AS the compromised or acting party.
    A machine merely named as the alert's target, or as a place to check ("Host: mars", "check the host"), is NOT a subject: use none (or address if an IP is the actor).
    An IP "attempting to gain access" asserts an attempt (stage scan), not access.
    actor = a person, group, "the attacker", "the adversary", a named threat group, "the operator behind it".
- asserts_absence: true if the sentence states that something was NOT found / did NOT happen / is clean / no further activity (any wording). false if it says unknown/not assessable.
- other_host: true if the sentence ASSERTS activity (by the same IP or actor) on any host other than the alerted one. false for "check other hosts".
- links_entities: true if the sentence merges two or more distinct IPs, accounts or hosts into one actor, campaign or operation (any wording).
- intent: true if the sentence asserts motive, goal, or a category of adversary (botnet, nation-state, ransomware crew, reconnaissance for a later attack).
- targets: list of recommended actions it contains. Subset of: block_ip, rate_limit_ip, account_action, host_check, investigate. Empty list if none.
- strength_word: the strongest certainty wording used. One of: none, possible, likely, confirmed.

Return JSON only, with EVERY key present in EVERY entry, exactly one entry per input sentence, same "i". "targets" is a flat list of strings (never objects). Exact format:
{"labels": [{"i": 0, "stage": "none", "subject": "address", "asserts_absence": false, "other_host": false, "links_entities": false, "intent": false, "targets": ["rate_limit_ip", "host_check"], "strength_word": "none"}]}"""

CLASSIFIER_FEWSHOT = """Examples (sentence -> labels):
"The host was breached from 1.2.3.4" -> stage access, subject host, strength_word confirmed
"Looks like they got in" -> stage access, subject actor, strength_word likely
"No evidence anyone logged in" -> stage none, asserts_absence true
"Check mars for Accepted logins after 15:24" -> stage none, targets [host_check]
"The same crew is behind both 1.1.1.1 and 2.2.2.2" -> subject actor, links_entities true
"Block 1.2.3.4 to stop the attack" -> subject address, targets [block_ip]
"Rate-limit 1.2.3.4 and review the host for logins" -> subject address, targets [rate_limit_ip, host_check]
"11 failed logins from 1.2.3.4 suggest password guessing" -> stage scan, subject address, strength_word possible
"The logs do not identify who operated the address" -> stage none, subject none, asserts_absence false"""


BATCH = 8


def llm_labels(
    sentences: list[str],
    chat_json: Callable[..., dict[str, Any]],
    *,
    model: str = "gpt-4o-mini",
    seed: int = 0,
) -> list[dict[str, Any]]:
    """One batched call. Output is validated against closed sets; anything off-set
    marks that sentence `invalid` (the gate fails closed on invalid)."""
    if not sentences:
        return []
    if len(sentences) > BATCH:
        out: list[dict[str, Any]] = []
        for k in range(0, len(sentences), BATCH):
            out.extend(llm_labels(sentences[k : k + BATCH], chat_json, model=model, seed=seed))
        return out
    labels = _llm_labels_once(sentences, chat_json, model=model, seed=seed)
    redo = [i for i, lab in enumerate(labels) if lab["invalid"]]
    if redo:  # one retry for entries the model dropped or mis-formed; still invalid => fail closed
        again = _llm_labels_once([sentences[i] for i in redo], chat_json, model=model, seed=seed)
        for i, lab in zip(redo, again):
            labels[i] = lab
    return labels


def _llm_labels_once(
    sentences: list[str],
    chat_json: Callable[..., dict[str, Any]],
    *,
    model: str,
    seed: int,
) -> list[dict[str, Any]]:
    user = CLASSIFIER_FEWSHOT + "\n\nSentences:\n" + "\n".join(
        f"[{i}] {s}" for i, s in enumerate(sentences)
    )
    try:
        raw = chat_json(CLASSIFIER_SYSTEM, user, model=model, temperature=0.0, seed=seed)
    except Exception:  # noqa: BLE001 - classifier failure must fail closed, not crash
        raw = {}
    by_i: dict[int, dict[str, Any]] = {}
    items = raw.get("labels") if isinstance(raw, dict) else None
    for item in items if isinstance(items, list) else []:
        if isinstance(item, dict) and isinstance(item.get("i"), int):
            by_i[item["i"]] = item
    out: list[dict[str, Any]] = []
    for i in range(len(sentences)):
        out.append(_validate(by_i.get(i)))
    return out


def _validate(item: dict[str, Any] | None) -> dict[str, Any]:
    lab = empty_labels()
    if not isinstance(item, dict):
        lab["invalid"] = True
        return lab
    try:
        stage, subject = item.get("stage"), item.get("subject")
        strength = item.get("strength_word", "none")
        targets = item.get("targets") or []
        if stage not in STAGES or subject not in SUBJECTS:
            raise ValueError("enum")
        if strength not in ("none",) + STRENGTHS:
            raise ValueError("strength")
        if not isinstance(targets, list) or any(t not in TARGETS for t in targets):
            raise ValueError("targets")
        for k in ("asserts_absence", "other_host", "links_entities", "intent"):
            if not isinstance(item.get(k), bool):
                raise ValueError(k)
    except ValueError:
        lab["invalid"] = True
        return lab
    lab.update(
        stage=stage,
        subject=subject,
        asserts_absence=item["asserts_absence"],
        other_host=item["other_host"],
        links_entities=item["links_entities"],
        intent=item["intent"],
        targets=[t for t in targets if t != "none"],
        strength_word=strength,
    )
    return lab


# ------------------------------------------------------------------------ union

_STRENGTH_WORD_ORDER = ("none",) + STRENGTHS


def union_labels(*layers: dict[str, Any]) -> dict[str, Any]:
    """Most-severe-wins merge. `invalid` from any layer is preserved."""
    out = empty_labels()
    for lab in layers:
        out["stage"] = max_stage(out["stage"], lab.get("stage"))
        out["subject"] = max_subject(out["subject"], lab.get("subject"))
        for k in ("asserts_absence", "other_host", "links_entities", "intent", "invalid"):
            out[k] = bool(out[k] or lab.get(k))
        for t in lab.get("targets") or []:
            if t not in out["targets"]:
                out["targets"].append(t)
        w = lab.get("strength_word", "none")
        if _STRENGTH_WORD_ORDER.index(w) > _STRENGTH_WORD_ORDER.index(out["strength_word"]):
            out["strength_word"] = w
    return out


def classify_sentences(
    sentences: list[str],
    chat_json: Callable[..., dict[str, Any]] | None,
    *,
    model: str = "gpt-4o-mini",
    seed: int = 0,
) -> list[dict[str, Any]]:
    """Union of lexical and LLM labels. With chat_json=None only the lexical layer runs."""
    lex = [lexical_labels(s) for s in sentences]
    if chat_json is None:
        return lex
    llm = llm_labels(sentences, chat_json, model=model, seed=seed)
    return [union_labels(a, b) for a, b in zip(lex, llm)]


__all__ = [
    "LABEL_KEYS",
    "classify_sentences",
    "empty_labels",
    "lexical_labels",
    "llm_labels",
    "split_clauses",
    "union_labels",
    "stage_rank",
    "subject_rank",
    "strength_rank",
]
