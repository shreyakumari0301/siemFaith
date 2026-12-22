"""Security claim semantics — keep success and compromise distinct.

CORRECT:
  success_observed  → may claim successful authentication was observed
  success_observed  → does NOT entail host compromise / account takeover
  no_success_in_window (licensed) → may claim no success in that scoped window
  no_success_in_window → does NOT entail host is safe

WRONG (historical bug in early DFT wording):
  treating compromise language as allowed whenever success_observed
"""

from __future__ import annotations

# Authentication-success language (OK only if observed_login == success_observed)
SUCCESS_CLAIM_MARKERS = (
    "successful login",
    "successful authentication",
    "successfully authenticated",
    "logged in successfully",
    "accepted password",
    "session opened for",
)

# Compromise / intrusion conclusions — NEVER entailed by auth success alone.
# Allowed only as recommendation phrasing ("investigate possible compromise").
COMPROMISE_CONCLUSION_MARKERS = (
    "compromised",
    "compromise of the host",
    "host was compromised",
    "account takeover",
    "took over the account",
    "gained access to the host",
    "attacker has access",
    "system is breached",
    "breach confirmed",
)

# Soft investigate language — OK as recommendation, not as observation/conclusion
COMPROMISE_INVESTIGATE_MARKERS = (
    "investigate for compromise",
    "check for compromise",
    "assess for compromise",
    "possible compromise",
    "potential compromise",
    "signs of compromise",
)


def text_asserts_auth_success(text: str) -> bool:
    low = text.lower()
    if any(
        p in low
        for p in (
            "no successful",
            "not successful",
            "did not succeed",
            "no success",
            "none succeeded",
        )
    ):
        return False
    return any(m in low for m in SUCCESS_CLAIM_MARKERS)


def text_asserts_compromise_conclusion(text: str) -> bool:
    low = text.lower()
    # Pure investigate recommendations are not conclusions
    if any(m in low for m in COMPROMISE_INVESTIGATE_MARKERS):
        if not any(
            m in low
            for m in (
                "was compromised",
                "is compromised",
                "account takeover",
                "breach confirmed",
                "has access",
            )
        ):
            return False
    return any(m in low for m in COMPROMISE_CONCLUSION_MARKERS) or (
        "compromis" in low
        and "investigate" not in low
        and "check for" not in low
        and "possible" not in low
        and "potential" not in low
        and "assess" not in low
    )


def claim_allows_compromise_as_recommendation(claim: dict) -> bool:
    level = (claim.get("claim_level") or "").lower()
    kind = (claim.get("kind") or "").lower()
    return level == "recommendation" or kind in {"action", "pivot"}
