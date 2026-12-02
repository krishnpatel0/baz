"""Triage gate: refuse findings a bug-bounty triager closes on sight.

A live scan filed CSRF on an unauthenticated contact form and an
origin-reflecting CORS policy on a site with no logged-in users. Both were
technically true and both would be closed as informative, costing the
hunter reputation. These rules catch the classes almost every program lists as
out of scope unless real impact is demonstrated. They are deliberately narrow
— each matches the class *and* the text the agent itself wrote admitting the
impact is absent or hypothetical — and an agent that has demonstrated impact
can file anyway by starting ``evidence`` with ``TRIAGE-OVERRIDE:`` and the
reason.
"""

from __future__ import annotations

import re


OVERRIDE = "TRIAGE-OVERRIDE:"

_CSRF = re.compile(r"\bcsrf\b|cross[- ]site request forgery|cwe-352", re.IGNORECASE)
_CORS = re.compile(r"\bcors\b|access-control-allow-origin|cwe-942|cwe-346", re.IGNORECASE)
_NO_SESSION = re.compile(
    r"unauthenticated|no session|without (a |any )?session|no (auth|authentication|login)"
    r"|not (require|need)s? (auth|authentication|a session|login)|contact[- ]form|newsletter"
    r"|logout|log[- ]out|login form|no session cookie|anonymous",
    re.IGNORECASE,
)
_HYPOTHETICAL = re.compile(
    r"\bif (the |a )?(victim|user) (is|was) (authenticated|logged[- ]in)"
    r"|visitors (do not|don't) (log in|have (sessions|accounts))|public data only"
    r"|only public|no authenticated (endpoints?|users?|sessions?)|could potentially",
    re.IGNORECASE,
)
_LOW_VALUE_TITLES: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"missing (security |http )?headers?|header(s)? (is |are )?missing", re.I),
        "missing security headers",
    ),
    (re.compile(r"\bself[- ]xss\b", re.I), "self-XSS"),
    (
        re.compile(r"(server|software|version) (banner|version|disclosure)|banner grab", re.I),
        "version/banner disclosure",
    ),
    (re.compile(r"clickjacking", re.I), "clickjacking"),
)
_SENSITIVE_ACTION = re.compile(
    r"delete|transfer|payment|change (password|email)|account settings|admin|"
    r"authenticated (action|state)|state-changing action (as|on behalf of) the victim",
    re.IGNORECASE,
)


def triage_errors(
    *,
    title: str,
    description: str,
    impact: str,
    evidence: str,
    counterevidence: str,
    cwe: str | None,
) -> list[str]:
    """Reasons to refuse this finding; empty when it may be filed."""
    if (evidence or "").lstrip().upper().startswith(OVERRIDE):
        return []
    head = f"{title} {cwe or ''}"
    text = " ".join([title, description, impact, counterevidence or ""])
    hint = (
        f" If you have demonstrated real impact, refile with `evidence` starting "
        f"'{OVERRIDE} <what was demonstrated>'. Otherwise record it with record_coverage "
        "(outcome not_vulnerable or needs_follow_up) instead of a report."
    )
    errors: list[str] = []
    if _CSRF.search(head) and _NO_SESSION.search(text):
        errors.append(
            "CSRF on an action that needs no authenticated session (contact/newsletter/login/"
            "logout forms, anonymous endpoints) is excluded by almost every program. File CSRF "
            "only when a logged-in victim's state changes, and show that change." + hint
        )
    if _CORS.search(head) and (_HYPOTHETICAL.search(text) or _NO_SESSION.search(text)):
        errors.append(
            "A permissive CORS policy is only a vulnerability when a cross-origin page can read "
            "non-public data with the victim's credentials. Demonstrate the credentialed read of "
            "a sensitive response (a browser step from another origin), not a hypothetical "
            "session." + hint
        )
    for pattern, label in _LOW_VALUE_TITLES:
        if pattern.search(title) and not (
            label == "clickjacking" and _SENSITIVE_ACTION.search(text)
        ):
            errors.append(
                f"'{label}' alone is on nearly every program's out-of-scope list. Report it "
                "only as part of a demonstrated chain." + hint
            )
    return errors
