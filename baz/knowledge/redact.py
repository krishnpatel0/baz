"""Redact credentials quoted in disclosed write-ups before they enter the library.

Reporters often paste the key they found. Those keys are usually revoked, but
the library is committed and shared, so every credential-shaped string is
replaced with ``[REDACTED:<kind>]``. The surrounding text still teaches the
technique; the value itself never mattered to an agent.

Two strengths:
* ``PROVIDER`` patterns are specific formats (prefixes, fixed lengths). They are
  applied to everything, payload reference included.
* ``GENERIC`` patterns (auth headers, ``curl -u``, ``secret=...``, private-key
  blocks, JWTs) are applied to report text only; the payload reference keeps
  its illustrative example tokens.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from collections.abc import Callable


PROVIDER: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (kind, re.compile(pattern))
    for kind, pattern in (
        ("aws", r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16}\b"),
        ("github", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b"),
        ("gitlab", r"\bgl(?:pat|dt|ptt|rt|cbt|imt|oas|soat|ft)-[A-Za-z0-9_\-]{20,}\b"),
        ("slack", r"\bxox[abposr]-[A-Za-z0-9\-]{10,}\b"),
        ("slack_webhook", r"https://hooks\.slack\.com/(?:services|workflows)/[A-Za-z0-9/_\-]+"),
        ("google", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
        ("google_oauth", r"\bya29\.[0-9A-Za-z_\-]{20,}"),
        ("stripe", r"\b(?:sk|rk|pk)_(?:live|test)_[0-9A-Za-z]{16,}\b"),
        ("stripe_webhook", r"\bwhsec_[0-9A-Za-z]{24,}\b"),
        ("sendgrid", r"\bSG\.[A-Za-z0-9_\-]{16,32}\.[A-Za-z0-9_\-]{16,64}\b"),
        ("twilio", r"\b(?:AC|SK)[0-9a-f]{32}\b"),
        ("mailgun", r"\bkey-[0-9a-zA-Z]{32}\b"),
        ("mailchimp", r"\b[0-9a-f]{32}-us[0-9]{1,2}\b"),
        ("npm", r"\bnpm_[A-Za-z0-9]{36}\b"),
        ("pypi", r"\bpypi-AgE[A-Za-z0-9_\-]{50,}"),
        ("salesforce", r"\b00D[A-Za-z0-9]{12,15}![A-Za-z0-9._]{20,}"),
        ("wakatime", r"\bwaka_[0-9a-fA-F\-]{36}\b"),
        ("shopify", r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b"),
        ("facebook", r"\bEAA[A-Za-z0-9]{50,}\b"),
        (
            "discord_webhook",
            r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]+",
        ),
        ("telegram", r"\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b"),
        ("square", r"\b(?:sq0atp|sq0csp|EAAA)[A-Za-z0-9_\-]{22,60}\b"),
        ("sourcegraph", r"\bsgp_[A-Za-z0-9_]{40,}\b"),
        ("atlassian", r"\bATATT3[A-Za-z0-9_\-=]{150,}\b"),
        ("digitalocean", r"\bdo[po]_v1_[a-f0-9]{64}\b"),
        ("openai", r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{32,}\b"),
        ("anthropic", r"\bsk-ant-[A-Za-z0-9_\-]{32,}\b"),
        ("huggingface", r"\bhf_[A-Za-z]{34}\b"),
        ("azure_storage", r"AccountKey=[A-Za-z0-9+/=]{60,}"),
        ("doppler", r"\bdp\.(?:pt|st|ct|sa|scim|audit)\.[A-Za-z0-9]{40,}\b"),
        ("linear", r"\blin_api_[A-Za-z0-9]{40}\b"),
        ("vercel", r"\b(?:vercel_|vc[pkia]_)[A-Za-z0-9]{24,}\b"),
        ("circleci", r"\bCCIPAT_[A-Za-z0-9]{20,}_[a-f0-9]{40}\b"),
    )
)

GENERIC: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (kind, re.compile(pattern, flags))
    for kind, pattern, flags in (
        (
            "private_key",
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)",
            re.S,
        ),
        ("jwt", r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}", 0),
        # An opaque value (letters and digits, 20+ chars) shortly after a credential word.
        (
            "token",
            r"(?i)((?:token|key|secret|api|auth|password|credential|bearer|session)[^\n]{0,40}?)"
            r"(?<![A-Za-z0-9_\-])(?=[A-Za-z0-9_\-]*\d)(?=[A-Za-z0-9_\-]*[A-Za-z])[A-Za-z0-9_\-]{20,}",
            0,
        ),
        (
            "auth_header",
            r"(?i)(\bauthorization\s*[:=]\s*[\"']?(?:bearer|basic|token|apikey)\s+)[A-Za-z0-9._~+/=\-]{12,}",
            0,
        ),
        ("bearer", r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/=\-]{20,}", 0),
        ("curl_user", r"(\s-u\s+[\"']?[^\s:\"']+:)[^\s\"']{4,}", 0),
        ("url_credentials", r"(\b[a-z][a-z0-9+.\-]*://[^\s/:@\"']+:)[^\s/@\"']{3,}(@)", 0),
        (
            "assignment",
            r"(?i)((?:api[_\-]?key|api[_\-]?secret|access[_\-]?token|auth[_\-]?token|secret[_\-]?key"
            r"|client[_\-]?secret|private[_\-]?token|password|passwd|x-api-key)[\"']?\s*[:=]\s*[\"']?)"
            r"[A-Za-z0-9._~+/=\-!@#$%^&*]{12,}",
            0,
        ),
    )
)


def _replace(kind: str) -> str:
    return f"[REDACTED:{kind}]"


def _keep_prefix(kind: str) -> Callable[[re.Match[str]], str]:
    """Keep group 1 (the label, e.g. ``Authorization: Bearer ``) and group 2 if any."""

    def sub(match: re.Match[str]) -> str:
        tail = match.group(2) if (match.re.groups or 0) >= 2 else ""
        return match.group(1) + _replace(kind) + tail

    return sub


def redact(text: str, *, generic: bool = True) -> tuple[str, int]:
    """Return ``text`` with credentials replaced, and how many were replaced."""
    if not text:
        return text, 0
    total = 0
    for kind, pattern in PROVIDER:
        text, n = pattern.subn(_replace(kind), text)
        total += n
    if generic:
        for kind, pattern in GENERIC:
            if pattern.groups:
                text, n = pattern.subn(_keep_prefix(kind), text)
            else:
                text, n = pattern.subn(_replace(kind), text)
            total += n
    return text, total
