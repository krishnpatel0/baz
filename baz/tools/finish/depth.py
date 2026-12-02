"""Depth gate for ``finish_scan``: refuse to end a shallow scan.

A live run against a wildcard target finished in 14 minutes: 18 agents, no
browser call, no version fingerprinting, no prior-art lookup, and two findings
no triager would accept. The root agent was confident; nothing in the harness
disagreed. This module disagrees. Before a standard or deep scan of a live
target may finish, every core bug class needs a coverage entry (tested, or
explicitly ``not_applicable`` / ``needs_follow_up`` with a reason) and the
scan must have used the tools that make Baz more than a curl loop.

The gate refuses at most :data:`MAX_REFUSALS` times, then lets the scan finish
with its gaps attached to the result, so it can never trap a scan forever.
``BAZ_FINISH_DEPTH_GATE=off`` disables it.
"""

from __future__ import annotations

import os
import re
from typing import Any

from baz.core import activity


MAX_REFUSALS = 2

# Core web bug classes and the words a coverage ``risk_area`` uses for them.
CORE_CLASSES: dict[str, tuple[str, ...]] = {
    "xss": ("xss", "cross-site scripting", "cross site scripting"),
    "sql_injection": ("sql",),
    "ssrf": ("ssrf", "server-side request", "server side request"),
    "access_control (idor/bfla)": ("idor", "access control", "authoriz", "bola", "bfla"),
    "authentication (jwt/session/ato)": (
        "authentication",
        "jwt",
        "session",
        "login",
        "account takeover",
        "mfa",
        "oauth",
        "saml",
    ),
    "csrf": ("csrf", "cross-site request", "cross site request"),
    "ssti": ("ssti", "template injection"),
    "xxe": ("xxe", "xml external"),
    "rce (command injection/deserialization)": (
        "rce",
        "command injection",
        "code execution",
        "deserializ",
    ),
    "path_traversal (lfi)": ("traversal", "lfi", "file inclusion"),
    "open_redirect": ("redirect",),
    "cors": ("cors",),
    "information_disclosure": ("disclosure", "exposure", "leak", "secret"),
    "business_logic (race conditions)": ("business logic", "logic", "race"),
    "file_upload": ("upload",),
}

_IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}(:\d+)?(/.*)?$")
_HOST_RE = re.compile(r"^(https?://)?(\*\.)?[a-z0-9.-]+\.[a-z]{2,}(:\d+)?(/.*)?$", re.IGNORECASE)


def enabled() -> bool:
    value = os.environ.get("BAZ_FINISH_DEPTH_GATE", "on").strip().lower()
    return value not in {"0", "off", "false", "no"}


def _web_targets(targets: list[str]) -> list[str]:
    return [t for t in targets if _HOST_RE.match(t.strip()) or _IP_RE.match(t.strip())]


def _domain_targets(targets: list[str]) -> list[str]:
    return [t for t in targets if _HOST_RE.match(t.strip()) and not _IP_RE.match(t.strip())]


def missing_classes(coverage: list[dict[str, Any]]) -> list[str]:
    areas = " | ".join(str(e.get("risk_area", "")).lower() for e in coverage)
    return [name for name, words in CORE_CLASSES.items() if not any(w in areas for w in words)]


def depth_gaps(context: dict[str, Any], coverage: list[dict[str, Any]]) -> list[str]:
    """What a standard/deep scan of a live target has not done yet. Empty = deep enough."""
    if not enabled():
        return []
    if str(context.get("scan_mode") or "deep") == "quick" or context.get("is_diff_scoped"):
        return []
    targets = [str(t) for t in context.get("scan_targets") or []]
    web = _web_targets(targets)
    if not web:
        return []  # code-only review: the class ledger and tools below are web-specific

    gaps: list[str] = []
    missing = missing_classes(coverage)
    if missing:
        gaps.append(
            "No coverage entry for these core bug classes: "
            + ", ".join(missing)
            + ". Spawn a specialist for each (with its vulnerabilities/ skill), or, if a class "
            "truly cannot apply to this target, record_coverage with outcome 'not_applicable' "
            "and the reason."
        )
    if activity.tool_count("tech_detect") == 0 or activity.tool_count("cve_queue") == 0:
        gaps.append(
            "Version fingerprinting was never run: call tech_detect on captured responses of "
            "the main hosts, then cve_queue(use_detected=true), and verify the top CVEs."
        )
    if activity.prefix_count("browser_") + activity.tool_count("devtools") == 0:
        gaps.append(
            "No agent opened a page in the browser. Client-side classes (XSS, CSRF, CORS, open "
            "redirect, clickjacking, auth flows) need browser_navigate / browser_snapshot / "
            "browser_fill_form / browser_network_requests evidence, not curl alone."
        )
    if activity.tool_count("search_disclosed_reports", "search_payload_reference") == 0:
        gaps.append(
            "Prior art was never consulted: search_disclosed_reports for the stack and classes "
            "tested, search_payload_reference for payload families that were blocked."
        )
    if _domain_targets(web) and activity.tool_count("dork_search") == 0:
        gaps.append(
            "Passive recon was skipped: dork_search (secrets phase first) with web_search, and "
            "bucket_hunt(brand) for the organisation's storage."
        )
    return gaps


def gate(context: dict[str, Any], coverage: list[dict[str, Any]]) -> dict[str, Any] | None:
    """A refusal payload for ``finish_scan``, or ``None`` to let it finish."""
    gaps = depth_gaps(context, coverage)
    if not gaps:
        return None
    if activity.finish_refusals() >= MAX_REFUSALS:
        return None
    count = activity.note_finish_refusal()
    return {
        "success": False,
        "scan_completed": False,
        "error": (
            "The scan is not deep enough to finish. Close these gaps by dispatching agents "
            "(create_agent with the matching skill) or recording why a gap does not apply, "
            "then call finish_scan again."
        ),
        "depth_gaps": gaps,
        "refusals": f"{count}/{MAX_REFUSALS} (after that finish_scan accepts with the gaps "
        "listed in the report)",
    }
