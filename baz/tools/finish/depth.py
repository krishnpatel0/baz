"""Depth gate for ``finish_scan``: the scan is not over while anything is untested.

Baz's job is to find bugs, so the root agent does not get to decide it is done.
On a standard or deep scan of live targets, ``finish_scan`` refuses while the
coverage matrix (``baz.recon.matrix``) shows remaining work:

- a recon step that has not run for an in-scope domain (subdomains, probing,
  URL history, dorks) or a host never probed, crawled, or a script never mined;
- an ``app`` host with a core bug class nobody covered (or marked
  ``not_applicable`` with a reason), or a ``static`` host with no baseline;
- an open lead (archived sensitive file, secret, dork hit) nobody checked;

and while the scan has never fingerprinted versions into ``cve_queue``, never
opened a page in the browser, or never consulted prior art.

There is no refusal cap by default: the scan ends when the work is done, or
when the turn or cost budget runs out (the budget reserve lets the root
finish). ``BAZ_FINISH_MAX_REFUSALS=N`` caps the refusals;
``BAZ_FINISH_DEPTH_GATE=off`` disables the gate.
"""

from __future__ import annotations

import os
from typing import Any

from baz.core import activity
from baz.recon import inventory, matrix


CORE_CLASSES = matrix.CORE_CLASSES


def enabled() -> bool:
    value = os.environ.get("BAZ_FINISH_DEPTH_GATE", "on").strip().lower()
    return value not in {"0", "off", "false", "no"}


def max_refusals() -> int:
    raw = os.environ.get("BAZ_FINISH_MAX_REFUSALS", "0").strip()
    return int(raw) if raw.isdigit() else 0


def missing_classes(coverage: list[dict[str, Any]]) -> list[str]:
    """Core classes with no coverage row anywhere (used when no host is known)."""
    areas = " | ".join(str(e.get("risk_area", "")).lower() for e in coverage)
    return [name for name, words in CORE_CLASSES.items() if not any(w in areas for w in words)]


def depth_gaps(context: dict[str, Any], coverage: list[dict[str, Any]]) -> list[str]:
    """Everything still owed before a standard/deep live scan may end. Empty = done."""
    if not enabled():
        return []
    if str(context.get("scan_mode") or "deep") == "quick" or context.get("is_diff_scoped"):
        return []
    scope = matrix.scope_from_targets([str(t) for t in context.get("scan_targets") or []])
    if not scope:
        return []  # code-only review: the host ledger and recon tools do not apply

    gaps: list[str] = []
    if not inventory.hosts():
        gaps.append(
            "Recon has not started: run recon_subdomains, probe_hosts, url_harvest, "
            "crawl_hosts, js_harvest and dork_run for every in-scope domain."
        )
        missing = missing_classes(coverage)
        if missing:
            gaps.append("No coverage at all for: " + ", ".join(missing))
    else:
        ledger = matrix.build(coverage, scope)
        if not matrix.is_complete(ledger):
            gaps.extend(matrix.gap_lines(ledger))
    if activity.tool_count("cve_queue") == 0:
        gaps.append(
            "Versions were never checked for known CVEs: cve_queue(components_json=<the "
            "versioned_components from probe_hosts>) or tech_detect -> cve_queue, then verify "
            "the top CVEs."
        )
    if activity.prefix_count("browser_") + activity.tool_count("devtools") == 0:
        gaps.append(
            "No agent opened a page in the browser. Client-side classes (XSS, CSRF, CORS, open "
            "redirect, clickjacking, auth flows) need browser_navigate / browser_snapshot / "
            "browser_fill_form / browser_network_requests, not curl alone."
        )
    if activity.tool_count("search_disclosed_reports", "search_payload_reference") == 0:
        gaps.append(
            "Prior art was never consulted: search_disclosed_reports for the stack and classes "
            "tested, search_payload_reference for payload families that were blocked."
        )
    return gaps


def gate(
    context: dict[str, Any], coverage: list[dict[str, Any]], *, budget_reserve: bool = False
) -> dict[str, Any] | None:
    """A refusal payload for ``finish_scan``, or ``None`` to let it finish."""
    if budget_reserve:
        return None  # out of budget: write the report with what was done
    gaps = depth_gaps(context, coverage)
    if not gaps:
        return None
    cap = max_refusals()
    if cap and activity.finish_refusals() >= cap:
        return None
    count = activity.note_finish_refusal()
    return {
        "success": False,
        "scan_completed": False,
        "error": (
            "The pentest is not finished: work remains in scope. Dispatch agents for every gap "
            "below (batch hosts per class), close leads, and call coverage_matrix to track "
            "progress. Call finish_scan again only when coverage_matrix reports complete=true."
        ),
        "depth_gaps": gaps[:60],
        "refusals": count if not cap else f"{count}/{cap}",
    }
