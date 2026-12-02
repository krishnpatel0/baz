"""Depth gate for ``finish_scan``: the scan is not over while anything is untested.

Baz's job is to find bugs, so the root agent does not get to decide it is done.
On a standard or deep scan of live targets, ``finish_scan`` refuses while the
coverage matrix (``baz.recon.matrix``) shows remaining work:

- a recon step that has not run for an in-scope domain (subdomains, probing,
  URL history, dorks) or a host never probed, crawled, or a script never mined;
- an ``app`` host with a core bug class nobody covered (or marked
  ``not_applicable`` with a reason), or a ``static`` host with no baseline;
- an open lead (archived sensitive file, secret, dork hit) nobody checked;

The scan ends when the work is done, or when the turn or cost budget runs out
(the budget reserve lets the root finish). ``BAZ_FINISH_DEPTH_GATE=off``
disables the gate.
"""

from __future__ import annotations

import os
from typing import Any

from baz.recon import inventory, matrix


CORE_CLASSES = matrix.CORE_CLASSES


def enabled() -> bool:
    value = os.environ.get("BAZ_FINISH_DEPTH_GATE", "on").strip().lower()
    return value not in {"0", "off", "false", "no"}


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
    return {
        "success": False,
        "scan_completed": False,
        "error": (
            "The pentest is not finished: work remains in scope. Dispatch agents for every gap "
            "below (batch hosts per class), close leads, and call coverage_matrix to track "
            "progress. Call finish_scan again only when coverage_matrix reports complete=true."
        ),
        "depth_gaps": gaps[:60],
    }
