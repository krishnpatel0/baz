"""Agent tools over the attack-surface inventory and the coverage matrix."""

from __future__ import annotations

import json
from typing import Any

from agents import RunContextWrapper, function_tool

from baz.recon import inventory, matrix


def _scope(ctx: RunContextWrapper) -> list[dict[str, str]]:
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    return matrix.scope_from_targets([str(t) for t in inner.get("scan_targets") or []])


@function_tool(timeout=30)
async def list_surfaces(
    ctx: RunContextWrapper,
    kind: str = "host",
    domain: str = "",
    tier: str = "",
    host: str = "",
    category: str = "",
    status: str = "",
    limit: int = 50,
    offset: int = 0,
) -> str:
    """Read the attack-surface inventory recon built (hosts, endpoints, leads).

    Hosts carry tier (app/static/redirect/dead/unknown), status, title, server,
    technologies and what recon has done to them. Endpoints carry the bug
    classes their shape suggests (``category``: sensitive_file, js, api, auth,
    upload, params, redirect, ssrf, lfi, sqli, xss, idor, rce, ssti, debug).
    Leads are things to verify (archived sensitive files, secrets, dork hits).

    Args:
        kind: ``host``, ``endpoint`` or ``lead``.
        domain: Only hosts under this apex domain (hosts).
        tier: Only hosts of this tier (hosts).
        host: Only endpoints of this host (endpoints).
        category: Only endpoints of this category (endpoints).
        status: Only leads in this status: open, confirmed, dismissed (leads).
        limit: Page size (max 200).
        offset: Page start.
    """
    limit = max(1, min(int(limit), 200))
    items: list[dict[str, Any]]
    if kind == "host":
        items = inventory.hosts(tier=tier or None, apex=inventory.host_of(domain) or None)
    elif kind == "endpoint":
        items = inventory.endpoints(host=host or None, category=category or None)
    elif kind == "lead":
        items = inventory.leads(status=status or None)
    else:
        return json.dumps({"error": "kind must be host, endpoint or lead"})
    page = items[offset : offset + limit]
    return json.dumps(
        {"kind": kind, "total": len(items), "offset": offset, "items": page},
        ensure_ascii=False,
        default=str,
    )


@function_tool(timeout=30)
async def record_surface(
    ctx: RunContextWrapper,
    kind: str,
    value: str,
    categories: list[str] | None = None,
    detail: str = "",
) -> str:
    """Add something you found to the inventory so it gets tested and tracked.

    Use it for a host, endpoint or lead the recon tools did not record: a
    vhost from a TLS certificate, an API route from documentation, an admin
    panel you stumbled on, a credential in a public repo.

    Args:
        kind: ``host``, ``endpoint`` or ``lead``.
        value: Hostname, URL, or the lead itself (URL, key, path).
        categories: For endpoints: bug classes its shape suggests (see list_surfaces).
        detail: For leads: what it is and where it was found.
    """
    if kind == "host":
        record = inventory.upsert_host(value, sources=["agent"])
    elif kind == "endpoint":
        record = inventory.upsert_endpoint(
            value, categories=list(categories or []), sources=["agent"]
        )
    elif kind == "lead":
        record = inventory.add_lead("agent_lead", value, detail=detail, source="agent")
    else:
        return json.dumps({"error": "kind must be host, endpoint or lead"})
    if record is None:
        return json.dumps({"error": "not recorded (invalid value or inventory full)"})
    return json.dumps({"recorded": record}, default=str)


@function_tool(timeout=30)
async def set_host_tier(ctx: RunContextWrapper, host: str, tier: str, reason: str) -> str:
    """Correct a host's tier, which decides what testing it owes.

    ``app`` owes every core bug class; ``static`` a baseline review;
    ``redirect``, ``dead`` and ``out_of_scope`` nothing. Downgrade only with a
    concrete reason (it redirects to another in-scope host; it serves a
    parked page; the program excludes it).

    Args:
        host: Hostname.
        tier: app, static, redirect, dead or out_of_scope.
        reason: Why.
    """
    if not reason.strip():
        return json.dumps({"error": "reason is required"})
    try:
        record = inventory.set_tier(host, tier, reason)
    except ValueError as exc:
        return json.dumps({"error": str(exc)})
    return json.dumps({"host": record}, default=str)


@function_tool(timeout=30)
async def update_lead(ctx: RunContextWrapper, values: list[str], status: str, note: str) -> str:
    """Close or confirm leads after checking them (one or many at once).

    Args:
        values: The leads' values (URL, key, path) exactly as listed.
        status: ``confirmed`` (real: file it or chain it), ``dismissed`` (checked,
            nothing there, not the target's, or gone from archive and live) or ``open``.
        note: What you checked and saw.
    """
    if status not in ("open", "confirmed", "dismissed"):
        return json.dumps({"error": "status must be open, confirmed or dismissed"})
    changed = sum(inventory.set_lead_status(v, status, note) for v in values)
    if not changed:
        return json.dumps({"error": "no lead with those values; list_surfaces(kind='lead')"})
    return json.dumps({"updated": changed, "status": status})


@function_tool(timeout=30)
async def surface_summary(ctx: RunContextWrapper) -> str:
    """Counts of hosts by tier, endpoints by category, leads by kind, recon done per domain."""
    return json.dumps(inventory.summary(), default=str)


@function_tool(timeout=60)
async def coverage_matrix(ctx: RunContextWrapper, max_hosts: int = 30) -> str:
    """What is still untested: the root agent's dispatch list.

    For every in-scope domain, the recon steps not yet run; hosts never
    probed or crawled; JavaScript never mined; open leads; and, per live host,
    the core bug classes with no coverage row (``app`` hosts owe all 15,
    ``static`` hosts a baseline). The scan is complete — and ``finish_scan``
    will accept — only when this is empty. Dispatch specialists for the gaps
    (batch several hosts per agent for one class), and re-check.

    Args:
        max_hosts: How many hosts with gaps to list in detail.
    """
    from baz.tools.coverage.tools import get_coverage_entries  # noqa: PLC0415 - import cycle

    ledger = matrix.build(get_coverage_entries(), _scope(ctx))
    by_class: dict[str, list[str]] = {}
    for gap in ledger["host_class_gaps"]:
        for cls in gap["missing"]:
            by_class.setdefault(cls, []).append(gap["host"])
    return json.dumps(
        {
            "complete": matrix.is_complete(ledger),
            "hosts_in_scope": ledger["hosts_in_scope"],
            "app_hosts": ledger["app_hosts"],
            "remaining_work": matrix.gap_lines(ledger, max_hosts=max_hosts),
            "untested_hosts_by_class": {
                cls: {"count": len(hosts), "hosts": hosts[:25]}
                for cls, hosts in sorted(by_class.items(), key=lambda kv: -len(kv[1]))
            },
            "open_leads": ledger["open_leads"][:30],
        },
        default=str,
    )
