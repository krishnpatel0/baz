"""Agent tools over the attack-surface inventory and the coverage matrix."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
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
    ``summary`` gives counts by tier, category and lead kind.

    Args:
        kind: ``host``, ``endpoint``, ``lead`` or ``summary``.
        domain: Only hosts under this apex domain (hosts).
        tier: Only hosts of this tier (hosts).
        host: Only endpoints of this host (endpoints).
        category: Only endpoints of this category (endpoints).
        status: Only leads in this status: open, confirmed, dismissed (leads).
        limit: Page size (max 200).
        offset: Page start.
    """
    if kind == "summary":
        return json.dumps(inventory.summary(), default=str)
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
    values: list[str],
    tier: str = "",
    categories: list[str] | None = None,
    detail: str = "",
    source: str = "",
) -> str:
    """Record what recon found, so it gets tested and tracked (many values at once).

    Record every in-scope host you discover (subdomains, vhosts, hosts from
    JavaScript or certificates) with its tier once probed, endpoints worth
    testing, and leads to verify (leaked files, secrets, dork hits, buckets).
    Hosts the program puts out of scope are refused automatically.

    Args:
        kind: ``host``, ``endpoint`` or ``lead``.
        values: Hostnames, URLs, or the leads themselves (URL, key, path); up to 500.
        tier: For hosts: ``app`` (serves an application: owes every bug class),
            ``static`` (static/marketing: owes a baseline), ``redirect``,
            ``duplicate`` (same application as another host; name it in
            ``detail``), ``dead``. Leave empty until probed.
        categories: For endpoints: bug classes their shape suggests (api, auth, upload,
            redirect, ssrf, lfi, sqli, xss, idor, rce, ssti, debug, js, sensitive_file).
        detail: What it is and where it was found (leads; optional for others).
        source: The tool or method that found it (subfinder, crt.sh, httpx, katana, dork, ...).
    """
    if kind not in ("host", "endpoint", "lead"):
        return json.dumps({"error": "kind must be host, endpoint or lead"})
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    if missing := inventory.selfhosted_scope_missing(inner.get("program")):
        return json.dumps({"error": missing})
    if tier and tier not in inventory.TIERS:
        return json.dumps({"error": f"tier must be one of {list(inventory.TIERS)}"})
    origin = [source or "agent"]
    recorded = refused = 0
    for value in [v for v in values if str(v).strip()][:500]:
        if kind == "host":
            fields: dict[str, Any] = {"sources": origin}
            if tier:
                fields.update(tier=tier, tier_reason=detail or f"set by agent ({source})")
            record = inventory.upsert_host(value, persist=False, **fields)
            if record is not None and inventory.is_excluded(record["host"]):
                refused += 1
                continue
        elif kind == "endpoint":
            record = inventory.upsert_endpoint(
                value, persist=False, categories=list(categories or []), sources=origin
            )
        else:
            record = inventory.add_lead(
                f"{source or 'agent'}_lead", value, detail=detail, source=source, persist=False
            )
        if record is None:
            refused += 1
        else:
            recorded += 1
    inventory.flush()
    result: dict[str, Any] = {"kind": kind, "recorded": recorded}
    if refused:
        result["refused"] = refused
        result["note"] = "refused: invalid, out of scope for the program, or inventory full"
    return json.dumps(result)


@function_tool(timeout=30)
async def set_program_scope(
    ctx: RunContextWrapper,
    in_scope: list[str],
    out_of_scope: list[str],
    source_urls: list[str],
    notes: str = "",
) -> str:
    """Install the scope you read from a self-hosted program's own policy pages.

    For every scan whose task starts with SELF-HOSTED BUG BOUNTY PROGRAM
    (``--selfhosted``), also when the page turns out to redirect to a platform
    such as BugBase: required before any host is recorded or agent spawned.
    Call it after reading the whole policy, including every row of its scope
    table; call it again if
    a page you find later (scope page, FAQ, changelog) changes the scope. From
    then on hosts the policy excludes are refused and the coverage matrix tracks
    only in-scope hosts. The scope is saved, so a resumed or later scan of the
    same program starts from it.

    Args:
        in_scope: Hosts and host wildcards the policy puts in scope, as it names
            them (``app.example.com``, ``*.example.com``, ``api.*.example.com``;
            a URL counts as its host). Apps, contracts and repositories go in
            /workspace/program/policy.md, not here.
        out_of_scope: Hosts and wildcards the policy excludes.
        source_urls: Every page the scope came from.
        notes: Scope conditions that are not hosts ("only the latest app
            version", "staging needs the header X-Bug-Bounty"), one per line.
    """
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    program = inner.get("program") or {}
    if program.get("platform") != "selfhosted":
        return json.dumps(
            {
                "error": "only for --selfhosted scans: this scan's scope comes from its program "
                "import or its targets"
            }
        )
    assets = [v for v in [*in_scope, *out_of_scope] if inventory.names_shared_asset(v)]
    ignored: list[str] = []

    def patterns(values: list[str]) -> list[str]:
        out: list[str] = []
        for value in values:
            if value in assets:
                continue
            pattern = inventory.host_pattern(value)
            # A host has a dot (or is an IPv6 address); "auth vendors" is not one.
            if pattern and ("." in pattern.removeprefix("*.") or ":" in pattern):
                out.append(pattern)
            else:
                ignored.append(value)
        return list(dict.fromkeys(out))

    includes = patterns(in_scope)
    excludes = patterns(out_of_scope)
    if not includes:
        return json.dumps(
            {
                "error": "in_scope holds no host or host wildcard; give the hosts the policy "
                "names (for 'all our services', the company's own domains as wildcards)"
            }
        )
    inventory.set_scope_rules(includes, excludes)
    directory = Path(str(program.get("dir") or ""))
    if str(program.get("dir") or "").strip():
        directory.mkdir(parents=True, exist_ok=True)
        saved = {
            "url": program.get("url", ""),
            "in_scope": includes,
            "out_of_scope": excludes,
            "source_urls": [u for u in source_urls if str(u).strip()],
            "notes": notes.strip(),
            "updated": datetime.now(UTC).isoformat(timespec="seconds"),
        }
        (directory / inventory.SCOPE_FILE).write_text(json.dumps(saved, indent=2), "utf-8")
    fixed = [p.removeprefix("*") for p in excludes if "*" not in p.removeprefix("*.")]
    result: dict[str, Any] = {
        "in_scope": includes,
        "out_of_scope": excludes,
        "exclusions_txt": fixed,
        "next": "write exclusions_txt one per line to /workspace/program/exclusions.txt "
        "(grep -v -F -f filter for host lists), then record_surface the in-scope hosts",
    }
    if ignored:
        result["ignored"] = ignored
        result["ignored_note"] = (
            "not host names: nothing was installed for them. Categories such as 'third-party "
            "services' go in notes and policy.md; name the actual hosts when you know them"
        )
    if assets:
        result["not_hosts"] = assets
        result["not_hosts_note"] = (
            "links to repositories, apps, packages or contracts on shared sites: not host "
            "scope (the site itself is not in scope). List them in policy.md and give each "
            "its own agent (asset_acquisition first) when in scope; skip them when excluded"
        )
    return json.dumps(result)


@function_tool(timeout=30)
async def set_host_tier(ctx: RunContextWrapper, host: str, tier: str, reason: str) -> str:
    """Correct a host's tier, which decides what testing it owes.

    ``app`` owes every core bug class; ``static`` a baseline review;
    ``redirect``, ``duplicate``, ``dead`` and ``out_of_scope`` nothing. Downgrade
    only with a concrete reason (it redirects to another in-scope host; it is the
    same application as <host> — same title, size, stack and backend — and is
    tested through it; it serves a parked page; the program excludes it). Mark
    clones ``duplicate`` instead of writing a row per class for each of them.

    Args:
        host: Hostname.
        tier: app, static, redirect, duplicate, dead or out_of_scope.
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


@function_tool(timeout=60)
async def coverage_matrix(ctx: RunContextWrapper, max_hosts: int = 30) -> str:
    """What is still untested: the root agent's dispatch list.

    Recorded hosts with no tier yet; open leads; and, per live host, the core
    bug classes with no coverage row (``app`` hosts owe all 15, ``static``
    hosts a baseline). The scan is complete — and ``finish_scan`` will accept —
    only when this is empty. Dispatch specialists for the gaps (batch several
    hosts per agent for one class), and re-check. Recon completeness is the
    recon agents' job (asset_discovery skill): what they did not record is not
    listed here.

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
            "asset_gaps": ledger.get("asset_gaps", []),
        },
        default=str,
    )
