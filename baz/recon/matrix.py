"""What is left to do: the host x bug-class ledger.

Baz's goal is that nothing in scope is missed. Recon agents record every host
they find (``record_surface`` with its tier) and every lead; this module
computes, from that inventory and the coverage ledger, what has not been done:

- **hosts** — a recorded host with no tier yet (probe it and set one), and per
  live host the bug classes with no coverage row: an ``app`` host owes every
  core class, a ``static`` host a baseline review;
- **leads** — leaked files, secrets, dork hits nobody closed.

The root agent reads it through ``coverage_matrix`` to decide what to dispatch
next; ``finish_scan`` refuses while it is not empty.
"""

from __future__ import annotations

import re
from typing import Any

from baz.recon import inventory


# Core web bug classes and the words a coverage ``risk_area`` uses for them.
CORE_CLASSES: dict[str, tuple[str, ...]] = {
    "xss": ("xss", "cross-site scripting", "cross site scripting"),
    "sql_injection": ("sql",),
    "ssrf": ("ssrf", "server-side request", "server side request"),
    "access_control": ("idor", "access control", "authoriz", "bola", "bfla"),
    "authentication": (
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
    "rce": ("rce", "command injection", "code execution", "deserializ"),
    "path_traversal": ("traversal", "lfi", "file inclusion"),
    "open_redirect": ("redirect",),
    "cors": ("cors",),
    "information_disclosure": ("disclosure", "exposure", "leak", "secret"),
    "business_logic": ("business logic", "logic", "race"),
    "file_upload": ("upload",),
}
STATIC_CLASSES = ("information_disclosure",)
# Classes a host owes only when its recorded endpoints show the feature:
# class -> (coverage words, endpoint signals). The 15 core classes never asked
# for GraphQL or OAuth testing, so stacks that had them finished untested.
STACK_CLASSES: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "graphql": (("graphql",), ("graphql",)),
    "oauth": (
        ("oauth", "openid", "oidc", "sso"),
        ("/oauth", "/authorize", "openid-configuration", "/oidc"),
    ),
    "websocket": (("websocket", "socket.io"), ("socket.io", "websocket", "wss://")),
}
_CLASS_WORDS: dict[str, tuple[str, ...]] = {
    **CORE_CLASSES,
    **{name: words for name, (words, _) in STACK_CLASSES.items()},
}
# A catch-all risk_area ("all classes", "entire host") covers nothing; see _classes_for.
_ALL = re.compile(r"\ball (bug |vulnerability )?classes\b|\bentire host\b", re.IGNORECASE)

_IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_PATH_LIKE = re.compile(r"^(/|[a-zA-Z]:[\\/]|\./|\.\./|~)")


def scope_from_targets(targets: list[str]) -> list[dict[str, str]]:
    """Classify scan targets into wildcard/apex domains, single hosts and IPs."""
    scope: list[dict[str, str]] = []
    for raw in targets:
        value = str(raw).strip()
        if not value or _PATH_LIKE.match(value) or value.startswith("postman://"):
            continue
        if value.endswith((".json", ".yaml", ".yml")) and "://" not in value:
            continue
        host = inventory.host_of(value)
        if not host:
            continue
        if _IP_RE.match(host):
            scope.append({"kind": "ip", "host": host, "apex": host})
        elif (
            value.startswith("*.")
            or "://*." in value  # a wildcard target as the scan spells it: https://*.example.com
            or ("://" not in value and "/" not in value)
        ):
            scope.append({"kind": "domain", "host": host, "apex": host})
        else:
            scope.append({"kind": "url", "host": host, "apex": inventory.apex_of(host)})
    return scope


def _classes_for(risk_area: str) -> set[str]:
    """The core classes a coverage row's risk area names.

    A catch-all row ("all bug classes", "entire host") names none. One scan
    closed 11 of its 14 in-scope targets with a single "all bug classes:
    not_applicable, behind a WAF" row each, and the matrix took that as every
    class tested. Each class needs its own row; a host that is really
    unreachable is re-tiered ``dead`` with the reason instead.
    """
    text = risk_area.lower()
    if _ALL.search(text):
        return set()
    return {name for name, words in _CLASS_WORDS.items() if any(w in text for w in words)}


def stack_classes(host: str) -> list[str]:
    """Stack classes ``host`` owes, from the endpoints recorded on it."""
    urls = " ".join(e["url"].lower() for e in inventory.endpoints(host=host))
    if not urls:
        return []
    return [name for name, (_, signals) in STACK_CLASSES.items() if any(s in urls for s in signals)]


def covered_classes(coverage: list[dict[str, Any]]) -> dict[str, set[str]]:
    """host -> classes with at least one coverage row naming that host."""
    out: dict[str, set[str]] = {}
    for entry in coverage:
        host = inventory.host_of(str(entry.get("surface", "")))
        if not host:
            continue
        out.setdefault(host, set()).update(_classes_for(str(entry.get("risk_area", ""))))
    return out


def _in_scope(host: str, scope: list[dict[str, str]]) -> bool:
    program = inventory.in_program_scope(host)
    if program is not None:  # a program's table is exact: only `*.x` covers subdomains
        return program
    for item in scope:
        if item["kind"] == "domain" and (host == item["host"] or host.endswith("." + item["host"])):
            return True
        if item["kind"] in ("url", "ip") and host == item["host"]:
            return True
    return False


def build(coverage: list[dict[str, Any]], scope: list[dict[str, str]]) -> dict[str, Any]:
    """The full ledger of remaining work."""
    covered = covered_classes(coverage)
    hosts = [h for h in inventory.hosts() if _in_scope(h["host"], scope)]
    untiered = [h["host"] for h in hosts if h.get("tier", "unknown") == "unknown"]
    host_gaps: list[dict[str, Any]] = []
    for h in hosts:
        tier = h.get("tier", "unknown")
        if tier == "app":
            required: tuple[str, ...] = (*CORE_CLASSES, *stack_classes(h["host"]))
        elif tier == "static":
            required = STATIC_CLASSES
        else:
            continue
        missing = [c for c in required if c not in covered.get(h["host"], set())]
        if missing:
            host_gaps.append({"host": h["host"], "tier": tier, "missing": missing})
    # A lead on a bare IP (an origin behind the CDN, an exposed service Shodan
    # found) was recorded after an ownership check and must be closed like any
    # other; IP hosts themselves stay out of the host x class grid, because an
    # origin is the same application as the hostname it serves.
    open_leads = [
        x
        for x in inventory.leads(status="open")
        if not x["host"] or _IP_RE.match(x["host"]) or _in_scope(x["host"], scope)
    ]
    cells_missing = sum(len(g["missing"]) for g in host_gaps)
    return {
        "untiered_hosts": untiered,
        "host_class_gaps": host_gaps,
        "missing_cells": cells_missing,
        "open_leads": open_leads,
        "open_follow_ups": open_follow_ups(coverage, scope),
        "asset_gaps": asset_gaps(coverage),
        "hosts_in_scope": len(hosts),
        "app_hosts": sum(1 for h in hosts if h.get("tier") == "app"),
    }


_ASSET_HINTS = {
    "android": "skills asset_acquisition, android_apps: fetch and verify the APK, then "
    "static analysis",
    "contract": "skills asset_acquisition, smart_contract_audit, solidity_vulnerabilities "
    "(verified source from Blockscout or Sourcify, the implementation behind a proxy)",
    "extension": "skills asset_acquisition, browser_extensions",
    "executable": "skills asset_acquisition, desktop_applications",
    "source": "skill source_aware_sast on the repository",
}
_CONTRACT_RE = re.compile(r"0x[0-9a-fA-F]{40}")


def _asset_key(asset: dict[str, str]) -> str:
    identifier = str(asset.get("identifier", "")).strip()
    contract = _CONTRACT_RE.search(identifier)
    return (contract.group(0) if contract else identifier).lower()


def asset_gaps(coverage: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Program assets beyond the web targets with no coverage row naming them."""
    surfaces = [str(e.get("surface", "")).lower() for e in coverage]
    return [
        {**a, "hint": _ASSET_HINTS.get(a.get("kind", ""), "read it and test what it names")}
        for a in inventory.program_assets()
        if not any(_asset_key(a) in s for s in surfaces)
    ]


def open_follow_ups(
    coverage: list[dict[str, Any]], scope: list[dict[str, str]]
) -> list[dict[str, str]]:
    """In-scope rows whose latest outcome for that surface and risk area is ``needs_follow_up``.

    One scan finished with 12 of them open, a WAF bypass among them: a
    follow-up is work still owed, not a footnote for the report. A later row
    for the same surface and risk area (or an ``update_coverage``) closes it.
    """
    latest: dict[tuple[str, str], dict[str, Any]] = {}
    for entry in coverage:
        key = (str(entry.get("surface", "")), str(entry.get("risk_area", "")).lower())
        latest[key] = entry
    out = []
    for (surface, _), entry in latest.items():
        if entry.get("outcome") != "needs_follow_up":
            continue
        host = inventory.host_of(surface)
        if host and not _IP_RE.match(host) and not _in_scope(host, scope):
            continue
        out.append({"surface": surface, "risk_area": str(entry.get("risk_area", ""))})
    return out


def is_complete(ledger: dict[str, Any]) -> bool:
    return not (
        ledger["untiered_hosts"]
        or ledger["host_class_gaps"]
        or ledger["open_leads"]
        or ledger.get("open_follow_ups")
        or ledger.get("asset_gaps")
    )


def gap_lines(ledger: dict[str, Any], max_hosts: int = 15) -> list[str]:
    """Human-readable remaining work, most important first."""
    lines: list[str] = []
    if ledger["untiered_hosts"]:
        lines.append(
            f"{len(ledger['untiered_hosts'])} recorded host(s) with no tier: probe them (httpx) "
            "and record_surface(kind=host, values=[...], tier=app|static|redirect|dead)"
        )
    if ledger["open_leads"]:
        kinds: dict[str, int] = {}
        for lead in ledger["open_leads"]:
            kinds[lead["kind"]] = kinds.get(lead["kind"], 0) + 1
        lines.append(
            f"{len(ledger['open_leads'])} open lead(s) {kinds}: verify each, then "
            "update_lead(status=confirmed|dismissed)"
        )
    assets = ledger.get("asset_gaps") or []
    if assets:
        lines.append(
            f"{len(assets)} in-scope program asset(s) beyond the web targets have no "
            "coverage: give each its own agent, then record_coverage with the asset "
            "itself (package id, contract address or the asset text) as surface"
        )
        lines.extend(
            f"  [{a.get('kind')}] {str(a.get('identifier'))[:90]} → {a['hint']}" for a in assets
        )
    follow_ups = ledger.get("open_follow_ups") or []
    if follow_ups:
        lines.append(
            f"{len(follow_ups)} coverage row(s) still needs_follow_up: give each to an agent "
            "to finish, then update_coverage with the final outcome"
        )
        lines.extend(f"  {f['surface']} — {f['risk_area']}" for f in follow_ups[:max_hosts])
    gaps = ledger["host_class_gaps"]
    if gaps:
        lines.append(
            f"{len(gaps)} host(s) with untested bug classes ({ledger['missing_cells']} hostxclass "
            "cells): dispatch specialists. Hosts serving the same application as another "
            "(same title, size, stack, backend) are set_host_tier(tier=duplicate) and "
            "tested once, through one of them. One coverage row may name several classes "
            "('CSRF, CORS: not_applicable, JSON API with bearer tokens'); a catch-all "
            "'all bug classes' row counts for none. A host that blocks the tools (403, "
            "challenge, 502) is not unreachable until the browser and the origin-IP route "
            "also failed (origin_and_waf); hosts with the same block can then be re-tiered "
            "dead together, citing that attempt."
        )
        lines.extend(
            f"  {g['host']} ({g['tier']}): {', '.join(g['missing'])}" for g in gaps[:max_hosts]
        )
        if len(gaps) > max_hosts:
            lines.append(f"  ... and {len(gaps) - max_hosts} more host(s) (coverage_matrix)")
    return lines
