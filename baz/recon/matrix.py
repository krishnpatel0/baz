"""What is left to do: the scope x recon-step and host x bug-class ledgers.

Baz's goal is that nothing in scope is missed. This module computes, from the
inventory and the coverage ledger, exactly what has not been done yet:

- **recon** — per in-scope domain, the recon steps that have not run
  (subdomains, probe, URL history, crawl, JavaScript, dorks);
- **hosts** — per live host, the bug classes with no coverage row: an ``app``
  host owes every core class, a ``static`` host a baseline review;
- **leads** — archived sensitive files, secrets, dork hits nobody closed.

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
# A coverage row whose risk_area says "all classes" covers the whole host.
_ALL = re.compile(r"\ball (bug |vulnerability )?classes\b|\bentire host\b", re.IGNORECASE)

_IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_PATH_LIKE = re.compile(r"^(/|[a-zA-Z]:[\\/]|\./|\.\./|~)")

DOMAIN_STEPS = ("subdomains", "probe", "urls", "dorks")
URL_STEPS = ("probe", "urls")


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
        elif value.lstrip().startswith("*.") or ("://" not in value and "/" not in value):
            scope.append({"kind": "domain", "host": host, "apex": host})
        else:
            scope.append({"kind": "url", "host": host, "apex": inventory.apex_of(host)})
    return scope


def _classes_for(risk_area: str) -> set[str]:
    text = risk_area.lower()
    if _ALL.search(text):
        return set(CORE_CLASSES)
    return {name for name, words in CORE_CLASSES.items() if any(w in text for w in words)}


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
    for item in scope:
        if item["kind"] == "domain" and (host == item["host"] or host.endswith("." + item["host"])):
            return True
        if item["kind"] in ("url", "ip") and host == item["host"]:
            return True
    return False


def recon_gaps(scope: list[dict[str, str]]) -> list[str]:
    gaps: list[str] = []
    done = inventory.recon_done()
    for item in scope:
        if item["kind"] == "domain":
            missing = [s for s in DOMAIN_STEPS if s not in done.get(item["apex"], [])]
            if missing:
                gaps.append(f"{item['host']}: recon steps not run: {', '.join(missing)}")
        elif item["kind"] == "url":
            record = inventory.get_host(item["host"]) or {}
            missing = []
            if not record.get("probed"):
                missing.append("probe")
            if "urls" not in done.get(item["apex"], []):
                missing.append("urls")
            if missing:
                gaps.append(f"{item['host']}: recon steps not run: {', '.join(missing)}")
        elif not (inventory.get_host(item["host"]) or {}).get("probed"):
            gaps.append(f"{item['host']}: not probed")
    return gaps


def build(coverage: list[dict[str, Any]], scope: list[dict[str, str]]) -> dict[str, Any]:
    """The full ledger of remaining work."""
    covered = covered_classes(coverage)
    hosts = [h for h in inventory.hosts() if _in_scope(h["host"], scope)]
    unprobed = [h["host"] for h in hosts if h.get("tier", "unknown") == "unknown"]
    host_gaps: list[dict[str, Any]] = []
    for h in hosts:
        tier = h.get("tier", "unknown")
        if tier == "app":
            required: tuple[str, ...] = tuple(CORE_CLASSES)
        elif tier == "static":
            required = STATIC_CLASSES
        else:
            continue
        missing = [c for c in required if c not in covered.get(h["host"], set())]
        if missing:
            host_gaps.append({"host": h["host"], "tier": tier, "missing": missing})
    uncrawled = [h["host"] for h in hosts if h.get("tier") == "app" and not h.get("crawled")]
    unmined_js = [
        e["url"]
        for e in inventory.endpoints(category="js")
        if not e.get("mined") and _in_scope(e["host"], scope)
    ]
    open_leads = [
        x for x in inventory.leads(status="open") if not x["host"] or _in_scope(x["host"], scope)
    ]
    cells_missing = sum(len(g["missing"]) for g in host_gaps)
    return {
        "recon_gaps": recon_gaps(scope),
        "unprobed_hosts": unprobed,
        "uncrawled_app_hosts": uncrawled,
        "unmined_js": len(unmined_js),
        "host_class_gaps": host_gaps,
        "missing_cells": cells_missing,
        "open_leads": open_leads,
        "hosts_in_scope": len(hosts),
        "app_hosts": sum(1 for h in hosts if h.get("tier") == "app"),
    }


def is_complete(ledger: dict[str, Any]) -> bool:
    return not (
        ledger["recon_gaps"]
        or ledger["unprobed_hosts"]
        or ledger["uncrawled_app_hosts"]
        or ledger["unmined_js"]
        or ledger["host_class_gaps"]
        or ledger["open_leads"]
    )


def gap_lines(ledger: dict[str, Any], max_hosts: int = 15) -> list[str]:
    """Human-readable remaining work, most important first."""
    lines: list[str] = list(ledger["recon_gaps"])
    if ledger["unprobed_hosts"]:
        lines.append(f"{len(ledger['unprobed_hosts'])} host(s) never probed: probe_hosts")
    if ledger["uncrawled_app_hosts"]:
        lines.append(f"{len(ledger['uncrawled_app_hosts'])} app host(s) never crawled: crawl_hosts")
    if ledger["unmined_js"]:
        lines.append(f"{ledger['unmined_js']} JavaScript file(s) never mined: js_harvest")
    if ledger["open_leads"]:
        kinds: dict[str, int] = {}
        for lead in ledger["open_leads"]:
            kinds[lead["kind"]] = kinds.get(lead["kind"], 0) + 1
        lines.append(
            f"{len(ledger['open_leads'])} open lead(s) {kinds}: verify each, then "
            "update_lead(status=confirmed|dismissed)"
        )
    gaps = ledger["host_class_gaps"]
    if gaps:
        lines.append(
            f"{len(gaps)} host(s) with untested bug classes ({ledger['missing_cells']} hostxclass "
            "cells): dispatch specialists, or record_coverage(outcome=not_applicable, reason)"
        )
        lines.extend(
            f"  {g['host']} ({g['tier']}): {', '.join(g['missing'])}" for g in gaps[:max_hosts]
        )
        if len(gaps) > max_hosts:
            lines.append(f"  ... and {len(gaps) - max_hosts} more host(s) (coverage_matrix)")
    return lines
