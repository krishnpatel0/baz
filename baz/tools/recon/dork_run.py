"""``dork_run`` — execute the dork arsenal and record the hits as leads.

``dork_search`` only *returns* queries; an agent then had to paste them into
``web_search``, whose engine (Exa) does not understand ``site:``/``ext:``
operators, so dorking quietly did nothing. This runs each query on an engine
that does:

- ``github`` — GitHub code search (``GITHUB_TOKEN``).
- ``google`` — Google Programmable Search (``GOOGLE_CSE_API_KEY`` +
  ``GOOGLE_CSE_ID``) or Brave Search (``BRAVE_API_KEY``); with neither, Exa is
  used as an approximation (site: becomes a domain filter, other operators
  become keywords) and the result is marked ``approximate``.

Every hit becomes a lead in the surface inventory for an agent to verify.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from typing import Any

import httpx
from agents import RunContextWrapper, function_tool

from baz.config import load_settings
from baz.recon import inventory
from baz.recon.dorks import Dork, Value, all_dorks


logger = logging.getLogger(__name__)

_ORDER = {Value.HIGH: 0, Value.MEDIUM: 1, Value.LOW: 2}
_OPERATOR = re.compile(r'\b(site|inurl|intitle|intext|ext|filetype):("[^"]*"|\S+)', re.IGNORECASE)


def _google_backend() -> str | None:
    if os.environ.get("GOOGLE_CSE_API_KEY") and os.environ.get("GOOGLE_CSE_ID"):
        return "google_cse"
    if os.environ.get("BRAVE_API_KEY"):
        return "brave"
    if load_settings().integrations.exa_api_key:
        return "exa"
    return None


def engines_available() -> dict[str, str | None]:
    return {
        "github": "github" if os.environ.get("GITHUB_TOKEN") else None,
        "google": _google_backend(),
    }


async def _github(client: httpx.AsyncClient, query: str) -> list[dict[str, str]]:
    response = await client.get(
        "https://api.github.com/search/code",
        params={"q": query, "per_page": "15"},
        headers={
            "Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}",
            "Accept": "application/vnd.github.text-match+json",
        },
    )
    if response.status_code != 200:
        return []
    out = []
    for item in response.json().get("items", []):
        repo = item.get("repository", {}).get("full_name", "")
        fragment = " … ".join(m.get("fragment", "")[:200] for m in item.get("text_matches", [])[:2])
        out.append(
            {
                "url": item.get("html_url", ""),
                "title": f"{repo}/{item.get('path', '')}",
                "snippet": fragment,
            }
        )
    return out


async def _google(
    client: httpx.AsyncClient, backend: str, query: str, domain: str
) -> tuple[list[dict[str, str]], bool]:
    if backend == "google_cse":
        response = await client.get(
            "https://www.googleapis.com/customsearch/v1",
            params={
                "key": os.environ["GOOGLE_CSE_API_KEY"],
                "cx": os.environ["GOOGLE_CSE_ID"],
                "q": query,
                "num": "10",
            },
        )
        items = response.json().get("items", []) if response.status_code == 200 else []
        return [
            {"url": i.get("link", ""), "title": i.get("title", ""), "snippet": i.get("snippet", "")}
            for i in items
        ], False
    if backend == "brave":
        response = await client.get(
            "https://api.search.brave.com/res/v1/web/search",
            params={"q": query, "count": "20"},
            headers={"X-Subscription-Token": os.environ["BRAVE_API_KEY"]},
        )
        items = (
            response.json().get("web", {}).get("results", []) if response.status_code == 200 else []
        )
        return [
            {
                "url": i.get("url", ""),
                "title": i.get("title", ""),
                "snippet": i.get("description", ""),
            }
            for i in items
        ], False
    # Exa: no operators. site: becomes a domain filter; the rest become keywords.
    sites = [v.strip('"') for k, v in _OPERATOR.findall(query) if k.lower() == "site"]
    keywords = _OPERATOR.sub(lambda m: m.group(2).strip('"'), query)
    keywords = re.sub(r"\b(OR|AND)\b|[()]", " ", keywords)
    include = [s.removeprefix("*.") for s in sites] or [domain]
    response = await client.post(
        "https://api.exa.ai/search",
        headers={"x-api-key": load_settings().integrations.exa_api_key or ""},
        json={
            "query": " ".join(keywords.split()),
            "includeDomains": include[:10],
            "numResults": 10,
            "type": "keyword",
        },
    )
    items = response.json().get("results", []) if response.status_code == 200 else []
    return [{"url": i.get("url", ""), "title": i.get("title", "")} for i in items], True


def _select(
    phase: str | None, engines: list[str], min_value: str | None, brand: str | None
) -> list[Dork]:
    floor = _ORDER[Value(min_value)] if min_value else 2
    chosen = []
    for dork in all_dorks():
        if dork.engine not in engines:
            continue
        if phase and dork.phase.value != phase:
            continue
        if _ORDER[dork.value] > floor:
            continue
        if "{brand}" in dork.query and not brand:
            continue
        chosen.append(dork)
    return chosen


@function_tool(timeout=1200)
async def dork_run(
    ctx: RunContextWrapper,
    domain: str,
    brand: str = "",
    phase: str = "",
    engines: list[str] | None = None,
    min_value: str = "",
    max_queries: int = 60,
) -> str:
    """Run the dork arsenal against a domain and record every hit as a lead.

    Passive: queries go to archives and search engines, never to the target.
    Archived sensitive files come from ``url_harvest``, not from here. GitHub code search
    needs ``GITHUB_TOKEN``; Google operators need ``GOOGLE_CSE_API_KEY``+``GOOGLE_CSE_ID`` or
    ``BRAVE_API_KEY`` (otherwise Exa approximates them). Results land in the
    inventory as ``dork:<id>`` leads: verify each (is it live, is it the
    target's, what does it expose) and close it with ``update_lead``.

    Run it for every apex domain in scope during recon.

    Args:
        domain: Apex domain.
        brand: Company/brand name (enables bucket and storage dorks).
        phase: Only one phase: secrets, storage, panels, surface, tech, errors.
        engines: Subset of ``github``, ``google``.
        min_value: ``high`` / ``medium`` / ``low`` floor.
        max_queries: Cap on queries this call.
    """
    apex = inventory.host_of(domain)
    if not apex:
        return json.dumps({"error": "domain is not a hostname"})
    available = engines_available()
    wanted = [e for e in (engines or ["github", "google"]) if available.get(e)]
    skipped_engines = {
        e: "not configured" for e in (engines or ["github", "google"]) if e not in wanted
    }
    dorks = _select(phase or None, wanted, min_value or None, brand or None)[: max(1, max_queries)]
    results: list[dict[str, Any]] = []
    total_hits = 0
    async with httpx.AsyncClient(timeout=45, follow_redirects=True) as client:
        for dork in dorks:
            query = dork.render(domain=apex, brand=brand)
            approximate = False
            try:
                if dork.engine == "github":
                    hits = await _github(client, query)
                    await asyncio.sleep(6)  # code search allows 10 requests a minute
                else:
                    hits, approximate = await _google(client, str(available["google"]), query, apex)
                    await asyncio.sleep(1)
            except (httpx.HTTPError, ValueError, KeyError):
                logger.debug("dork %s failed", dork.id, exc_info=True)
                results.append({"id": dork.id, "engine": dork.engine, "error": "request failed"})
                continue
            for hit in hits:
                url = hit.get("url", "")
                if not url:
                    continue
                inventory.add_lead(
                    f"dork:{dork.id}",
                    url,
                    host=url if inventory.host_of(url).endswith(apex) else "",
                    detail=f"{dork.description}. Next: {dork.action}. {hit.get('title', '')} "
                    f"{hit.get('snippet', '')} {hit.get('archived', '')}".strip(),
                    source=dork.engine,
                    persist=False,
                )
            total_hits += len(hits)
            results.append(
                {
                    "id": dork.id,
                    "engine": dork.engine,
                    "hits": len(hits),
                    "top": hits[:5],
                    **({"approximate": True} if approximate else {}),
                }
            )
    inventory.flush()
    if not phase:
        # Done for this domain even when no engine is configured: the missing
        # keys are reported in engines_skipped, and nothing more can run.
        inventory.mark_recon(apex, "dorks")
    return json.dumps(
        {
            "domain": apex,
            "queries_run": len(dorks),
            "hits": total_hits,
            "engines": {e: available.get(e) for e in wanted},
            "engines_skipped": skipped_engines,
            "results": [r for r in results if r.get("hits") or r.get("error")],
            "next": "verify each lead (list_surfaces kind=lead), close with update_lead.",
        },
        ensure_ascii=False,
    )
