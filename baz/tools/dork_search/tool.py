"""Run search-engine dorks with their operators intact.

``web_search`` (Exa, Perplexity) is a research tool: it ignores ``site:``,
``inurl:``, ``ext:``, ``intitle:`` and the rest, so a dork sent there comes back
as a loose topical answer. This tool sends the dork, unchanged, to a real search
engine API that honours the operators and returns the raw hits (title, URL,
snippet) for the agent to triage. Providers, first configured wins:

- ``SERPER_API_KEY``   Google results via serper.dev
- ``SERPAPI_API_KEY``  Google results via serpapi.com
- ``BRAVE_SEARCH_API_KEY``  Brave Search API
- ``GOOGLE_CSE_API_KEY`` + ``GOOGLE_CSE_ID``  Google Programmable Search

Without a key (or when they fail) it falls back to keyless metasearch with
``ddgs`` (pinned in pyproject), then to the Obscura headless browser in the
sandbox (pinned in the Dockerfile) rendering DuckDuckGo/Bing results, and last
tells the agent how to run the dork in its own browser. Queries go to search
engines only, never to the target.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import re
import shlex
from typing import Any
from urllib.parse import parse_qs, quote_plus, unquote, urlsplit

import requests
from agents import RunContextWrapper, function_tool

from baz.config import load_settings


logger = logging.getLogger(__name__)

_TIMEOUT = 30
_MAX_RESULTS = 50


def _serper(key: str, query: str, page: int, count: int) -> list[dict[str, str]]:
    response = requests.post(
        "https://google.serper.dev/search",
        headers={"X-API-KEY": key, "Content-Type": "application/json"},
        json={"q": query, "num": count, "page": page},
        timeout=_TIMEOUT,
    )
    response.raise_for_status()
    return [
        {"title": r.get("title", ""), "url": r.get("link", ""), "snippet": r.get("snippet", "")}
        for r in response.json().get("organic", [])
    ]


def _serpapi(key: str, query: str, page: int, count: int) -> list[dict[str, str]]:
    response = requests.get(
        "https://serpapi.com/search.json",
        params={
            "engine": "google",
            "q": query,
            "num": str(count),
            "start": str((page - 1) * count),
            "api_key": key,
        },
        timeout=_TIMEOUT,
    )
    response.raise_for_status()
    return [
        {"title": r.get("title", ""), "url": r.get("link", ""), "snippet": r.get("snippet", "")}
        for r in response.json().get("organic_results", [])
    ]


def _brave(key: str, query: str, page: int, count: int) -> list[dict[str, str]]:
    response = requests.get(
        "https://api.search.brave.com/res/v1/web/search",
        headers={"X-Subscription-Token": key, "Accept": "application/json"},
        params={"q": query, "count": str(min(count, 20)), "offset": str(page - 1)},
        timeout=_TIMEOUT,
    )
    response.raise_for_status()
    return [
        {
            "title": r.get("title", ""),
            "url": r.get("url", ""),
            "snippet": r.get("description", ""),
        }
        for r in (response.json().get("web") or {}).get("results", [])
    ]


def _google_cse(key: str, cx: str, query: str, page: int, count: int) -> list[dict[str, str]]:
    response = requests.get(
        "https://www.googleapis.com/customsearch/v1",
        params={
            "key": key,
            "cx": cx,
            "q": query,
            "num": str(min(count, 10)),
            "start": str(1 + (page - 1) * min(count, 10)),
        },
        timeout=_TIMEOUT,
    )
    response.raise_for_status()
    return [
        {"title": r.get("title", ""), "url": r.get("link", ""), "snippet": r.get("snippet", "")}
        for r in response.json().get("items", [])
    ]


def _browser_fallback(query: str) -> str:
    encoded = quote_plus(query)
    return (
        "No operator-capable search API is configured (the operator can set SERPER_API_KEY, "
        "SERPAPI_API_KEY, BRAVE_SEARCH_API_KEY, or GOOGLE_CSE_API_KEY + GOOGLE_CSE_ID). "
        "Meanwhile run the dork in your own browser tab and read the results with "
        "browser_snapshot: "
        f"https://www.bing.com/search?q={encoded} or "
        f"https://html.duckduckgo.com/html/?q={encoded} (both honour site:, filetype:, "
        "intitle:, inurl:). Space the searches out. If an engine shows a CAPTCHA or a "
        "bot check, stop and call request_human_takeover; never try to get around it. "
        "Code, URL-history and Shodan dorks don't need this: run them with the commands "
        "in the search_dorks skill (Sourcegraph, GitHub API, urlscan, Wayback CDX)."
    )


def _do_dork(query: str, page: int, max_results: int) -> dict[str, Any]:
    query = " ".join((query or "").split())
    if not query:
        return {"success": False, "error": "Query cannot be empty"}
    page = max(1, min(int(page or 1), 10))
    count = max(1, min(int(max_results or 20), _MAX_RESULTS))
    settings = load_settings().integrations
    providers: list[tuple[str, Any]] = []
    if settings.serper_api_key:
        providers.append(("serper", lambda: _serper(settings.serper_api_key, query, page, count)))
    if settings.serpapi_api_key:
        providers.append(
            ("serpapi", lambda: _serpapi(settings.serpapi_api_key, query, page, count))
        )
    if settings.brave_search_api_key:
        providers.append(
            ("brave", lambda: _brave(settings.brave_search_api_key, query, page, count))
        )
    if settings.google_cse_api_key and settings.google_cse_id:
        providers.append(
            (
                "google_cse",
                lambda: _google_cse(
                    settings.google_cse_api_key, settings.google_cse_id, query, page, count
                ),
            )
        )
    providers.append(("ddgs", lambda: _ddgs(query, page, count)))
    errors: list[str] = []
    for name, call in providers:
        try:
            results = [r for r in call() if r.get("url")][:count]
        except requests.exceptions.RequestException as exc:
            status = getattr(getattr(exc, "response", None), "status_code", None)
            logger.warning("dork_search provider %s failed (status=%s)", name, status)
            errors.append(f"{name}: {'HTTP ' + str(status) if status else 'network error'}")
            continue
        except (ValueError, KeyError, TypeError):
            logger.exception("dork_search provider %s returned an unexpected shape", name)
            errors.append(f"{name}: unexpected response")
            continue
        logger.info("dork_search provider=%s hits=%d query=%s", name, len(results), query[:120])
        if not results and name == "ddgs":
            errors.append("ddgs: no results")
            break
        outcome: dict[str, Any] = {
            "success": True,
            "provider": name,
            "query": query,
            "page": page,
            "results": results,
        }
        if not results:
            outcome["hint"] = (
                "No hits. Loosen the dork: drop one intext: term or split a long OR group "
                "into two queries; engines cap the number of OR terms."
            )
        return outcome
    return {
        "success": False,
        "query": query,
        "error": "All search providers failed: " + "; ".join(errors),
        "fallback": _browser_fallback(query),
    }


_DDGS_BACKENDS = ("auto", "yahoo")


def _ddgs(query: str, page: int, count: int) -> list[dict[str, str]]:
    """Keyless metasearch (ddgs, pinned): real result URLs only."""
    from ddgs import DDGS  # noqa: PLC0415 - optional at import time
    from ddgs.exceptions import DDGSException  # noqa: PLC0415

    for backend in _DDGS_BACKENDS:
        try:
            hits = DDGS(timeout=20).text(query, max_results=count, page=page, backend=backend)
        except DDGSException:
            continue
        results = [
            {"title": h.get("title", ""), "url": h.get("href", ""), "snippet": h.get("body", "")}
            for h in hits or []
            if str(h.get("href", "")).startswith(("http://", "https://"))
        ]
        if results:
            return results
    return []


_OBSCURA_ENGINES = (
    "https://html.duckduckgo.com/html/?q={q}",
    "https://www.bing.com/search?q={q}&count=30",
)
_URL = re.compile(r"https?://[^\s\"'<>]+")
_ENGINE_HOSTS = ("duckduckgo.com", "bing.com", "microsoft.com", "msn.com", "go.microsoft")


def _unwrap(url: str) -> str:
    """Real target of a search engine's redirect link (DuckDuckGo uddg=, Bing u=a1...)."""
    parsed = urlsplit(url)
    params = parse_qs(parsed.query)
    if "uddg" in params:
        return unquote(params["uddg"][0])
    if parsed.netloc.endswith("bing.com") and params.get("u", [""])[0].startswith("a1"):
        encoded = params["u"][0][2:]
        try:
            return base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)).decode()
        except (ValueError, UnicodeDecodeError):
            return url
    return url


async def _obscura(session: Any, query: str, count: int) -> list[dict[str, str]]:
    """Render result pages with Obscura inside the sandbox and read the result links."""
    for template in _OBSCURA_ENGINES:
        page_url = template.format(q=quote_plus(query))
        output = await session.exec(
            "bash",
            "-c",
            f"command -v obscura >/dev/null && timeout 60 obscura fetch "
            f"{shlex.quote(page_url)} --dump links 2>/dev/null",
        )
        text = getattr(output, "stdout", b"")
        text = text.decode("utf-8", "replace") if isinstance(text, bytes) else str(text or "")
        seen: dict[str, dict[str, str]] = {}
        for line in text.splitlines():
            for raw in _URL.findall(line):
                url = _unwrap(raw.rstrip(").,"))
                host = urlsplit(url).netloc.lower()
                if not host or any(host.endswith(h) for h in _ENGINE_HOSTS):
                    continue
                title = line.split(raw, 1)[0].strip(" \t-|:") if raw in line else ""
                seen.setdefault(url, {"title": title, "url": url, "snippet": ""})
        if seen:
            return list(seen.values())[:count]
    return []


@function_tool(timeout=180)
async def dork_search(
    ctx: RunContextWrapper, query: str, page: int = 1, max_results: int = 20
) -> str:
    """Run one search-engine dork with its operators intact and get the raw hits.

    Use this — not ``web_search`` — for every query with ``site:``,
    ``inurl:``, ``intitle:``, ``intext:``, ``ext:``/``filetype:``, ``-``
    exclusions or quoted signatures; ``web_search`` ignores those operators.
    Take queries from the ``search_dorks`` and ``dork-library`` skills with
    ``{domain}``/``{brand}`` filled in. Passive: it queries the search engine,
    not the target. Verify a hit by fetching it before treating it as a finding.

    Args:
        query: The dork, exactly as it should be typed into the engine.
        page: Result page, 1-10.
        max_results: Hits per page, 1-50 (some engines cap lower).

    Returns a JSON object with ``results`` (title, url, snippet), or an error
    that explains how to run the dork in your browser when nothing returned
    hits.

    Order tried: a configured search API (Serper, SerpAPI, Brave, Google CSE),
    then keyless metasearch (ddgs), then the Obscura headless browser in your
    sandbox rendering DuckDuckGo/Bing results.
    """
    result = await asyncio.to_thread(_do_dork, query, page, max_results)
    if result.get("success") and result.get("results"):
        return json.dumps(result, ensure_ascii=False)
    context = ctx.context if isinstance(getattr(ctx, "context", None), dict) else {}
    session = context.get("sandbox_session")
    if session is not None:
        try:
            hits = await _obscura(session, result.get("query") or query, max(1, max_results))
        except Exception:  # noqa: BLE001 - a fallback must not break the tool
            logger.debug("dork_search obscura fallback failed", exc_info=True)
            hits = []
        if hits:
            return json.dumps(
                {"success": True, "provider": "obscura", "query": query, "results": hits},
                ensure_ascii=False,
            )
    return json.dumps(result, ensure_ascii=False)
