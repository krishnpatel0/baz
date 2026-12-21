"""dork_search: operators reach a real engine; no key -> browser fallback."""

from __future__ import annotations

import asyncio
import base64
import json
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import requests
from agents.tool_context import ToolContext

from baz.tools.dork_search import tool


if TYPE_CHECKING:
    import pytest


def _settings(**keys: str | None) -> SimpleNamespace:
    fields = {
        "serper_api_key": None,
        "serpapi_api_key": None,
        "brave_search_api_key": None,
        "google_cse_api_key": None,
        "google_cse_id": None,
    }
    fields.update(keys)
    return SimpleNamespace(integrations=SimpleNamespace(**fields))


class _Response:
    def __init__(self, payload: dict[str, Any], status: int = 200) -> None:
        self.payload, self.status_code = payload, status

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError(response=self)  # type: ignore[arg-type]

    def json(self) -> dict[str, Any]:
        return self.payload


def test_serper_sends_the_dork_unchanged(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: dict[str, Any] = {}

    def post(url: str, **kwargs: Any) -> _Response:
        sent.update(url=url, **kwargs)
        return _Response(
            {"organic": [{"title": "t", "link": "https://a.example/.env", "snippet": "s"}]}
        )

    monkeypatch.setattr(tool, "load_settings", lambda: _settings(serper_api_key="k"))
    monkeypatch.setattr(tool.requests, "post", post)
    result = tool._do_dork('site:example.com ext:env intext:"DB_PASSWORD"', 1, 10)
    assert result["success"] and result["provider"] == "serper"
    assert sent["json"]["q"] == 'site:example.com ext:env intext:"DB_PASSWORD"'
    assert result["results"] == [{"title": "t", "url": "https://a.example/.env", "snippet": "s"}]


def test_falls_over_to_the_next_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        tool, "load_settings", lambda: _settings(serper_api_key="k", brave_search_api_key="b")
    )
    monkeypatch.setattr(tool.requests, "post", lambda *_a, **_k: _Response({}, 429))
    monkeypatch.setattr(
        tool.requests,
        "get",
        lambda *_a, **_k: _Response(
            {"web": {"results": [{"title": "x", "url": "https://b.example/", "description": "d"}]}}
        ),
    )
    result = tool._do_dork("site:example.com intitle:index.of", 1, 10)
    assert result["provider"] == "brave"
    assert result["results"][0]["url"] == "https://b.example/"


def test_without_a_key_it_explains_the_browser_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tool, "load_settings", _settings)
    monkeypatch.setattr(tool, "_ddgs", lambda *_a: [])
    result = tool._do_dork("site:example.com ext:sql", 1, 10)
    assert not result["success"]
    assert "html.duckduckgo.com/html/?q=site%3Aexample.com+ext%3Asql" in result["fallback"]
    assert "request_human_takeover" in result["fallback"]


def test_keyless_metasearch_is_used_without_a_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tool, "load_settings", _settings)
    monkeypatch.setattr(
        tool, "_ddgs", lambda *_a: [{"title": "t", "url": "https://x.example/a.env", "snippet": ""}]
    )
    result = tool._do_dork("site:example.com ext:env", 1, 10)
    assert result["success"] and result["provider"] == "ddgs"


def test_search_engine_redirect_links_are_unwrapped() -> None:
    ddg = "https://duckduckgo.com/l/?uddg=https%3A%2F%2Fa.example%2Fx.sql&rut=1"
    assert tool._unwrap(ddg) == "https://a.example/x.sql"
    target = base64.urlsafe_b64encode(b"https://b.example/.git/config").decode().rstrip("=")
    bing = f"https://www.bing.com/ck/a?!&&p=abc&u=a1{target}&ntb=1"
    assert tool._unwrap(bing) == "https://b.example/.git/config"


def test_obscura_fallback_reads_result_links(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tool, "load_settings", _settings)
    monkeypatch.setattr(tool, "_ddgs", lambda *_a: [])
    page = (
        "Backup https://duckduckgo.com/l/?uddg=https%3A%2F%2Fa.example%2Fdb.sql\n"
        "https://duckduckgo.com/settings\n"
    )

    class Session:
        async def exec(self, *_args: str) -> SimpleNamespace:
            return SimpleNamespace(stdout=page.encode(), exit_code=0)

    ctx = ToolContext(
        context={"sandbox_session": Session()},
        tool_name="dork_search",
        tool_call_id="c1",
        tool_arguments="{}",
    )
    raw = asyncio.run(
        tool.dork_search.on_invoke_tool(ctx, json.dumps({"query": "site:a.example ext:sql"}))
    )
    result = json.loads(raw)
    assert result["provider"] == "obscura"
    assert result["results"][0]["url"] == "https://a.example/db.sql"
    assert len(result["results"]) == 1
