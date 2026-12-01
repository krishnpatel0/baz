"""Direct browser tools: Playwright for hands, DevTools for eyes.

Agents used to reach the browser through ``list_mcps`` -> ``search_mcp_tools``
-> ``get_mcp_tool_schema`` -> ``call_mcp``: four calls and a schema lookup before
the first click, which in practice meant the browser was rarely used. Here every
Playwright tool is a first-class tool with its real schema (pinned beside the
browser stack in ``playwright_tools.json``, generated from the exact server
version the image installs), and DevTools is one tool that fills in ``pageId``
for the agent.

Each call runs in the calling agent's own tab (see
:mod:`baz.browser.runtime`), so parallel agents do not steer each other's page.
"""

from __future__ import annotations

import json
import logging
from functools import cache
from pathlib import Path
from typing import Any

from agents import FunctionTool, RunContextWrapper, function_tool

from baz.browser.runtime import BrowserUnavailableError


logger = logging.getLogger(__name__)

_SCHEMA_FILE = Path(__file__).resolve().parents[2] / "browser" / "playwright_tools.json"

_EXTRA_NOTES: dict[str, str] = {
    "browser_navigate": (
        " The response links the page snapshot as a file; call browser_snapshot to "
        "read the page and get element refs before clicking or typing."
    ),
    "browser_snapshot": (
        " This is how you see the page: elements carry [ref=...] ids you pass as "
        "`target` to browser_click / browser_type / browser_select_option."
    ),
    "browser_tabs": (
        " Your tab is yours: other agents work in their own. For a second identity "
        "(IDOR/BOLA), open action='new' with isolatedContext='bob' — separate cookies."
    ),
    "browser_take_screenshot": (
        " For you to look at the page. Evidence for a finding is captured separately "
        "and automatically from the evidence_steps you file — do not save screenshots "
        "for the report here."
    ),
}


@cache
def _specs() -> list[dict[str, Any]]:
    try:
        return list(json.loads(_SCHEMA_FILE.read_text(encoding="utf-8"))["tools"])
    except (OSError, ValueError, KeyError):
        logger.exception("could not load pinned Playwright tool schemas")
        return []


def _clean_schema(schema: dict[str, Any]) -> dict[str, Any]:
    cleaned = {k: v for k, v in schema.items() if k != "$schema"}
    cleaned.setdefault("type", "object")
    cleaned.setdefault("properties", {})
    return cleaned


def _runtime_and_agent(ctx: Any) -> tuple[Any, str, bool]:
    context = getattr(ctx, "context", None)
    context = context if isinstance(context, dict) else {}
    return (
        context.get("browser_runtime"),
        str(context.get("agent_id") or "agent"),
        bool(context.get("supports_images", True)),
    )


def _unavailable(message: str) -> dict[str, Any]:
    return {"type": "text", "text": f"Browser unavailable: {message}", "success": False}


def _make_tool(spec: dict[str, Any]) -> FunctionTool:
    name = spec["name"]

    async def invoke(ctx: Any, raw_input: str) -> Any:
        runtime, agent_id, images = _runtime_and_agent(ctx)
        if runtime is None:
            return _unavailable("no browser in this run.")
        try:
            arguments = json.loads(raw_input) if raw_input and raw_input.strip() else {}
        except json.JSONDecodeError:
            return f"Invalid JSON arguments for {name}."
        if not isinstance(arguments, dict):
            return f"Arguments for {name} must be a JSON object."
        try:
            return await runtime.call(agent_id, name, arguments, supports_images=images)
        except BrowserUnavailableError as exc:
            return _unavailable(str(exc))

    return FunctionTool(
        name=name,
        description=(spec.get("description") or name) + _EXTRA_NOTES.get(name, ""),
        params_json_schema=_clean_schema(spec.get("inputSchema") or {}),
        on_invoke_tool=invoke,
        strict_json_schema=False,
        timeout_seconds=120,
    )


@cache
def playwright_tools() -> tuple[FunctionTool, ...]:
    return tuple(_make_tool(spec) for spec in _specs())


@function_tool(timeout=120, strict_mode=False)
async def devtools(
    ctx: RunContextWrapper,
    tool: str,
    arguments: dict[str, Any] | None = None,
) -> Any:
    """Chrome DevTools on the page you are on — inspection the browser_* tools lack.

    Same browser and same tab as your browser_* calls; ``pageId`` is filled in
    for you. Use it for:

    - ``emulate`` with ``extraHttpHeaders`` (JSON string) — inject headers on
      every request the page makes: host-header attacks, cache poisoning,
      ``X-Forwarded-For`` / auth-bypass headers.
    - ``navigate_page`` with ``initScript`` — run JS before the app boots: hook
      ``fetch``/``postMessage``, plant a canary that fires on a code path.
      Also ``type`` = ``reload`` / ``back``.
    - ``list_console_messages`` (``includeStackTraces``) / ``get_console_message``.
    - ``list_network_requests`` / ``get_network_request`` (``reqid``) — bodies as
      the page saw them, including service-worker traffic.
    - ``evaluate_script`` (``function``) — JS in the page origin.
    - ``get_css_styles`` (``uid``), ``take_snapshot`` (DevTools uids),
      ``screencast_start`` / ``screencast_stop`` (video of a multi-step flow,
      ``filePath`` under ``/workspace``).

    Args:
        tool: DevTools tool name, e.g. ``"emulate"``.
        arguments: Its arguments as an object (omit ``pageId``).
    """
    runtime, agent_id, images = _runtime_and_agent(ctx)
    if runtime is None:
        return _unavailable("no browser in this run.")
    try:
        return await runtime.devtools(agent_id, tool, dict(arguments or {}), supports_images=images)
    except BrowserUnavailableError as exc:
        return _unavailable(str(exc))


def browser_tools() -> list[FunctionTool]:
    return [*playwright_tools(), devtools]
