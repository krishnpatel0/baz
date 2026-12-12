"""The scan's browser: background start, per-agent tabs, one lock.

Playwright MCP has one notion of "the current tab", shared by every client and
every server attached to the browser — verified: when one agent opens a tab,
another agent's next ``browser_navigate`` lands in it. So the runtime owns the
tab bookkeeping and agents never see the collision:

- every browser call runs under one lock (browser use is a small fraction of a
  scan's time; correctness beats parallelism here);
- each agent owns a tab. Before an agent's call the runtime selects that tab;
  after it, the runtime re-reads the tab list and records where the agent now
  is, so tabs another agent (or a popup) opened do not confuse it;
- tabs share the default browser context, like tabs in a real browser, so a
  login one agent performs is visible to the agents it hands work to. A second
  identity (the IDOR/BOLA case) is a tab in an isolated context:
  ``browser_tabs(action="new", isolatedContext="bob")``.

DevTools inspection, the live viewport and the end-of-finding evidence capture
use the same runtime, so all of them see the page the agent is actually on.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import logging
import re
import time
from dataclasses import dataclass
from typing import Any

from baz.browser.stack import (
    CONNECTION_NAME,
    DEVTOOLS_CONNECTION_NAME,
    READY_TIMEOUT_SECONDS,
    BrowserStack,
    connect,
    connection_configs,
    selected_page_id,
)


logger = logging.getLogger(__name__)

# Tabs in a named isolated context end with "[isolatedContext: <name>]".
_TAB_LINE = re.compile(
    r"^- (\d+): (\(current\) )?\[(.*)\]\((.*?)\)(?: \[isolatedContext: ([^\]]*)\])?\s*$"
)
_PAGE_URL = re.compile(r"^- Page URL: (.+)$", re.MULTILINE)
_DEVTOOLS_PAGE = re.compile(r"^\s*(\d+): .*\((.+)\)(?: \[selected\])?\s*$")


@dataclass(slots=True)
class Tab:
    index: int
    current: bool
    title: str
    url: str
    context: str = ""


def parse_tabs(text: str) -> list[Tab]:
    tabs: list[Tab] = []
    for line in (text or "").splitlines():
        match = _TAB_LINE.match(line.strip())
        if match:
            tabs.append(
                Tab(
                    int(match.group(1)),
                    bool(match.group(2)),
                    match.group(3),
                    match.group(4),
                    match.group(5) or "",
                )
            )
    return tabs


def result_text(result: Any) -> str:
    """Text of a raw ``CallToolResult`` dump."""
    content = result.get("content") if isinstance(result, dict) else None
    if not isinstance(content, list):
        return str(result or "")
    return "\n".join(
        str(block.get("text") or "")
        for block in content
        if isinstance(block, dict) and block.get("type") == "text"
    )


def result_image(result: Any) -> bytes | None:
    content = result.get("content") if isinstance(result, dict) else None
    for block in content or []:
        if isinstance(block, dict) and block.get("type") == "image" and block.get("data"):
            with contextlib.suppress(ValueError):
                return base64.b64decode(block["data"])
    return None


def _raw(_label: str, dump: Any) -> Any:
    return dump


class BrowserUnavailableError(RuntimeError):
    pass


class BrowserRuntime:
    """One scan's shared browser. Create once, :meth:`start`, share via context."""

    def __init__(self, session: Any, registry: Any) -> None:
        self._session = session
        self._registry = registry
        self._task: asyncio.Task[BrowserStack | None] | None = None
        self._lock = asyncio.Lock()
        # agent -> (tab index, url, isolated context name or "")
        self._tabs: dict[str, tuple[int, str, str]] = {}
        self._last_agent: str | None = None
        self.last_used: float = 0.0

    # -- lifecycle -------------------------------------------------------------

    def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._bring_up(), name="browser-bring-up")

    async def _bring_up(self) -> BrowserStack | None:
        started = time.monotonic()
        stack = await connect(self._session)
        if stack is None:
            logger.warning("browser unavailable; agents keep curl and agent-browser")
            return None
        from baz.tools.mcp import McpConnectionRequest  # noqa: PLC0415 - import cycle

        for config in connection_configs(stack):
            self._registry.register(McpConnectionRequest(config=config, provider="baz-browser"))
        logger.info("browser ready in %.1fs", time.monotonic() - started)
        return stack

    async def ready(self, timeout: float = READY_TIMEOUT_SECONDS) -> BrowserStack | None:
        if self._task is None:
            self.start()
        assert self._task is not None
        try:
            return await asyncio.wait_for(asyncio.shield(self._task), timeout)
        except TimeoutError:
            return None
        except Exception:  # noqa: BLE001 - bring-up already logged
            return None

    @property
    def available(self) -> bool:
        task = self._task
        return bool(task and task.done() and not task.cancelled() and task.result())

    async def close(self) -> None:
        if self._task is not None and not self._task.done():
            self._task.cancel()
            with contextlib.suppress(BaseException):
                await self._task

    # -- raw dispatch -------------------------------------------------------------

    async def _dispatch(
        self,
        connection: str,
        tool: str,
        arguments: dict[str, Any],
        *,
        raw: bool = False,
        supports_images: bool = True,
    ) -> Any:
        if await self.ready() is None:
            raise BrowserUnavailableError(
                "The sandbox browser did not start. Use curl or agent-browser over the shell."
            )
        entry = self._registry.get(connection)
        if entry is None:
            raise BrowserUnavailableError(f"browser connection {connection!r} is not registered")
        session = await entry.ensure_connected()
        return await session.dispatch(
            tool,
            arguments,
            label=f"{connection}.{tool}",
            result_transform=_raw if raw else None,
            supports_images=supports_images,
        )

    # -- per-agent tabs -------------------------------------------------------------

    async def _list_tabs(self) -> list[Tab]:
        result = await self._dispatch(CONNECTION_NAME, "browser_tabs", {"action": "list"}, raw=True)
        return parse_tabs(result_text(result))

    async def _focus(self, agent_id: str) -> None:
        if self._last_agent == agent_id and agent_id in self._tabs:
            return
        known = self._tabs.get(agent_id)
        tabs = await self._list_tabs()
        target: Tab | None = None
        if known is not None:
            index, url, context = known
            target = next((t for t in tabs if t.index == index and t.url == url), None)
            if target is None:
                # Same URL in the agent's own context first: attacker and victim
                # often sit on the same page in two contexts.
                target = next((t for t in tabs if t.url == url and t.context == context), None)
        if target is None:
            fresh = await self._dispatch(
                CONNECTION_NAME, "browser_tabs", {"action": "new"}, raw=True
            )
            current = next((t for t in parse_tabs(result_text(fresh)) if t.current), None)
            if current is not None:
                self._tabs[agent_id] = (current.index, current.url, current.context)
        elif not target.current:
            await self._dispatch(
                CONNECTION_NAME,
                "browser_tabs",
                {"action": "select", "index": target.index},
                raw=True,
            )
        self._last_agent = agent_id

    async def _remember(self, agent_id: str) -> None:
        tabs = await self._list_tabs()
        current = next((t for t in tabs if t.current), None)
        if current is not None:
            self._tabs[agent_id] = (current.index, current.url, current.context)

    async def call(
        self,
        agent_id: str,
        tool: str,
        arguments: dict[str, Any],
        *,
        supports_images: bool = True,
    ) -> Any:
        """Run one Playwright tool in ``agent_id``'s tab."""
        async with self._lock:
            await self._focus(agent_id)
            try:
                return await self._dispatch(
                    CONNECTION_NAME, tool, arguments, supports_images=supports_images
                )
            finally:
                self.last_used = time.monotonic()
                with contextlib.suppress(Exception):
                    await self._remember(agent_id)

    async def devtools(
        self,
        agent_id: str,
        tool: str,
        arguments: dict[str, Any],
        *,
        supports_images: bool = True,
    ) -> Any:
        """Run one DevTools tool against the page ``agent_id`` is on."""
        async with self._lock:
            await self._focus(agent_id)
            args = dict(arguments)
            if tool not in {"list_pages", "new_page"} and "pageId" not in args:
                page_id = await self._devtools_page_for(agent_id)
                if page_id is not None:
                    args["pageId"] = page_id
            return await self._dispatch(
                DEVTOOLS_CONNECTION_NAME, tool, args, supports_images=supports_images
            )

    async def _devtools_page_for(self, agent_id: str) -> int | None:
        listing = result_text(
            await self._dispatch(DEVTOOLS_CONNECTION_NAME, "list_pages", {}, raw=True)
        )
        url = (self._tabs.get(agent_id) or (0, "", ""))[1]
        for line in listing.splitlines():
            match = _DEVTOOLS_PAGE.match(line)
            if match and url and match.group(2) == url:
                return int(match.group(1))
        return selected_page_id(listing)

    # -- evidence helpers (always in the agent's own tab) ----------------------------

    async def navigate(self, agent_id: str, url: str) -> str:
        async with self._lock:
            await self._focus(agent_id)
            result = await self._dispatch(
                CONNECTION_NAME, "browser_navigate", {"url": url}, raw=True
            )
            await self._remember(agent_id)
        return result_text(result)

    async def evaluate(self, agent_id: str, function: str) -> str:
        async with self._lock:
            await self._focus(agent_id)
            result = await self._dispatch(
                CONNECTION_NAME, "browser_evaluate", {"function": function}, raw=True
            )
        text = result_text(result)
        match = re.search(r"### Result\n(.*?)(?:\n### |\Z)", text, re.DOTALL)
        return (match.group(1) if match else text).strip()

    async def wait_for_text(self, agent_id: str, text: str, seconds: float = 10) -> bool:
        async with self._lock:
            await self._focus(agent_id)
            result = await self._dispatch(
                CONNECTION_NAME, "browser_wait_for", {"text": text, "time": seconds}, raw=True
            )
        return not (isinstance(result, dict) and result.get("isError"))

    async def current_url(self, agent_id: str) -> str:
        return (self._tabs.get(agent_id) or (0, "", ""))[1]

    async def screenshot(
        self,
        agent_id: str | None = None,
        *,
        full_page: bool = False,
        lock_timeout: float | None = None,
    ) -> bytes | None:
        """PNG of ``agent_id``'s tab (or whatever is current, for the viewport)."""
        if lock_timeout is not None:
            try:
                await asyncio.wait_for(self._lock.acquire(), lock_timeout)
            except TimeoutError:
                return None
        else:
            await self._lock.acquire()
        try:
            if agent_id is not None:
                await self._focus(agent_id)
            result = await self._dispatch(
                CONNECTION_NAME,
                "browser_take_screenshot",
                {"type": "png", "scale": "css", "fullPage": full_page},
                raw=True,
            )
            return result_image(result)
        finally:
            self._lock.release()


_RUNTIMES: dict[str, BrowserRuntime] = {}


def register_runtime(scan_id: str, runtime: BrowserRuntime) -> None:
    _RUNTIMES[scan_id] = runtime


def runtime_for(scan_id: str | None = None) -> BrowserRuntime | None:
    if scan_id is not None:
        return _RUNTIMES.get(scan_id)
    return next(reversed(_RUNTIMES.values()), None) if _RUNTIMES else None


def unregister_runtime(scan_id: str) -> None:
    _RUNTIMES.pop(scan_id, None)
